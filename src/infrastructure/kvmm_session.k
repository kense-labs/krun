// Infrastructure Layer: Zero-HV Delegation Adapter from KRun Machines to KVMM MicroVMs.
// Keeps `krun` and `krun-vm` 100% free of Hypervisor.framework / KVM links while allowing
// `krun-vm machine create --backend kvmm` to reuse KRun's enterprise volume-denial & audit log.

namespace krun_kvmm;

import std;
import os;
import net;
import json;
import src.infrastructure.posix;
import src.infrastructure.machine_store;

fn b64_val(ch: u8) -> i32 {
    if ch >= 65 && ch <= 90 { return (ch - 65) as i32; }
    if ch >= 97 && ch <= 122 { return (ch - 97) as i32 + 26; }
    if ch >= 48 && ch <= 57 { return (ch - 48) as i32 + 52; }
    if ch == 43 { return 62; }
    if ch == 47 { return 63; }
    return -1;
}

fn b64_decode(src: const u8[:], out: u8[>..]&) {
    out.clear();
    var acc: u32 = 0;
    var bits: i32 = 0;
    for i in src.len {
        if src[i] == 61 { break; }
        let v = b64_val(src[i]);
        if v < 0 { continue; }
        acc = (acc << 6) | (v as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> (bits as u32)) & 0xFF) as u8);
        }
    }
}

fn find_kvmm_agent(kvmm_bin: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var pdir: u8[>..] = [];
    krun_posix::parent_dir(kvmm_bin, pdir);
    if pdir.len == 0 { return false; }
    var arch: u8[>..] = [];
    let _ = host_arch(arch);
    let agent_name: const u8[:] = if arch[..] == "x86_64" || arch[..] == "amd64" {
        "kvmm-agent-linux-x86_64"
    } else {
        "kvmm-agent-linux-arm64"
    };
    krun_posix::join_path(pdir[..], agent_name, out);
    return file_exists(out[..]);
}

fn fd_write_all(fd: i32, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let n = krun_posix::c_write(fd, data[off], (data.len - off) as u64);
        if n <= 0 { return false; }
        off += n;
    }
    return true;
}

fn fd_read_line(fd: i32, out: u8[>..]&, max_len: i64 = 1048576) -> bool {
    out.clear();
    var ch: u8[1] = [0];
    while out.len < max_len {
        let n = krun_posix::c_read(fd, ch[0], 1);
        if n <= 0 { return out.len > 0; }
        if ch[0] == 10 { return true; }
        if ch[0] != 13 { out.push(ch[0]); }
    }
    return out.len > 0;
}

fn unix_rpc_line(sock_path: const u8[:], payload: const u8[:], resp_out: u8[>..]&) -> bool {
    resp_out.clear();
    let fd = krun_posix::unix_connect(sock_path);
    if fd < 0 { return false; }
    defer { let _ = krun_posix::c_close(fd); }
    if !fd_write_all(fd, payload) { return false; }
    return fd_read_line(fd, resp_out, 1048576);
}

fn start_kvmm_machine(m: krun_machine::MachineRecord&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    var kvmm_bin: u8[>..] = [];
    if !krun_posix::find_kvmm_bin(kvmm_bin) {
        err_out.append("kvmm binary not found (set KRUN_KVMM_BIN or build ../kvmm)");
        return false;
    }
    let name = krun_machine::fs_view(m.name);
    var mdir: u8[>..] = [];
    krun_machine::machine_dir(name, mdir);
    let _ = os::make_dir_all(mdir[..]);

    var ctl_p: u8[>..] = []; krun_posix::join_path(mdir[..], "kvmm.sock", ctl_p);
    var vsock_p: u8[>..] = []; krun_posix::join_path(mdir[..], "vsock.sock", vsock_p);
    var pid_p: u8[>..] = []; krun_posix::join_path(mdir[..], "kvmm.pid", pid_p);
    var uart_p: u8[>..] = []; krun_posix::join_path(mdir[..], "console.log", uart_p);

    var kern_p: u8[>..] = [];
    var initrd_p: u8[>..] = [];
    if m.kernel.len > 0 {
        kern_p.append(krun_machine::fs_view(m.kernel));
        if m.initrd.len > 0 { initrd_p.append(krun_machine::fs_view(m.initrd)); }
    } else if m.image.len > 0 && file_exists(krun_machine::fs_view(m.image)) {
        var bdir: u8[>..] = [];
        krun_posix::join_path(mdir[..], "boot", bdir);
        let earv: const u8[:][4] = [kvmm_bin[..], "img", "extract-boot", krun_machine::fs_view(m.image)];
        var full_earv: const u8[:][5] = [kvmm_bin[..], "img", "extract-boot", krun_machine::fs_view(m.image), bdir[..]];
        let _ = earv;
        var eo: u8[>..] = []; var ee: u8[>..] = []; var eto = false;
        let rc = krun_posix::run_capture(full_earv[..], "", "", true, "", 60000, eo, ee, eto);
        if rc != 0 {
            err_out.append("kvmm img extract-boot failed: ");
            err_out.append(if ee.len > 0 { ee[..] } else { eo[..] });
            return false;
        }
        krun_posix::join_path(bdir[..], "vmlinuz", kern_p);
        krun_posix::join_path(bdir[..], "initrd.img", initrd_p);
        var agent_bin: u8[>..] = [];
        if file_exists(initrd_p[..]) && find_kvmm_agent(kvmm_bin[..], agent_bin) {
            var inj_p: u8[>..] = [];
            krun_posix::join_path(bdir[..], "initrd-agent.img", inj_p);
            let iarv: const u8[:][6] = [kvmm_bin[..], "img", "inject-agent", agent_bin[..], initrd_p[..], inj_p[..]];
            var io: u8[>..] = []; var ie: u8[>..] = []; var ito = false;
            if krun_posix::run_capture(iarv[..], "", "", true, "", 30000, io, ie, ito) == 0 && file_exists(inj_p[..]) {
                initrd_p.clear();
                initrd_p.append(inj_p[..]);
            }
        }
    }
    if kern_p.len == 0 || !file_exists(kern_p[..]) {
        err_out.append("kvmm machine requires --kernel or ext4 --image containing /boot/vmlinuz");
        return false;
    }

    let eff_vcpus = if m.vcpus >= 1 && m.vcpus <= 8 { m.vcpus } else { 4 };
    let eff_ram = if m.ram_mb >= 128 && m.ram_mb <= 16384 { m.ram_mb } else { 2048 };
    let vc_s = str(eff_vcpus);
    let rm_s = str(eff_ram);

    var flat: u8[>..] = [];
    flat.append(kvmm_bin[..]); flat.push(0);
    flat.append("run"); flat.push(0);
    flat.append("--daemon"); flat.push(0);
    flat.append("--vcpus"); flat.push(0); flat.append(vc_s[..]); flat.push(0);
    flat.append("--ram"); flat.push(0); flat.append(rm_s[..]); flat.push(0);
    flat.append("--kernel"); flat.push(0); flat.append(kern_p[..]); flat.push(0);
    if initrd_p.len > 0 && file_exists(initrd_p[..]) {
        flat.append("--ramdisk"); flat.push(0); flat.append(initrd_p[..]); flat.push(0);
    }
    if m.image.len > 0 {
        flat.append("--disk"); flat.push(0); flat.append(krun_machine::fs_view(m.image)); flat.push(0);
        flat.append("--disk-rw"); flat.push(0);
    }
    flat.append("--ctl-socket"); flat.push(0); flat.append(ctl_p[..]); flat.push(0);
    flat.append("--vsock"); flat.push(0); flat.append(vsock_p[..]); flat.push(0);
    flat.append("--pidfile"); flat.push(0); flat.append(pid_p[..]); flat.push(0);
    flat.append("--uart-log"); flat.push(0); flat.append(uart_p[..]); flat.push(0);
    if m.network {
        flat.append("--net"); flat.push(0); flat.append("user"); flat.push(0);
    }
    var shared: i32 = 0;
    for vi in m.volume_count {
        if shared >= 2 { break; }
        let tag = if shared == 0 { "workspace" } else { "share1" };
        let spec = str(tag, ":", krun_machine::fs_view(m.volumes[vi].host));
        flat.append(if m.volumes[vi].read_only { "--share-ro" } else { "--share" }); flat.push(0);
        flat.append(spec[..]); flat.push(0);
        shared += 1;
    }
    flat.append("--cmdline"); flat.push(0);
    flat.append("console=ttyAMA0 earlycon=pl011,0x09000000 root=LABEL=cloudimg-rootfs rw"); flat.push(0);

    let pid = krun_posix::c_spawn_detached(flat[0], flat.len);
    if pid < 0 {
        err_out.append("failed spawning kvmm daemon");
        return false;
    }
    var actual_pid: i32 = pid;
    for _ in 30 {
        var praw: u8[>..] = [];
        if os::read_file(pid_p[..], praw) && praw.len > 0 {
            var acc: i32 = 0;
            var any = false;
            for i in praw.len {
                if praw[i] >= 48 && praw[i] <= 57 { acc = acc * 10 + ((praw[i] - 48) as i32); any = true; }
                else if any { break; }
            }
            if any && acc > 0 { actual_pid = acc; break; }
        }
        sleep_ms(50);
    }

    krun_machine::fs_set(m.kernel, kern_p[..]);
    if initrd_p.len > 0 { krun_machine::fs_set(m.initrd, initrd_p[..]); }
    krun_machine::fs_set(m.ctl_sock, ctl_p[..]);
    krun_machine::fs_set(m.vsock_sock, vsock_p[..]);
    krun_machine::fs_set(m.state, "running");
    m.pid = actual_pid;
    if !krun_machine::save_machine(m) {
        let _ = krun_machine::terminate_machine(m.pid, 9);
        err_out.append("cannot persist started machine"); return false;
    }
    krun_machine::emit_audit("machine_start", name, "ok", "kvmm microvm started");
    return true;
}

fn stop_kvmm_machine(m: krun_machine::MachineRecord&) -> bool {
    if m.ctl_sock.len > 0 && file_exists(krun_machine::fs_view(m.ctl_sock)) {
        var resp: u8[>..] = [];
        let _ = unix_rpc_line(krun_machine::fs_view(m.ctl_sock), "{\"execute\":\"quit\"}\n", resp);
        sleep_ms(100);
    }
    if !krun_machine::terminate_machine(m.pid, 15) { return false; }
    krun_machine::fs_set(m.state, "stopped");
    m.pid = 0;
    if !krun_machine::save_machine(m) { return false; }
    krun_machine::emit_audit("machine_stop", krun_machine::fs_view(m.name), "ok", "kvmm stopped");
    return true;
}

fn exec_kvmm_machine(m: const krun_machine::MachineRecord&, guest_argv: const u8[:][:]) -> i64 {
    if m.vsock_sock.len == 0 || !file_exists(krun_machine::fs_view(m.vsock_sock)) {
        write_stderr("krun-vm: kvmm machine vsock socket not ready\n");
        return 1;
    }
    let fd = krun_posix::unix_connect(krun_machine::fs_view(m.vsock_sock));
    if fd < 0 {
        write_stderr("krun-vm: failed connecting to kvmm vsock socket\n");
        return 1;
    }
    defer { let _ = krun_posix::c_close(fd); }
    let _ = fd_write_all(fd, "CONNECT 5000\n");
    var hdr: u8[>..] = [];
    if !fd_read_line(fd, hdr, 1024) || hdr.len < 3 || hdr[0..3] != "OK " {
        write_stderr("krun-vm: kvmm vsock handshake failed\n");
        return 1;
    }

    var cmd_s: u8[>..] = [];
    for i in guest_argv.len {
        if i > 0 { cmd_s.push(32); }
        cmd_s.append(guest_argv[i]);
    }
    var req: u8[>..] = [];
    req.append("{\"op\":\"exec\",\"cmd\":");
    json::format_string(req, cmd_s[..]);
    req.append("}\n");
    let _ = fd_write_all(fd, req[..]);

    var line: u8[>..] = [];
    if !fd_read_line(fd, line, 4194304) {
        write_stderr("krun-vm: kvmm agent closed connection without reply\n");
        return 1;
    }
    var r = json::reader(line[..]);
    var scratch: u8[>..] = [];
    var exit_code: i64 = 1;
    var ob64: u8[>..] = [];
    var eb64: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "exit_code" { exit_code = json::read_int(r); }
        else if k == "stdout_b64" { ob64.clear(); ob64.append(json::read_string(r, scratch)); }
        else if k == "stderr_b64" { eb64.clear(); eb64.append(json::read_string(r, scratch)); }
        else { json::skip_value(r); }
    }
    let _ = json::finish(r);
    if ob64.len > 0 {
        var raw_o: u8[>..] = [];
        b64_decode(ob64[..], raw_o);
        if raw_o.len > 0 { write_stdout(raw_o[..]); }
    }
    if eb64.len > 0 {
        var raw_e: u8[>..] = [];
        b64_decode(eb64[..], raw_e);
        if raw_e.len > 0 { write_stderr(raw_e[..]); }
    }
    return exit_code;
}
