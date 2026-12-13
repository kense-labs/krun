namespace krun_linux_container;

import std;
import os;
import domain.oci;
import infrastructure.posix;

// Pluggable Linux Native Container Backend (`LinuxNativeBackend`).
// Uses real Linux kernel namespaces (PID/MOUNT/NET/IPC/UTS), overlayfs per-container CoW,
// pivot_root, cgroup v2 process-tree containment, minimal capabilities + seccomp-bpf,
// and a detached per-container CRI log monitor (conmon-style).
// On non-Linux hosts (macOS / Windows), explicitly fails closed with UNSUPPORTED_PLATFORM.

fn parse_dec_i32(s: const u8[:]) -> i32, bool {
    if s.len == 0 { return 0, false; }
    var neg = false;
    var i: i64 = 0;
    if s[0] == 45 { neg = true; i = 1; }
    if i >= s.len { return 0, false; }
    var v: i64 = 0;
    var digits: i64 = 0;
    while i < s.len {
        let c = s[i];
        if c == 10 || c == 13 || c == 32 { break; }
        if c < 48 || c > 57 { return 0, false; }
        v = v * 10 + (c - 48);
        digits += 1;
        i += 1;
    }
    if digits == 0 { return 0, false; }
    return if neg { -(v as i32) } else { v as i32 }, true;
}

// Resolve symbolic or numeric OCI/CRI User spec against container `<rootfs>/etc/passwd`.
fn resolve_user_in_rootfs(rootfs_dir: const u8[:], user_spec: const u8[:], uid_out: i32&, gid_out: i32&) {
    uid_out = -1;
    gid_out = -1;
    if user_spec.len == 0 { return; }
    if krun_oci::parse_numeric_user(user_spec, uid_out, gid_out) { return; }

    var colon: i64 = -1;
    for i in user_spec.len { if user_spec[i] == 58 { colon = i; break; } }
    let uname = if colon >= 0 { user_spec[..colon] } else { user_spec };
    if uname == "root" { uid_out = 0; gid_out = 0; return; }

    var pfile: u8[>..] = [];
    krun_posix::join_path(rootfs_dir, "etc/passwd", pfile);
    var raw: u8[>..] = [];
    if !os::read_file(pfile[..], raw) { return; }

    var pos: i64 = 0;
    while pos < raw.len {
        var nl = pos;
        while nl < raw.len && raw[nl] != 10 { nl += 1; }
        let line = raw[pos..nl];
        pos = nl + 1;
        // Format: name:x:uid:gid:...
        var c0: i64 = -1; var c1: i64 = -1; var c2: i64 = -1; var c3: i64 = -1;
        for i in line.len {
            if line[i] == 58 {
                if c0 < 0 { c0 = i; }
                else if c1 < 0 { c1 = i; }
                else if c2 < 0 { c2 = i; }
                else if c3 < 0 { c3 = i; break; }
            }
        }
        if c0 > 0 && c1 > c0 && c2 > c1 && c3 > c2 && line[..c0] == uname {
            let u, uok = parse_dec_i32(line[(c1 + 1)..c2]);
            let g, gok = parse_dec_i32(line[(c2 + 1)..c3]);
            if uok { uid_out = u; }
            if gok { gid_out = g; }
            return;
        }
    }
}

fn container_base_dir(state_dir: const u8[:], cid: const u8[:], out: u8[>..]&) {
    krun_posix::join_path(state_dir, str("containers/", cid), out);
}

fn container_exit_file(state_dir: const u8[:], cid: const u8[:], out: u8[>..]&) {
    var cd: u8[>..] = [];
    container_base_dir(state_dir, cid, cd);
    krun_posix::join_path(cd[..], "exit_code", out);
}

fn container_cgroup_dir(cid: const u8[:], out: u8[>..]&) {
    out.clear();
    if krun_posix::is_linux() && os::is_dir("/sys/fs/cgroup") {
        let short_id: const u8[:] = if cid.len > 24 { cid[..24] } else { cid };
        out.append("/sys/fs/cgroup/krun-");
        out.append(short_id);
    }
}

// Mount isolated per-container writable rootfs on top of read-only image rootfs.
// Uses Linux kernel overlayfs (zero-copy CoW); falls back to isolated per-container copy only if overlayfs unavailable.
fn prepare_container_rootfs(state_dir: const u8[:], cid: const u8[:], image_rootfs_ro: const u8[:],
                            merged_out: u8[>..]&, uses_overlay_out: bool&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    merged_out.clear();
    uses_overlay_out = false;
    if !krun_posix::is_linux() {
        err_out.append("UNSUPPORTED_PLATFORM: LinuxNativeBackend requires Linux kernel (run on Linux host or orb Linux VM)");
        return false;
    }
    if !os::is_dir(image_rootfs_ro) {
        err_out.append(str("image read-only rootfs missing: ", image_rootfs_ro));
        return false;
    }
    var cdir: u8[>..] = [];
    container_base_dir(state_dir, cid, cdir);
    var upper: u8[>..] = []; krun_posix::join_path(cdir[..], "upper", upper);
    var work: u8[>..] = [];  krun_posix::join_path(cdir[..], "work", work);
    krun_posix::join_path(cdir[..], "merged", merged_out);

    let _ = krun_posix::linux_umount(merged_out[..]);
    let _ = os::remove_dir_all(upper[..]);
    let _ = os::remove_dir_all(work[..]);
    let _ = os::remove_dir_all(merged_out[..]);
    if !os::make_dir_all(upper[..]) || !os::make_dir_all(work[..]) || !os::make_dir_all(merged_out[..]) {
        err_out.append("cannot create container overlay directories");
        return false;
    }
    let mrc = krun_posix::linux_mount_overlay(image_rootfs_ro, upper[..], work[..], merged_out[..]);
    if mrc == 0 {
        uses_overlay_out = true;
        return true;
    }

    // Fallback: isolated per-container rootfs copy (still guarantees zero shared-image mutation!)
    var src_dot: u8[>..] = [];
    src_dot.append(image_rootfs_ro);
    src_dot.append("/.");
    let argv: const u8[:][4] = ["cp", "-a", src_dot[..], merged_out[..]];
    var ob: u8[>..] = []; var eb: u8[>..] = []; var to = false;
    let crc = krun_posix::run_capture(argv[..], "", "", true, "", 120000, ob, eb, to);
    if crc != 0 {
        err_out.append(str("overlayfs mount failed (rc=", mrc, ") and rootfs clone failed: ", eb[..]));
        return false;
    }
    uses_overlay_out = false;
    return true;
}

fn cleanup_container_rootfs(state_dir: const u8[:], cid: const u8[:], uses_overlay: bool) {
    var cdir: u8[>..] = [];
    container_base_dir(state_dir, cid, cdir);
    var merged: u8[>..] = [];
    krun_posix::join_path(cdir[..], "merged", merged);
    if uses_overlay {
        let _ = krun_posix::linux_umount(merged[..]);
    }
    // Use rm -rf on Linux to cleanly remove read-only rootfs files inside upper/merged
    if krun_posix::is_linux() && os::is_dir(cdir[..]) {
        let argv: const u8[:][3] = ["rm", "-rf", cdir[..]];
        var ob: u8[>..] = []; var eb: u8[>..] = []; var to = false;
        let _ = krun_posix::run_capture(argv[..], "", "", true, "", 15000, ob, eb, to);
    } else {
        let _ = os::remove_dir_all(cdir[..]);
    }
}

root struct ContainerStartSpec {
    cid: u8[>..] = [],
    rootfs_merged: u8[>..] = [],
    netns_path: u8[>..] = [],
    hostname: u8[>..] = [],
    pod_ip: u8[>..] = [],
    workdir: u8[>..] = [],
    user_spec: u8[>..] = [],
    argv_nul: u8[>..] = [],
    env_nul: u8[>..] = [],
    binds_nul: u8[>..] = [],
    extra_hosts_nul: u8[>..] = [],
    log_path: u8[>..] = [],
    pids_max: i64 = 512,
    mem_max: i64 = 0,
    cpu_quota: i64 = 0,
    cpu_period: i64 = 100000,
    max_log_bytes: i64 = 10485760,
    max_log_files: i32 = 5,
    no_new_privs: bool = true,
    readonly_rootfs: bool = false,
    use_userns: bool = false,
}

fn start_container(state_dir: const u8[:], spec: const ContainerStartSpec&,
                   pid_out: i32&, mon_pid_out: i32&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    pid_out = 0;
    mon_pid_out = 0;
    if !krun_posix::is_linux() {
        err_out.append("UNSUPPORTED_PLATFORM: LinuxNativeBackend requires Linux kernel");
        return false;
    }
    if spec.log_path.len > 0 {
        var lp_dir: u8[>..] = [];
        krun_posix::parent_dir(spec.log_path[..], lp_dir);
        let _ = os::make_dir_all(lp_dir[..]);
    }
    var ex_file: u8[>..] = [];
    container_exit_file(state_dir, spec.cid[..], ex_file);
    let _ = os::delete_file(ex_file[..]);

    var cg_dir: u8[>..] = [];
    container_cgroup_dir(spec.cid[..], cg_dir);

    var uid: i32 = -1;
    var gid: i32 = -1;
    resolve_user_in_rootfs(spec.rootfs_merged[..], spec.user_spec[..], uid, gid);

    var flags: i32 = 0;
    if spec.no_new_privs { flags |= 1; }
    if spec.readonly_rootfs { flags |= 2; }
    if spec.use_userns { flags |= 4; }
    let mf: i32 = if spec.max_log_files > 0 && spec.max_log_files <= 32 { spec.max_log_files } else { 5 };
    flags |= (mf << 8);

    let pid = krun_posix::linux_container_spawn(
        spec.rootfs_merged[..], spec.netns_path[..], spec.hostname[..],
        spec.pod_ip[..], spec.workdir[..], uid, gid,
        spec.argv_nul[..], spec.env_nul[..], spec.binds_nul[..], spec.extra_hosts_nul[..],
        spec.log_path[..], ex_file[..], cg_dir[..],
        spec.pids_max, spec.mem_max, spec.cpu_quota, spec.cpu_period,
        spec.max_log_bytes, flags, mon_pid_out);
    if pid <= 0 {
        err_out.append(str("Linux container spawn failed (rc=", pid, ")"));
        return false;
    }
    pid_out = pid;
    return true;
}

fn stop_container(cid: const u8[:], pid: i32, mon_pid: i32, timeout_sec: i32) {
    if !krun_posix::is_linux() { return; }
    var cg_dir: u8[>..] = [];
    container_cgroup_dir(cid, cg_dir);
    let _ = krun_posix::linux_container_stop(pid, mon_pid, cg_dir[..], timeout_sec);
}

fn exec_in_container(pid: i32, workdir: const u8[:], argv_nul: const u8[:], env_nul: const u8[:],
                     timeout_sec: i64, stdout_out: u8[>..]&, stderr_out: u8[>..]&,
                     exit_code_out: i32&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    if !krun_posix::is_linux() {
        err_out.append("UNSUPPORTED_PLATFORM: exec requires Linux container namespaces");
        return false;
    }
    let tmo_ms: i32 = if timeout_sec > 0 { (timeout_sec * 1000) as i32 } else { 30000 };
    let rc = krun_posix::linux_container_exec(
        pid, workdir, -1, -1, argv_nul, env_nul, tmo_ms,
        stdout_out, stderr_out, exit_code_out);
    if rc != 0 {
        err_out.append(str("container exec failed (rc=", rc, ")"));
        return false;
    }
    return true;
}

fn read_exit_code_and_oom(state_dir: const u8[:], cid: const u8[:], code_out: i32&, oom_out: bool&) -> bool {
    oom_out = false;
    var ex_file: u8[>..] = [];
    container_exit_file(state_dir, cid, ex_file);
    var raw: u8[>..] = [];
    if !os::read_file(ex_file[..], raw) || raw.len == 0 { return false; }
    var sp: i64 = -1;
    for i in raw.len {
        if raw[i] == 32 || raw[i] == 10 || raw[i] == 13 { sp = i; break; }
    }
    let first = if sp >= 0 { raw[..sp] } else { raw[..] };
    let v, ok = parse_dec_i32(first);
    if !ok { return false; }
    code_out = v;
    if sp >= 0 && raw[sp] == 32 && sp + 1 < raw.len {
        let ov, ook = parse_dec_i32(raw[(sp + 1)..]);
        if ook && ov > 0 { oom_out = true; }
    }
    return true;
}

fn read_exit_code(state_dir: const u8[:], cid: const u8[:], code_out: i32&) -> bool {
    var ign = false;
    return read_exit_code_and_oom(state_dir, cid, code_out, ign);
}

fn reopen_log(mon_pid: i32) -> bool {
    if mon_pid <= 0 || !krun_posix::is_linux() { return false; }
    return krun_posix::linux_reopen_log(mon_pid) == 0;
}

fn read_cgroup_stats(cid: const u8[:], cpu_usec_out: i64&, mem_cur_out: i64&,
                     mem_peak_out: i64&, oom_kills_out: i64&) -> bool {
    cpu_usec_out = 0; mem_cur_out = 0; mem_peak_out = 0; oom_kills_out = 0;
    if !krun_posix::is_linux() { return false; }
    var cg_dir: u8[>..] = [];
    container_cgroup_dir(cid, cg_dir);
    return krun_posix::linux_cgroup_stats(cg_dir[..], cpu_usec_out, mem_cur_out, mem_peak_out, oom_kills_out);
}
