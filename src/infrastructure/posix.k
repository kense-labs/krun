namespace krun_posix;

import std;
import os;
import net;
import crypto;
import json;
import domain.protocol;

extern fn c_read(fd: i32, buf: u8&, count: u64) -> i64 = "krun_posix_read";
extern fn c_write(fd: i32, buf: const u8&, count: u64) -> i64 = "krun_posix_write";
extern fn c_close(fd: i32) -> i32 = "krun_posix_close";
extern fn c_socket(domain: i32, stype: i32, proto: i32) -> i32 = "krun_posix_socket";
extern fn c_bind(fd: i32, addr: const u8&, len: u32) -> i32 = "krun_posix_bind";
extern fn c_listen(fd: i32, backlog: i32) -> i32 = "krun_posix_listen";
extern fn c_accept(fd: i32, addr: u64, len: u64) -> i32 = "krun_posix_accept";
extern fn c_connect(fd: i32, addr: const u8&, len: u32) -> i32 = "krun_posix_connect";
extern fn c_kill(pid: i32, sig: i32) -> i32 = "krun_posix_kill";
extern fn c_unlink(path: const u8&) -> i32 = "krun_posix_unlink";
extern fn c_fork() -> i32 = "krun_posix_fork";
extern fn c_setsid() -> i32 = "krun_posix_setsid";
extern fn c_waitpid(pid: i32, status: i32&, options: i32) -> i32 = "krun_posix_waitpid";

struct PollFd {
    fd: i32 = 0,
    events: i16 = 0,
    revents: i16 = 0,
}

extern fn c_poll(fds: PollFd&, nfds: u32, timeout_ms: i32) -> i32 = "krun_posix_poll";

extern fn c_job_spawn(argv_nul: const u8&, argv_len: i64, cwd: const u8&, cwd_len: i64,
                      env_nul: const u8&, env_len: i64, stdin_buf: const u8&, stdin_len: i64,
                      mem_max: i64, pids_max: i64, fsize_max: i64,
                      net_mode: i32, block_private: i32) -> i64 = "krun_job_spawn";
extern fn c_pty_spawn(argv_nul: const u8&, argv_len: i64, cwd: const u8&, cwd_len: i64,
                      env_nul: const u8&, env_len: i64, use_pty: i32, cols: i32, rows: i32) -> i64 = "krun_pty_spawn";
extern fn c_pty_resize(id: i64, cols: i32, rows: i32) -> i32 = "krun_pty_resize";
extern fn c_pty_write(id: i64, buf: const u8&, len: i64) -> i64 = "krun_pty_write";
extern fn c_proc_read_out(id: i64, buf: u8&, cap: i64) -> i64 = "krun_proc_read_out";
extern fn c_proc_read_err(id: i64, buf: u8&, cap: i64) -> i64 = "krun_proc_read_err";
extern fn c_proc_signal(id: i64, sig: i32) -> i32 = "krun_proc_signal";
extern fn c_proc_poll_exit(id: i64, code_out: i32&) -> i32 = "krun_proc_poll_exit";
extern fn c_proc_rss_bytes(id: i64) -> i64 = "krun_proc_rss_bytes";
extern fn c_proc_close(id: i64) = "krun_proc_close";
extern fn c_self_open_fds() -> i64 = "krun_self_open_fds";
extern fn c_self_rss_bytes() -> i64 = "krun_self_rss_bytes";
extern fn c_file_nlink(path: const u8&) -> i64 = "krun_file_nlink";
extern fn c_file_dev_ino(path: const u8&, dev_out: u64&, ino_out: u64&) -> i32 = "krun_file_dev_ino";
extern fn c_tcp_forward_stdio(port: i32) -> i32 = "krun_tcp_forward_stdio";
extern fn c_set_sparse_file(path: const u8&) -> i32 = "krun_set_sparse_file";
extern fn c_sparse_open(path: const u8&) -> i64 = "krun_sparse_open";
extern fn c_sparse_write(fd: i64, buf: const u8&, len: i64) -> i64 = "krun_sparse_write";
extern fn c_sparse_skip(fd: i64, delta: i64) -> i32 = "krun_sparse_skip";
extern fn c_sparse_close(fd: i64, total_len: i64) -> i32 = "krun_sparse_close";
extern fn c_sha256_file_hex(path: const u8&, hex_out: u8&) -> i32 = "krun_sha256_file_hex";
extern fn c_chmod_path(path: const u8&, mode: u32) -> i32 = "krun_chmod_path";
extern fn c_symlink_path(target: const u8&, linkpath: const u8&) -> i32 = "krun_symlink_path";

fn job_spawn(argv_nul: const u8[:], cwd: const u8[:], env_nul: const u8[:], stdin_buf: const u8[:],
             mem_max: i64, pids_max: i64, fsize_max: i64, net_mode: i32 = 2, block_private: bool = false) -> i64 {
    if argv_nul.len == 0 { return -1; }
    var d_cwd: u8[1] = [0];
    var d_env: u8[1] = [0];
    var d_in: u8[1] = [0];
    let cwd_p: const u8& = if cwd.len > 0 { cwd[0] } else { d_cwd[0] };
    let env_p: const u8& = if env_nul.len > 0 { env_nul[0] } else { d_env[0] };
    let in_p: const u8& = if stdin_buf.len > 0 { stdin_buf[0] } else { d_in[0] };
    return c_job_spawn(argv_nul[0], argv_nul.len, cwd_p, cwd.len, env_p, env_nul.len, in_p, stdin_buf.len,
                       mem_max, pids_max, fsize_max, net_mode, if block_private { 1 } else { 0 });
}

fn pty_spawn(argv_nul: const u8[:], cwd: const u8[:], env_nul: const u8[:], use_pty: bool, cols: i32, rows: i32) -> i64 {
    if argv_nul.len == 0 { return -1; }
    var d_cwd: u8[1] = [0];
    var d_env: u8[1] = [0];
    let cwd_p: const u8& = if cwd.len > 0 { cwd[0] } else { d_cwd[0] };
    let env_p: const u8& = if env_nul.len > 0 { env_nul[0] } else { d_env[0] };
    return c_pty_spawn(argv_nul[0], argv_nul.len, cwd_p, cwd.len, env_p, env_nul.len, if use_pty { 1 } else { 0 }, cols, rows);
}

fn proc_read_out_vec(id: i64, out: u8[>..]&, max_n: i64 = 65536) -> i64 {
    var tmp: u8[65536] = [0; 65536];
    let cap = if max_n > 65536 { 65536 } else { max_n };
    let n = c_proc_read_out(id, tmp[0], cap);
    if n > 0 { out.append(tmp[..n]); }
    return n;
}

fn proc_read_err_vec(id: i64, out: u8[>..]&, max_n: i64 = 65536) -> i64 {
    var tmp: u8[65536] = [0; 65536];
    let cap = if max_n > 65536 { 65536 } else { max_n };
    let n = c_proc_read_err(id, tmp[0], cap);
    if n > 0 { out.append(tmp[..n]); }
    return n;
}

fn file_nlink(path: const u8[:]) -> i64 {
    var c: u8[>..] = [];
    make_cstr(path, c);
    return c_file_nlink(c[0]);
}

fn file_dev_ino(path: const u8[:], dev_out: u64&, ino_out: u64&) -> bool {
    var c: u8[>..] = [];
    make_cstr(path, c);
    return c_file_dev_ino(c[0], dev_out, ino_out) == 0;
}

fn chmod_path(path: const u8[:], mode: u32) -> bool {
    var c: u8[>..] = [];
    make_cstr(path, c);
    return c_chmod_path(c[0], mode) == 0;
}

fn symlink_path(target: const u8[:], linkpath: const u8[:]) -> bool {
    var ct: u8[>..] = [];
    var cl: u8[>..] = [];
    make_cstr(target, ct);
    make_cstr(linkpath, cl);
    return c_symlink_path(ct[0], cl[0]) == 0;
}

fn set_sparse_file(path: const u8[:]) -> bool {
    var c: u8[>..] = [];
    make_cstr(path, c);
    return c_set_sparse_file(c[0]) == 0;
}

fn is_macos() -> bool {
    var s: u8[>..] = [];
    let _ = host_os(s);
    return s[..] == "macos" || s[..] == "darwin";
}

fn is_windows() -> bool {
    var s: u8[>..] = [];
    let _ = host_os(s);
    return s[..] == "windows";
}

fn make_cstr(s: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append(s);
    out.push(0);
}

fn write_all_fd(fd: i32, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let n = c_write(fd, data[off], (data.len - off) as u64);
        if n <= 0 { return false; }
        off += n;
    }
    return true;
}

fn read_exact_fd(fd: i32, out: u8[:]) -> bool {
    var off: i64 = 0;
    while off < out.len {
        let n = c_read(fd, out[off], (out.len - off) as u64);
        if n <= 0 { return false; }
        off += n;
    }
    return true;
}

fn poll_readable_fd(fd: i32, timeout_ms: i32) -> i32 {
    var pfd = PollFd { fd: fd, events: 1, revents: 0 };
    return c_poll(pfd, 1, timeout_ms);
}

fn read_be32_frame(fd: i32, out: u8[>..]&) -> bool {
    out.clear();
    var hdr: u8[4] = [0; 4];
    if !read_exact_fd(fd, hdr[..]) { return false; }
    let n, ok = krun_protocol::parse_broker_frame_len(hdr[0], hdr[1], hdr[2], hdr[3]);
    if !ok { return false; }
    out.resize(n as i64, 0);
    return read_exact_fd(fd, out[..]);
}

fn write_be32_frame(fd: i32, payload: const u8[:]) -> bool {
    var hdr: u8[4] = [0; 4];
    if !krun_protocol::encode_broker_frame_len(payload.len as u32, hdr[..]) { return false; }
    stdout_lock();
    defer stdout_unlock();
    if !write_all_fd(fd, hdr[..]) { return false; }
    return write_all_fd(fd, payload);
}

fn build_sockaddr_un(path: const u8[:], sun: u8[110]&) -> u32, bool {
    if path.len == 0 || path.len >= 104 { return 0, false; }
    for i in 110 { sun[i] = 0; }
    let slen = (2 + path.len + 1) as u32;
    if is_macos() {
        sun[0] = slen as u8;
        sun[1] = 1; // AF_UNIX
    } else {
        sun[0] = 1; // AF_UNIX LE16
        sun[1] = 0;
    }
    for i in path.len { sun[2 + i] = path[i]; }
    return slen, true;
}

fn unix_listen(path: const u8[:]) -> i32 {
    var cpath: u8[>..] = [];
    make_cstr(path, cpath);
    let _ = c_unlink(cpath[0]);
    let fd = c_socket(1, 1, 0);
    if fd < 0 { return -1; }
    var sun: u8[110] = [0; 110];
    let slen, ok = build_sockaddr_un(path, sun);
    if !ok || c_bind(fd, sun[0], slen) != 0 || c_listen(fd, 64) != 0 {
        let _ = c_close(fd);
        return -1;
    }
    let _ = chmod(path, 0x180); // 0600
    return fd;
}

fn unix_accept(lfd: i32, timeout_ms: i32) -> i32 {
    if timeout_ms >= 0 {
        let pr = poll_readable_fd(lfd, timeout_ms);
        if pr <= 0 { return if pr == 0 { -2 } else { -1 }; }
    }
    return c_accept(lfd, 0, 0);
}

fn unix_connect(path: const u8[:]) -> i32 {
    let fd = c_socket(1, 1, 0);
    if fd < 0 { return -1; }
    var sun: u8[110] = [0; 110];
    let slen, ok = build_sockaddr_un(path, sun);
    if !ok || c_connect(fd, sun[0], slen) != 0 {
        let _ = c_close(fd);
        return -1;
    }
    return fd;
}

fn read_line_fd(fd: i32, out: u8[>..]&, max_len: i64 = 1048576) -> bool {
    out.clear();
    var ch: u8[1] = [0];
    while out.len < max_len {
        let n = c_read(fd, ch[0], 1);
        if n <= 0 { return out.len > 0; }
        if ch[0] == 10 { return true; }
        if ch[0] != 13 { out.push(ch[0]); }
    }
    return out.len > 0;
}

fn pid_alive(pid: i32) -> bool {
    if pid <= 0 { return false; }
    return c_kill(pid, 0) == 0;
}

fn sha256_file_hex(path: const u8[:], out: u8[>..]&) -> bool {
    var cpath: u8[>..] = [];
    make_cstr(path, cpath);
    var hx: u8[64] = [0; 64];
    if c_sha256_file_hex(cpath[0], hx[0]) == 0 {
        out.clear();
        out.append(hx[..]);
        return true;
    }
    let rid = os_reader::open(path);
    if rid == 0 { return false; }
    defer os_reader::close(rid);
    var st = crypto::sha256_init();
    var buf: u8[>..] = [];
    while true {
        buf.clear();
        let n = os_reader::read(rid, buf, 65536);
        if n < 0 { return false; }
        if n == 0 { break; }
        crypto::sha256_update(st, buf[..]);
    }
    let dig = crypto::sha256_final(st);
    out.clear();
    let hex = "0123456789abcdef";
    for b in dig {
        out.push(hex[(b >> 4) & 0x0f]);
        out.push(hex[b & 0x0f]);
    }
    return true;
}

// Returns true for self-contained static ELF64 images (no PT_INTERP) suitable for direct zero-HV knix execution.
fn is_elf_file(path: const u8[:]) -> bool {
    var hdr: u8[>..] = [];
    let id = os_reader::open(path);
    if id == 0 { return false; }
    defer os_reader::close(id);
    let n = os_reader::read(id, hdr, 4096);
    if n < 64 { return false; }
    return krun_protocol::is_static_elf64_header(hdr[..]);
}

fn is_path_sep(c: u8) -> bool { return c == 47 || c == 92; }

fn join_path(a: const u8[:], b: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append(a);
    if a.len > 0 && !is_path_sep(a[a.len - 1]) && b.len > 0 && !is_path_sep(b[0]) {
        out.push(47);
    }
    out.append(b);
}

fn parent_dir(p: const u8[:], out: u8[>..]&) {
    out.clear();
    var end = p.len;
    while end > 1 && is_path_sep(p[end - 1]) { end -= 1; }
    var slash = end - 1;
    while slash >= 0 && !is_path_sep(p[slash]) { slash -= 1; }
    if slash <= 0 {
        if p.len >= 2 && p[1] == 58 { out.append(p[..2]); out.push(47); return; }
        out.push(47);
        return;
    }
    out.append(p[..slash]);
}

fn elf_machine(path: const u8[:]) -> i64 {
    var hdr: u8[>..] = [];
    let id = os_reader::open(path);
    if id == 0 { return -1; }
    defer os_reader::close(id);
    let n = os_reader::read(id, hdr, 20);
    if n < 20 { return -1; }
    if hdr[0] != 0x7f || hdr[1] != 69 || hdr[2] != 76 || hdr[3] != 70 { return -1; }
    return hdr[18] | ((hdr[19] as i64) << 8);
}

fn knix_cand_ok(path: const u8[:], linux_mach: i64) -> bool {
    if !os::file_exists(path) { return false; }
    if linux_mach > 0 { return elf_machine(path) == linux_mach; }
    return true;
}

fn find_knix_bin(out: u8[>..]&) -> bool {
    out.clear();
    let linux_mach: i64 = if !is_windows() && !is_macos() { elf_machine("/proc/self/exe") } else { -1 };
    var v: u8[>..] = [];
    if env("KRUN_KNIX_BIN", v) && v.len > 0 && knix_cand_ok(v[..], linux_mach) {
        out.append(v[..]);
        return true;
    }
    let bin_name: const u8[:] = if is_windows() { "knix.exe" } else { "knix" };
    let linux_sub: const u8[:] = if linux_mach == 183 { "knix/build/linux-arm64/knix" }
                                 else if linux_mach == 62 { "knix/build/linux-x86_64/knix" }
                                 else { "knix/build/knix" };
    let argv = args();
    if argv.len > 0 {
        var rp: u8[>..] = [];
        var dir: u8[>..] = [];
        let base_p: const u8[:] = if realpath(argv[0], rp) { rp[..] } else { argv[0] };
        parent_dir(base_p, dir);
        var cand: u8[>..] = [];
        join_path(dir[..], bin_name, cand);
        if knix_cand_ok(cand[..], linux_mach) { out.append(cand[..]); return true; }
        var pdir: u8[>..] = [];
        parent_dir(dir[..], pdir);
        var ppdir: u8[>..] = [];
        parent_dir(pdir[..], ppdir);
        var pppdir: u8[>..] = [];
        parent_dir(ppdir[..], pppdir);
        var ppppdir: u8[>..] = [];
        parent_dir(pppdir[..], ppppdir);
        if linux_mach > 0 {
            let bases = [pdir[..], ppdir[..], pppdir[..], ppppdir[..]];
            for b in bases {
                join_path(b, linux_sub, cand);
                if knix_cand_ok(cand[..], linux_mach) { out.append(cand[..]); return true; }
            }
        }
        join_path(pdir[..], str("knix/build/", bin_name), cand);
        if knix_cand_ok(cand[..], linux_mach) { out.append(cand[..]); return true; }
        join_path(ppdir[..], str("knix/build/", bin_name), cand);
        if knix_cand_ok(cand[..], linux_mach) { out.append(cand[..]); return true; }
        join_path(pppdir[..], str("knix/build/", bin_name), cand);
        if knix_cand_ok(cand[..], linux_mach) { out.append(cand[..]); return true; }
    }
    if is_windows() {
        let wfallbacks = ["C:\\knix-e2e\\knix.exe", ".\\knix.exe", "..\\knix\\build\\windows-x64\\knix.exe"];
        for fb in wfallbacks {
            if os::file_exists(fb) { out.append(fb); return true; }
        }
        return false;
    }
    if linux_mach == 183 {
        let lfallbacks = [
            "/Volumes/GXF-Q-8T/kense/knix/build/linux-arm64/knix",
            "../knix/build/linux-arm64/knix",
            "./knix",
            "/usr/local/bin/knix",
        ];
        for fb in lfallbacks {
            if knix_cand_ok(fb, linux_mach) { out.append(fb); return true; }
        }
        return false;
    }
    if linux_mach == 62 {
        let xfallbacks = [
            "/Volumes/GXF-Q-8T/kense/knix/build/linux-x86_64/knix",
            "../knix/build/linux-x86_64/knix",
            "./knix",
            "/usr/local/bin/knix",
        ];
        for fb in xfallbacks {
            if knix_cand_ok(fb, linux_mach) { out.append(fb); return true; }
        }
        return false;
    }
    let fallbacks = [
        "/Volumes/GXF-Q-8T/kense/knix/build/knix",
        "../knix/build/knix",
        "./knix",
        "/usr/local/bin/knix",
    ];
    for fb in fallbacks {
        if knix_cand_ok(fb, linux_mach) {
            out.append(fb);
            return true;
        }
    }
    return false;
}

fn find_krun_vm_bin(out: u8[>..]&) -> bool {
    out.clear();
    var v: u8[>..] = [];
    if env("KRUN_VM_BIN", v) && v.len > 0 && os::file_exists(v[..]) {
        out.append(v[..]);
        return true;
    }
    let vm_name: const u8[:] = if is_windows() { "krun-vm.exe" } else { "krun-vm" };
    let argv = args();
    if argv.len > 0 {
        var rp: u8[>..] = [];
        var dir: u8[>..] = [];
        let base_p: const u8[:] = if realpath(argv[0], rp) { rp[..] } else { argv[0] };
        parent_dir(base_p, dir);
        var cand: u8[>..] = [];
        join_path(dir[..], vm_name, cand);
        if os::file_exists(cand[..]) { out.append(cand[..]); return true; }
    }
    return false;
}

fn state_dir(out: u8[>..]&) {
    out.clear();
    if env("KRUN_VM_STATE_DIR", out) && out.len > 0 { return; }
    var h: u8[>..] = [];
    if env("HOME", h) && h.len > 0 {
        join_path(h[..], ".krun/state", out);
        return;
    }
    if env("USERPROFILE", h) && h.len > 0 {
        join_path(h[..], ".krun/state", out);
        return;
    }
    var td: u8[>..] = [];
    if temp_dir(td) && td.len > 0 { join_path(td[..], "krun-state", out); return; }
    out.append("/tmp/krun-state");
}

fn data_dir(out: u8[>..]&) {
    out.clear();
    if env("KRUN_DATA_DIR", out) && out.len > 0 { return; }
    var h: u8[>..] = [];
    if env("HOME", h) && h.len > 0 {
        join_path(h[..], ".krun/data", out);
        return;
    }
    if env("USERPROFILE", h) && h.len > 0 {
        join_path(h[..], ".krun/data", out);
        return;
    }
    var td: u8[>..] = [];
    if temp_dir(td) && td.len > 0 { join_path(td[..], "krun-data", out); return; }
    out.append("/tmp/krun-data");
}

// Cross-platform control-plane transport: AF_UNIX on macOS/Linux, loopback TCP addr-file on Windows.
fn parse_port_from_addr(raw: const u8[:]) -> i32 {
    var colon: i64 = -1;
    for i in raw.len { if raw[i] == 58 { colon = i; } }
    if colon < 0 { return -1; }
    var p: i32 = 0;
    var digits: i64 = 0;
    for i in (colon + 1)..raw.len {
        let c = raw[i];
        if c == 10 || c == 13 || c == 32 { break; }
        if c < 48 || c > 57 { return -1; }
        p = p * 10 + (c - 48);
        digits += 1;
    }
    return if digits > 0 && p > 0 && p <= 65535 { p } else { -1 };
}

fn net_read_line(handle: i64, out: u8[>..]&, max_len: i64 = 1048576) -> bool {
    out.clear();
    var ch: u8[>..] = [];
    while out.len < max_len {
        ch.clear();
        let n = net::read(handle, ch, 1);
        if n <= 0 { return out.len > 0; }
        if ch[0] == 10 { return true; }
        if ch[0] != 13 { out.push(ch[0]); }
    }
    return out.len > 0;
}

fn run_capture(argv_list: const u8[:][:], cwd_p: const u8[:], env_nul: const u8[:], inherit_env: bool,
               stdin_data: const u8[:], timeout_ms: i64,
               out_buf: u8[>..]&, err_buf: u8[>..]&, timed_out: bool&) -> i32 {
    timed_out = false;
    out_buf.clear();
    err_buf.clear();
    var flat: u8[>..] = [];
    for a in argv_list {
        flat.append(a);
        flat.push(0);
    }
    let id = proc_spawn_ex(flat[..], cwd_p, env_nul, inherit_env, stdin_data, true, true);
    if id <= 0 { return 127; }
    let deadline = if timeout_ms > 0 { clock_ns() + timeout_ms * 1000000 } else { 0 };
    var done = false;
    while !done {
        var wait_ms: i32 = 20;
        if deadline > 0 {
            let rem = (deadline - clock_ns()) / 1000000;
            if rem <= 0 {
                timed_out = true;
                let _ = proc_kill(id, 9);
                break;
            }
            if rem < 20 { wait_ms = rem as i32; }
        }
        let st = proc_poll(id, wait_ms);
        var chunk: u8[>..] = [];
        while proc_read_out(id, chunk, 65536) > 0 {
            out_buf.append(chunk[..]);
            chunk.clear();
        }
        while proc_read_err(id, chunk, 65536) > 0 {
            err_buf.append(chunk[..]);
            chunk.clear();
        }
        if st != 0 { done = true; }
    }
    let code = proc_wait(id);
    // Final drain
    var chunk: u8[>..] = [];
    while proc_read_out(id, chunk, 65536) > 0 { out_buf.append(chunk[..]); chunk.clear(); }
    while proc_read_err(id, chunk, 65536) > 0 { err_buf.append(chunk[..]); chunk.clear(); }
    proc_close(id);
    return if timed_out { 124 } else { code };
}

fn json_kv_str(out: u8[>..]&, key: const u8[:], val: const u8[:], comma: bool = true) {
    if comma { out.push(44); }
    json::format_key(out, key);
    json::format_string(out, val);
}

fn json_kv_int(out: u8[>..]&, key: const u8[:], val: i64, comma: bool = true) {
    if comma { out.push(44); }
    json::format_key(out, key);
    json::format_int(out, val);
}

fn json_kv_bool(out: u8[>..]&, key: const u8[:], val: bool, comma: bool = true) {
    if comma { out.push(44); }
    json::format_key(out, key);
    json::format_bool(out, val);
}
