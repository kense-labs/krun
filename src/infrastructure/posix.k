namespace krun_posix;

import std;
import os;
import net;
import crypto;
import json;
import src.domain.protocol;

extern fn c_read(fd: i32, buf: u8&, count: u64) -> i64 = "krun_posix_read";
extern fn c_write(fd: i32, buf: const u8&, count: u64) -> i64 = "krun_posix_write";
extern fn c_close(fd: i32) -> i32 = "krun_posix_close";
extern fn c_socket(domain: i32, stype: i32, proto: i32) -> i32 = "krun_posix_socket";
extern fn c_bind(fd: i32, addr: const u8&, len: u32) -> i32 = "krun_posix_bind";
extern fn c_listen(fd: i32, backlog: i32) -> i32 = "krun_posix_listen";
extern fn c_accept(fd: i32, addr: u64, len: u64) -> i32 = "krun_posix_accept";
extern fn c_connect(fd: i32, addr: const u8&, len: u32) -> i32 = "krun_posix_connect";
extern fn c_parent_pid() -> i32 = "krun_parent_pid";
extern fn c_cri_install_stop() -> i32 = "krun_cri_install_stop";
extern fn c_cri_stopping() -> i32 = "krun_cri_stopping";
extern fn c_image_index_lock(path: const u8&) -> i32 = "krun_image_index_lock";
extern fn c_cri_lock(path: const u8&) -> i32 = "krun_cri_lock";
extern fn c_cri_prepare_socket(path: const u8&) -> i32 = "krun_cri_prepare_socket";
extern fn c_kill(pid: i32, sig: i32) -> i32 = "krun_posix_kill";
extern fn c_unlink(path: const u8&) -> i32 = "krun_posix_unlink";
extern fn c_reserve_dir(path: const u8&) -> i32 = "krun_reserve_dir";
extern fn c_rename(old_p: const u8&, new_p: const u8&) -> i32 = "krun_posix_rename";
extern fn c_fork() -> i32 = "krun_posix_fork";
extern fn c_setsid() -> i32 = "krun_posix_setsid";
extern fn c_waitpid(pid: i32, status: i32&, options: i32) -> i32 = "krun_posix_waitpid";

struct PollFd {
    fd: i32 = 0,
    events: i16 = 0,
    revents: i16 = 0,
}

extern fn c_poll(fds: PollFd&, nfds: u32, timeout_ms: i32) -> i32 = "krun_posix_poll";

extern fn c_begin_cri_job(argv: const u8&, n: i64) -> i64 = "krun_begin_cri_job";
extern fn c_check_cri_job(id: i64, wait: i32) -> i32 = "krun_check_cri_job";
extern fn c_job_spawn(argv_nul: const u8&, argv_len: i64, cwd: const u8&, cwd_len: i64,
                      env_nul: const u8&, env_len: i64, stdin_buf: const u8&, stdin_len: i64,
                      mem_max: i64, pids_max: i64, fsize_max: i64,
                      net_mode: i32, block_private: i32,
                      rw_nul: const u8&, rw_len: i64) -> i64 = "krun_job_spawn";
extern fn c_probe_exec(argv_nul: const u8&, argv_len: i64, timeout_ms: i32) -> i32 = "krun_probe_exec";
extern fn c_pty_spawn(argv_nul: const u8&, argv_len: i64, cwd: const u8&, cwd_len: i64,
                      env_nul: const u8&, env_len: i64, use_pty: i32, cols: i32, rows: i32,
                      net_mode: i32, block_private: i32,
                      rw_nul: const u8&, rw_len: i64) -> i64 = "krun_pty_spawn";
extern fn c_pty_resize(id: i64, cols: i32, rows: i32) -> i32 = "krun_pty_resize";
extern fn c_session_close_input(id: i64) -> i32 = "krun_session_close_input";
extern fn c_pty_write(id: i64, buf: const u8&, len: i64) -> i64 = "krun_pty_write";
extern fn c_proc_read_out(id: i64, buf: u8&, cap: i64) -> i64 = "krun_proc_read_out";
extern fn c_proc_read_err(id: i64, buf: u8&, cap: i64) -> i64 = "krun_proc_read_err";
extern fn c_proc_signal(id: i64, sig: i32) -> i32 = "krun_proc_signal";
extern fn c_job_live(id: i64) -> i32 = "krun_job_live";
extern fn c_proc_poll_exit(id: i64, code_out: i32&) -> i32 = "krun_proc_poll_exit";
extern fn c_proc_metrics(id: i64, cpu_ms_out: i64&, peak_rss_out: i64&, pids_peak_out: i64&, sigkill_out: i32&) -> i32 = "krun_proc_metrics";
extern fn c_spawn_detached(argv_nul: const u8&, argv_len: i64) -> i32 = "krun_spawn_detached";
extern fn c_proc_rss_bytes(id: i64) -> i64 = "krun_proc_rss_bytes";
extern fn c_proc_close(id: i64) = "krun_proc_close";
extern fn c_self_open_fds() -> i64 = "krun_self_open_fds";
extern fn c_self_rss_bytes() -> i64 = "krun_self_rss_bytes";
extern fn c_file_nlink(path: const u8&) -> i64 = "krun_file_nlink";
extern fn c_file_dev_ino(path: const u8&, dev_out: u64&, ino_out: u64&) -> i32 = "krun_file_dev_ino";
extern fn c_tcp_forward_stdio(port: i32) -> i32 = "krun_tcp_forward_stdio";
extern fn c_sparse_open(path: const u8&) -> i64 = "krun_sparse_open";
extern fn c_sparse_write(fd: i64, buf: const u8&, len: i64) -> i64 = "krun_sparse_write";
extern fn c_sparse_skip(fd: i64, delta: i64) -> i32 = "krun_sparse_skip";
extern fn c_sparse_close(fd: i64, total_len: i64) -> i32 = "krun_sparse_close";
extern fn c_sha256_file_hex(path: const u8&, hex_out: u8&) -> i32 = "krun_sha256_file_hex";
extern fn c_chmod_path(path: const u8&, mode: u32) -> i32 = "krun_chmod_path";
extern fn c_win_read_link(path: const u8&, buf: u8&, cap: i32) -> i32 = "krun_win_read_link";
extern fn c_symlink_path(target: const u8&, linkpath: const u8&) -> i32 = "krun_symlink_path";
extern fn c_link_path(target: const u8&, linkpath: const u8&) -> i32 = "krun_link_path";
extern fn c_lchown_path(path: const u8&, uid: u32, gid: u32) -> i32 = "krun_lchown_path";
extern fn c_file_size_bytes(path: const u8&) -> i64 = "krun_file_size_bytes";
extern fn c_timestamp_rfc3339_ns(out: u8&, cap: i64) -> i32 = "krun_timestamp_rfc3339_ns";
extern fn c_socket_set_timeouts(fd: i32, rcv_ms: i32, snd_ms: i32) -> i32 = "krun_socket_set_timeouts";
extern fn c_pod_dir(path: const u8&, action: i32) -> i32 = "krun_pod_dir";
extern fn c_tcp_proxy_start(host_ip: const u8&, host_port: i32, pod_dir: const u8&, target_port: i32) -> i64 = "krun_tcp_proxy_start";
extern fn c_tcp_proxy_stop(handle: i64) -> i32 = "krun_tcp_proxy_stop";
extern fn c_dns_start(dir: const u8&, port: i32) -> i32 = "krun_dns_start";
extern fn c_dns_stop() -> i32 = "krun_dns_stop";
extern fn c_api_start(dir: const u8&, port: i32) -> i32 = "krun_api_start";
extern fn c_api_stop() -> i32 = "krun_api_stop";
extern fn c_vip_bridge_start(dir: const u8&, vport: i32, host_ip: const u8&, host_port: i32, flags: i32) -> i64 = "krun_vip_bridge_start";
extern fn c_vip_bridge_stop(handle: i64) -> i32 = "krun_vip_bridge_stop";
extern fn c_pod_dial_start(path: const u8&) -> i32 = "krun_pod_dial_start";
extern fn c_pod_dial_stop() -> i32 = "krun_pod_dial_stop";
extern fn c_udp_proxy_start(host_ip: const u8&, host_port: i32, pod_dir: const u8&, target_port: i32) -> i64 = "krun_udp_proxy_start";
extern fn c_udp_proxy_stop(handle: i64) -> i32 = "krun_udp_proxy_stop";
extern fn c_getuid() -> i32 = "krun_getuid";
extern fn c_fast_exit(code: i32) = "krun_fast_exit";
extern fn c_unix_peer_cred(fd: i32, uid_out: i32&, gid_out: i32&, pid_out: i32&) -> i32 = "krun_unix_peer_cred";
extern fn c_random_hex(out: u8&, hex_len: i64) -> i32 = "krun_random_hex";
extern fn c_tcp_listen(bind_ip: const u8&, port: i32, actual_port_out: i32&) -> i32 = "krun_tcp_listen";
extern fn c_tcp_connect(ip: const u8&, port: i32) -> i32 = "krun_tcp_connect";
extern fn c_async_fork_pipe(keep_fd: i32, rfd_out: i32&, wfd_out: i32&) -> i32 = "krun_async_fork_pipe";
extern fn c_waitpid_nonblock(pid: i32, exit_code_out: i32&) -> i32 = "krun_waitpid_nonblock";
extern fn c_broker_poll(stdin_fd: i32, timeout_ms: i32) -> i32 = "krun_broker_poll";
extern fn c_broker_watch_fd(slot: i32, fd: i32) = "krun_broker_watch_fd";
extern fn c_broker_lifecycle_init() -> i32 = "krun_broker_lifecycle_init";
extern fn c_broker_stopping() -> i32 = "krun_broker_stopping";
extern fn c_broker_lifecycle_close() = "krun_broker_lifecycle_close";
extern fn c_copy_file_cow(src: const u8&, dst: const u8&, mode: u32) -> i32 = "krun_copy_file_cow";
extern fn c_sup_wake_init() -> i32 = "krun_sup_wake_init";
extern fn c_sup_enable_term_wake() -> i32 = "krun_sup_enable_term_wake";
extern fn c_sup_term_requested() -> i32 = "krun_sup_term_requested";
extern fn c_proc_pid(id: i64) -> i32 = "krun_proc_pid";
extern fn c_sup_detach() -> i32 = "krun_sup_detach";
extern fn c_sup_mux_poll(listen_fd: i32, timeout_ms: i32) -> i32 = "krun_sup_mux_poll";
extern fn c_proc_wait_io(id: i64, timeout_ms: i32) -> i32 = "krun_proc_wait_io";
extern fn c_proc_wait_io_fd(id: i64, extra_fd: i32, timeout_ms: i32) -> i32 = "krun_proc_wait_io_fd";
extern fn c_worker_spawn(knix_bin: const u8&, env_nul: const u8&, env_len: i64, in_w_out: i32&, out_r_out: i32&, pid_out: i32&) -> i32 = "krun_worker_spawn";
extern fn c_worker_spawn_async(knix_bin: const u8&, env_nul: const u8&, env_len: i64, in_w_out: i32&, out_r_out: i32&, pid_out: i32&) -> i32 = "krun_worker_spawn_async";
extern fn c_worker_close(pid: i32, in_w: i32, out_r: i32) = "krun_worker_close";
extern fn c_worker_drain_all() = "krun_worker_drain_all";

fn copy_file_cow(src: const u8[:], dst: const u8[:], mode: u32) -> bool {
    if src.len == 0 || dst.len == 0 { return false; }
    var cs: u8[>..] = []; cs.append(src); cs.push(0);
    var cd: u8[>..] = []; cd.append(dst); cd.push(0);
    return c_copy_file_cow(cs[0], cd[0], mode) == 0;
}

fn worker_spawn(knix_bin: const u8[:], in_w_out: i32&, out_r_out: i32&, pid_out: i32&, env_nul: const u8[:] = "") -> bool {
    if knix_bin.len == 0 { return false; }
    var cb: u8[>..] = []; cb.append(knix_bin); cb.push(0);
    var d_env: u8[1] = [0];
    let env_p: const u8& = if env_nul.len > 0 { env_nul[0] } else { d_env[0] };
    return c_worker_spawn(cb[0], env_p, env_nul.len, in_w_out, out_r_out, pid_out) == 0;
}
fn worker_spawn_async(knix_bin: const u8[:], in_w_out: i32&, out_r_out: i32&, pid_out: i32&, env_nul: const u8[:] = "") -> bool {
    if knix_bin.len == 0 { return false; }
    var cb: u8[>..] = []; cb.append(knix_bin); cb.push(0);
    var d_env: u8[1] = [0];
    let env_p: const u8& = if env_nul.len > 0 { env_nul[0] } else { d_env[0] };
    return c_worker_spawn_async(cb[0], env_p, env_nul.len, in_w_out, out_r_out, pid_out) == 0;
}
fn job_spawn(argv_nul: const u8[:], cwd: const u8[:], env_nul: const u8[:], stdin_buf: const u8[:],
             mem_max: i64, pids_max: i64, fsize_max: i64, net_mode: i32 = 2, block_private: bool = false,
             rw_nul: const u8[:] = "") -> i64 {
    if argv_nul.len == 0 { return -1; }
    var d_cwd: u8[1] = [0];
    var d_env: u8[1] = [0];
    var d_in: u8[1] = [0];
    var d_rw: u8[1] = [0];
    let cwd_p: const u8& = if cwd.len > 0 { cwd[0] } else { d_cwd[0] };
    let env_p: const u8& = if env_nul.len > 0 { env_nul[0] } else { d_env[0] };
    let in_p: const u8& = if stdin_buf.len > 0 { stdin_buf[0] } else { d_in[0] };
    let rw_p: const u8& = if rw_nul.len > 0 { rw_nul[0] } else { d_rw[0] };
    return c_job_spawn(argv_nul[0], argv_nul.len, cwd_p, cwd.len, env_p, env_nul.len, in_p, stdin_buf.len,
                       mem_max, pids_max, fsize_max, net_mode, if block_private { 1 } else { 0 }, rw_p, rw_nul.len);
}

fn pty_spawn(argv_nul: const u8[:], cwd: const u8[:], env_nul: const u8[:], use_pty: bool, cols: i32, rows: i32,
             net_mode: i32 = 2, block_private: bool = false, rw_nul: const u8[:] = "") -> i64 {
    if argv_nul.len == 0 { return -1; }
    var d_cwd: u8[1] = [0];
    var d_env: u8[1] = [0];
    var d_rw: u8[1] = [0];
    let cwd_p: const u8& = if cwd.len > 0 { cwd[0] } else { d_cwd[0] };
    let env_p: const u8& = if env_nul.len > 0 { env_nul[0] } else { d_env[0] };
    let rw_p: const u8& = if rw_nul.len > 0 { rw_nul[0] } else { d_rw[0] };
    return c_pty_spawn(argv_nul[0], argv_nul.len, cwd_p, cwd.len, env_p, env_nul.len,
                       if use_pty { 1 } else { 0 }, cols, rows, net_mode, if block_private { 1 } else { 0 }, rw_p, rw_nul.len);
}

fn spawn_detached(argv_nul: const u8[:]) -> i32 {
    if argv_nul.len == 0 { return -1; }
    return c_spawn_detached(argv_nul[0], argv_nul.len);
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

fn read_link_target(path: const u8[:], target: u8[>..]&) -> bool {
    if !is_windows() { return readlink(path, target); }
    var buf: u8[4096] = [0; 4096];
    var p: u8[>..] = [];
    make_cstr(path, p);
    let n = c_win_read_link(p[0], buf[0], 4096);
    if n <= 0 { return false; }
    target.clear();
    target.append(buf[..n]);
    return true;
}

fn symlink_path(target: const u8[:], linkpath: const u8[:]) -> bool {
    var ct: u8[>..] = [];
    var cl: u8[>..] = [];
    make_cstr(target, ct);
    make_cstr(linkpath, cl);
    return c_symlink_path(ct[0], cl[0]) == 0;
}

fn link_path(target: const u8[:], linkpath: const u8[:]) -> bool {
    var ct: u8[>..] = [];
    var cl: u8[>..] = [];
    make_cstr(target, ct);
    make_cstr(linkpath, cl);
    return c_link_path(ct[0], cl[0]) == 0;
}

fn lchown_path(path: const u8[:], uid: u32, gid: u32) -> bool {
    var cp: u8[>..] = [];
    make_cstr(path, cp);
    return c_lchown_path(cp[0], uid, gid) == 0;
}

fn file_size_bytes(path: const u8[:]) -> i64 {
    var cp: u8[>..] = [];
    make_cstr(path, cp);
    return c_file_size_bytes(cp[0]);
}

fn timestamp_rfc3339_ns(out: u8[>..]&) {
    out.clear();
    var buf: u8[48] = [0; 48];
    let n = c_timestamp_rfc3339_ns(buf[0], 48);
    if n > 0 { out.append(buf[..n]); }
    else { out.append("1970-01-01T00:00:00.000000000Z"); }
}

fn tcp_proxy_start(host_ip: const u8[:], host_port: i32, pod_dir: const u8[:], target_port: i32) -> i64 {
    var hip: u8[>..] = [];
    var tip: u8[>..] = [];
    make_cstr(host_ip, hip);
    make_cstr(pod_dir, tip);
    return c_tcp_proxy_start(hip[0], host_port, tip[0], target_port);
}

fn tcp_proxy_stop(handle: i64) -> bool {
    return c_tcp_proxy_stop(handle) == 0;
}

fn udp_proxy_start(host_ip: const u8[:], host_port: i32, pod_dir: const u8[:], target_port: i32) -> i64 {
    var hip: u8[>..] = [];
    var tip: u8[>..] = [];
    make_cstr(host_ip, hip);
    make_cstr(pod_dir, tip);
    return c_udp_proxy_start(hip[0], host_port, tip[0], target_port);
}

fn udp_proxy_stop(handle: i64) -> bool {
    return c_udp_proxy_stop(handle) == 0;
}

fn unix_peer_cred(fd: i32, uid_out: i32&, gid_out: i32&, pid_out: i32&) -> bool {
    return c_unix_peer_cred(fd, uid_out, gid_out, pid_out) == 0;
}

fn random_hex(hex_len: i64, out: u8[>..]&) -> bool {
    out.clear();
    if hex_len <= 0 || hex_len > 256 || (hex_len & 1) != 0 { return false; }
    out.resize(hex_len, 0);
    if c_random_hex(out[0], hex_len) != 0 { out.clear(); return false; }
    return true;
}

fn tcp_listen(bind_ip: const u8[:], port: i32, actual_port_out: i32&) -> i32 {
    var bip: u8[>..] = [];
    make_cstr(bind_ip, bip);
    return c_tcp_listen(bip[0], port, actual_port_out);
}

fn tcp_connect(ip: const u8[:], port: i32) -> i32 {
    var cip: u8[>..] = [];
    make_cstr(ip, cip);
    return c_tcp_connect(cip[0], port);
}

fn is_linux() -> bool {
    return !is_macos() && !is_windows();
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

fn unix_listen(path: const u8[:], replace: bool = true) -> i32 {
    var cpath: u8[>..] = [];
    make_cstr(path, cpath);
    // Keep stale socket inode allocated across bind so ext4/xfs cannot recycle the exact same inode.
    var stale: u8[>..] = [];
    stale.append(path);
    stale.append(".stale");
    var cstale: u8[>..] = [];
    make_cstr(stale[..], cstale);
    let held_stale = replace && c_rename(cpath[0], cstale[0]) == 0;
    if replace && !held_stale { let _ = c_unlink(cpath[0]); }
    let fd = c_socket(1, 1, 0);
    if fd < 0 {
        if held_stale { let _ = c_unlink(cstale[0]); }
        return -1;
    }
    var sun: u8[110] = [0; 110];
    let slen, ok = build_sockaddr_un(path, sun);
    if !ok || c_bind(fd, sun[0], slen) != 0 || c_listen(fd, 64) != 0 {
        let _ = c_close(fd);
        if held_stale { let _ = c_unlink(cstale[0]); }
        return -1;
    }
    if held_stale { let _ = c_unlink(cstale[0]); }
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
    return false;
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

fn reserve_dir(path: const u8[:]) -> bool {
    var parent: u8[>..] = [];
    parent_dir(path, parent);
    if parent.len > 0 && !os::make_dir_all(parent[..]) { return false; }
    var cp: u8[>..] = [];
    make_cstr(path, cp);
    return c_reserve_dir(cp[0]) == 0;
}

fn rename_path(src: const u8[:], dst: const u8[:]) -> bool {
    var a: u8[>..] = []; var b: u8[>..] = [];
    make_cstr(src, a); make_cstr(dst, b);
    return c_rename(a[0], b[0]) == 0;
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
    if env("KRUN_KNIX_BIN", v) && v.len > 0 {
        if !knix_cand_ok(v[..], linux_mach) { return false; }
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
    // Search PATH entries for knix[.exe] before static system fallbacks
    var path_env: u8[>..] = [];
    if env("PATH", path_env) && path_env.len > 0 {
        let sep: u8 = if is_windows() { 59 } else { 58 };
        var p: i64 = 0;
        var cand: u8[>..] = [];
        while p < path_env.len {
            var e = p;
            while e < path_env.len && path_env[e] != sep { e += 1; }
            if e > p {
                join_path(path_env[p..e], bin_name, cand);
                if knix_cand_ok(cand[..], linux_mach) { out.append(cand[..]); return true; }
            }
            p = e + 1;
        }
    }
    var home_bin: u8[>..] = [];
    var hdir: u8[>..] = [];
    if is_windows() {
        if env("LOCALAPPDATA", hdir) && hdir.len > 0 { join_path(hdir[..], "krun\\bin\\knix.exe", home_bin); }
    } else if env("HOME", hdir) && hdir.len > 0 {
        join_path(hdir[..], ".local/bin/knix", home_bin);
    }
    if home_bin.len > 0 && knix_cand_ok(home_bin[..], linux_mach) { out.append(home_bin[..]); return true; }
    let fb1: u8[>..] = if is_windows() { "..\\knix\\build\\windows-x64\\knix.exe" } else { str("../", linux_sub) };
    let fallbacks: const u8[:][4] = [
        fb1[..],
        if is_windows() { ".\\knix.exe" } else { "./knix" },
        if is_windows() { "knix.exe" } else { "/usr/local/bin/knix" },
        if is_windows() { "knix.exe" } else { "/opt/homebrew/bin/knix" },
    ];
    for fb in fallbacks {
        if knix_cand_ok(fb, linux_mach) { out.append(fb); return true; }
    }
    return false;
}

// Symmetric optional discovery for Pure-K MicroVMM engine `kvmm` (never requires HV inside krun itself).
fn find_kvmm_bin(out: u8[>..]&) -> bool {
    out.clear();
    var v: u8[>..] = [];
    if env("KRUN_KVMM_BIN", v) && v.len > 0 {
        if file_exists(v[..]) { out.append(v[..]); return true; }
        return false;
    }
    let bin_name: const u8[:] = if is_windows() { "kvmm.exe" } else { "kvmm" };
    let argv = args();
    if argv.len > 0 {
        var rp: u8[>..] = [];
        var dir: u8[>..] = [];
        let base_p: const u8[:] = if realpath(argv[0], rp) { rp[..] } else { argv[0] };
        parent_dir(base_p, dir);
        var cand: u8[>..] = [];
        join_path(dir[..], bin_name, cand);
        if file_exists(cand[..]) { out.append(cand[..]); return true; }
        var pdir: u8[>..] = []; parent_dir(dir[..], pdir);
        var ppdir: u8[>..] = []; parent_dir(pdir[..], ppdir);
        var pppdir: u8[>..] = []; parent_dir(ppdir[..], pppdir);
        let bases = [pdir[..], ppdir[..], pppdir[..]];
        for b in bases {
            join_path(b, str("kvmm/build/", bin_name), cand);
            if file_exists(cand[..]) { out.append(cand[..]); return true; }
        }
    }
    var path_env: u8[>..] = [];
    if env("PATH", path_env) && path_env.len > 0 {
        let sep: u8 = if is_windows() { 59 } else { 58 };
        var p: i64 = 0;
        var cand: u8[>..] = [];
        while p < path_env.len {
            var e = p;
            while e < path_env.len && path_env[e] != sep { e += 1; }
            if e > p {
                join_path(path_env[p..e], bin_name, cand);
                if file_exists(cand[..]) { out.append(cand[..]); return true; }
            }
            p = e + 1;
        }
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
        if c < 48 || c > 57 || digits >= 5 { return -1; }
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

// Only the forked CRI pull worker sets this process-local value. A client
// disconnect leaves single-flight work alive while the serving gateway exists.
var pull_owner: i32 = 0;

fn bind_pull_owner(parent: i32) {
    pull_owner = parent;
}

fn pull_abandoned() -> bool {
    return pull_owner > 0 && c_parent_pid() != pull_owner;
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
    if pull_abandoned() { return 125; }
    let id: i64 = if is_windows() {
        // Windows has no fork-backed proc_spawn_ex path. Use the native Job
        // Object launcher so readiness probes and pull helpers get the same
        // stdout, stderr, timeout, and termination semantics as Unix.
        job_spawn(flat[..], cwd_p, env_nul, stdin_data, 0, 0, 0, -1, false)
    } else {
        proc_spawn_ex(flat[..], cwd_p, env_nul, inherit_env, stdin_data, true, true)
    };
    if id <= 0 { return 127; }
    let deadline = if timeout_ms > 0 { clock_ns() + timeout_ms * 1000000 } else { 0 };
    var abandoned = false;
    while true {
        if pull_abandoned() {
            abandoned = true;
            if is_windows() { let _ = c_proc_signal(id,9); }
            else { let _ = proc_kill(id,9); }
            break;
        }
        var wait_ms: i32 = 20;
        if deadline > 0 {
            let rem = (deadline - clock_ns()) / 1000000;
            if rem <= 0 {
                timed_out = true;
                if is_windows() { let _ = c_proc_signal(id,9); }
                else { let _ = proc_kill(id,9); }
                break;
            }
            if rem < 20 { wait_ms = rem as i32; }
        }
        let done = if is_windows() {
            let _ = c_proc_wait_io(id, wait_ms);
            var native_code: i32 = 0;
            c_proc_poll_exit(id, native_code) != 0
        } else {
            let st = proc_poll(id, wait_ms);
            st < 0 || (st & 4) != 0
        };
        var chunk: u8[>..] = [];
        while if is_windows() { proc_read_out_vec(id, chunk, 65536) > 0 } else { proc_read_out(id, chunk, 65536) > 0 } {
            out_buf.append(chunk[..]);
            chunk.clear();
        }
        while if is_windows() { proc_read_err_vec(id, chunk, 65536) > 0 } else { proc_read_err(id, chunk, 65536) > 0 } {
            err_buf.append(chunk[..]);
            chunk.clear();
        }
        // proc_poll is a bit mask. Output readiness (1 or 2) can precede
        // exit (4). Keep draining both pipes until exit or the deadline.
        if done { break; }
    }
    var native_code: i32 = 0;
    let code = if is_windows() {
        let _ = c_proc_poll_exit(id, native_code);
        native_code
    } else { proc_wait(id) };
    // Final drain
    var chunk: u8[>..] = [];
    while if is_windows() { proc_read_out_vec(id, chunk, 65536) > 0 } else { proc_read_out(id, chunk, 65536) > 0 } { out_buf.append(chunk[..]); chunk.clear(); }
    while if is_windows() { proc_read_err_vec(id, chunk, 65536) > 0 } else { proc_read_err(id, chunk, 65536) > 0 } { err_buf.append(chunk[..]); chunk.clear(); }
    if is_windows() { c_proc_close(id); } else { proc_close(id); }
    return if abandoned { 125 } else if timed_out { 124 } else { code };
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
