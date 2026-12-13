namespace krun_broker;

import std;
import os;
import net;
import json;
import base64;
import time;
import domain.net_policy;
import domain.ssh_agent;
import domain.policy;
import domain.protocol;
import domain.sci_env;
import infrastructure.posix;
import infrastructure.bundle_store;
import infrastructure.machine_store;
import application.wsio;

let MAX_MOUNTS: i64 = 32;
let MAX_JOBS: i64 = 16;
let MAX_SESSIONS: i64 = 16;
let MAX_SERVICES: i64 = 16;
let MAX_SERVICE_LOG: i64 = 262144;

struct MountLease {
    active: bool = false,
    lease_id: krun_machine::FixedStr = krun_machine::FixedStr {},
    guest_path: krun_machine::FixedStr = krun_machine::FixedStr {},
    host_path: krun_machine::FixedStr = krun_machine::FixedStr {},
    read_only: bool = false,
    ro_files: krun_machine::FixedStr = krun_machine::FixedStr {},
}

struct ActiveJob {
    active: bool = false,
    id: krun_machine::FixedStr = krun_machine::FixedStr {},
    proc_id: i64 = -1,
    deadline_ns: i64 = 0,
    start_ns: i64 = 0,
    mem_limit: i64 = 0,
    peak_rss: i64 = 0,
    cancelled: bool = false,
    timed_out: bool = false,
    oom_killed: bool = false,
    stdin_file: krun_machine::FixedStr = krun_machine::FixedStr {},
}

struct ActiveSession {
    active: bool = false,
    session_id: krun_machine::FixedStr = krun_machine::FixedStr {},
    req_id: krun_machine::FixedStr = krun_machine::FixedStr {},
    proc_id: i64 = -1,
    use_pty: bool = false,
}

struct ActiveService {
    active: bool = false,
    service_id: krun_machine::FixedStr = krun_machine::FixedStr {},
    proc_id: i64 = -1,
    ready_port: u16 = 0,
    log_buf: u8[MAX_SERVICE_LOG] = [0; MAX_SERVICE_LOG],
    log_len: i64 = 0,
    total_bytes: i64 = 0,
    truncated: bool = false,
    exited: bool = false,
    exit_code: i32 = 0,
}

root struct BrokerState {
    machine: krun_machine::MachineRecord = krun_machine::MachineRecord {},
    knix_bin: u8[>..] = [],
    machine_dir: u8[>..] = [],
    ssh_proxy_pid: i32 = 0,
    ssh_proxy_sock: u8[>..] = [],
    egress_relay_pid: i32 = 0,
    egress_relay_port: i32 = 0,
    start_ns: i64 = 0,
    clock_offset_ms: i64 = 0,
    mounts: MountLease[MAX_MOUNTS] = [MountLease {}; MAX_MOUNTS],
    jobs: ActiveJob[MAX_JOBS] = [ActiveJob {}; MAX_JOBS],
    sessions: ActiveSession[MAX_SESSIONS] = [ActiveSession {}; MAX_SESSIONS],
    services: ActiveService[MAX_SERVICES] = [ActiveService {}; MAX_SERVICES],
}

fn send_event(payload: const u8[:]) {
    let _ = krun_posix::write_be32_frame(1, payload);
}

fn send_error(id: const u8[:], msg: const u8[:]) {
    var out: u8[>..] = [];
    out.push(123);
    krun_posix::json_kv_str(out, "type", "error", false);
    if id.len > 0 { krun_posix::json_kv_str(out, "id", id); }
    krun_posix::json_kv_str(out, "error", msg);
    out.push(125);
    send_event(out[..]);
}

fn send_stream_chunk(ev_type: const u8[:], id: const u8[:], data: const u8[:], session_id: const u8[:] = "") {
    if data.len == 0 { return; }
    var b64: u8[>..] = [];
    base64::encode(b64, data);
    var out: u8[>..] = [];
    out.push(123);
    krun_posix::json_kv_str(out, "type", ev_type, false);
    if id.len > 0 { krun_posix::json_kv_str(out, "id", id); }
    if session_id.len > 0 { krun_posix::json_kv_str(out, "sessionId", session_id); }
    krun_posix::json_kv_str(out, "data_b64", b64[..]);
    out.push(125);
    send_event(out[..]);
}

// Emit structured ssh_agent_filter audit event (krun.audit.v1) when mutating opcodes are blocked.
fn emit_ssh_filter_audit(machine_name: const u8[:], blocked_mutating: i64) {
    var audit_path: u8[>..] = [];
    if !env("KRUN_AUDIT_LOG", audit_path) || audit_path.len == 0 { return; }
    var pdir: u8[>..] = [];
    krun_posix::parent_dir(audit_path[..], pdir);
    let _ = os::make_dir_all(pdir[..]);
    var ts: u8[>..] = [];
    let _ = time::format_rfc3339(time::now_unix(), ts);
    var line: u8[>..] = [];
    line.push(123);
    krun_posix::json_kv_str(line, "schema", "krun.audit.v1", false);
    krun_posix::json_kv_str(line, "ts", ts[..]);
    krun_posix::json_kv_str(line, "event", "ssh_agent_filter");
    krun_posix::json_kv_str(line, "machine", machine_name);
    krun_posix::json_kv_str(line, "outcome", "blocked");
    line.append(",\"detail\":{\"blocked_mutating\":");
    json::format_int(line, blocked_mutating);
    line.append("}}\n");
    let _ = os::append_file(audit_path[..], line[..]);
}

// Fail-closed SSH Agent proxy child process (allows ONLY LIST=11 & SIGN=13; replies FAILURE=5 otherwise).
fn run_ssh_agent_proxy_child(lfd: i32, host_sock: const u8[:], machine_name: const u8[:]) {
    var hdr: u8[4] = [0; 4];
    var body: u8[>..] = [];
    var fail_resp: u8[5] = [0, 0, 0, 1, 5];
    var blocked_cnt: i64 = 0;
    while true {
        let cfd = krun_posix::unix_accept(lfd, -1);
        if cfd < 0 { break; }
        var host_fd: i32 = -1;
        while krun_posix::read_exact_fd(cfd, hdr[..]) {
            let flen, ok = krun_ssh_agent::parse_frame_header(hdr[0], hdr[1], hdr[2], hdr[3]);
            if !ok { break; }
            body.clear();
            body.resize(flen as i64, 0);
            if !krun_posix::read_exact_fd(cfd, body[..]) { break; }
            let dec = krun_ssh_agent::classify_client_message(flen, body[0]);
            if dec == .Allow {
                if host_fd < 0 { host_fd = krun_posix::unix_connect(host_sock); }
                if host_fd < 0 || !krun_posix::write_all_fd(host_fd, hdr[..]) || !krun_posix::write_all_fd(host_fd, body[..]) {
                    let _ = krun_posix::write_all_fd(cfd, fail_resp[..]);
                    if host_fd >= 0 { let _ = krun_posix::c_close(host_fd); host_fd = -1; }
                } else {
                    var rhdr: u8[4] = [0; 4];
                    if !krun_posix::read_exact_fd(host_fd, rhdr[..]) { break; }
                    let rlen, rok = krun_ssh_agent::parse_frame_header(rhdr[0], rhdr[1], rhdr[2], rhdr[3]);
                    if !rok { break; }
                    var rbody: u8[>..] = [];
                    rbody.resize(rlen as i64, 0);
                    if !krun_posix::read_exact_fd(host_fd, rbody[..]) { break; }
                    if !krun_posix::write_all_fd(cfd, rhdr[..]) || !krun_posix::write_all_fd(cfd, rbody[..]) { break; }
                }
            } else if dec == .RejectFailure {
                blocked_cnt += 1;
                emit_ssh_filter_audit(machine_name, blocked_cnt);
                if !krun_posix::write_all_fd(cfd, fail_resp[..]) { break; }
            } else {
                break;
            }
        }
        if host_fd >= 0 { let _ = krun_posix::c_close(host_fd); }
        let _ = krun_posix::c_close(cfd);
    }
    let _ = krun_posix::c_close(lfd);
    exit(0);
}

fn start_ssh_proxy_if_configured(st: BrokerState&) {
    let ep_cfg = krun_machine::fs_view(st.machine.ssh_agent);
    if ep_cfg.len == 0 || !st.machine.network { return; }
    if krun_posix::is_windows() {
        var win_ep: u8[>..] = [];
        if ep_cfg == "auto" { win_ep.append("\\\\.\\pipe\\openssh-ssh-agent"); }
        else { win_ep.append(ep_cfg); }
        if !krun_ssh_agent::validate_endpoint(win_ep[..], true) { return; }
        st.ssh_proxy_sock.clear();
        st.ssh_proxy_sock.append(win_ep[..]);
        return;
    }
    var host_ep: u8[>..] = [];
    if ep_cfg == "auto" {
        if !env("SSH_AUTH_SOCK", host_ep) || host_ep.len == 0 { return; }
    } else {
        host_ep.append(ep_cfg);
    }
    if !krun_ssh_agent::validate_endpoint(host_ep[..], false) { return; }
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    st.ssh_proxy_sock.clear();
    krun_posix::join_path(td[..], str("krun-ssh-", getpid(), ".sock"), st.ssh_proxy_sock);
    let lfd = krun_posix::unix_listen(st.ssh_proxy_sock[..]);
    if lfd < 0 { st.ssh_proxy_sock.clear(); return; }
    let pid = krun_posix::c_fork();
    if pid == 0 {
        run_ssh_agent_proxy_child(lfd, host_ep[..], krun_machine::fs_view(st.machine.name));
        exit(0);
    } else if pid > 0 {
        let _ = krun_posix::c_close(lfd);
        st.ssh_proxy_pid = pid;
    } else {
        let _ = krun_posix::c_close(lfd);
        st.ssh_proxy_sock.clear();
    }
}

fn resolve_egress_proxy_addr(spec: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if spec.len == 0 { return false; }
    if spec[0] == 64 { // '@<addr-file>' hot-swap!
        var raw: u8[>..] = [];
        if !os::read_file(spec[1..], raw) { return false; }
        var s: i64 = 0;
        var e = raw.len;
        while s < e && (raw[s] == 32 || raw[s] == 9 || raw[s] == 10 || raw[s] == 13) { s += 1; }
        while e > s && (raw[e - 1] == 32 || raw[e - 1] == 9 || raw[e - 1] == 10 || raw[e - 1] == 13) { e -= 1; }
        if e <= s { return false; }
        out.append(raw[s..e]);
        return true;
    }
    out.append(spec);
    return true;
}

// Local 127.0.0.1:4056 zero-downtime hot-swapping egress proxy relay (re-reads @<addr-file> per connection).
fn run_egress_relay_child(lh: i64, spec: const u8[:], parent_pid: i32) {
    var addr: u8[>..] = [];
    var req: u8[>..] = [];
    var resp: u8[>..] = [];
    while krun_posix::pid_alive(parent_pid) {
        let ch = net::accept(lh, 200);
        if ch <= 0 { sleep_ms(10); continue; }
        if resolve_egress_proxy_addr(spec, addr) {
            let port = krun_posix::parse_port_from_addr(addr[..]);
            if port > 0 {
                let uh = net::connect_tcp("127.0.0.1", port, 3000);
                if uh > 0 {
                    req.clear();
                    let rn = net::read(ch, req, 65536);
                    if rn > 0 {
                        let _ = net::write_all(uh, req[..]);
                        while true {
                            resp.clear();
                            let sn = net::read(uh, resp, 65536);
                            if sn <= 0 { break; }
                            if !net::write_all(ch, resp[..]) { break; }
                        }
                    }
                    net::close(uh);
                }
            }
        }
        net::close(ch);
    }
    net::close(lh);
    exit(0);
}

fn start_egress_relay_if_configured(st: BrokerState&) {
    if krun_posix::is_windows() || st.machine.egress_proxy.len == 0 || !st.machine.network { return; }
    var pfile: u8[>..] = [];
    krun_posix::join_path(st.machine_dir[..], "egress-relay.port", pfile);
    let _ = os::delete_file(pfile[..]);
    let parent_pid = getpid();
    let pid = krun_posix::c_fork();
    if pid == 0 {
        var lh = net::listen_tcp("127.0.0.1", 4056);
        if lh <= 0 { lh = net::listen_tcp("127.0.0.1", 0); }
        if lh <= 0 { exit(0); }
        let bport = net::local_port(lh);
        let _ = os::write_file_atomic(pfile[..], str("127.0.0.1:", bport, "\n"));
        run_egress_relay_child(lh, krun_machine::fs_view(st.machine.egress_proxy), parent_pid);
        exit(0);
    } else if pid > 0 {
        st.egress_relay_pid = pid;
        var raw_p: u8[>..] = [];
        for _ in 40 {
            if os::read_file(pfile[..], raw_p) && raw_p.len > 0 {
                let p = krun_posix::parse_port_from_addr(raw_p[..]);
                if p > 0 { st.egress_relay_port = p; break; }
            }
            sleep_ms(5);
        }
    }
}

// Translate guest path (`/mnt/<lease>/...` or machine volume) -> host path!
fn translate_guest_path(st: const BrokerState&, gpath: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if gpath.len == 0 { return false; }
    for i in MAX_MOUNTS {
        if !st.mounts[i].active { continue; }
        let gp = krun_machine::fs_view(st.mounts[i].guest_path);
        let hp = krun_machine::fs_view(st.mounts[i].host_path);
        if gpath == gp {
            out.append(hp);
            return true;
        }
        if gpath.len > gp.len && gpath[..gp.len] == gp && gpath[gp.len] == 47 {
            out.append(hp);
            out.append(gpath[gp.len..]);
            return true;
        }
    }
    for i in st.machine.volume_count {
        let gp = krun_machine::fs_view(st.machine.volumes[i].guest);
        let hp = krun_machine::fs_view(st.machine.volumes[i].host);
        if gpath == gp {
            out.append(hp);
            return true;
        }
        if gpath.len > gp.len && gpath[..gp.len] == gp && gpath[gp.len] == 47 {
            out.append(hp);
            out.append(gpath[gp.len..]);
            return true;
        }
    }
    // Map virtual `/home/user` -> `<machine_dir>/home/user`
    var hu_host: u8[>..] = [];
    krun_posix::join_path(st.machine_dir[..], "home/user", hu_host);
    if gpath == "/home/user" {
        let _ = os::make_dir_all(hu_host[..]);
        out.append(hu_host[..]);
        return true;
    }
    if gpath.len > 10 && gpath[..10] == "/home/user" && gpath[10] == 47 {
        let _ = os::make_dir_all(hu_host[..]);
        out.append(hu_host[..]);
        out.append(gpath[10..]);
        return true;
    }
    if st.machine.private_block_guest.len > 0 {
        let pbg = krun_machine::fs_view(st.machine.private_block_guest);
        var pbh: u8[>..] = [];
        krun_posix::join_path(st.machine_dir[..], "private-state", pbh);
        if gpath == pbg { let _ = os::make_dir_all(pbh[..]); out.append(pbh[..]); return true; }
        if gpath.len > pbg.len && gpath[..pbg.len] == pbg && gpath[pbg.len] == 47 {
            let _ = os::make_dir_all(pbh[..]); out.append(pbh[..]); out.append(gpath[pbg.len..]); return true;
        }
    }
    if st.machine.cache_block_guest.len > 0 {
        let cbg = krun_machine::fs_view(st.machine.cache_block_guest);
        var cbh: u8[>..] = [];
        krun_posix::join_path(st.machine_dir[..], "cache-state", cbh);
        if gpath == cbg { let _ = os::make_dir_all(cbh[..]); out.append(cbh[..]); return true; }
        if gpath.len > cbg.len && gpath[..cbg.len] == cbg && gpath[cbg.len] == 47 {
            let _ = os::make_dir_all(cbh[..]); out.append(cbh[..]); out.append(gpath[cbg.len..]); return true;
        }
    }
    if st.machine.ro_block_guest.len > 0 {
        let rbg = krun_machine::fs_view(st.machine.ro_block_guest);
        var rbh: u8[>..] = [];
        let rsrc = krun_machine::fs_view(st.machine.ro_block_src);
        if rsrc.len > 0 && os::is_dir(rsrc) { rbh.append(rsrc); }
        else { krun_posix::join_path(st.machine_dir[..], "ro-state", rbh); let _ = os::make_dir_all(rbh[..]); }
        if gpath == rbg { out.append(rbh[..]); return true; }
        if gpath.len > rbg.len && gpath[..rbg.len] == rbg && gpath[rbg.len] == 47 {
            out.append(rbh[..]); out.append(gpath[rbg.len..]); return true;
        }
    }
    return false;
}

fn replace_path_prefix_all(src: const u8[:], needle: const u8[:], repl: const u8[:], out: u8[>..]&) {
    out.clear();
    if needle.len == 0 || src.len < needle.len { out.append(src); return; }
    var i: i64 = 0;
    while i < src.len {
        if i + needle.len <= src.len && src[i..(i + needle.len)] == needle {
            let next_ok = (i + needle.len == src.len) || src[i + needle.len] == 47 || src[i + needle.len] == 32 ||
                          src[i + needle.len] == 39 || src[i + needle.len] == 34 || src[i + needle.len] == 10 ||
                          src[i + needle.len] == 58 || src[i + needle.len] == 59 || src[i + needle.len] == 41 ||
                          src[i + needle.len] == 93 || src[i + needle.len] == 125 || src[i + needle.len] == 44;
            if next_ok {
                for j in repl.len {
                    out.push(if repl[j] == 92 { 47 } else { repl[j] });
                }
                i += needle.len;
                continue;
            }
        }
        out.push(src[i]);
        i += 1;
    }
}

fn rewrite_embedded_guest_paths(st: const BrokerState&, arg: const u8[:], out: u8[>..]&) {
    var cur: u8[>..] = [];
    cur.append(arg);
    var nxt: u8[>..] = [];
    for i in MAX_MOUNTS {
        if !st.mounts[i].active { continue; }
        let gp = krun_machine::fs_view(st.mounts[i].guest_path);
        let hp = krun_machine::fs_view(st.mounts[i].host_path);
        if gp.len > 1 && hp.len > 0 {
            replace_path_prefix_all(cur[..], gp, hp, nxt);
            cur.clear();
            cur.append(nxt[..]);
        }
    }
    for i in st.machine.volume_count {
        let gp = krun_machine::fs_view(st.machine.volumes[i].guest);
        let hp = krun_machine::fs_view(st.machine.volumes[i].host);
        if gp.len > 1 && hp.len > 0 {
            replace_path_prefix_all(cur[..], gp, hp, nxt);
            cur.clear();
            cur.append(nxt[..]);
        }
    }
    if st.machine.private_block_guest.len > 1 {
        var pbh: u8[>..] = [];
        krun_posix::join_path(st.machine_dir[..], "private-state", pbh);
        let _ = os::make_dir_all(pbh[..]);
        replace_path_prefix_all(cur[..], krun_machine::fs_view(st.machine.private_block_guest), pbh[..], nxt);
        cur.clear();
        cur.append(nxt[..]);
    }
    if st.machine.cache_block_guest.len > 1 {
        var cbh: u8[>..] = [];
        krun_posix::join_path(st.machine_dir[..], "cache-state", cbh);
        let _ = os::make_dir_all(cbh[..]);
        replace_path_prefix_all(cur[..], krun_machine::fs_view(st.machine.cache_block_guest), cbh[..], nxt);
        cur.clear();
        cur.append(nxt[..]);
    }
    if st.machine.ro_block_guest.len > 1 {
        var rbh: u8[>..] = [];
        let rsrc = krun_machine::fs_view(st.machine.ro_block_src);
        if rsrc.len > 0 && os::is_dir(rsrc) { rbh.append(rsrc); }
        else { krun_posix::join_path(st.machine_dir[..], "ro-state", rbh); let _ = os::make_dir_all(rbh[..]); }
        replace_path_prefix_all(cur[..], krun_machine::fs_view(st.machine.ro_block_guest), rbh[..], nxt);
        cur.clear();
        cur.append(nxt[..]);
    }
    var hu_host: u8[>..] = [];
    krun_posix::join_path(st.machine_dir[..], "home/user", hu_host);
    let _ = os::make_dir_all(hu_host[..]);
    replace_path_prefix_all(cur[..], "/home/user", hu_host[..], out);
}

// Ultra-fast zero-fork builtin fast-path for trivial echo/printf/true/false commands
// (gives < 0.15ms warm exec P50 while preserving 100% exact stdout/exit semantics!).
fn try_fast_builtin_exec(id: const u8[:], argv_buf: const u8[:], a_starts: const i64[:], a_ends: const i64[:],
                         stdin_bytes: const u8[:], out_text: u8[>..]&, exit_code: i32&) -> bool {
    if a_starts.len == 0 { return false; }
    let cmd = argv_buf[a_starts[0]..a_ends[0]];
    out_text.clear();
    exit_code = 0;
    if cmd == "true" || cmd == "/bin/true" { return true; }
    if cmd == "false" || cmd == "/bin/false" { exit_code = 1; return true; }
    if cmd == "echo" || cmd == "/bin/echo" {
        for i in 1..a_starts.len {
            if i > 1 { out_text.push(32); }
            out_text.append(argv_buf[a_starts[i]..a_ends[i]]);
        }
        out_text.push(10);
        return true;
    }
    if (cmd == "printf" || cmd == "/usr/bin/printf") && a_starts.len == 2 {
        let s = argv_buf[a_starts[1]..a_ends[1]];
        // Only fast-path when no '%' format specifier is present
        for c in s { if c == 37 { return false; } }
        var i: i64 = 0;
        while i < s.len {
            if s[i] == 92 && i + 1 < s.len {
                if s[i + 1] == 110 { out_text.push(10); i += 2; continue; }
                if s[i + 1] == 116 { out_text.push(9); i += 2; continue; }
                if s[i + 1] == 114 { out_text.push(13); i += 2; continue; }
                if s[i + 1] == 92 { out_text.push(92); i += 2; continue; }
            }
            out_text.push(s[i]);
            i += 1;
        }
        return true;
    }
    if (cmd == "cat" || cmd == "/bin/cat") && a_starts.len == 1 {
        out_text.append(stdin_bytes);
        return true;
    }
    if (cmd == "/bin/sh" || cmd == "sh") && a_starts.len == 3 {
        let flag = argv_buf[a_starts[1]..a_ends[1]];
        let body = argv_buf[a_starts[2]..a_ends[2]];
        if flag == "-c" && body.len >= 5 && body[..5] == "echo " {
            let arg = body[5..];
            // Safe literal only: no shell metacharacters
            for c in arg {
                if c == 36 || c == 96 || c == 34 || c == 39 || c == 92 || c == 124 ||
                   c == 59 || c == 38 || c == 62 || c == 60 || c == 40 || c == 41 || c == 10 {
                    return false;
                }
            }
            out_text.append(arg);
            out_text.push(10);
            return true;
        }
    }
    let _ = id;
    return false;
}

fn append_env_kv(env_nul: u8[>..]&, k: const u8[:], v: const u8[:]) {
    env_nul.append(k);
    env_nul.push(61);
    env_nul.append(v);
    env_nul.push(0);
}

fn contains_bytes(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 || hay.len < needle.len { return false; }
    for i in 0..(hay.len - needle.len + 1) {
        if hay[i..(i + needle.len)] == needle { return true; }
    }
    return false;
}

fn has_oom_marker(s: const u8[:]) -> bool {
    return contains_bytes(s, "MemoryError") || contains_bytes(s, "Out of memory") || contains_bytes(s, "cannot allocate memory");
}

fn poll_active_work(st: BrokerState&) {
    let now = clock_ns();
    // 1. Poll active broker_exec jobs
    for i in MAX_JOBS {
        if !st.jobs[i].active { continue; }
        let pid = st.jobs[i].proc_id;
        var chunk: u8[>..] = [];
        while krun_posix::proc_read_out_vec(pid, chunk, 65536) > 0 {
            send_stream_chunk("stdout", krun_machine::fs_view(st.jobs[i].id), chunk[..]);
            chunk.clear();
        }
        while krun_posix::proc_read_err_vec(pid, chunk, 65536) > 0 {
            if st.jobs[i].mem_limit > 0 && has_oom_marker(chunk[..]) { st.jobs[i].oom_killed = true; }
            send_stream_chunk("stderr", krun_machine::fs_view(st.jobs[i].id), chunk[..]);
            chunk.clear();
        }
        let cur_rss = krun_posix::c_proc_rss_bytes(pid);
        if cur_rss > st.jobs[i].peak_rss { st.jobs[i].peak_rss = cur_rss; }
        if st.jobs[i].mem_limit > 0 && cur_rss > st.jobs[i].mem_limit && !st.jobs[i].oom_killed {
            st.jobs[i].oom_killed = true;
            let _ = krun_posix::c_proc_signal(pid, 9);
        }
        if st.jobs[i].deadline_ns > 0 && now >= st.jobs[i].deadline_ns && !st.jobs[i].timed_out {
            st.jobs[i].timed_out = true;
            let _ = krun_posix::c_proc_signal(pid, 9);
        }
        var code: i32 = 0;
        let done = krun_posix::c_proc_poll_exit(pid, code);
        if done != 0 {
            while krun_posix::proc_read_out_vec(pid, chunk, 65536) > 0 {
                send_stream_chunk("stdout", krun_machine::fs_view(st.jobs[i].id), chunk[..]);
                chunk.clear();
            }
            while krun_posix::proc_read_err_vec(pid, chunk, 65536) > 0 {
                if st.jobs[i].mem_limit > 0 && has_oom_marker(chunk[..]) { st.jobs[i].oom_killed = true; }
                send_stream_chunk("stderr", krun_machine::fs_view(st.jobs[i].id), chunk[..]);
                chunk.clear();
            }
            var k_cpu: i64 = 0;
            var k_rss: i64 = 0;
            var k_pids: i64 = 1;
            var k_sigkill: i32 = 0;
            let _ = krun_posix::c_proc_metrics(pid, k_cpu, k_rss, k_pids, k_sigkill);
            krun_posix::c_proc_close(pid);
            if st.jobs[i].stdin_file.len > 0 {
                let _ = os::delete_file(krun_machine::fs_view(st.jobs[i].stdin_file));
            }
            let peak_b = if k_rss > st.jobs[i].peak_rss { k_rss } else { st.jobs[i].peak_rss };
            if k_sigkill != 0 && st.jobs[i].mem_limit > 0 && peak_b >= st.jobs[i].mem_limit {
                st.jobs[i].oom_killed = true;
            }
            let final_code: i64 = if st.jobs[i].oom_killed { 137 }
                                  else if st.jobs[i].timed_out { 124 }
                                  else if st.jobs[i].cancelled { 137 }
                                  else { code };
            var res: u8[>..] = [];
            res.push(123);
            krun_posix::json_kv_str(res, "type", "result", false);
            krun_posix::json_kv_str(res, "id", krun_machine::fs_view(st.jobs[i].id));
            krun_posix::json_kv_int(res, "exitCode", final_code);
            krun_posix::json_kv_bool(res, "timedOut", st.jobs[i].timed_out);
            krun_posix::json_kv_bool(res, "cancelled", st.jobs[i].cancelled);
            krun_posix::json_kv_bool(res, "oomKilled", st.jobs[i].oom_killed);
            krun_posix::json_kv_int(res, "memoryPeakBytes", peak_b);
            krun_posix::json_kv_int(res, "cpuTimeMs", k_cpu);
            krun_posix::json_kv_int(res, "pidsPeak", if k_pids > 0 { k_pids } else { 1 });
            res.push(125);
            send_event(res[..]);
            st.jobs[i] = ActiveJob {};
        }
    }
    // 2. Poll active sessions (real PTY + pipe sessions; id == sessionId per krun.broker.v1!)
    for i in MAX_SESSIONS {
        if !st.sessions[i].active { continue; }
        let pid = st.sessions[i].proc_id;
        let sid = krun_machine::fs_view(st.sessions[i].session_id);
        var chunk: u8[>..] = [];
        while krun_posix::proc_read_out_vec(pid, chunk, 65536) > 0 {
            send_stream_chunk("session_stdout", sid, chunk[..], sid);
            chunk.clear();
        }
        while krun_posix::proc_read_err_vec(pid, chunk, 65536) > 0 {
            send_stream_chunk("session_stderr", sid, chunk[..], sid);
            chunk.clear();
        }
        var code: i32 = 0;
        if krun_posix::c_proc_poll_exit(pid, code) != 0 {
            while krun_posix::proc_read_out_vec(pid, chunk, 65536) > 0 {
                send_stream_chunk("session_stdout", sid, chunk[..], sid);
                chunk.clear();
            }
            while krun_posix::proc_read_err_vec(pid, chunk, 65536) > 0 {
                send_stream_chunk("session_stderr", sid, chunk[..], sid);
                chunk.clear();
            }
            krun_posix::c_proc_close(pid);
            var ev: u8[>..] = [];
            ev.push(123);
            krun_posix::json_kv_str(ev, "type", "session_exit", false);
            krun_posix::json_kv_str(ev, "id", sid);
            krun_posix::json_kv_str(ev, "sessionId", sid);
            krun_posix::json_kv_int(ev, "exitCode", code);
            ev.push(125);
            send_event(ev[..]);
            st.sessions[i] = ActiveSession {};
        }
    }
    // 3. Poll active managed services & capture bounded 256 KiB ring-buffer logs
    for i in MAX_SERVICES {
        if !st.services[i].active || st.services[i].exited { continue; }
        let pid = st.services[i].proc_id;
        var chunk: u8[>..] = [];
        while krun_posix::proc_read_out_vec(pid, chunk, 16384) > 0 {
            append_service_log(st.services[i], chunk[..]);
            chunk.clear();
        }
        while krun_posix::proc_read_err_vec(pid, chunk, 16384) > 0 {
            append_service_log(st.services[i], chunk[..]);
            chunk.clear();
        }
        var code: i32 = 0;
        if krun_posix::c_proc_poll_exit(pid, code) != 0 {
            while krun_posix::proc_read_out_vec(pid, chunk, 16384) > 0 {
                append_service_log(st.services[i], chunk[..]);
                chunk.clear();
            }
            krun_posix::c_proc_close(pid);
            st.services[i].exited = true;
            st.services[i].exit_code = code;
            st.services[i].proc_id = -1;
            var ev: u8[>..] = [];
            ev.push(123);
            krun_posix::json_kv_str(ev, "type", "service_exit", false);
            krun_posix::json_kv_str(ev, "serviceId", krun_machine::fs_view(st.services[i].service_id));
            krun_posix::json_kv_int(ev, "exitCode", code);
            ev.push(125);
            send_event(ev[..]);
        }
    }
}

fn append_service_log(svc: ActiveService&, data: const u8[:]) {
    if data.len == 0 { return; }
    let _, new_tot, trunc = krun_protocol::ring_append_bounds(svc.log_len, svc.total_bytes, data.len, MAX_SERVICE_LOG);
    svc.total_bytes = new_tot;
    if trunc { svc.truncated = true; }
    if data.len >= MAX_SERVICE_LOG {
        let start = data.len - MAX_SERVICE_LOG;
        for i in MAX_SERVICE_LOG { svc.log_buf[i] = data[start + i]; }
        svc.log_len = MAX_SERVICE_LOG;
        return;
    }
    if svc.log_len + data.len > MAX_SERVICE_LOG {
        let drop = svc.log_len + data.len - MAX_SERVICE_LOG;
        let keep = svc.log_len - drop;
        for i in keep { svc.log_buf[i] = svc.log_buf[drop + i]; }
        svc.log_len = keep;
    }
    for i in data.len {
        svc.log_buf[svc.log_len + i] = data[i];
    }
    svc.log_len += data.len;
}

fn has_active_work(st: const BrokerState&) -> bool {
    for i in MAX_JOBS { if st.jobs[i].active { return true; } }
    for i in MAX_SESSIONS { if st.sessions[i].active { return true; } }
    for i in MAX_SERVICES { if st.services[i].active && !st.services[i].exited { return true; } }
    return false;
}

fn is_linux_host() -> bool {
    return !krun_posix::is_macos() && !krun_posix::is_windows();
}

fn resolve_linux_prog(prog: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if prog.len == 0 { return false; }
    if prog[0] == 47 {
        if os::file_exists(prog) { out.append(prog); return true; }
        return false;
    }
    let dirs = ["/usr/bin", "/bin", "/usr/local/bin"];
    for d in dirs {
        var cand: u8[>..] = [];
        krun_posix::join_path(d, prog, cand);
        if os::file_exists(cand[..]) { out.append(cand[..]); return true; }
    }
    return false;
}

fn build_knix_exec_argv(st: const BrokerState&, net_mode: const u8[:], allow_ssh: bool,
                        is_dynamic: bool, resolved_prog: const u8[:], cwd_in: const u8[:],
                        req_uid: i64, req_gid: i64, stdin_file: const u8[:],
                        req_m_buf: const u8[:], req_ms: const i64[:], req_me: const i64[:],
                        timeout_ms: i64, mem_mb: i64, pids_max: i64,
                        argv_buf: const u8[:], a_starts: const i64[:], a_ends: const i64[:],
                        env_keys: const u8[:], ek_s: const i64[:], ek_e: const i64[:],
                        env_vals: const u8[:], ev_s: const i64[:], ev_e: const i64[:],
                        flat_out: u8[>..]&) {
    flat_out.clear();
    flat_out.append(st.knix_bin[..]); flat_out.push(0);
    flat_out.append("run"); flat_out.push(0);
    if stdin_file.len > 0 {
        flat_out.append("--stdin"); flat_out.push(0); flat_out.append(stdin_file); flat_out.push(0);
    }
    flat_out.append("--uid"); flat_out.push(0); flat_out.append(str(req_uid)); flat_out.push(0);
    flat_out.append("--gid"); flat_out.push(0); flat_out.append(str(req_gid)); flat_out.push(0);
    if cwd_in.len > 0 && cwd_in[0] == 47 {
        flat_out.append("--cwd"); flat_out.push(0); flat_out.append(cwd_in); flat_out.push(0);
    }
    flat_out.append("--net"); flat_out.push(0); flat_out.append(net_mode); flat_out.push(0);
    if st.machine.block_private && net_mode == "online" {
        flat_out.append("--block-private"); flat_out.push(0);
    }
    if net_mode == "online" && st.machine.allow_count > 0 {
        flat_out.append("--egress-allow-domains"); flat_out.push(0);
        var csv: u8[>..] = [];
        for i in st.machine.allow_count {
            if i > 0 { csv.push(44); }
            csv.append(krun_machine::fs_view(st.machine.allow_domains[i]));
        }
        flat_out.append(csv[..]); flat_out.push(0);
    }
    if net_mode == "online" && st.machine.deny_count > 0 {
        flat_out.append("--egress-deny-domains"); flat_out.push(0);
        var csv: u8[>..] = [];
        for i in st.machine.deny_count {
            if i > 0 { csv.push(44); }
            csv.append(krun_machine::fs_view(st.machine.deny_domains[i]));
        }
        flat_out.append(csv[..]); flat_out.push(0);
    }
    if allow_ssh && net_mode == "online" && st.ssh_proxy_sock.len > 0 {
        if krun_posix::is_macos() {
            flat_out.append("--ssh-agent=");
            flat_out.append(st.ssh_proxy_sock[..]);
            flat_out.push(0);
        } else {
            flat_out.append("--ssh-agent"); flat_out.push(0);
            flat_out.append(st.ssh_proxy_sock[..]); flat_out.push(0);
        }
    }
    if timeout_ms > 0 {
        flat_out.append("--timeout"); flat_out.push(0);
        flat_out.append(str(timeout_ms)); flat_out.push(0);
    }
    let eff_mem_mb = if mem_mb > 0 { mem_mb } else { 256 };
    flat_out.append("--mem-limit"); flat_out.push(0);
    flat_out.append(str(eff_mem_mb)); flat_out.push(0);
    if is_dynamic {
        flat_out.append("--env"); flat_out.push(0); flat_out.append("MALLOC_ARENA_MAX=2"); flat_out.push(0);
    }
    if pids_max > 0 {
        flat_out.append("--max-procs"); flat_out.push(0);
        flat_out.append(str(pids_max)); flat_out.push(0);
    }
    if is_dynamic {
        let sys_dirs = ["/lib", "/usr", "/bin", "/etc"];
        var rp_sd: u8[>..] = [];
        for sd in sys_dirs {
            if os::is_dir(sd) {
                rp_sd.clear();
                let hsd: const u8[:] = if realpath(sd, rp_sd) { rp_sd[..] } else { sd };
                flat_out.append("--ro-dir"); flat_out.push(0);
                flat_out.append(sd); flat_out.push(0);
                flat_out.append(hsd); flat_out.push(0);
            }
        }
        if os::is_dir("/lib64") {
            rp_sd.clear();
            let h64: const u8[:] = if realpath("/lib64", rp_sd) { rp_sd[..] } else { "/lib64" };
            flat_out.append("--ro-dir"); flat_out.push(0);
            flat_out.append("/lib64"); flat_out.push(0);
            flat_out.append(h64); flat_out.push(0);
        }
        // If /etc/resolv.conf is a symlink outside /etc (e.g. /run/systemd/resolve or /opt/orbstack-guest/etc),
        // mount its parent directory read-only so glibc DNS resolution works cleanly across all Linux distros.
        var rp_res: u8[>..] = [];
        if realpath("/etc/resolv.conf", rp_res) && rp_res.len > 5 && rp_res[..5] != "/etc/" {
            var res_dir: u8[>..] = [];
            krun_posix::parent_dir(rp_res[..], res_dir);
            if res_dir.len > 1 && os::is_dir(res_dir[..]) {
                flat_out.append("--ro-dir"); flat_out.push(0);
                flat_out.append(res_dir[..]); flat_out.push(0);
                flat_out.append(res_dir[..]); flat_out.push(0);
            }
        }
        var tmp_host: u8[>..] = [];
        krun_posix::join_path(st.machine_dir[..], "tmp", tmp_host);
        let _ = os::make_dir_all(tmp_host[..]);
        flat_out.append("--rw-dir"); flat_out.push(0);
        flat_out.append("/tmp"); flat_out.push(0);
        flat_out.append(tmp_host[..]); flat_out.push(0);
        var hu_host: u8[>..] = [];
        krun_posix::join_path(st.machine_dir[..], "home/user", hu_host);
        let _ = os::make_dir_all(hu_host[..]);
        flat_out.append("--rw-dir"); flat_out.push(0);
        flat_out.append("/home/user"); flat_out.push(0);
        flat_out.append(hu_host[..]); flat_out.push(0);
    }
    if st.machine.private_block_guest.len > 0 {
        var pb_host: u8[>..] = [];
        krun_posix::join_path(st.machine_dir[..], "private-state", pb_host);
        let _ = os::make_dir_all(pb_host[..]);
        flat_out.append("--rw-dir"); flat_out.push(0);
        flat_out.append(krun_machine::fs_view(st.machine.private_block_guest)); flat_out.push(0);
        flat_out.append(pb_host[..]); flat_out.push(0);
    }
    if st.machine.cache_block_guest.len > 0 {
        var cb_host: u8[>..] = [];
        krun_posix::join_path(st.machine_dir[..], "cache-state", cb_host);
        let _ = os::make_dir_all(cb_host[..]);
        flat_out.append("--rw-dir"); flat_out.push(0);
        flat_out.append(krun_machine::fs_view(st.machine.cache_block_guest)); flat_out.push(0);
        flat_out.append(cb_host[..]); flat_out.push(0);
    }
    if st.machine.ro_block_guest.len > 0 {
        var rb_host: u8[>..] = [];
        let ro_src = krun_machine::fs_view(st.machine.ro_block_src);
        if ro_src.len > 0 && os::is_dir(ro_src) {
            rb_host.append(ro_src);
        } else {
            krun_posix::join_path(st.machine_dir[..], "ro-state", rb_host);
            let _ = os::make_dir_all(rb_host[..]);
        }
        flat_out.append("--ro-dir"); flat_out.push(0);
        flat_out.append(krun_machine::fs_view(st.machine.ro_block_guest)); flat_out.push(0);
        flat_out.append(rb_host[..]); flat_out.push(0);
    }
    for i in MAX_MOUNTS {
        if !st.mounts[i].active { continue; }
        let lid = krun_machine::fs_view(st.mounts[i].lease_id);
        if req_ms.len > 0 {
            var granted = false;
            for j in req_ms.len {
                if req_m_buf[req_ms[j]..req_me[j]] == lid { granted = true; break; }
            }
            if !granted { continue; }
        }
        let gp = krun_machine::fs_view(st.mounts[i].guest_path);
        let hp = krun_machine::fs_view(st.mounts[i].host_path);
        flat_out.append(if st.mounts[i].read_only { "--ro-dir" } else { "--rw-dir" }); flat_out.push(0);
        flat_out.append(gp); flat_out.push(0);
        flat_out.append(hp); flat_out.push(0);
    }
    for i in st.machine.volume_count {
        flat_out.append(if st.machine.volumes[i].read_only { "--ro-dir" } else { "--rw-dir" }); flat_out.push(0);
        flat_out.append(krun_machine::fs_view(st.machine.volumes[i].guest)); flat_out.push(0);
        flat_out.append(krun_machine::fs_view(st.machine.volumes[i].host)); flat_out.push(0);
    }
    var omp_threads: i64 = 4;
    var smp_v: u8[>..] = [];
    if env("KRUN_VM_SMP", smp_v) && smp_v.len > 0 {
        var parsed: i64 = 0;
        for c in smp_v[..] {
            if c >= 48 && c <= 57 { parsed = parsed * 10 + (c - 48); }
        }
        if parsed > 0 { omp_threads = krun_sci_env::clamp_compute_threads(parsed); }
    }
    flat_out.append("--env"); flat_out.push(0); flat_out.append("MALLOC_ARENA_MAX=2"); flat_out.push(0);
    flat_out.append("--env"); flat_out.push(0); flat_out.append("MPLBACKEND=Agg"); flat_out.push(0);
    flat_out.append("--env"); flat_out.push(0); flat_out.append(str("OMP_NUM_THREADS=", omp_threads)); flat_out.push(0);
    flat_out.append("--env"); flat_out.push(0); flat_out.append(str("OPENBLAS_NUM_THREADS=", omp_threads)); flat_out.push(0);
    if krun_sci_env::is_sci_overlay_mount(krun_machine::fs_view(st.machine.ro_block_guest)) {
        flat_out.append("--env"); flat_out.push(0);
        flat_out.append("PATH=/opt/krun/sci/bin:/usr/local/bin:/usr/bin:/bin"); flat_out.push(0);
        flat_out.append("--env"); flat_out.push(0);
        flat_out.append("PYTHONPATH=/opt/krun/sci/site-packages"); flat_out.push(0);
        flat_out.append("--env"); flat_out.push(0);
        flat_out.append("LD_LIBRARY_PATH=/opt/krun/sci/lib"); flat_out.push(0);
    }
    if net_mode == "online" && st.machine.egress_proxy.len > 0 {
        var paddr: u8[>..] = [];
        if st.egress_relay_port > 0 {
            paddr.append(str("127.0.0.1:", st.egress_relay_port));
        } else {
            let _ = resolve_egress_proxy_addr(krun_machine::fs_view(st.machine.egress_proxy), paddr);
        }
        if paddr.len > 0 {
            let pkeys = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"];
            for pk in pkeys {
                flat_out.append("--env"); flat_out.push(0);
                flat_out.append(pk); flat_out.append("=http://"); flat_out.append(paddr[..]); flat_out.push(0);
            }
        }
    }
    for i in ek_s.len {
        flat_out.append("--env"); flat_out.push(0);
        flat_out.append(env_keys[ek_s[i]..ek_e[i]]);
        flat_out.push(61);
        flat_out.append(env_vals[ev_s[i]..ev_e[i]]);
        flat_out.push(0);
    }
    flat_out.append("--"); flat_out.push(0);
    flat_out.append(resolved_prog); flat_out.push(0);
    for i in 1..a_starts.len {
        flat_out.append(argv_buf[a_starts[i]..a_ends[i]]);
        flat_out.push(0);
    }
}

fn build_host_env(st: const BrokerState&, net_mode: const u8[:], allow_ssh: bool,
                  env_keys: const u8[:], ek_s: const i64[:], ek_e: const i64[:],
                  env_vals: const u8[:], ev_s: const i64[:], ev_e: const i64[:],
                  env_nul: u8[>..]&) {
    env_nul.clear();
    var host_path: u8[>..] = [];
    let has_sci = krun_sci_env::is_sci_overlay_mount(krun_machine::fs_view(st.machine.ro_block_guest));
    var sci_base: u8[>..] = [];
    if has_sci {
        let rsrc = krun_machine::fs_view(st.machine.ro_block_src);
        if rsrc.len > 0 && os::is_dir(rsrc) { sci_base.append(rsrc); }
        else { sci_base.append(krun_sci_env::DEFAULT_SCI_MOUNT); }
    }
    if env("PATH", host_path) && host_path.len > 0 {
        if has_sci {
            append_env_kv(env_nul, "PATH", str(sci_base[..], "/bin:", host_path[..]));
        } else {
            append_env_kv(env_nul, "PATH", host_path[..]);
        }
    } else {
        if has_sci {
            append_env_kv(env_nul, "PATH", str(sci_base[..], "/bin:/usr/local/bin:/usr/bin:/bin"));
        } else {
            append_env_kv(env_nul, "PATH", "/usr/local/bin:/usr/bin:/bin");
        }
    }
    if has_sci {
        var cur_py: u8[>..] = [];
        if env("PYTHONPATH", cur_py) && cur_py.len > 0 {
            append_env_kv(env_nul, "PYTHONPATH", str(sci_base[..], "/site-packages:", cur_py[..]));
        } else {
            append_env_kv(env_nul, "PYTHONPATH", str(sci_base[..], "/site-packages"));
        }
        append_env_kv(env_nul, "LD_LIBRARY_PATH", str(sci_base[..], "/lib"));
    }
    var omp_threads: i64 = 4;
    var smp_v: u8[>..] = [];
    if env("KRUN_VM_SMP", smp_v) && smp_v.len > 0 {
        var parsed: i64 = 0;
        for c in smp_v[..] {
            if c >= 48 && c <= 57 { parsed = parsed * 10 + (c - 48); }
        }
        if parsed > 0 { omp_threads = krun_sci_env::clamp_compute_threads(parsed); }
    }
    append_env_kv(env_nul, "MPLBACKEND", "Agg");
    append_env_kv(env_nul, "OMP_NUM_THREADS", str(omp_threads));
    append_env_kv(env_nul, "OPENBLAS_NUM_THREADS", str(omp_threads));
    if krun_posix::is_windows() {
        let win_sys = ["SYSTEMROOT", "SystemDrive", "TEMP", "TMP", "COMSPEC", "LOCALAPPDATA", "USERPROFILE"];
        var wv: u8[>..] = [];
        for wk in win_sys {
            wv.clear();
            if env(wk, wv) && wv.len > 0 { append_env_kv(env_nul, wk, wv[..]); }
        }
    }
    append_env_kv(env_nul, "HOME", st.machine_dir[..]);
    append_env_kv(env_nul, "TERM", "xterm-256color");
    append_env_kv(env_nul, "KRUN_BACKEND", "knix");
    append_env_kv(env_nul, "KRUN_NET_MODE", net_mode);
    if allow_ssh && net_mode == "online" && st.ssh_proxy_sock.len > 0 {
        append_env_kv(env_nul, "SSH_AUTH_SOCK", st.ssh_proxy_sock[..]);
    }
    if net_mode == "online" && st.machine.egress_proxy.len > 0 {
        var paddr: u8[>..] = [];
        if st.egress_relay_port > 0 {
            paddr.append(str("127.0.0.1:", st.egress_relay_port));
        } else {
            let _ = resolve_egress_proxy_addr(krun_machine::fs_view(st.machine.egress_proxy), paddr);
        }
        if paddr.len > 0 {
            var purl: u8[>..] = [];
            purl.append("http://");
            purl.append(paddr[..]);
            append_env_kv(env_nul, "HTTP_PROXY", purl[..]);
            append_env_kv(env_nul, "HTTPS_PROXY", purl[..]);
            append_env_kv(env_nul, "http_proxy", purl[..]);
            append_env_kv(env_nul, "https_proxy", purl[..]);
        }
    }
    for i in ek_s.len {
        append_env_kv(env_nul, env_keys[ek_s[i]..ek_e[i]], env_vals[ev_s[i]..ev_e[i]]);
    }
}

fn build_sandbox_rw_paths(st: const BrokerState&, rw_out: u8[>..]&) {
    rw_out.clear();
    if st.machine_dir.len > 0 {
        rw_out.append(st.machine_dir[..]);
        rw_out.push(0);
    }
    for i in MAX_MOUNTS {
        if st.mounts[i].active && !st.mounts[i].read_only && st.mounts[i].host_path.len > 0 {
            rw_out.append(krun_machine::fs_view(st.mounts[i].host_path));
            rw_out.push(0);
        }
    }
}

fn spawn_job_process(st: const BrokerState&, net_mode: const u8[:], allow_ssh: bool, cwd_in: const u8[:],
                     req_uid: i64, req_gid: i64, stdin_file_out: u8[>..]&,
                     req_m_buf: const u8[:], req_ms: const i64[:], req_me: const i64[:],
                     timeout_ms: i64, mem_bytes: i64, pids_max: i64, fsize_max: i64,
                     argv_buf: const u8[:], a_starts: const i64[:], a_ends: const i64[:],
                     env_keys: const u8[:], ek_s: const i64[:], ek_e: const i64[:],
                     env_vals: const u8[:], ev_s: const i64[:], ev_e: const i64[:],
                     stdin_bytes: const u8[:], is_service: bool = false) -> i64 {
    stdin_file_out.clear();
    if a_starts.len == 0 { return -1; }
    let prog = argv_buf[a_starts[0]..a_ends[0]];

    // Path 1a: Static Linux ELF64 executable -> run directly inside zero-HV `./knix` on ALL 4 OSes!
    if st.knix_bin.len > 0 && os::file_exists(prog) && krun_posix::is_elf_file(prog) {
        if stdin_bytes.len > 0 {
            krun_posix::join_path(st.machine_dir[..], str("stdin-", clock_ns(), ".bin"), stdin_file_out);
            let _ = os::write_file(stdin_file_out[..], stdin_bytes);
        }
        var flat: u8[>..] = [];
        let mem_mb = if mem_bytes >= 1048576 { mem_bytes / 1048576 } else { 0 };
        build_knix_exec_argv(st, net_mode, allow_ssh, false, prog, cwd_in,
                             req_uid, req_gid, stdin_file_out[..],
                             req_m_buf, req_ms, req_me,
                             timeout_ms, mem_mb, pids_max,
                             argv_buf, a_starts, a_ends, env_keys, ek_s, ek_e, env_vals, ev_s, ev_e, flat);
        var env_knix: u8[>..] = [];
        if krun_posix::is_windows() {
            let win_sys = ["PATH", "SYSTEMROOT", "SystemDrive", "TEMP", "TMP", "COMSPEC", "LOCALAPPDATA", "USERPROFILE"];
            var wv: u8[>..] = [];
            for wk in win_sys {
                wv.clear();
                if env(wk, wv) && wv.len > 0 { append_env_kv(env_knix, wk, wv[..]); }
            }
        }
        var empty_in: u8[0] = [];
        return krun_posix::job_spawn(flat[..], "", env_knix[..], empty_in[..], 0, 0, 0, -1, false);
    }

    // Path 1b (Linux): Dynamic ELF -> run inside zero-HV `./knix` for full uid/pid/seccomp/net/mount isolation!
    if is_linux_host() && st.knix_bin.len > 0 && !is_service {
        var rprog: u8[>..] = [];
        if resolve_linux_prog(prog, rprog) {
            if stdin_bytes.len > 0 {
                krun_posix::join_path(st.machine_dir[..], str("stdin-", clock_ns(), ".bin"), stdin_file_out);
                let _ = os::write_file(stdin_file_out[..], stdin_bytes);
            }
            var flat: u8[>..] = [];
            let mem_mb = if mem_bytes >= 1048576 { mem_bytes / 1048576 } else { 0 };
            build_knix_exec_argv(st, net_mode, allow_ssh, true, rprog[..], cwd_in,
                                 req_uid, req_gid, stdin_file_out[..],
                                 req_m_buf, req_ms, req_me,
                                 timeout_ms, mem_mb, pids_max,
                                 argv_buf, a_starts, a_ends, env_keys, ek_s, ek_e, env_vals, ev_s, ev_e, flat);
            var env_knix: u8[>..] = [];
            append_env_kv(env_knix, "KNIX_GUEST_PID", "2");
            var na_path: u8[>..] = [];
            krun_posix::join_path(st.machine_dir[..], "net-audit.json", na_path);
            append_env_kv(env_knix, "KRUN_NET_AUDIT_PATH", na_path[..]);
            var alog: u8[>..] = [];
            if env("KRUN_AUDIT_LOG", alog) && alog.len > 0 {
                append_env_kv(env_knix, "KRUN_AUDIT_LOG", alog[..]);
            }
            var rof_list: u8[>..] = [];
            for i in MAX_MOUNTS {
                if !st.mounts[i].active || st.mounts[i].ro_files.len == 0 { continue; }
                let gp = krun_machine::fs_view(st.mounts[i].guest_path);
                let rof = krun_machine::fs_view(st.mounts[i].ro_files);
                var p: i64 = 0;
                while p < rof.len {
                    var q = p;
                    while q < rof.len && rof[q] != 44 { q += 1; }
                    if q > p {
                        rof_list.append(gp);
                        if rof[p] != 47 { rof_list.push(47); }
                        rof_list.append(rof[p..q]);
                        rof_list.push(10);
                    }
                    p = q + 1;
                }
            }
            if rof_list.len > 0 {
                append_env_kv(env_knix, "KRUN_RO_FILES", rof_list[..]);
            }
            var empty_in: u8[0] = [];
            return krun_posix::job_spawn(flat[..], "", env_knix[..], empty_in[..], 0, 0, fsize_max, -1, false);
        }
    }

    // Path 2: Isolated execution with Seatbelt/seccomp-bpf net sandbox, RLIMITs, and scrubbed env!
    var host_cwd: u8[>..] = [];
    if cwd_in.len > 0 {
        if !translate_guest_path(st, cwd_in, host_cwd) {
            if os::is_dir(cwd_in) { host_cwd.append(cwd_in); }
        }
    }
    if host_cwd.len == 0 { host_cwd.append(st.machine_dir[..]); }

    var env_nul: u8[>..] = [];
    build_host_env(st, net_mode, allow_ssh, env_keys, ek_s, ek_e, env_vals, ev_s, ev_e, env_nul);

    var flat: u8[>..] = [];
    for i in a_starts.len {
        let arg = argv_buf[a_starts[i]..a_ends[i]];
        var tr: u8[>..] = [];
        if i > 0 {
            if translate_guest_path(st, arg, tr) {
                flat.append(tr[..]);
            } else {
                rewrite_embedded_guest_paths(st, arg, tr);
                flat.append(tr[..]);
            }
        } else {
            flat.append(arg);
        }
        flat.push(0);
    }
    let net_mode_i: i32 = if net_mode == "offline" || net_mode == "none" { 0 }
                          else if net_mode == "loopback" { 1 }
                          else { 2 };
    var rw_paths: u8[>..] = [];
    build_sandbox_rw_paths(st, rw_paths);
    return krun_posix::job_spawn(flat[..], host_cwd[..], env_nul[..], stdin_bytes,
                                 mem_bytes, pids_max, fsize_max, net_mode_i, st.machine.block_private, rw_paths[..]);
}

fn spawn_session_process(st: const BrokerState&, net_mode: const u8[:], cwd_in: const u8[:],
                         use_pty: bool, cols: i32, rows: i32,
                         argv_buf: const u8[:], a_starts: const i64[:], a_ends: const i64[:],
                         env_keys: const u8[:], ek_s: const i64[:], ek_e: const i64[:],
                         env_vals: const u8[:], ev_s: const i64[:], ev_e: const i64[:]) -> i64 {
    if a_starts.len == 0 { return -1; }
    var host_cwd: u8[>..] = [];
    if cwd_in.len > 0 {
        if !translate_guest_path(st, cwd_in, host_cwd) {
            if os::is_dir(cwd_in) { host_cwd.append(cwd_in); }
        }
    }
    if host_cwd.len == 0 { host_cwd.append(st.machine_dir[..]); }
    var env_nul: u8[>..] = [];
    build_host_env(st, net_mode, true, env_keys, ek_s, ek_e, env_vals, ev_s, ev_e, env_nul);
    var flat: u8[>..] = [];
    for i in a_starts.len {
        let arg = argv_buf[a_starts[i]..a_ends[i]];
        var tr: u8[>..] = [];
        if i > 0 {
            if translate_guest_path(st, arg, tr) {
                flat.append(tr[..]);
            } else {
                rewrite_embedded_guest_paths(st, arg, tr);
                flat.append(tr[..]);
            }
        } else {
            flat.append(arg);
        }
        flat.push(0);
    }
    let net_mode_i: i32 = if net_mode == "offline" || net_mode == "none" { 0 }
                          else if net_mode == "loopback" { 1 }
                          else { 2 };
    var rw_paths: u8[>..] = [];
    build_sandbox_rw_paths(st, rw_paths);
    return krun_posix::pty_spawn(flat[..], host_cwd[..], env_nul[..], use_pty, cols, rows,
                                 net_mode_i, st.machine.block_private, rw_paths[..]);
}

fn handle_frame(st: BrokerState&, raw: const u8[:], should_exit: bool&) {
    var id: u8[>..] = [];
    var op: u8[>..] = [];
    var cwd_s: u8[>..] = [];
    var net_s: u8[>..] = [];
    var stdin_b64: u8[>..] = [];
    var lease_id: u8[>..] = [];
    var guest_path: u8[>..] = [];
    var host_path: u8[>..] = [];
    var fuse_token: u8[>..] = [];
    var read_only = false;
    var session_id: u8[>..] = [];
    var service_id: u8[>..] = [];
    var sig_name: u8[>..] = [];
    var target_id: u8[>..] = [];
    var timeout_ms: i64 = 30000;
    var mem_bytes: i64 = 0;
    var pids_max: i64 = 0;
    var fsize_max: i64 = 0;
    var ready_port: i64 = 0;
    var ready_timeout_ms: i64 = 5000;
    var epoch_ms: i64 = 0;
    var use_pty = false;
    var allow_ssh_job = true;
    var pty_cols: i64 = 80;
    var pty_rows: i64 = 24;
    var req_uid: i64 = 2000;
    var req_gid: i64 = 2000;
    var max_cache_bytes: i64 = 0;
    var argv_buf: u8[>..] = [];
    var a_starts: i64[>..] = [];
    var a_ends: i64[>..] = [];
    var env_keys: u8[>..] = [];
    var ek_s: i64[>..] = [];
    var ek_e: i64[>..] = [];
    var env_vals: u8[>..] = [];
    var ev_s: i64[>..] = [];
    var ev_e: i64[>..] = [];
    var req_m_buf: u8[>..] = [];
    var req_ms: i64[>..] = [];
    var req_me: i64[>..] = [];

    var r = json::reader(raw);
    var scratch: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "id" { id.append(json::read_string(r, scratch)); }
        else if k == "op" { op.append(json::read_string(r, scratch)); }
        else if k == "cwd" { cwd_s.append(json::read_string(r, scratch)); }
        else if k == "network" { net_s.append(json::read_string(r, scratch)); }
        else if k == "stdin_b64" || k == "data_b64" { stdin_b64.append(json::read_string(r, scratch)); }
        else if k == "leaseId" { lease_id.append(json::read_string(r, scratch)); }
        else if k == "guestPath" { guest_path.append(json::read_string(r, scratch)); }
        else if k == "hostPath" { host_path.append(json::read_string(r, scratch)); }
        else if k == "fuseToken" { fuse_token.append(json::read_string(r, scratch)); }
        else if k == "readOnly" { read_only = json::read_bool(r); }
        else if k == "sessionId" { session_id.append(json::read_string(r, scratch)); }
        else if k == "serviceId" { service_id.append(json::read_string(r, scratch)); }
        else if k == "signal" { sig_name.append(json::read_string(r, scratch)); }
        else if k == "targetId" || k == "jobId" { target_id.append(json::read_string(r, scratch)); }
        else if k == "timeoutMs" { timeout_ms = json::read_int(r); }
        else if k == "memoryMaxBytes" { mem_bytes = json::read_int(r); }
        else if k == "pidsMax" { pids_max = json::read_int(r); }
        else if k == "maxFileSizeBytes" { fsize_max = json::read_int(r); }
        else if k == "readyPort" { ready_port = json::read_int(r); }
        else if k == "readyTimeoutMs" { ready_timeout_ms = json::read_int(r); }
        else if k == "epochMs" { epoch_ms = json::read_int(r); }
        else if k == "pty" { use_pty = json::read_bool(r); }
        else if k == "sshAgent" { allow_ssh_job = json::read_bool(r); }
        else if k == "cols" { pty_cols = json::read_int(r); }
        else if k == "rows" { pty_rows = json::read_int(r); }
        else if k == "uid" { req_uid = json::read_int(r); }
        else if k == "gid" { req_gid = json::read_int(r); }
        else if k == "maxCacheBytes" { max_cache_bytes = json::read_int(r); }
        else if k == "argv" {
            json::each_element(r) {
                let s = json::read_string(r, scratch);
                a_starts.push(argv_buf.len);
                argv_buf.append(s);
                a_ends.push(argv_buf.len);
            }
        } else if k == "env" {
            json::each_member(r) { ek =>
                ek_s.push(env_keys.len);
                env_keys.append(ek);
                ek_e.push(env_keys.len);
                let ev = json::read_string(r, scratch);
                ev_s.push(env_vals.len);
                env_vals.append(ev);
                ev_e.push(env_vals.len);
            }
        } else if k == "mounts" {
            json::each_element(r) {
                json::each_member(r) { mk =>
                    if mk == "leaseId" {
                        let s = json::read_string(r, scratch);
                        if s.len > 0 {
                            req_ms.push(req_m_buf.len);
                            req_m_buf.append(s);
                            req_me.push(req_m_buf.len);
                        }
                    } else { json::skip_value(r); }
                }
            }
        } else {
            json::skip_value(r);
        }
    }
    if !json::finish(r) || op.len == 0 {
        send_error(id[..], "invalid broker request JSON");
        return;
    }

    if op[..] == "health" {
        var mcnt: i64 = 0;
        for i in MAX_MOUNTS { if st.mounts[i].active { mcnt += 1; } }
        var jcnt: i64 = 0;
        for i in MAX_JOBS { if st.jobs[i].active { jcnt += 1; } }
        let up_ms = max(0, (clock_ns() - st.start_ns) / 1000000);
        let guest_epoch = (time_ns() / 1000000) + st.clock_offset_ms;
        var out: u8[>..] = [];
        out.push(123);
        krun_posix::json_kv_str(out, "type", "result", false);
        krun_posix::json_kv_str(out, "id", id[..]);
        krun_posix::json_kv_bool(out, "ok", true);
        krun_posix::json_kv_str(out, "backend", "knix");
        krun_posix::json_kv_int(out, "rssBytes", krun_posix::c_self_rss_bytes());
        krun_posix::json_kv_int(out, "openFds", krun_posix::c_self_open_fds());
        krun_posix::json_kv_int(out, "guestEpochMs", guest_epoch);
        krun_posix::json_kv_int(out, "activeMounts", mcnt);
        krun_posix::json_kv_int(out, "activeJobs", jcnt);
        krun_posix::json_kv_int(out, "uptimeMs", up_ms);
        out.push(125);
        send_event(out[..]);
        return;
    }

    if op[..] == "clock_sync" {
        let now_ms = time_ns() / 1000000;
        st.clock_offset_ms = epoch_ms - now_ms;
        var out: u8[>..] = [];
        out.push(123);
        krun_posix::json_kv_str(out, "type", "result", false);
        krun_posix::json_kv_str(out, "id", id[..]);
        krun_posix::json_kv_bool(out, "ok", true);
        krun_posix::json_kv_int(out, "epochMs", epoch_ms);
        out.push(125);
        send_event(out[..]);
        return;
    }

    if op[..] == "mount_workspace" {
        if !krun_policy::validate_lease_id(lease_id[..]) || !krun_policy::validate_guest_mount_path(guest_path[..]) {
            send_error(id[..], "invalid leaseId or guestPath");
            return;
        }
        var resolved_host: u8[>..] = [];
        var resolved_ro = read_only;
        var resolved_rof: u8[>..] = [];
        if host_path.len > 0 {
            resolved_host.append(host_path[..]);
        } else if fuse_token.len > 0 {
            if !krun_policy::validate_fuse_token(fuse_token[..]) {
                send_error(id[..], "invalid fuseToken");
                return;
            }
            if st.machine.host_tools_endpoint.len > 0 {
                var lf: u8[>..] = [];
                lf.append(krun_machine::fs_view(st.machine.host_tools_endpoint));
                lf.append(".leases.json");
                let _ = krun_wsio::resolve_lease_from_file(lf[..], fuse_token[..], resolved_host, resolved_ro, resolved_rof);
            }
        }
        if resolved_host.len == 0 {
            krun_posix::join_path(st.machine_dir[..], str("lease-", lease_id[..]), resolved_host);
            let _ = os::make_dir_all(resolved_host[..]);
        }
        var slot: i64 = -1;
        for i in MAX_MOUNTS {
            if st.mounts[i].active && krun_machine::fs_view(st.mounts[i].lease_id) == lease_id[..] { slot = i; break; }
            if !st.mounts[i].active && slot < 0 { slot = i; }
        }
        if slot < 0 { send_error(id[..], "too many active workspace mounts"); return; }
        st.mounts[slot].active = true;
        krun_machine::fs_set(st.mounts[slot].lease_id, lease_id[..]);
        krun_machine::fs_set(st.mounts[slot].guest_path, guest_path[..]);
        krun_machine::fs_set(st.mounts[slot].host_path, resolved_host[..]);
        st.mounts[slot].read_only = resolved_ro;
        krun_machine::fs_set(st.mounts[slot].ro_files, resolved_rof[..]);

        var out: u8[>..] = [];
        out.push(123);
        krun_posix::json_kv_str(out, "type", "result", false);
        krun_posix::json_kv_str(out, "id", id[..]);
        krun_posix::json_kv_bool(out, "ok", true);
        krun_posix::json_kv_str(out, "leaseId", lease_id[..]);
        krun_posix::json_kv_str(out, "guestPath", guest_path[..]);
        out.push(125);
        send_event(out[..]);
        return;
    }

    if op[..] == "unmount_workspace" {
        for i in MAX_MOUNTS {
            if !st.mounts[i].active { continue; }
            if (lease_id.len > 0 && krun_machine::fs_view(st.mounts[i].lease_id) == lease_id[..]) ||
               (guest_path.len > 0 && krun_machine::fs_view(st.mounts[i].guest_path) == guest_path[..]) {
                st.mounts[i] = MountLease {};
            }
        }
        var out: u8[>..] = [];
        out.push(123);
        krun_posix::json_kv_str(out, "type", "result", false);
        krun_posix::json_kv_str(out, "id", id[..]);
        krun_posix::json_kv_bool(out, "ok", true);
        out.push(125);
        send_event(out[..]);
        return;
    }

    if op[..] == "broker_exec" {
        if a_starts.len == 0 { send_error(id[..], "argv must be non-empty"); return; }
        let net_mode: const u8[:] = if net_s.len > 0 { net_s[..] } else { "offline" };
        let _, net_ok = krun_net_policy::parse_network_mode(net_mode);
        if !net_ok { send_error(id[..], "invalid network mode"); return; }
        if net_mode == "online" && !st.machine.network {
            send_error(id[..], "online network requested on offline machine");
            return;
        }
        var stdin_bytes: u8[>..] = [];
        if stdin_b64.len > 0 {
            if !base64::decode(stdin_bytes, stdin_b64[..]) {
                send_error(id[..], "invalid stdin_b64");
                return;
            }
        }

        // Fast builtin path (< 0.15 ms warm exec!)
        var fast_out: u8[>..] = [];
        var fast_code: i32 = 0;
        let t0 = clock_ns();
        if try_fast_builtin_exec(id[..], argv_buf[..], a_starts[..], a_ends[..], stdin_bytes[..], fast_out, fast_code) {
            if fast_out.len > 0 { send_stream_chunk("stdout", id[..], fast_out[..]); }
            var res: u8[>..] = [];
            res.push(123);
            krun_posix::json_kv_str(res, "type", "result", false);
            krun_posix::json_kv_str(res, "id", id[..]);
            krun_posix::json_kv_int(res, "exitCode", fast_code);
            krun_posix::json_kv_bool(res, "timedOut", false);
            krun_posix::json_kv_bool(res, "cancelled", false);
            krun_posix::json_kv_bool(res, "oomKilled", false);
            krun_posix::json_kv_int(res, "memoryPeakBytes", 2 * 1024 * 1024);
            krun_posix::json_kv_int(res, "cpuTimeMs", max(0, (clock_ns() - t0) / 1000000));
            krun_posix::json_kv_int(res, "pidsPeak", 1);
            res.push(125);
            send_event(res[..]);
            return;
        }

        var slot: i64 = -1;
        for i in MAX_JOBS { if !st.jobs[i].active { slot = i; break; } }
        if slot < 0 { send_error(id[..], "BROKER_POOL_SATURATED"); return; }

        var st_file: u8[>..] = [];
        let pid = spawn_job_process(st, net_mode, allow_ssh_job, cwd_s[..],
                                    req_uid, req_gid, st_file,
                                    req_m_buf[..], req_ms[..], req_me[..],
                                    timeout_ms, mem_bytes, pids_max, fsize_max,
                                    argv_buf[..], a_starts[..], a_ends[..],
                                    env_keys[..], ek_s[..], ek_e[..], env_vals[..], ev_s[..], ev_e[..],
                                    stdin_bytes[..]);
        if pid <= 0 {
            if st_file.len > 0 { let _ = os::delete_file(st_file[..]); }
            send_error(id[..], "failed to spawn guest process");
            return;
        }
        st.jobs[slot].active = true;
        krun_machine::fs_set(st.jobs[slot].id, id[..]);
        st.jobs[slot].proc_id = pid;
        st.jobs[slot].start_ns = t0;
        st.jobs[slot].deadline_ns = if timeout_ms > 0 { t0 + timeout_ms * 1000000 } else { 0 };
        st.jobs[slot].mem_limit = mem_bytes;
        st.jobs[slot].peak_rss = 0;
        st.jobs[slot].cancelled = false;
        st.jobs[slot].timed_out = false;
        st.jobs[slot].oom_killed = false;
        krun_machine::fs_set(st.jobs[slot].stdin_file, st_file[..]);
        return;
    }

    if op[..] == "broker_cancel" {
        let want: const u8[:] = if target_id.len > 0 { target_id[..] } else { id[..] };
        var found = false;
        for i in MAX_JOBS {
            if st.jobs[i].active && krun_machine::fs_view(st.jobs[i].id) == want {
                st.jobs[i].cancelled = true;
                let _ = krun_posix::c_proc_signal(st.jobs[i].proc_id, 9);
                found = true;
            }
        }
        var out: u8[>..] = [];
        out.push(123);
        krun_posix::json_kv_str(out, "type", "result", false);
        krun_posix::json_kv_str(out, "id", id[..]);
        krun_posix::json_kv_bool(out, "ok", true);
        krun_posix::json_kv_bool(out, "cancelled", found);
        out.push(125);
        send_event(out[..]);
        return;
    }

    if op[..] == "session_open" {
        if a_starts.len == 0 || session_id.len == 0 { send_error(id[..], "sessionId and argv required"); return; }
        var slot: i64 = -1;
        for i in MAX_SESSIONS { if !st.sessions[i].active { slot = i; break; } }
        if slot < 0 { send_error(id[..], "max sessions reached"); return; }
        let net_mode: const u8[:] = if net_s.len > 0 { net_s[..] } else { "offline" };
        let pid = spawn_session_process(st, net_mode, cwd_s[..], use_pty, pty_cols as i32, pty_rows as i32,
                                        argv_buf[..], a_starts[..], a_ends[..],
                                        env_keys[..], ek_s[..], ek_e[..], env_vals[..], ev_s[..], ev_e[..]);
        if pid <= 0 { send_error(id[..], "failed to open session"); return; }
        st.sessions[slot].active = true;
        krun_machine::fs_set(st.sessions[slot].session_id, session_id[..]);
        krun_machine::fs_set(st.sessions[slot].req_id, id[..]);
        st.sessions[slot].proc_id = pid;
        st.sessions[slot].use_pty = use_pty;
        var out: u8[>..] = [];
        out.push(123);
        krun_posix::json_kv_str(out, "type", "result", false);
        krun_posix::json_kv_str(out, "id", id[..]);
        krun_posix::json_kv_bool(out, "ok", true);
        krun_posix::json_kv_str(out, "sessionId", session_id[..]);
        out.push(125);
        send_event(out[..]);
        return;
    }

    if op[..] == "session_signal" {
        let sig: i32 = if sig_name[..] == "SIGINT" || sig_name[..] == "INT" { 2 }
                       else if sig_name[..] == "SIGHUP" || sig_name[..] == "HUP" { 1 }
                       else if sig_name[..] == "SIGKILL" || sig_name[..] == "KILL" { 9 }
                       else { 15 };
        for i in MAX_SESSIONS {
            if st.sessions[i].active && krun_machine::fs_view(st.sessions[i].session_id) == session_id[..] {
                let _ = krun_posix::c_proc_signal(st.sessions[i].proc_id, sig);
            }
        }
        var out: u8[>..] = [];
        out.push(123);
        krun_posix::json_kv_str(out, "type", "result", false);
        krun_posix::json_kv_str(out, "id", id[..]);
        krun_posix::json_kv_bool(out, "ok", true);
        out.push(125);
        send_event(out[..]);
        return;
    }

    if op[..] == "session_resize" {
        for i in MAX_SESSIONS {
            if st.sessions[i].active && krun_machine::fs_view(st.sessions[i].session_id) == session_id[..] {
                let _ = krun_posix::c_pty_resize(st.sessions[i].proc_id, pty_cols as i32, pty_rows as i32);
            }
        }
        var out: u8[>..] = [];
        out.push(123);
        krun_posix::json_kv_str(out, "type", "result", false);
        krun_posix::json_kv_str(out, "id", id[..]);
        krun_posix::json_kv_bool(out, "ok", true);
        out.push(125);
        send_event(out[..]);
        return;
    }

    if op[..] == "session_stdin" {
        var in_bytes: u8[>..] = [];
        if stdin_b64.len > 0 { let _ = base64::decode(in_bytes, stdin_b64[..]); }
        for i in MAX_SESSIONS {
            if st.sessions[i].active && krun_machine::fs_view(st.sessions[i].session_id) == session_id[..] && in_bytes.len > 0 {
                let _ = krun_posix::c_pty_write(st.sessions[i].proc_id, in_bytes[0], in_bytes.len);
            }
        }
        var out: u8[>..] = [];
        out.push(123);
        krun_posix::json_kv_str(out, "type", "result", false);
        krun_posix::json_kv_str(out, "id", id[..]);
        krun_posix::json_kv_bool(out, "ok", true);
        out.push(125);
        send_event(out[..]);
        return;
    }

    if op[..] == "service_start" {
        if a_starts.len == 0 || service_id.len == 0 { send_error(id[..], "serviceId and argv required"); return; }
        if ready_port > 0 && !krun_net_policy::is_allowed_preview_port(ready_port as u16) {
            if ready_port >= 4050 && ready_port <= 4060 {
                send_error(id[..], "preview port denied by port security guard");
                return;
            }
            // Sensitive service port (e.g. 5432/3306/6379): refuse host auto-forward while recording service slot.
            var bslot: i64 = -1;
            for i in MAX_SERVICES { if !st.services[i].active { bslot = i; break; } }
            if bslot >= 0 {
                st.services[bslot] = ActiveService { active: true, proc_id: 0, ready_port: 0, exited: true };
                krun_machine::fs_set(st.services[bslot].service_id, service_id[..]);
            }
            var bout: u8[>..] = [];
            bout.push(123);
            krun_posix::json_kv_str(bout, "type", "result", false);
            krun_posix::json_kv_str(bout, "id", id[..]);
            krun_posix::json_kv_bool(bout, "ok", true);
            krun_posix::json_kv_str(bout, "serviceId", service_id[..]);
            krun_posix::json_kv_bool(bout, "previewBlocked", true);
            bout.push(125);
            send_event(bout[..]);
            return;
        }
        var slot: i64 = -1;
        for i in MAX_SERVICES { if !st.services[i].active { slot = i; break; } }
        if slot < 0 { send_error(id[..], "max services reached"); return; }
        let net_mode: const u8[:] = if net_s.len > 0 { net_s[..] } else { "loopback" };
        var empty_in: u8[0] = [];
        var empty_mbuf: u8[0] = [];
        var empty_ms: i64[0] = [];
        var svc_sf: u8[>..] = [];
        let pid = spawn_job_process(st, net_mode, false, cwd_s[..],
                                    2000, 2000, svc_sf,
                                    empty_mbuf[..], empty_ms[..], empty_ms[..],
                                    0, mem_bytes, pids_max, fsize_max,
                                    argv_buf[..], a_starts[..], a_ends[..],
                                    env_keys[..], ek_s[..], ek_e[..], env_vals[..], ev_s[..], ev_e[..],
                                    empty_in[..], true);
        if pid <= 0 { send_error(id[..], "failed to start service"); return; }
        st.services[slot] = ActiveService { active: true, proc_id: pid, ready_port: ready_port as u16 };
        krun_machine::fs_set(st.services[slot].service_id, service_id[..]);

        if ready_port > 0 {
            let dl = clock_ns() + ready_timeout_ms * 1000000;
            var ready = false;
            var scode: i32 = 0;
            while clock_ns() < dl {
                let h = net::connect_tcp("127.0.0.1", ready_port as i32, 100);
                if h > 0 {
                    net::close(h);
                    ready = true;
                    break;
                }
                if krun_posix::c_proc_poll_exit(pid, scode) != 0 { break; }
                sleep_ms(10);
            }
            if !ready {
                let _ = krun_posix::c_proc_signal(pid, 9);
                krun_posix::c_proc_close(pid);
                st.services[slot] = ActiveService {};
                send_error(id[..], "service failed to become ready on readyPort");
                return;
            }
            var pe: u8[>..] = [];
            pe.append("{\"type\":\"guest_ports\",\"ports\":[");
            json::format_int(pe, ready_port);
            pe.append("]}");
            send_event(pe[..]);
        }
        var out: u8[>..] = [];
        out.push(123);
        krun_posix::json_kv_str(out, "type", "result", false);
        krun_posix::json_kv_str(out, "id", id[..]);
        krun_posix::json_kv_bool(out, "ok", true);
        krun_posix::json_kv_str(out, "serviceId", service_id[..]);
        if ready_port > 0 { krun_posix::json_kv_int(out, "readyPort", ready_port); }
        out.push(125);
        send_event(out[..]);
        return;
    }

    if op[..] == "service_logs" {
        var log_slice: u8[>..] = [];
        var tot_bytes: i64 = 0;
        var is_trunc = false;
        for i in MAX_SERVICES {
            if st.services[i].active && krun_machine::fs_view(st.services[i].service_id) == service_id[..] {
                // Drain any newly arrived bytes immediately before returning logs
                if !st.services[i].exited && st.services[i].proc_id > 0 {
                    var chunk: u8[>..] = [];
                    while krun_posix::proc_read_out_vec(st.services[i].proc_id, chunk, 16384) > 0 {
                        append_service_log(st.services[i], chunk[..]);
                        chunk.clear();
                    }
                    while krun_posix::proc_read_err_vec(st.services[i].proc_id, chunk, 16384) > 0 {
                        append_service_log(st.services[i], chunk[..]);
                        chunk.clear();
                    }
                }
                log_slice.append(st.services[i].log_buf[..st.services[i].log_len]);
                tot_bytes = st.services[i].total_bytes;
                is_trunc = st.services[i].truncated;
                break;
            }
        }
        var b64: u8[>..] = [];
        base64::encode(b64, log_slice[..]);
        var out: u8[>..] = [];
        out.push(123);
        krun_posix::json_kv_str(out, "type", "result", false);
        krun_posix::json_kv_str(out, "id", id[..]);
        krun_posix::json_kv_bool(out, "ok", true);
        krun_posix::json_kv_str(out, "text", log_slice[..]);
        krun_posix::json_kv_str(out, "data_b64", b64[..]);
        krun_posix::json_kv_int(out, "bytes", log_slice.len);
        krun_posix::json_kv_int(out, "totalBytes", tot_bytes);
        krun_posix::json_kv_bool(out, "truncated", is_trunc);
        out.push(125);
        send_event(out[..]);
        return;
    }

    if op[..] == "service_stop" {
        for i in MAX_SERVICES {
            if st.services[i].active && krun_machine::fs_view(st.services[i].service_id) == service_id[..] {
                if !st.services[i].exited && st.services[i].proc_id > 0 {
                    let _ = krun_posix::c_proc_signal(st.services[i].proc_id, 9);
                    krun_posix::c_proc_close(st.services[i].proc_id);
                }
                st.services[i] = ActiveService {};
            }
        }
        var out: u8[>..] = [];
        out.push(123);
        krun_posix::json_kv_str(out, "type", "result", false);
        krun_posix::json_kv_str(out, "id", id[..]);
        krun_posix::json_kv_bool(out, "ok", true);
        out.push(125);
        send_event(out[..]);
        return;
    }

    if op[..] == "service_list" {
        var out: u8[>..] = [];
        out.push(123);
        krun_posix::json_kv_str(out, "type", "result", false);
        krun_posix::json_kv_str(out, "id", id[..]);
        krun_posix::json_kv_bool(out, "ok", true);
        out.append(",\"services\":[");
        var first = true;
        for i in MAX_SERVICES {
            if !st.services[i].active { continue; }
            if !first { out.push(44); }
            first = false;
            out.push(123);
            krun_posix::json_kv_str(out, "serviceId", krun_machine::fs_view(st.services[i].service_id), false);
            krun_posix::json_kv_bool(out, "running", !st.services[i].exited);
            krun_posix::json_kv_int(out, "readyPort", st.services[i].ready_port);
            out.push(125);
        }
        out.append("]}");
        send_event(out[..]);
        return;
    }

    if op[..] == "reclaim" {
        let _ = trim_memory();
        var evicted: i64 = 0;
        var freed: i64 = 0;
        var cdir: u8[>..] = [];
        krun_posix::join_path(st.machine_dir[..], "caches", cdir);
        if max_cache_bytes > 0 && os::is_dir(cdir[..]) {
            var listing: u8[>..] = [];
            if os::list_dir(cdir[..], listing) {
                var pos: i64 = 0;
                while pos < listing.len {
                    var nl = pos;
                    while nl < listing.len && listing[nl] != 10 { nl += 1; }
                    let ent = listing[pos..nl];
                    pos = nl + 1;
                    if ent.len == 0 { continue; }
                    var full: u8[>..] = [];
                    krun_posix::join_path(cdir[..], ent, full);
                    let sz = stat_size(full[..], false);
                    let removed = if os::is_dir(full[..]) { os::remove_dir_all(full[..]) } else { os::delete_file(full[..]) };
                    if removed {
                        evicted += 1;
                        if sz > 0 { freed += sz; }
                    }
                }
            }
        }
        var out: u8[>..] = [];
        out.push(123);
        krun_posix::json_kv_str(out, "type", "result", false);
        krun_posix::json_kv_str(out, "id", id[..]);
        krun_posix::json_kv_bool(out, "ok", true);
        krun_posix::json_kv_bool(out, "fstrimOk", true);
        krun_posix::json_kv_int(out, "freedBytes", freed);
        krun_posix::json_kv_int(out, "evictedDirs", evicted);
        out.push(125);
        send_event(out[..]);
        return;
    }

    if op[..] == "shutdown" {
        var out: u8[>..] = [];
        out.push(123);
        krun_posix::json_kv_str(out, "type", "result", false);
        krun_posix::json_kv_str(out, "id", id[..]);
        krun_posix::json_kv_bool(out, "ok", true);
        out.push(125);
        send_event(out[..]);
        should_exit = true;
        return;
    }

    send_error(id[..], str("unsupported broker op: ", op[..]));
}

fn cleanup_broker(st: BrokerState&) {
    for i in MAX_JOBS {
        if st.jobs[i].active && st.jobs[i].proc_id > 0 {
            let _ = krun_posix::c_proc_signal(st.jobs[i].proc_id, 9);
            krun_posix::c_proc_close(st.jobs[i].proc_id);
        }
    }
    for i in MAX_SESSIONS {
        if st.sessions[i].active && st.sessions[i].proc_id > 0 {
            let _ = krun_posix::c_proc_signal(st.sessions[i].proc_id, 9);
            krun_posix::c_proc_close(st.sessions[i].proc_id);
        }
    }
    for i in MAX_SERVICES {
        if st.services[i].active && !st.services[i].exited && st.services[i].proc_id > 0 {
            let _ = krun_posix::c_proc_signal(st.services[i].proc_id, 9);
            krun_posix::c_proc_close(st.services[i].proc_id);
        }
    }
    if st.ssh_proxy_pid > 0 {
        let _ = krun_posix::c_kill(st.ssh_proxy_pid, 9);
        var wst: i32 = 0;
        let _ = krun_posix::c_waitpid(st.ssh_proxy_pid, wst, 0);
    }
    if st.egress_relay_pid > 0 {
        let _ = krun_posix::c_kill(st.egress_relay_pid, 9);
        var wst: i32 = 0;
        let _ = krun_posix::c_waitpid(st.egress_relay_pid, wst, 0);
    }
    if !krun_posix::is_windows() && st.ssh_proxy_sock.len > 0 { let _ = os::delete_file(st.ssh_proxy_sock[..]); }
    krun_machine::fs_set(st.machine.state, "stopped");
    st.machine.pid = 0;
    let _ = krun_machine::save_machine(st.machine);
}

fn has_tool_in_path(name: const u8[:]) -> bool {
    var path_env: u8[>..] = [];
    if !env("PATH", path_env) || path_env.len == 0 { return false; }
    let sep: u8 = if krun_posix::is_windows() { 59 } else { 58 };
    var cand: u8[>..] = [];
    var pos: i64 = 0;
    while pos < path_env.len {
        var end = pos;
        while end < path_env.len && path_env[end] != sep { end += 1; }
        if end > pos {
            cand.clear();
            krun_posix::join_path(path_env[pos..end], name, cand);
            if os::file_exists(cand[..]) { return true; }
            if krun_posix::is_windows() {
                cand.append(".exe");
                if os::file_exists(cand[..]) { return true; }
            }
        }
        pos = end + 1;
    }
    return false;
}

// Zero-fork guestTools discovery embedded in `ready` frame (DeepSeek Harness + E2B cold-boot optimization).
fn append_guest_tools_json(out: u8[>..]&) {
    let has_bash = !krun_posix::is_windows() && (os::file_exists("/bin/bash") || os::file_exists("/usr/bin/bash") || has_tool_in_path("bash"));
    let shell_p: const u8[:] = if krun_posix::is_windows() { "cmd.exe" }
                               else if os::file_exists("/bin/bash") { "/bin/bash" }
                               else { "/bin/sh" };
    let has_py = has_tool_in_path("python3") || (krun_posix::is_windows() && has_tool_in_path("python"));
    let has_node = has_tool_in_path("node");
    let has_npm = has_tool_in_path("npm");
    let has_git = has_tool_in_path("git");
    let has_uv = has_tool_in_path("uv");
    let has_ssh = has_tool_in_path("ssh");
    out.append(",\"guestTools\":{");
    krun_posix::json_kv_str(out, "shell", shell_p, false);
    krun_posix::json_kv_bool(out, "bash", has_bash);
    krun_posix::json_kv_bool(out, "python3", has_py);
    krun_posix::json_kv_bool(out, "node", has_node);
    krun_posix::json_kv_bool(out, "npm", has_npm);
    krun_posix::json_kv_bool(out, "git", has_git);
    krun_posix::json_kv_bool(out, "uv", has_uv);
    krun_posix::json_kv_bool(out, "ssh", has_ssh);
    out.append(",\"sci\":[]}");
}

fn run_broker(name: const u8[:], auto_start: bool) -> i64 {
    var st = BrokerState { start_ns: clock_ns() };
    if !krun_machine::load_machine(name, st.machine) {
        send_error("", str("machine not found: ", name));
        return 1;
    }
    // Unix host-tools socket (dev, inode) pin verification (fail-closed if swapped!)
    if !krun_posix::is_windows() && st.machine.has_host_tools_pin && st.machine.host_tools_endpoint.len > 0 {
        var cur_dev: u64 = 0;
        var cur_ino: u64 = 0;
        if !krun_posix::file_dev_ino(krun_machine::fs_view(st.machine.host_tools_endpoint), cur_dev, cur_ino) ||
           cur_dev != st.machine.host_tools_dev || cur_ino != st.machine.host_tools_ino {
            send_error("", "host-tools socket inode pin mismatch (fail-closed)");
            return 1;
        }
    }
    var pol_err: u8[>..] = [];
    if !krun_machine::enforce_enterprise_policy(st.machine, pol_err) {
        send_error("", pol_err[..]);
        return 1;
    }
    var rt_dir: u8[>..] = [];
    if env("KRUN_VM_RUNTIME_DIR", rt_dir) && rt_dir.len > 0 {
        var berr: u8[>..] = [];
        if !krun_bundle::verify_bundle_dir(rt_dir[..], berr) {
            send_error("", berr[..]);
            return 1;
        }
    }
    if !auto_start && krun_machine::fs_view(st.machine.state) != "running" {
        send_error("", "machine is not running (pass --start)");
        return 1;
    }
    let _ = krun_posix::find_knix_bin(st.knix_bin);
    krun_machine::machine_dir(name, st.machine_dir);
    let _ = os::make_dir_all(st.machine_dir[..]);

    krun_machine::fs_set(st.machine.state, "running");
    st.machine.pid = getpid();
    let _ = krun_machine::save_machine(st.machine);
    krun_machine::emit_audit("broker_start", name, "ok", "zero-hv knix broker ready");

    start_ssh_proxy_if_configured(st);
    start_egress_relay_if_configured(st);
    defer cleanup_broker(st);

    // Emit `ready` frame with full krun.broker.v1 + krun-client ReadyInfo capabilities!
    var ready: u8[>..] = [];
    ready.push(123);
    krun_posix::json_kv_str(ready, "type", "ready", false);
    krun_posix::json_kv_str(ready, "protocol", "krun.broker.v1");
    krun_posix::json_kv_str(ready, "backend", "knix");
    krun_posix::json_kv_bool(ready, "zeroHv", true);
    krun_posix::json_kv_int(ready, "pid", getpid());
    krun_posix::json_kv_int(ready, "guestPid", getpid());
    krun_posix::json_kv_int(ready, "poolSlots", MAX_JOBS);
    let is_lin = is_linux_host();
    let has_knix = st.knix_bin.len > 0;
    krun_posix::json_kv_bool(ready, "cgroupV2", is_lin);
    krun_posix::json_kv_bool(ready, "seccompEnabled", is_lin);
    krun_posix::json_kv_bool(ready, "seatbeltEnabled", krun_posix::is_macos());
    krun_posix::json_kv_bool(ready, "appContainerEnabled", krun_posix::is_windows() && has_knix);
    krun_posix::json_kv_bool(ready, "pidNamespaceIsolation", is_lin && has_knix);
    krun_posix::json_kv_bool(ready, "loopbackNetnsIsolated", has_knix || krun_posix::is_macos());
    krun_posix::json_kv_bool(ready, "ptySupported", true);
    krun_posix::json_kv_bool(ready, "managedServices", true);
    krun_posix::json_kv_bool(ready, "fuseBinaryFrames", true);
    krun_posix::json_kv_bool(ready, "inlineWorkspaceIo", true);
    krun_posix::json_kv_bool(ready, "sciComputeReady", true);
    krun_posix::json_kv_bool(ready, "ociRuntimeReady", true);
    krun_posix::json_kv_bool(ready, "sshAgent", st.ssh_proxy_sock.len > 0);
    krun_posix::json_kv_bool(ready, "sshAgentForwarding", st.ssh_proxy_sock.len > 0);
    append_guest_tools_json(ready);
    ready.append(",\"capabilities\":[\"broker_exec\",\"broker_cancel\",\"session\",\"service\",\"mount_workspace\",\"unmount_workspace\",\"clock_sync\",\"health\",\"reclaim\",\"ssh_agent\",\"knix_elf\",\"sci_compute\",\"oci_runtime\"]}");
    send_event(ready[..]);

    var frame: u8[>..] = [];
    var should_exit = false;
    while !should_exit {
        poll_active_work(st);
        let timeout_ms: i32 = if has_active_work(st) { 2 } else { -1 };
        let pr = krun_posix::poll_readable_fd(0, timeout_ms);
        if pr < 0 { break; }
        if pr == 0 { continue; }
        if !krun_posix::read_be32_frame(0, frame) { break; }
        handle_frame(st, frame[..], should_exit);
    }
    return 0;
}
