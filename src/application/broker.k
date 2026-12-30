namespace krun_broker;

import std;
import os;
import net;
import json;
import base64;
import crypto;
import time;
import src.domain.net_policy;
import src.domain.cri;
import src.domain.lifecycle;
import src.domain.ssh_agent;
import src.domain.policy;
import src.domain.protocol;
import src.domain.sci_env;
import src.infrastructure.posix;
import src.infrastructure.bundle_store;
import src.infrastructure.machine_store;
import src.application.wsio;

let MAX_MOUNTS: i64 = 32;
let MAX_JOBS: i64 = 128;
let MAX_SESSIONS: i64 = 128;
let MAX_SERVICES: i64 = 64;
let MAX_WARM_WORKERS: i64 = 64;
let MAX_PROG_CACHE: i64 = 16;
let WORKER_FRAME_CAP: i64 = 65536;

struct ProgCacheEntry {
    valid: bool = false,
    prog: krun_machine::FixedStr = krun_machine::FixedStr {},
    resolved: krun_machine::FixedStr = krun_machine::FixedStr {},
    is_static_elf: bool = false,
    size: i64 = 0,
    dev: u64 = 0,
    ino: u64 = 0,
}
let MAX_SERVICE_LOG: i64 = 262144;

struct WarmWorker {
    alive: bool = false,
    busy: bool = false,
    handshaking: bool = false,
    sealed: bool = false,
    pid: i32 = -1,
    in_w: i32 = -1,
    out_r: i32 = -1,
    profile_hash: u64 = 0,
    last_used_ns: i64 = 0,
    hs_start_ns: i64 = 0,
}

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
    worker_slot: i64 = -1,
    worker_retried: bool = false,
    queued_p_hash: u64 = 0,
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
    ready_request: krun_machine::FixedStr = krun_machine::FixedStr {},
    ready_deadline: i64 = 0,
    next_probe: i64 = 0,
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
    service_logs: u8[>..] = [],
    services: ActiveService[MAX_SERVICES] = [ActiveService {}; MAX_SERVICES],
    workers: WarmWorker[MAX_WARM_WORKERS] = [WarmWorker {}; MAX_WARM_WORKERS],
    max_jobs_limit: i64 = 16,
    max_sessions_limit: i64 = 16,
    max_warm_limit: i64 = 4,
    worker_supported: bool = true,
    wf_pool: u8[>..] = [],
    wf_len: i64[MAX_WARM_WORKERS] = [0; MAX_WARM_WORKERS],
    jq_pool: u8[>..] = [],
    jq_len: i64[MAX_JOBS] = [0; MAX_JOBS],
    sys_ro_init: bool = false,
    sys_ro_buf: u8[>..] = [],
    sys_ro_s: i64[>..] = [],
    sys_ro_e: i64[>..] = [],
    prog_cache: ProgCacheEntry[MAX_PROG_CACHE] = [ProgCacheEntry {}; MAX_PROG_CACHE],
    prog_cache_next: i64 = 0,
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
fn run_ssh_agent_proxy_child(lfd: i32, host_sock: const u8[:], machine_name: const u8[:], parent_pid: i32) {
    var hdr: u8[4] = [0; 4];
    var body: u8[>..] = [];
    var fail_resp: u8[5] = [0, 0, 0, 1, 5];
    var blocked_cnt: i64 = 0;
    while krun_posix::pid_alive(parent_pid) {
        let cfd = krun_posix::unix_accept(lfd, 500);
        if cfd == -2 { continue; }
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
    krun_posix::c_fast_exit(0);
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
    let parent_pid = getpid();
    let pid = krun_posix::c_fork();
    if pid == 0 {
        run_ssh_agent_proxy_child(lfd, host_ep[..], krun_machine::fs_view(st.machine.name), parent_pid);
        krun_posix::c_fast_exit(0);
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
    krun_posix::c_fast_exit(0);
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
        if lh <= 0 { krun_posix::c_fast_exit(0); }
        let bport = net::local_port(lh);
        let _ = os::write_file_atomic(pfile[..], str("127.0.0.1:", bport, "\n"));
        run_egress_relay_child(lh, krun_machine::fs_view(st.machine.egress_proxy), parent_pid);
        krun_posix::c_fast_exit(0);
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

fn hash_feed(h: crypto::Sha256&, data: const u8[:]) {
    crypto::sha256_update(h, data);
    let sep: u8[1] = [255];
    crypto::sha256_update(h, sep[..]);
}

fn hash_finish_u64(h: crypto::Sha256&) -> u64 {
    let dig = crypto::sha256_final(h);
    var v: u64 = 0;
    for i in 8 { v = (v << 8) | dig[i]; }
    return v;
}

fn wp_be32(out: u8[>..]&, v: u32) {
    out.push(((v >> 24) & 255) as u8);
    out.push(((v >> 16) & 255) as u8);
    out.push(((v >> 8) & 255) as u8);
    out.push((v & 255) as u8);
}

fn wp_str(out: u8[>..]&, s: const u8[:]) {
    wp_be32(out, s.len as u32);
    out.append(s);
}

fn wp_read_be32(b: const u8[:], off: i64) -> u32 {
    return ((b[off] as u32) << 24) | ((b[off + 1] as u32) << 16) | ((b[off + 2] as u32) << 8) | b[off + 3];
}

fn save_worker_frame(st: BrokerState&, widx: i64, frame: const u8[:]) {
    if widx < 0 || widx >= MAX_WARM_WORKERS || frame.len > WORKER_FRAME_CAP { return; }
    let base = widx * WORKER_FRAME_CAP;
    let end = base + frame.len;
    if st.wf_pool.len < end { st.wf_pool.resize(end, 0); }
    for i in frame.len { st.wf_pool[base + i] = frame[i]; }
    st.wf_len[widx] = frame.len;
}

fn worker_frame_view(st: const BrokerState&, widx: i64) -> const u8[:] {
    if widx < 0 || widx >= MAX_WARM_WORKERS { return ""; }
    let n = st.wf_len[widx];
    let base = widx * WORKER_FRAME_CAP;
    if n <= 0 || base + n > st.wf_pool.len { return ""; }
    return st.wf_pool[base..(base + n)];
}

fn save_queued_frame(st: BrokerState&, slot: i64, frame: const u8[:]) {
    if slot < 0 || slot >= MAX_JOBS || frame.len > WORKER_FRAME_CAP { return; }
    let base = slot * WORKER_FRAME_CAP;
    let end = base + frame.len;
    if st.jq_pool.len < end { st.jq_pool.resize(end, 0); }
    for i in frame.len { st.jq_pool[base + i] = frame[i]; }
    st.jq_len[slot] = frame.len;
}

fn queued_frame_view(st: const BrokerState&, slot: i64) -> const u8[:] {
    if slot < 0 || slot >= MAX_JOBS { return ""; }
    let n = st.jq_len[slot];
    let base = slot * WORKER_FRAME_CAP;
    if n <= 0 || base + n > st.jq_pool.len { return ""; }
    return st.jq_pool[base..(base + n)];
}

fn pick_warm_worker_slot(st: const BrokerState&, p_hash: u64) -> i64 {
    let wlim = if st.max_warm_limit > 0 && st.max_warm_limit <= MAX_WARM_WORKERS { st.max_warm_limit } else { 4 };
    for i in wlim {
        if st.workers[i].alive && !st.workers[i].busy && !st.workers[i].handshaking && st.workers[i].sealed && st.workers[i].profile_hash == p_hash {
            return i;
        }
    }
    for i in wlim {
        if st.workers[i].alive && !st.workers[i].busy && !st.workers[i].handshaking { return i; }
    }
    for i in wlim {
        if !st.workers[i].alive { return i; }
    }
    return -1;
}

fn ensure_warm_worker_async(st: BrokerState&, widx: i64, now: i64) -> bool {
    if widx < 0 || widx >= MAX_WARM_WORKERS || !st.worker_supported || st.knix_bin.len == 0 {
        return false;
    }
    if st.workers[widx].alive { return true; }
    var in_w: i32 = -1;
    var out_r: i32 = -1;
    var pid: i32 = -1;
    if !krun_posix::worker_spawn_async(st.knix_bin[..], in_w, out_r, pid) {
        st.worker_supported = false;
        return false;
    }
    st.workers[widx] = WarmWorker {
        alive: true, busy: true, handshaking: true, sealed: false,
        pid: pid, in_w: in_w, out_r: out_r, profile_hash: 0, last_used_ns: now, hs_start_ns: now,
    };
    krun_posix::c_broker_watch_fd(widx as i32, out_r);
    return true;
}

fn poll_handshaking_workers(st: BrokerState&, now: i64) {
    for w in MAX_WARM_WORKERS {
        if !st.workers[w].alive || !st.workers[w].handshaking { continue; }
        if now - st.workers[w].hs_start_ns > 10000000000 {
            close_warm_worker(st, w);
            continue;
        }
        if st.workers[w].out_r < 0 {
            close_warm_worker(st, w);
            continue;
        }
        if krun_posix::poll_readable_fd(st.workers[w].out_r, 0) > 0 {
            var hello: u8[7] = [0; 7];
            if !krun_posix::read_exact_fd(st.workers[w].out_r, hello[..]) || hello[..] != "KNIXW1\n" {
                close_warm_worker(st, w);
                continue;
            }
            st.workers[w].handshaking = false;
            st.workers[w].busy = false;
            st.workers[w].last_used_ns = now;
            krun_posix::c_broker_watch_fd(w as i32, -1);
        }
    }
}

fn dispatch_queued_warm_jobs(st: BrokerState&, now: i64) {
    let is_win = krun_posix::is_windows();
    for j in MAX_JOBS {
        if !st.jobs[j].active || st.jobs[j].worker_slot != -2 { continue; }
        if st.jobs[j].deadline_ns > 0 && now >= st.jobs[j].deadline_ns {
            st.jq_len[j] = 0;
            emit_worker_job_result(st, j, 124, true, false);
            continue;
        }
        let widx = pick_warm_worker_slot(st, st.jobs[j].queued_p_hash);
        if widx < 0 { break; }
        if !st.workers[widx].alive && is_win {
            // Spawn burst workers asynchronously in parallel without blocking active warm slots.
            if !ensure_warm_worker_async(st, widx, now) {
                st.jq_len[j] = 0;
                emit_worker_job_result(st, j, 125, false, false);
            }
            continue;
        }
        if st.workers[widx].alive && st.workers[widx].sealed && st.workers[widx].profile_hash != st.jobs[j].queued_p_hash {
            close_warm_worker(st, widx);
        }
        if !ensure_warm_worker(st, widx) {
            st.jq_len[j] = 0;
            emit_worker_job_result(st, j, 125, false, false);
            continue;
        }
        var frame: u8[>..] = [];
        frame.append(queued_frame_view(st, j));
        st.jq_len[j] = 0;
        if frame.len == 0 || !krun_posix::write_all_fd(st.workers[widx].in_w, frame[..]) {
            close_warm_worker(st, widx);
            emit_worker_job_result(st, j, 125, false, false);
            continue;
        }
        save_worker_frame(st, widx, frame[..]);
        st.workers[widx].busy = true;
        st.workers[widx].sealed = krun_posix::is_macos();
        st.workers[widx].profile_hash = st.jobs[j].queued_p_hash;
        krun_posix::c_broker_watch_fd(widx as i32, st.workers[widx].out_r);
        st.jobs[j].worker_slot = widx;
    }
}

fn close_warm_worker(st: BrokerState&, widx: i64) {
    if widx < 0 || widx >= MAX_WARM_WORKERS { return; }
    krun_posix::c_broker_watch_fd(widx as i32, -1);
    if st.workers[widx].alive {
        krun_posix::c_worker_close(st.workers[widx].pid, st.workers[widx].in_w, st.workers[widx].out_r);
    }
    st.workers[widx] = WarmWorker {};
}

fn ensure_warm_worker(st: BrokerState&, widx: i64) -> bool {
    if widx < 0 || widx >= MAX_WARM_WORKERS || !st.worker_supported || st.knix_bin.len == 0 {
        return false;
    }
    if st.workers[widx].alive { return true; }
    var in_w: i32 = -1;
    var out_r: i32 = -1;
    var pid: i32 = -1;
    var env_knix: u8[>..] = [];
    if is_linux_host() {
        append_env_kv(env_knix, "KNIX_GUEST_PID", "2");
        if st.machine_dir.len > 0 {
            var na_path: u8[>..] = [];
            krun_posix::join_path(st.machine_dir[..], "net-audit.json", na_path);
            append_env_kv(env_knix, "KRUN_NET_AUDIT_PATH", na_path[..]);
        }
        var alog: u8[>..] = [];
        if env("KRUN_AUDIT_LOG", alog) && alog.len > 0 {
            append_env_kv(env_knix, "KRUN_AUDIT_LOG", alog[..]);
        }
    } else if !krun_posix::is_windows() && st.egress_relay_port > 0 {
        let pp = str(st.egress_relay_port);
        append_env_kv(env_knix, "KNIX_DARWIN_EGRESS_PROXY_PORT", pp[..]);
    }
    if !krun_posix::worker_spawn(st.knix_bin[..], in_w, out_r, pid, env_knix[..]) {
        st.worker_supported = false;
        return false;
    }
    st.workers[widx] = WarmWorker { alive: true, busy: false, sealed: false, pid: pid, in_w: in_w, out_r: out_r, profile_hash: 0 };
    return true;
}

fn emit_worker_job_result(st: BrokerState&, jidx: i64, exit_code: i64, timed_out: bool, cancelled: bool) {
    var res: u8[>..] = [];
    res.push(123);
    krun_posix::json_kv_str(res, "type", "result", false);
    krun_posix::json_kv_str(res, "id", krun_machine::fs_view(st.jobs[jidx].id));
    krun_posix::json_kv_int(res, "exitCode", exit_code);
    krun_posix::json_kv_bool(res, "timedOut", timed_out);
    krun_posix::json_kv_bool(res, "cancelled", cancelled);
    krun_posix::json_kv_bool(res, "oomKilled", false);
    krun_posix::json_kv_int(res, "memoryPeakBytes", 0);
    krun_posix::json_kv_int(res, "cpuTimeMs", (clock_ns() - st.jobs[jidx].start_ns) / 1000000);
    krun_posix::json_kv_int(res, "pidsPeak", 1);
    res.push(125);
    send_event(res[..]);
    st.jobs[jidx] = ActiveJob {};
}

fn try_dispatch_warm_worker(st: BrokerState&, slot: i64, id: const u8[:], net_mode: const u8[:],
                            allow_ssh: bool, cwd_in: const u8[:], req_uid: i64, req_gid: i64,
                            req_m_buf: const u8[:], req_ms: const i64[:], req_me: const i64[:],
                            timeout_ms: i64, mem_bytes: i64, pids_max: i64, fsize_max: i64,
                            argv_buf: const u8[:], a_starts: const i64[:], a_ends: const i64[:],
                            env_keys: const u8[:], ek_s: const i64[:], ek_e: const i64[:],
                            env_vals: const u8[:], ev_s: const i64[:], ev_e: const i64[:],
                            stdin_bytes: const u8[:], t0: i64) -> bool {
    if !st.worker_supported || st.knix_bin.len == 0 ||
       a_starts.len == 0 || mem_bytes > 0 || fsize_max > 0 { return false; }
    // Keep KRUN_RO_FILES per-file read-only locks on job_spawn path on Linux.
    if is_linux_host() {
        for i in MAX_MOUNTS {
            if st.mounts[i].active && st.mounts[i].ro_files.len > 0 { return false; }
        }
    }
    let prog = argv_buf[a_starts[0]..a_ends[0]];
    if prog.len == 0 { return false; }
    var resolved: u8[>..] = [];
    var is_static_elf = false;
    var fs_root: u8[>..] = [];
    if guest_root(fs_root) && guest_executable(fs_root[..],prog,resolved) { return false; }
    if !resolve_prog_cached(st, prog, resolved, is_static_elf) { return false; }
    if !is_static_elf && !is_linux_host() { return false; }

    var ro_buf: u8[>..] = [];
    var ro_s: i64[>..] = [];
    var ro_e: i64[>..] = [];
    var rw_buf: u8[>..] = [];
    var rw_s: i64[>..] = [];
    var rw_e: i64[>..] = [];

    if is_linux_host() && !is_static_elf {
        if !st.sys_ro_init {
            st.sys_ro_init = true;
            let sys_dirs = ["/lib", "/usr", "/bin", "/etc"];
            var rp_sd: u8[>..] = [];
            for sd in sys_dirs {
                if os::is_dir(sd) {
                    rp_sd.clear();
                    let hsd: const u8[:] = if realpath(sd, rp_sd) { rp_sd[..] } else { sd };
                    st.sys_ro_s.push(st.sys_ro_buf.len); st.sys_ro_buf.append(sd); st.sys_ro_e.push(st.sys_ro_buf.len);
                    st.sys_ro_s.push(st.sys_ro_buf.len); st.sys_ro_buf.append(hsd); st.sys_ro_e.push(st.sys_ro_buf.len);
                }
            }
            if os::is_dir("/lib64") {
                rp_sd.clear();
                let h64: const u8[:] = if realpath("/lib64", rp_sd) { rp_sd[..] } else { "/lib64" };
                st.sys_ro_s.push(st.sys_ro_buf.len); st.sys_ro_buf.append("/lib64"); st.sys_ro_e.push(st.sys_ro_buf.len);
                st.sys_ro_s.push(st.sys_ro_buf.len); st.sys_ro_buf.append(h64); st.sys_ro_e.push(st.sys_ro_buf.len);
            }
            var rp_res: u8[>..] = [];
            if realpath("/etc/resolv.conf", rp_res) && rp_res.len > 5 && rp_res[..5] != "/etc/" {
                var res_dir: u8[>..] = [];
                krun_posix::parent_dir(rp_res[..], res_dir);
                if res_dir.len > 1 && os::is_dir(res_dir[..]) {
                    st.sys_ro_s.push(st.sys_ro_buf.len); st.sys_ro_buf.append(res_dir[..]); st.sys_ro_e.push(st.sys_ro_buf.len);
                    st.sys_ro_s.push(st.sys_ro_buf.len); st.sys_ro_buf.append(res_dir[..]); st.sys_ro_e.push(st.sys_ro_buf.len);
                }
            }
        }
        for i in st.sys_ro_s.len {
            ro_s.push(ro_buf.len);
            ro_buf.append(st.sys_ro_buf[st.sys_ro_s[i]..st.sys_ro_e[i]]);
            ro_e.push(ro_buf.len);
        }
    }

    // Preserve Linux mount names on every host. Both the worker and CLI
    // send independent grants for each writable directory.
    let is_win = krun_posix::is_windows();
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
        let use_rw = !st.mounts[i].read_only;
        if use_rw {
            rw_s.push(rw_buf.len); rw_buf.append(gp); rw_e.push(rw_buf.len);
            rw_s.push(rw_buf.len); rw_buf.append(hp); rw_e.push(rw_buf.len);
        } else {
            ro_s.push(ro_buf.len); ro_buf.append(gp); ro_e.push(ro_buf.len);
            ro_s.push(ro_buf.len); ro_buf.append(hp); ro_e.push(ro_buf.len);
        }
    }
    if st.machine.private_block_guest.len > 0 {
        var pb_host: u8[>..] = [];
        krun_posix::join_path(st.machine_dir[..], "private-state", pb_host);
        let _ = os::make_dir_all(pb_host[..]);
        let gp = krun_machine::fs_view(st.machine.private_block_guest);
        rw_s.push(rw_buf.len); rw_buf.append(gp); rw_e.push(rw_buf.len);
        rw_s.push(rw_buf.len); rw_buf.append(pb_host[..]); rw_e.push(rw_buf.len);
    }
    for i in st.machine.volume_count {
        let gp = krun_machine::fs_view(st.machine.volumes[i].guest);
        let hp = krun_machine::fs_view(st.machine.volumes[i].host);
        let use_rw = !st.machine.volumes[i].read_only;
        if use_rw {
            rw_s.push(rw_buf.len); rw_buf.append(gp); rw_e.push(rw_buf.len);
            rw_s.push(rw_buf.len); rw_buf.append(hp); rw_e.push(rw_buf.len);
        } else {
            ro_s.push(ro_buf.len); ro_buf.append(gp); ro_e.push(ro_buf.len);
            ro_s.push(ro_buf.len); ro_buf.append(hp); ro_e.push(ro_buf.len);
        }
    }
    if st.machine.cache_block_guest.len > 0 {
        var cb_host: u8[>..] = [];
        krun_posix::join_path(st.machine_dir[..], "cache-state", cb_host);
        let _ = os::make_dir_all(cb_host[..]);
        let gp = krun_machine::fs_view(st.machine.cache_block_guest);
        rw_s.push(rw_buf.len); rw_buf.append(gp); rw_e.push(rw_buf.len);
        rw_s.push(rw_buf.len); rw_buf.append(cb_host[..]); rw_e.push(rw_buf.len);
    }
    if st.machine.ro_block_guest.len > 0 {
        var rb_host: u8[>..] = [];
        let rsrc = krun_machine::fs_view(st.machine.ro_block_src);
        if rsrc.len > 0 && os::is_dir(rsrc) { rb_host.append(rsrc); }
        else { krun_posix::join_path(st.machine_dir[..], "ro-state", rb_host); let _ = os::make_dir_all(rb_host[..]); }
        let gp = krun_machine::fs_view(st.machine.ro_block_guest);
        ro_s.push(ro_buf.len); ro_buf.append(gp); ro_e.push(ro_buf.len);
        ro_s.push(ro_buf.len); ro_buf.append(rb_host[..]); ro_e.push(ro_buf.len);
    }
    var hu_host: u8[>..] = [];
    krun_posix::join_path(st.machine_dir[..], "home/user", hu_host);
    let _ = os::make_dir_all(hu_host[..]);
    rw_s.push(rw_buf.len); rw_buf.append("/home/user"); rw_e.push(rw_buf.len);
    rw_s.push(rw_buf.len); rw_buf.append(hu_host[..]); rw_e.push(rw_buf.len);

    if is_win {
        var tmp_host: u8[>..] = [];
        krun_posix::join_path(st.machine_dir[..], "tmp", tmp_host);
        let _ = os::make_dir_all(tmp_host[..]);
        rw_s.push(rw_buf.len); rw_buf.append("/tmp"); rw_e.push(rw_buf.len);
        rw_s.push(rw_buf.len); rw_buf.append(tmp_host[..]); rw_e.push(rw_buf.len);
    }

    // Build canonical sandbox profile SHA-256 hash for Seatbelt seal matching.
    let nm_u8: u8 = if net_mode == "online" { 2 } else if net_mode == "loopback" { 1 } else { 0 };
    var ph = crypto::sha256_init();
    hash_feed(ph, resolved[..]);
    let nm_b: u8[1] = [nm_u8];
    hash_feed(ph, nm_b[..]);
    let ssh_on = allow_ssh && nm_u8 == 2 && st.ssh_proxy_sock.len > 0;
    if ssh_on { hash_feed(ph, st.ssh_proxy_sock[..]); }
    for i in ro_s.len / 2 { hash_feed(ph, ro_buf[ro_s[i * 2 + 1]..ro_e[i * 2 + 1]]); }
    for i in rw_s.len / 2 { hash_feed(ph, rw_buf[rw_s[i * 2 + 1]..rw_e[i * 2 + 1]]); }
    let p_hash = hash_finish_u64(ph);

    // Select an idle warm worker (prefer exact sealed hash match, then any idle, then spawn up to st.max_warm_limit).
    // On Windows, queuing behind 6ms warm workers and spawning extra slots asynchronously beats blocking or cold fallback.
    var widx = pick_warm_worker_slot(st, p_hash);
    if widx < 0 && !is_win { return false; }

    // Fail-closed: if chosen worker is sealed for a different sandbox profile or ELF, recycle it before dispatch.
    if widx >= 0 {
        if !st.workers[widx].alive && is_win {
            if !ensure_warm_worker_async(st, widx, t0) { return false; }
            widx = -1;
        } else {
            if st.workers[widx].alive && st.workers[widx].sealed && st.workers[widx].profile_hash != p_hash {
                close_warm_worker(st, widx);
            }
            if !ensure_warm_worker(st, widx) { return false; }
        }
    }

    // Encode worker binary request frame.
    var flags: u32 = 0;
    if st.machine.block_private && nm_u8 == 2 { flags |= 1; }
    if stdin_bytes.len > 0 { flags |= 4; }
    if ssh_on { flags |= 8; }
    if krun_posix::is_macos() { flags |= 16; } // FLAG_SEAL_WORKER

    var allow_csv: u8[>..] = [];
    if nm_u8 == 2 && st.machine.allow_count > 0 {
        for i in st.machine.allow_count {
            if i > 0 { allow_csv.push(44); }
            allow_csv.append(krun_machine::fs_view(st.machine.allow_domains[i]));
        }
    }
    var deny_csv: u8[>..] = [];
    if nm_u8 == 2 && st.machine.deny_count > 0 {
        for i in st.machine.deny_count {
            if i > 0 { deny_csv.push(44); }
            deny_csv.append(krun_machine::fs_view(st.machine.deny_domains[i]));
        }
    }

    var env_all_buf: u8[>..] = [];
    var env_all_s: i64[>..] = [];
    var env_all_e: i64[>..] = [];
    var omp_threads: i64 = 4;
    var smp_v: u8[>..] = [];
    if env("KRUN_VM_SMP", smp_v) && smp_v.len > 0 {
        var parsed: i64 = 0;
        for c in smp_v[..] { if c >= 48 && c <= 57 { parsed = parsed * 10 + (c - 48); } }
        if parsed > 0 { omp_threads = krun_sci_env::clamp_compute_threads(parsed); }
    }
    let def_envs = ["MALLOC_ARENA_MAX=2", "MPLBACKEND=Agg"];
    for de in def_envs {
        env_all_s.push(env_all_buf.len); env_all_buf.append(de); env_all_e.push(env_all_buf.len);
    }
    let e_omp = str("OMP_NUM_THREADS=", omp_threads);
    env_all_s.push(env_all_buf.len); env_all_buf.append(e_omp[..]); env_all_e.push(env_all_buf.len);
    let e_blas = str("OPENBLAS_NUM_THREADS=", omp_threads);
    env_all_s.push(env_all_buf.len); env_all_buf.append(e_blas[..]); env_all_e.push(env_all_buf.len);
    if krun_sci_env::is_sci_overlay_mount(krun_machine::fs_view(st.machine.ro_block_guest)) {
        let sci_e = ["PATH=/opt/krun/sci/bin:/usr/local/bin:/usr/bin:/bin",
                     "PYTHONPATH=/opt/krun/sci/site-packages",
                     "LD_LIBRARY_PATH=/opt/krun/sci/lib"];
        for se in sci_e {
            env_all_s.push(env_all_buf.len); env_all_buf.append(se); env_all_e.push(env_all_buf.len);
        }
    }
    if nm_u8 == 2 && st.machine.egress_proxy.len > 0 {
        var paddr: u8[>..] = [];
        if st.egress_relay_port > 0 { paddr.append(str("127.0.0.1:", st.egress_relay_port)); }
        else { let _ = resolve_egress_proxy_addr(krun_machine::fs_view(st.machine.egress_proxy), paddr); }
        if paddr.len > 0 {
            let pkeys = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"];
            for pk in pkeys {
                env_all_s.push(env_all_buf.len);
                env_all_buf.append(pk); env_all_buf.append("=http://"); env_all_buf.append(paddr[..]);
                env_all_e.push(env_all_buf.len);
            }
        }
    }
    for i in ek_s.len {
        env_all_s.push(env_all_buf.len);
        env_all_buf.append(env_keys[ek_s[i]..ek_e[i]]); env_all_buf.push(61); env_all_buf.append(env_vals[ev_s[i]..ev_e[i]]);
        env_all_e.push(env_all_buf.len);
    }

    var body: u8[>..] = [];
    let t_kind, t_val = krun_lifecycle::classify_timeout_ms(timeout_ms);
    let eff_tmo: u32 = if t_kind == .Bounded { t_val as u32 }
                       else if krun_posix::is_windows() { 259290000 }
                       else { 0 };
    let eff_procs: u32 = if pids_max > 0 && pids_max <= 64 { pids_max as u32 } else { 64 };
    let eff_uid: u32 = if is_win { 1000 } else { req_uid as u32 };
    let eff_gid: u32 = if is_win { 1000 } else { req_gid as u32 };
    wp_be32(body, flags);
    wp_be32(body, eff_uid);
    wp_be32(body, eff_gid);
    wp_be32(body, eff_tmo);
    // A zero grant lets the Darwin worker size its demand-paged brk reservation.
    wp_be32(body, if krun_posix::is_macos() { 0 } else { 256 });
    wp_be32(body, eff_procs);
    wp_be32(body, 4);
    wp_be32(body, (nm_u8 as u32) << 24);
    wp_str(body, resolved[..]);
    if cwd_in.len > 0 && cwd_in[0] == 47 {
        wp_str(body, cwd_in);
    } else {
        wp_str(body, "");
    }
    wp_str(body, "");
    wp_str(body, if ssh_on { st.ssh_proxy_sock[..] } else { "" });
    wp_str(body, allow_csv[..]);
    wp_str(body, deny_csv[..]);
    wp_str(body, stdin_bytes);
    wp_be32(body, a_starts.len as u32);
    wp_str(body, resolved[..]);
    for i in 1..a_starts.len {
        let av = argv_buf[a_starts[i]..a_ends[i]];
        wp_str(body, av);
    }
    wp_be32(body, env_all_s.len as u32);
    for i in env_all_s.len { wp_str(body, env_all_buf[env_all_s[i]..env_all_e[i]]); }
    wp_be32(body, ro_s.len as u32);
    for i in ro_s.len { wp_str(body, ro_buf[ro_s[i]..ro_e[i]]); }
    wp_be32(body, rw_s.len as u32);
    for i in rw_s.len { wp_str(body, rw_buf[rw_s[i]..rw_e[i]]); }

    var frame: u8[>..] = [];
    wp_be32(frame, body.len as u32);
    frame.append(body[..]);
    if widx < 0 {
        if frame.len > WORKER_FRAME_CAP { return false; }
        save_queued_frame(st, slot, frame[..]);
        st.jobs[slot] = ActiveJob {
            active: true,
            proc_id: -1,
            deadline_ns: if timeout_ms > 0 { t0 + timeout_ms * 1000000 } else { 0 },
            start_ns: t0,
            worker_slot: -2,
            worker_retried: false,
            queued_p_hash: p_hash,
        };
        krun_machine::fs_set(st.jobs[slot].id, id);
        return true;
    }
    if !krun_posix::write_all_fd(st.workers[widx].in_w, frame[..]) {
        close_warm_worker(st, widx);
        return false;
    }
    save_worker_frame(st, widx, frame[..]);
    st.workers[widx].busy = true;
    st.workers[widx].sealed = krun_posix::is_macos();
    st.workers[widx].profile_hash = p_hash;
    krun_posix::c_broker_watch_fd(widx as i32, st.workers[widx].out_r);

    st.jobs[slot] = ActiveJob {
        active: true,
        proc_id: -1,
        deadline_ns: if timeout_ms > 0 { t0 + timeout_ms * 1000000 } else { 0 },
        start_ns: t0,
        worker_slot: widx,
        worker_retried: false,
    };
    krun_machine::fs_set(st.jobs[slot].id, id);
    return true;
}

fn service_started(id: const u8[:], name: const u8[:], port: u16) {
    if port > 0 {
        var pe: u8[>..] = [];
        pe.append("{\"type\":\"guest_ports\",\"ports\":[");
        json::format_int(pe, port);
        pe.append("]}");
        send_event(pe[..]);
    }
    var out: u8[>..] = [];
    out.push(123);
    krun_posix::json_kv_str(out, "type", "result", false);
    krun_posix::json_kv_str(out, "id", id);
    krun_posix::json_kv_bool(out, "ok", true);
    krun_posix::json_kv_str(out, "serviceId", name);
    if port > 0 { krun_posix::json_kv_int(out, "readyPort", port); }
    out.push(125);
    send_event(out[..]);
}

fn poll_active_work(st: BrokerState&) {
    let now = clock_ns();
    // 0. Complete any non-blocking Windows warm-worker KNIXW1 handshakes.
    poll_handshaking_workers(st, now);
    // 1. Poll active broker_exec jobs (both warm worker slots and job_spawn slots)
    for i in MAX_JOBS {
        if !st.jobs[i].active { continue; }
        if st.jobs[i].worker_slot == -2 { continue; }
        if st.jobs[i].worker_slot >= 0 {
            let widx = st.jobs[i].worker_slot;
            if !st.workers[widx].alive || st.workers[widx].out_r < 0 {
                close_warm_worker(st, widx);
                emit_worker_job_result(st, i, 125, false, false);
                continue;
            }
            if krun_posix::poll_readable_fd(st.workers[widx].out_r, 0) > 0 {
                var hdr: u8[4] = [0; 4];
                if !krun_posix::read_exact_fd(st.workers[widx].out_r, hdr[..]) {
                    close_warm_worker(st, widx);
                    emit_worker_job_result(st, i, 125, false, false);
                    continue;
                }
                let rlen = wp_read_be32(hdr[..], 0) as i64;
                if rlen < 12 || rlen > 16 * 1024 * 1024 {
                    close_warm_worker(st, widx);
                    emit_worker_job_result(st, i, 125, false, false);
                    continue;
                }
                var rbuf: u8[>..] = [];
                rbuf.resize(rlen, 0);
                if !krun_posix::read_exact_fd(st.workers[widx].out_r, rbuf[..]) {
                    close_warm_worker(st, widx);
                    emit_worker_job_result(st, i, 125, false, false);
                    continue;
                }
                let wcode = wp_read_be32(rbuf[..], 0) as! i32;
                let olen = wp_read_be32(rbuf[..], 4) as i64;
                if wcode == -2 && !st.jobs[i].worker_retried {
                    // Fail-closed respawn sentinel (ELF modified on disk or profile drift): recycle worker & retry once.
                    close_warm_worker(st, widx);
                    if ensure_warm_worker(st, widx) &&
                       krun_posix::write_all_fd(st.workers[widx].in_w, worker_frame_view(st, widx)) {
                        st.workers[widx].busy = true;
                        st.workers[widx].sealed = krun_posix::is_macos();
                        krun_posix::c_broker_watch_fd(widx as i32, st.workers[widx].out_r);
                        st.jobs[i].worker_retried = true;
                        continue;
                    }
                    close_warm_worker(st, widx);
                    emit_worker_job_result(st, i, 125, false, false);
                    continue;
                }
                st.workers[widx].busy = false;
                krun_posix::c_broker_watch_fd(widx as i32, -1);
                if olen >= 0 && 12 + olen <= rlen {
                    let elen = wp_read_be32(rbuf[..], 8 + olen) as i64;
                    if olen > 0 {
                        send_stream_chunk("stdout", krun_machine::fs_view(st.jobs[i].id), rbuf[8..(8 + olen)]);
                    }
                    if elen > 0 && 12 + olen + elen <= rlen {
                        send_stream_chunk("stderr", krun_machine::fs_view(st.jobs[i].id), rbuf[(12 + olen)..(12 + olen + elen)]);
                    }
                }
                emit_worker_job_result(st, i, wcode, false, false);
                st.workers[widx].last_used_ns = now;
            } else if st.jobs[i].deadline_ns > 0 && now >= st.jobs[i].deadline_ns {
                close_warm_worker(st, widx);
                emit_worker_job_result(st, i, 124, true, false);
            }
            continue;
        }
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
        if krun_lifecycle::should_oom_kill(st.jobs[i].mem_limit, cur_rss, st.jobs[i].oom_killed) {
            st.jobs[i].oom_killed = true;
            let _ = krun_posix::c_proc_signal(pid, 9);
        }
        var code: i32 = 0;
        let done = krun_posix::c_proc_poll_exit(pid, code);
        if done == 0 && st.jobs[i].deadline_ns > 0 && now >= st.jobs[i].deadline_ns && !st.jobs[i].timed_out {
            st.jobs[i].timed_out = true;
            let _ = krun_posix::c_proc_signal(pid, 9);
        }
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
    // 1b. Dispatch any burst jobs queued waiting for a warm worker slot.
    dispatch_queued_warm_jobs(st, now);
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
            append_service_log(st,i,chunk[..]);
            chunk.clear();
        }
        while krun_posix::proc_read_err_vec(pid, chunk, 16384) > 0 {
            append_service_log(st,i,chunk[..]);
            chunk.clear();
        }
        var code: i32 = 0;
        if krun_posix::c_proc_poll_exit(pid, code) != 0 {
            while krun_posix::proc_read_out_vec(pid, chunk, 16384) > 0 {
                append_service_log(st,i,chunk[..]);
                chunk.clear();
            }
            while krun_posix::proc_read_err_vec(pid, chunk, 16384) > 0 {
                append_service_log(st,i,chunk[..]);
                chunk.clear();
            }
            krun_posix::c_proc_close(pid);
            if st.services[i].ready_deadline > 0 {
                send_error(krun_machine::fs_view(st.services[i].ready_request), "service exited before readyPort");
                st.services[i] = ActiveService {};
                continue;
            }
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
        // A pending service gets one short loopback probe per interval.
        // Return to frame dispatch between attempts, including stop/cancel.
        if st.services[i].ready_deadline > 0 && now >= st.services[i].next_probe {
            let req = krun_machine::fs_view(st.services[i].ready_request);
            if now >= st.services[i].ready_deadline {
                send_error(req, "service failed to become ready on readyPort");
                let _ = krun_posix::c_proc_signal(pid, 9);
                krun_posix::c_proc_close(pid);
                st.services[i] = ActiveService {};
                continue;
            }
            st.services[i].next_probe = now + 20000000;
            let port = st.services[i].ready_port;
            let h = net::connect_tcp("127.0.0.1", port as i32, 1);
            if h > 0 {
                net::close(h);
                st.services[i].ready_deadline = 0;
                service_started(req, krun_machine::fs_view(st.services[i].service_id), port);
            }
        }
    }
    // 4. Reap burst warm workers (slots 1..N-1) after idle TTL so burst throughput stays max and steady-state FD delta stays 0.
    // Windows AppContainer creation is heavier, so retain burst slots for 1500 ms on Windows vs 100 ms on Unix.
    let burst_idle_ns: i64 = if krun_posix::is_windows() { 1500000000 } else { 100000000 };
    for w in 1..MAX_WARM_WORKERS {
        if st.workers[w].alive && !st.workers[w].busy && st.workers[w].last_used_ns > 0 && now - st.workers[w].last_used_ns >= burst_idle_ns {
            close_warm_worker(st, w);
        }
    }
}

fn has_idle_burst_workers(st: const BrokerState&) -> bool {
    for w in 1..MAX_WARM_WORKERS {
        if st.workers[w].alive && !st.workers[w].busy && !st.workers[w].handshaking { return true; }
    }
    return false;
}

fn append_service_log(st: BrokerState&, index: i64, data: const u8[:]) {
    if data.len == 0 { return; }
    let offset = index * MAX_SERVICE_LOG;
    let need = offset + min(MAX_SERVICE_LOG,st.services[index].log_len + data.len);
    if st.service_logs.len < need { st.service_logs.resize(need, 0); }
    let _, new_tot, trunc = krun_protocol::ring_append_bounds(st.services[index].log_len, st.services[index].total_bytes, data.len, MAX_SERVICE_LOG);
    st.services[index].total_bytes = new_tot;
    if trunc { st.services[index].truncated = true; }
    if data.len >= MAX_SERVICE_LOG {
        let start = data.len - MAX_SERVICE_LOG;
        for i in MAX_SERVICE_LOG { st.service_logs[offset + i] = data[start + i]; }
        st.services[index].log_len = MAX_SERVICE_LOG;
        return;
    }
    if st.services[index].log_len + data.len > MAX_SERVICE_LOG {
        let drop = st.services[index].log_len + data.len - MAX_SERVICE_LOG;
        let keep = st.services[index].log_len - drop;
        for i in keep { st.service_logs[offset + i] = st.service_logs[offset + drop + i]; }
        st.services[index].log_len = keep;
    }
    for i in data.len {
        st.service_logs[offset + st.services[index].log_len + i] = data[i];
    }
    st.services[index].log_len += data.len;
}

fn has_active_work(st: const BrokerState&) -> bool {
    for i in MAX_JOBS { if st.jobs[i].active { return true; } }
    for w in MAX_WARM_WORKERS { if st.workers[w].alive && st.workers[w].handshaking { return true; } }
    for i in MAX_SESSIONS { if st.sessions[i].active { return true; } }
    for i in MAX_SERVICES { if st.services[i].active && !st.services[i].exited { return true; } }
    return false;
}

fn resolve_prog_cached(st: BrokerState&, prog: const u8[:], out: u8[>..]&, is_static_out: bool&) -> bool {
    out.clear();
    is_static_out = false;
    let is_win = krun_posix::is_windows();
    if prog.len > 0 && prog.len < 250 {
        for i in MAX_PROG_CACHE {
            if !st.prog_cache[i].valid { continue; }
            if krun_machine::fs_view(st.prog_cache[i].prog) != prog { continue; }
            let rview = krun_machine::fs_view(st.prog_cache[i].resolved);
            let sz = stat_size(rview, false);
            if sz > 0 && sz == st.prog_cache[i].size {
                if is_win {
                    out.append(rview);
                    is_static_out = st.prog_cache[i].is_static_elf;
                    return true;
                }
                var dv: u64 = 0;
                var ino: u64 = 0;
                if krun_posix::file_dev_ino(rview, dv, ino) && dv == st.prog_cache[i].dev && ino == st.prog_cache[i].ino {
                    out.append(rview);
                    is_static_out = st.prog_cache[i].is_static_elf;
                    return true;
                }
            }
            st.prog_cache[i].valid = false;
        }
    }
    if os::file_exists(prog) { out.append(prog); }
    else if !is_linux_host() || !resolve_linux_prog(prog, out) { return false; }
    is_static_out = krun_posix::is_elf_file(out[..]);
    let sz = stat_size(out[..], false);
    if sz > 0 && prog.len < 250 && out.len < 250 {
        let idx = st.prog_cache_next % MAX_PROG_CACHE;
        st.prog_cache_next = (idx + 1) % MAX_PROG_CACHE;
        var dv: u64 = 0;
        var ino: u64 = 0;
        if !is_win { let _ = krun_posix::file_dev_ino(out[..], dv, ino); }
        st.prog_cache[idx] = ProgCacheEntry { valid: true, is_static_elf: is_static_out, size: sz, dev: dv, ino: ino };
        krun_machine::fs_set(st.prog_cache[idx].prog, prog);
        krun_machine::fs_set(st.prog_cache[idx].resolved, out[..]);
    }
    return true;
}

fn is_linux_host() -> bool {
    return !krun_posix::is_macos() && !krun_posix::is_windows();
}

// The host selects an unpacked Linux userspace. Guest API calls cannot select a host root.
fn guest_root(out: u8[>..]&) -> bool {
    out.clear();
    if is_linux_host() || !env("KRUN_GUEST_ROOT",out) || out.len == 0 { return false; }
    if krun_posix::is_windows() {
        if out.len < 4 || out[1] != 58 || !krun_posix::is_path_sep(out[2]) { return false; }
    } else if out.len < 2 || out[0] != 47 { return false; }
    return os::is_dir(str(out[..],"/usr/bin")) && os::is_dir(str(out[..],"/usr/lib"));
}

fn guest_executable(root: const u8[:], prog: const u8[:], out: u8[>..]&) -> bool {
    let dirs = ["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/local/bin/"];
    let sources = ["/usr/bin/", "/usr/bin/", "/usr/sbin/", "/usr/sbin/", "/usr/local/bin/"];
    if prog.len == 0 { return false; }
    for d,i in dirs {
        var from: i64 = 0;
        if prog[0] == 47 {
            if prog.len <= d.len || prog[..d.len] != d { continue; }
            from = d.len;
        }
        let name = prog[from..];
        if name.len > 255 || name[0] == 46 { return false; }
        for c in name {
            if !((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) ||
                    c == 45 || c == 46 || c == 95 || c == 43) { return false; }
        }
        let file = str(root,sources[i],name);
        if os::file_exists(file[..]) {
            out.clear(); out.append(file[..]); return true;
        }
    }
    return false;
}

fn grant_guest_root(root: const u8[:], flat: u8[>..]&) {
    let dirs = ["/usr","/bin","/lib","/lib64","/etc","/sbin"];
    let sources = ["/usr","/usr/bin","/usr/lib","/lib64","/etc","/usr/sbin"];
    for d,i in dirs {
        let hp = str(root,sources[i]);
        if os::is_dir(hp[..]) {
            flat.append("--ro-dir"); flat.push(0);
            flat.append(d); flat.push(0);
            flat.append(hp[..]); flat.push(0);
        }
    }
    let defaults = ["PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "TMPDIR=/tmp",
                    "PYTHONHOME=/usr","PYTHONDONTWRITEBYTECODE=1","HOME=/home/user","TZ=UTC"];
    for entry in defaults {
        flat.append("--env"); flat.push(0);
        flat.append(entry); flat.push(0);
    }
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
                        flat_out: u8[>..]&, interactive: bool, service: bool) {
    flat_out.clear();
    flat_out.append(st.knix_bin[..]); flat_out.push(0);
    flat_out.append("run"); flat_out.push(0);
    if interactive { flat_out.append("--tty"); flat_out.push(0); }
    if stdin_file.len > 0 {
        flat_out.append("--stdin"); flat_out.push(0); flat_out.append(stdin_file); flat_out.push(0);
    }
    var fs_root: u8[>..] = [];
    let in_guest = is_dynamic && !is_linux_host() && guest_root(fs_root);
    if in_guest || !krun_posix::is_windows() {
        flat_out.append("--uid"); flat_out.push(0); flat_out.append(str(req_uid)); flat_out.push(0);
        flat_out.append("--gid"); flat_out.push(0); flat_out.append(str(req_gid)); flat_out.push(0);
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
    let t_kind, t_val = krun_lifecycle::classify_timeout_ms(timeout_ms);
    if t_kind == .Unbounded && !krun_posix::is_windows() {
        flat_out.append("--no-timeout"); flat_out.push(0);
    } else {
        let eff_timeout_ms: i64 = if t_kind == .Bounded { t_val } else { 259290000 };
        flat_out.append("--timeout"); flat_out.push(0);
        flat_out.append(str(eff_timeout_ms)); flat_out.push(0);
    }
    if mem_mb > 0 || !krun_posix::is_macos() {
        let eff_mem_mb = if mem_mb > 0 { mem_mb } else { 256 };
        flat_out.append("--mem-limit"); flat_out.push(0);
        flat_out.append(str(eff_mem_mb)); flat_out.push(0);
    }
    // Node services need room for the listener, stdio and 64 concurrent clients.
    if !in_guest && service && (krun_posix::is_windows() || krun_posix::is_macos()) && st.max_jobs_limit >= 64 {
        flat_out.append("--max-fds"); flat_out.push(0);
        flat_out.append("128"); flat_out.push(0);
    }
    let eff_procs: i64 = if pids_max > 0 && pids_max <= 64 { pids_max } else { 64 };
    flat_out.append("--max-procs"); flat_out.push(0);
    flat_out.append(str(eff_procs)); flat_out.push(0);
    if in_guest {
        grant_guest_root(fs_root[..], flat_out);
        if krun_posix::is_windows() {
            flat_out.append("--krun-guest"); flat_out.push(0);
            var shm: u8[>..] = [];
            krun_posix::join_path(st.machine_dir[..], "shm", shm);
            let _ = os::make_dir_all(shm[..]);
            flat_out.append("--rw-dir"); flat_out.push(0);
            flat_out.append("/dev/shm"); flat_out.push(0);
            flat_out.append(shm[..]); flat_out.push(0);
        }
        flat_out.append("--max-fds"); flat_out.push(0); flat_out.append("256"); flat_out.push(0);
    } else if is_dynamic {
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
        let use_rw = !st.mounts[i].read_only;
        flat_out.append(if use_rw { "--rw-dir" } else { "--ro-dir" }); flat_out.push(0);
        flat_out.append(gp); flat_out.push(0);
        flat_out.append(hp); flat_out.push(0);
    }
    if st.machine.private_block_guest.len > 0 {
        var pb_host: u8[>..] = [];
        krun_posix::join_path(st.machine_dir[..], "private-state", pb_host);
        let _ = os::make_dir_all(pb_host[..]);
        let gp = krun_machine::fs_view(st.machine.private_block_guest);
        flat_out.append("--rw-dir"); flat_out.push(0);
        flat_out.append(gp); flat_out.push(0);
        flat_out.append(pb_host[..]); flat_out.push(0);
    }
    for i in st.machine.volume_count {
        let gp = krun_machine::fs_view(st.machine.volumes[i].guest);
        let hp = krun_machine::fs_view(st.machine.volumes[i].host);
        let use_rw = !st.machine.volumes[i].read_only;
        flat_out.append(if use_rw { "--rw-dir" } else { "--ro-dir" }); flat_out.push(0);
        flat_out.append(gp); flat_out.push(0);
        flat_out.append(hp); flat_out.push(0);
    }
    if st.machine.cache_block_guest.len > 0 {
        var cb_host: u8[>..] = [];
        krun_posix::join_path(st.machine_dir[..], "cache-state", cb_host);
        let _ = os::make_dir_all(cb_host[..]);
        let gp = krun_machine::fs_view(st.machine.cache_block_guest);
        flat_out.append("--rw-dir"); flat_out.push(0);
        flat_out.append(gp); flat_out.push(0);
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
    var hu_host: u8[>..] = [];
    krun_posix::join_path(st.machine_dir[..], "home/user", hu_host);
    let _ = os::make_dir_all(hu_host[..]);
    flat_out.append("--rw-dir"); flat_out.push(0);
    flat_out.append("/home/user"); flat_out.push(0);
    flat_out.append(hu_host[..]); flat_out.push(0);
    var tmp_host: u8[>..] = [];
    krun_posix::join_path(st.machine_dir[..], "tmp", tmp_host);
    let _ = os::make_dir_all(tmp_host[..]);
    flat_out.append("--rw-dir"); flat_out.push(0);
    flat_out.append("/tmp"); flat_out.push(0);
    flat_out.append(tmp_host[..]); flat_out.push(0);
    if cwd_in.len > 0 && cwd_in[0] == 47 {
        flat_out.append("--cwd"); flat_out.push(0);
        flat_out.append(cwd_in); flat_out.push(0);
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
    if in_guest {
        flat_out.append("--elf"); flat_out.push(0); flat_out.append(resolved_prog); flat_out.push(0);
    }
    flat_out.append("--"); flat_out.push(0);
    if in_guest && argv_buf[a_starts[0]] == 47 { flat_out.append(argv_buf[a_starts[0]..a_ends[0]]); }
    else { flat_out.append(resolved_prog); }
    flat_out.push(0);
    for i in 1..a_starts.len {
        let a = argv_buf[a_starts[i]..a_ends[i]];
        flat_out.append(a);
        flat_out.push(0);
    }
}

fn spawn_job_process(st: const BrokerState&, net_mode: const u8[:], allow_ssh: bool, cwd_in: const u8[:],
                     req_uid: i64, req_gid: i64, stdin_file_out: u8[>..]&,
                     req_m_buf: const u8[:], req_ms: const i64[:], req_me: const i64[:],
                     timeout_ms: i64, mem_bytes: i64, pids_max: i64, fsize_max: i64,
                     argv_buf: const u8[:], a_starts: const i64[:], a_ends: const i64[:],
                     env_keys: const u8[:], ek_s: const i64[:], ek_e: const i64[:],
                     env_vals: const u8[:], ev_s: const i64[:], ev_e: const i64[:],
                     stdin_bytes: const u8[:], session: bool = false, use_pty: bool = false,
                     cols: i32 = 0, rows: i32 = 0, service: bool = false) -> i64 {
    stdin_file_out.clear();
    if a_starts.len == 0 { return -1; }
    let prog = argv_buf[a_starts[0]..a_ends[0]];

    if st.knix_bin.len == 0 || prog.len == 0 { return -1; }
    var resolved: u8[>..] = [];
    var fs_root: u8[>..] = [];
    let in_guest = guest_root(fs_root) && guest_executable(fs_root[..],prog,resolved);
    if !in_guest {
        if os::file_exists(prog) { resolved.append(prog); }
        else if !is_linux_host() || !resolve_linux_prog(prog, resolved) { return -1; }
    }
    let dynamic = in_guest || (is_linux_host() && !krun_posix::is_elf_file(resolved[..]));
    if stdin_bytes.len > 0 {
        krun_posix::join_path(st.machine_dir[..], str("stdin-", clock_ns(), ".bin"), stdin_file_out);
        if !os::write_file(stdin_file_out[..], stdin_bytes) { return -1; }
    }
    var flat: u8[>..] = [];
    let mem_mb = if mem_bytes >= 1048576 { mem_bytes / 1048576 } else { 0 };
    // Linux knix treats "-" as live stdin. Darwin treats it as a literal
    // filename. Leave input empty there for output-only pipe sessions.
    let eff_stdin: const u8[:] = if stdin_file_out.len > 0 { stdin_file_out[..] }
                                 else if session && !use_pty && is_linux_host() { "-" }
                                 else { "" };
    build_knix_exec_argv(st, net_mode, allow_ssh, dynamic, resolved[..], cwd_in,
                         req_uid, req_gid, eff_stdin, req_m_buf, req_ms, req_me,
                         timeout_ms, mem_mb, pids_max, argv_buf, a_starts, a_ends,
                         env_keys, ek_s, ek_e, env_vals, ev_s, ev_e, flat,
                         session && ((use_pty && (is_linux_host() || krun_posix::is_macos())) || krun_posix::is_windows()), service);
    var env_knix: u8[>..] = [];
    if krun_posix::is_windows() {
        let win_sys = ["PATH", "SYSTEMROOT", "SystemDrive", "TEMP", "TMP", "COMSPEC", "LOCALAPPDATA", "USERPROFILE"];
        var wv: u8[>..] = [];
        for wk in win_sys {
            wv.clear();
            if env(wk, wv) && wv.len > 0 { append_env_kv(env_knix, wk, wv[..]); }
        }
    }
    if is_linux_host() {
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
    }
    if !is_linux_host() && !krun_posix::is_windows() && net_mode == "online" && st.egress_relay_port > 0 {
        let pp = str(st.egress_relay_port);
        append_env_kv(env_knix, "KNIX_DARWIN_EGRESS_PROXY_PORT", pp[..]);
    }
    if session {
        return krun_posix::pty_spawn(flat[..], "", env_knix[..], use_pty, cols, rows, -1, false, "");
    }
    return krun_posix::job_spawn(flat[..], "", env_knix[..], "", 0, 0, fsize_max, -1, false);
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
    var allow_d_buf: u8[>..] = [];
    var allow_ds: i64[>..] = [];
    var allow_de: i64[>..] = [];
    var has_allow_domains = false;
    var has_block_private = false;
    var req_block_private = true;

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
        else if k == "timeoutMs" {
            let raw_tmo = json::read_int(r);
            let tk, tv = krun_lifecycle::classify_timeout_ms(raw_tmo);
            timeout_ms = if tk == .Bounded { tv } else { 0 };
        }
        else if k == "blockPrivate" {
            has_block_private = true;
            req_block_private = json::read_bool(r);
        }
        else if k == "allowDomains" {
            has_allow_domains = true;
            json::each_element(r) {
                let s = json::read_string(r, scratch);
                allow_ds.push(allow_d_buf.len);
                allow_d_buf.append(s);
                allow_de.push(allow_d_buf.len);
            }
        }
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
        if jcnt == 0 {
            for w in 1..MAX_WARM_WORKERS {
                if st.workers[w].alive && !st.workers[w].busy { close_warm_worker(st, w); }
            }
            krun_posix::c_worker_drain_all();
        }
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
            var hp_err: u8[>..] = [];
            if !krun_machine::check_host_mount_policy(host_path[..], krun_machine::fs_view(st.machine.name), hp_err) {
                send_error(id[..], hp_err[..]);
                return;
            }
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
                if !krun_wsio::resolve_lease_from_file(lf[..], fuse_token[..], resolved_host, resolved_ro, resolved_rof) {
                    send_error(id[..], "unknown or expired fuseToken");
                    return;
                }
                var hp_err: u8[>..] = [];
                if !krun_machine::check_host_mount_policy(resolved_host[..], krun_machine::fs_view(st.machine.name), hp_err) {
                    send_error(id[..], hp_err[..]);
                    return;
                }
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

    if op[..] == "net_policy_update" {
        if !has_allow_domains {
            send_error(id[..], "allowDomains array required");
            return;
        }
        if !st.machine.network {
            send_error(id[..], "cannot grant egress domains on offline machine");
            return;
        }
        if st.machine.block_private && has_block_private && !req_block_private {
            send_error(id[..], "cannot weaken blockPrivate on running broker");
            return;
        }
        let eff_block_priv = st.machine.block_private || (has_block_private && req_block_private);
        if allow_ds.len > krun_machine::MAX_DOMAINS {
            send_error(id[..], "too many allowDomains entries");
            return;
        }
        var candidate = st.machine;
        candidate.block_private = eff_block_priv;
        candidate.allow_count = 0;
        for i in allow_ds.len {
            let rule = allow_d_buf[allow_ds[i]..allow_de[i]];
            if !krun_net_policy::validate_egress_grant_rule(rule, eff_block_priv) {
                send_error(id[..], "invalid or blocked egress domain rule");
                return;
            }
            krun_machine::fs_set(candidate.allow_domains[candidate.allow_count], rule);
            candidate.allow_count += 1;
        }
        var pol_err: u8[>..] = [];
        if !krun_machine::enforce_enterprise_policy(candidate, pol_err) {
            send_error(id[..], pol_err[..]);
            return;
        }
        st.machine = candidate;
        for w in MAX_WARM_WORKERS { close_warm_worker(st, w); }
        var out: u8[>..] = [];
        out.push(123);
        krun_posix::json_kv_str(out, "type", "result", false);
        krun_posix::json_kv_str(out, "id", id[..]);
        krun_posix::json_kv_bool(out, "ok", true);
        krun_posix::json_kv_int(out, "allowCount", st.machine.allow_count);
        krun_posix::json_kv_bool(out, "blockPrivate", st.machine.block_private);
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

    if mem_bytes < 0 || pids_max < 0 || fsize_max < 0 {
        send_error(id[..], "invalid negative resource limit");
        return;
    }

    if net_s.len > 0 && (op[..] == "broker_exec" || op[..] == "session_open" || op[..] == "service_start") {
        let _, net_ok = krun_net_policy::parse_network_mode(net_s[..]);
        if !net_ok { send_error(id[..], "invalid network mode"); return; }
        if net_s[..] == "online" && !st.machine.network {
            send_error(id[..], "online network requested on offline machine");
            return;
        }
    }

    if op[..] == "broker_exec" {
        if a_starts.len == 0 { send_error(id[..], "argv must be non-empty"); return; }
        let net_mode: const u8[:] = if net_s.len > 0 { net_s[..] } else { "offline" };
        var stdin_bytes: u8[>..] = [];
        if stdin_b64.len > 0 {
            if !base64::decode(stdin_bytes, stdin_b64[..]) {
                send_error(id[..], "invalid stdin_b64");
                return;
            }
        }

        var slot: i64 = -1;
        var active_jobs: i64 = 0;
        for i in st.max_jobs_limit {
            if st.jobs[i].active { active_jobs += 1; }
            else if slot < 0 { slot = i; }
        }
        if slot < 0 || !krun_cri::can_admit_slot(active_jobs, st.max_jobs_limit, MAX_JOBS) {
            send_error(id[..], "BROKER_POOL_SATURATED"); return;
        }

        let t0 = clock_ns();
        if try_dispatch_warm_worker(st, slot, id[..], net_mode, allow_ssh_job, cwd_s[..],
                                    req_uid, req_gid, req_m_buf[..], req_ms[..], req_me[..],
                                    timeout_ms, mem_bytes, pids_max, fsize_max,
                                    argv_buf[..], a_starts[..], a_ends[..],
                                    env_keys[..], ek_s[..], ek_e[..], env_vals[..], ev_s[..], ev_e[..],
                                    stdin_bytes[..], t0) {
            return;
        }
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
                if st.jobs[i].worker_slot >= 0 {
                    close_warm_worker(st, st.jobs[i].worker_slot);
                    emit_worker_job_result(st, i, 137, false, true);
                } else if st.jobs[i].worker_slot == -2 {
                    st.jq_len[i] = 0;
                    emit_worker_job_result(st, i, 137, false, true);
                } else {
                    st.jobs[i].cancelled = true;
                    let _ = krun_posix::c_proc_signal(st.jobs[i].proc_id, 9);
                }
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
        var active_sess: i64 = 0;
        for i in st.max_sessions_limit {
            if st.sessions[i].active { active_sess += 1; }
            else if slot < 0 { slot = i; }
        }
        if slot < 0 || !krun_cri::can_admit_slot(active_sess, st.max_sessions_limit, MAX_SESSIONS) {
            send_error(id[..], "max sessions reached"); return;
        }
        let net_mode: const u8[:] = if net_s.len > 0 { net_s[..] } else { "offline" };
        var no_stdin: u8[>..] = [];
        let pid = spawn_job_process(st, net_mode, false, cwd_s[..], req_uid, req_gid, no_stdin,
                                    req_m_buf[..], req_ms[..], req_me[..],
                                    timeout_ms, mem_bytes, pids_max, fsize_max,
                                    argv_buf[..], a_starts[..], a_ends[..],
                                    env_keys[..], ek_s[..], ek_e[..], env_vals[..], ev_s[..], ev_e[..],
                                    "", true, use_pty, pty_cols as i32, pty_rows as i32);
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

    if op[..] == "session_stdin" || op[..] == "session_stdin_eof" {
        let eof = op[..] == "session_stdin_eof";
        var in_bytes: u8[>..] = [];
        if !eof && stdin_b64.len > 0 && !base64::decode(in_bytes, stdin_b64[..]) {
            send_error(id[..], "invalid stdin_b64");
            return;
        }
        var found = false;
        for i in MAX_SESSIONS {
            if !st.sessions[i].active || krun_machine::fs_view(st.sessions[i].session_id) != session_id[..] { continue; }
            found = true;
            let proc_id = st.sessions[i].proc_id;
            if eof {
                if st.sessions[i].use_pty || krun_posix::c_session_close_input(proc_id) != 0 {
                    send_error(id[..], "cannot close session input independently"); return;
                }
            } else if in_bytes.len > 0 {
                if !st.sessions[i].use_pty && krun_posix::is_macos() {
                    send_error(id[..], "knix on macOS does not support live non-PTY stdin"); return;
                }
                if krun_posix::c_pty_write(proc_id, in_bytes[0], in_bytes.len) != in_bytes.len {
                    send_error(id[..], "cannot write complete session input"); return;
                }
            }
            break;
        }
        if !found { send_error(id[..], "session not found"); return; }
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
        if ready_port < 0 || ready_port > 65535 ||
           (ready_port > 0 && !krun_net_policy::is_allowed_preview_port(ready_port as u16)) {
            send_error(id[..], "preview port denied by port security guard");
            return;
        }
        var slot: i64 = -1;
        let limit = if st.max_jobs_limit >= 64 { MAX_SERVICES } else { 16 };
        for i in limit { if !st.services[i].active { slot = i; break; } }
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
                                    empty_in[..], false, false, 0, 0, true);
        if pid <= 0 { send_error(id[..], "failed to start service"); return; }
        st.services[slot] = ActiveService { active: true, proc_id: pid, ready_port: ready_port as u16 };
        krun_machine::fs_set(st.services[slot].service_id, service_id[..]);

        if ready_port > 0 {
            if ready_timeout_ms <= 0 { ready_timeout_ms = 5000; }
            if ready_timeout_ms > 600000 { ready_timeout_ms = 600000; }
            krun_machine::fs_set(st.services[slot].ready_request, id[..]);
            st.services[slot].ready_deadline = clock_ns() + ready_timeout_ms * 1000000;
        } else {
            service_started(id[..], service_id[..], 0);
        }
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
                        append_service_log(st,i,chunk[..]);
                        chunk.clear();
                    }
                    while krun_posix::proc_read_err_vec(st.services[i].proc_id, chunk, 16384) > 0 {
                        append_service_log(st,i,chunk[..]);
                        chunk.clear();
                    }
                }
                if st.services[i].log_len > 0 {
                    let offset = i * MAX_SERVICE_LOG;
                    log_slice.append(st.service_logs[offset..offset+st.services[i].log_len]);
                }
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
                if st.services[i].ready_deadline > 0 {
                    send_error(krun_machine::fs_view(st.services[i].ready_request), "service stopped before readyPort");
                }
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
        for w in 1..MAX_WARM_WORKERS {
            if st.workers[w].alive && !st.workers[w].busy { close_warm_worker(st, w); }
        }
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
                    let removed = if stat_kind(full[..], false) == 2 { os::remove_dir_all(full[..]) } else { os::delete_file(full[..]) };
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

fn cleanup_broker(st: BrokerState&) -> bool {
    for w in MAX_WARM_WORKERS { close_warm_worker(st, w); }
    krun_posix::c_worker_drain_all();
    for i in MAX_JOBS {
        if st.jobs[i].active && st.jobs[i].proc_id > 0 {
            let _ = krun_posix::c_proc_signal(st.jobs[i].proc_id, 9);
            krun_posix::c_proc_close(st.jobs[i].proc_id);
        }
        if st.jobs[i].active && st.jobs[i].stdin_file.len > 0 {
            let _ = os::delete_file(krun_machine::fs_view(st.jobs[i].stdin_file));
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
    let saved = krun_machine::save_machine(st.machine);
    krun_posix::c_broker_lifecycle_close();
    return saved;
}

fn run_broker(name: const u8[:], auto_start: bool) -> i64 {
    var st = BrokerState { start_ns: clock_ns() };
    var tier_env: u8[>..] = [];
    var cap_tier: i32 = 0;
    if env("KRUN_CAPACITY_TIER", tier_env) && tier_env.len > 0 {
        let pt, pok = krun_cri::parse_capacity_tier(tier_env[..]);
        if pok { cap_tier = pt; }
    }
    let bprof = krun_cri::capacity_profile_for_tier(cap_tier);
    st.max_jobs_limit = bprof.max_broker_jobs;
    st.max_sessions_limit = bprof.max_broker_sessions;
    st.max_warm_limit = bprof.max_warm_workers;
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
    if !krun_posix::find_knix_bin(st.knix_bin) {
        send_error("", "knix unavailable");
        return 126;
    }
    krun_machine::machine_dir(name, st.machine_dir);
    let _ = os::make_dir_all(st.machine_dir[..]);

    krun_machine::fs_set(st.machine.state, "running");
    st.machine.pid = getpid();
    if !krun_machine::save_machine(st.machine) {
        send_error("", "cannot persist broker state"); return 1;
    }
    krun_machine::emit_audit("broker_start", name, "ok", "zero-hv knix broker ready");

    let _ = krun_posix::c_broker_lifecycle_init();
    start_ssh_proxy_if_configured(st);
    start_egress_relay_if_configured(st);
    if !krun_posix::is_windows() { let _ = ensure_warm_worker(st, 0); }

    // Emit `ready` frame with full krun.broker.v1 + krun-client ReadyInfo capabilities!
    var ready: u8[>..] = [];
    ready.push(123);
    krun_posix::json_kv_str(ready, "type", "ready", false);
    krun_posix::json_kv_str(ready, "protocol", "krun.broker.v1");
    krun_posix::json_kv_str(ready, "backend", "knix");
    krun_posix::json_kv_bool(ready, "zeroHv", true);
    krun_posix::json_kv_int(ready, "pid", getpid());
    krun_posix::json_kv_int(ready, "poolSlots", st.max_jobs_limit);
    let linux_host = krun_posix::is_linux();
    let pty_host = linux_host || krun_posix::is_macos();
    let sci_ready = krun_sci_env::is_sci_overlay_mount(krun_machine::fs_view(st.machine.ro_block_guest));
    var userland: u8[>..] = [];
    var py: u8[>..] = [];
    let selected_guest = guest_root(userland);
    let has_guest_py3 = (linux_host && os::file_exists("/usr/bin/python3")) ||
        (selected_guest && guest_executable(userland[..],"python3",py));
    krun_posix::json_kv_bool(ready, "seccompEnabled", linux_host);
    krun_posix::json_kv_bool(ready, "cgroupV2", linux_host);
    krun_posix::json_kv_bool(ready, "pidNamespaceIsolation", linux_host);
    krun_posix::json_kv_bool(ready, "loopbackNetnsIsolated", linux_host);
    krun_posix::json_kv_bool(ready, "seatbeltEnabled", krun_posix::is_macos());
    krun_posix::json_kv_bool(ready, "appContainerEnabled", false);
    krun_posix::json_kv_bool(ready, "ptySupported", pty_host);
    krun_posix::json_kv_bool(ready, "sciComputeReady", sci_ready);
    krun_posix::json_kv_bool(ready, "managedServices", true);
    krun_posix::json_kv_bool(ready, "fuseBinaryFrames", true);
    krun_posix::json_kv_bool(ready, "inlineWorkspaceIo", true);
    krun_posix::json_kv_bool(ready, "sshAgent", st.ssh_proxy_sock.len > 0);
    krun_posix::json_kv_bool(ready, "sshAgentForwarding", st.ssh_proxy_sock.len > 0);
    if selected_guest {
        let has_bash = guest_executable(userland[..],"bash",py);
        ready.append(",\"guestTools\":{");
        krun_posix::json_kv_str(ready, "shell", if has_bash { "/bin/bash" } else { "/bin/sh" }, false);
        krun_posix::json_kv_bool(ready, "bash", has_bash);
        krun_posix::json_kv_bool(ready, "python3", has_guest_py3);
        for tool in ["node","git","npm","uv"] {
            var location: u8[>..] = [];
            krun_posix::json_kv_bool(ready,tool,guest_executable(userland[..],tool,location));
        }
        ready.append(",\"sci\":[");
        if sci_ready {
            let root = krun_machine::fs_view(st.machine.ro_block_src);
            if root.len > 0 && os::is_dir(root) {
                var first_pkg = true;
                for pkg in ["numpy","scipy","pandas","matplotlib","sklearn","sympy","statsmodels","h5py","openpyxl","networkx"] {
                    let init = str(root,"/site-packages/",pkg,"/__init__.py");
                    if os::file_exists(init[..]) {
                        if !first_pkg { ready.push(44); }
                        json::format_string(ready,pkg);
                        first_pkg = false;
                    }
                }
            }
        }
        ready.append("],\"knix\":true}");
    } else {
        ready.append(",\"guestTools\":{\"shell\":\"/bin/sh\",\"python3\":");
        ready.append(if has_guest_py3 { "true" } else { "false" });
        ready.append(",\"knix\":true}");
    }
    ready.append(",\"capabilities\":[\"broker_exec\",\"broker_cancel\",\"session\",\"service\",\"mount_workspace\",\"unmount_workspace\",\"net_policy_update\",\"unbounded_timeout\",\"clock_sync\",\"health\",\"reclaim\",\"ssh_agent\",\"knix_elf\",\"sci_compute\",\"oci_runtime\"]}");
    send_event(ready[..]);

    var frame: u8[>..] = [];
    var should_exit = false;
    while !should_exit && krun_posix::c_broker_stopping() == 0 {
        poll_active_work(st);
        let timeout_ms: i32 = if has_active_work(st) { 2 }
                              else if has_idle_burst_workers(st) { 50 }
                              else { -1 };
        let pr = krun_posix::c_broker_poll(0, timeout_ms);
        if pr < 0 || krun_posix::c_broker_stopping() != 0 { break; }
        if pr == 0 || pr == 2 { continue; }
        if !krun_posix::read_be32_frame(0, frame) { break; }
        handle_frame(st, frame[..], should_exit);
    }
    if !cleanup_broker(st) {
        write_stderr("krun-vm: cannot persist broker shutdown\n"); return 1;
    }
    return 0;
}
