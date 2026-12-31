namespace krun_cri_transport;

import std;
import sdks.k.krun_client;
import .cri_client_native;
import sdks.k.wire;
import os;
import json;
import src.domain.cri;
import src.infrastructure.posix;
import src.infrastructure.cri_net;
import src.infrastructure.cri_store;
import src.infrastructure.cri_stream;
import src.application.cri_gateway;

fn h2_send_frame(fd: i32, ftype: u8, flags: u8, sid: u32, payload: const u8[:]) -> bool {
    var hdr: u8[>..] = [];
    if !krun_cri::h2_encode_frame_header(hdr, payload.len as u32, ftype, flags, sid) { return false; }
    if !krun_posix::write_all_fd(fd, hdr[..]) { return false; }
    if payload.len > 0 { return krun_posix::write_all_fd(fd, payload); }
    return true;
}

fn h2_send_settings(fd: i32, max_streams: i64 = 32) -> bool {
    // SETTINGS: HEADER_TABLE_SIZE(1)=0 (stateless HPACK across frames),
    // MAX_CONCURRENT_STREAMS(3)=max_streams, INITIAL_WINDOW_SIZE(4)=1048576, MAX_FRAME_SIZE(5)=1048576
    let ms = max_streams as u32;
    var p: u8[24] = [
        0, 1, 0, 0, 0, 0,
        0, 3, ((ms >> 24) & 0xff) as u8, ((ms >> 16) & 0xff) as u8, ((ms >> 8) & 0xff) as u8, (ms & 0xff) as u8,
        0, 4, 0, 16, 0, 0,
        0, 5, 0, 16, 0, 0,
    ];
    return h2_send_frame(fd, krun_cri::H2_SETTINGS, 0, 0, p[..]);
}

fn h2_send_window_update(fd: i32, sid: u32, inc: u32) -> bool {
    var p: u8[4] = [
        ((inc >> 24) & 0x7f) as u8,
        ((inc >> 16) & 0xff) as u8,
        ((inc >> 8) & 0xff) as u8,
        (inc & 0xff) as u8,
    ];
    return h2_send_frame(fd, krun_cri::H2_WINDOW_UPDATE, 0, sid, p[..]);
}

fn h2_send_grpc_response(fd: i32, sid: u32, grpc_status: i32, grpc_msg: const u8[:], pb_resp: const u8[:]) -> bool {
    var hdr_blk: u8[>..] = [];
    krun_cri::hpack_encode_grpc_resp_headers(hdr_blk);
    if !h2_send_frame(fd, krun_cri::H2_HEADERS, krun_cri::H2_FLAG_END_HEADERS, sid, hdr_blk[..]) {
        return false;
    }
    if grpc_status == 0 {
        var gframe: u8[>..] = [];
        let _ = krun_cri::grpc_encode_frame(gframe, pb_resp);
        // Chunk DATA into <=16384B frames (RFC 7540 guaranteed default client max frame size)
        var off: i64 = 0;
        while off < gframe.len {
            let rem = gframe.len - off;
            let chunk = if rem > 16384 { 16384 } else { rem };
            if !h2_send_frame(fd, krun_cri::H2_DATA, 0, sid, gframe[off..(off + chunk)]) { return false; }
            off += chunk;
        }
    }
    var trl_blk: u8[>..] = [];
    krun_cri::hpack_encode_grpc_trailers(grpc_status, grpc_msg, trl_blk);
    return h2_send_frame(fd, krun_cri::H2_HEADERS, krun_cri::H2_FLAG_END_STREAM | krun_cri::H2_FLAG_END_HEADERS, sid, trl_blk[..]);
}

let H2_MAX_STREAMS_CAP: i64 = 128;
let H2_PATH_CAP: i64 = 256;
let H2_HDR_CAP: i64 = 8192;
let H2_DATA_CAP: i64 = 262144; // 256 KiB per concurrent stream (supports large ConfigMaps/Envs)
let H2_DYN_SLOT_CAP: i64 = 8192;
let MAX_H2_CONNS: i64 = 256;
let MAX_ASYNC_JOBS: i64 = 128;
let MAX_JOB_WAITERS: i64 = 64;
let JOB_KEY_CAP: i64 = 256;
let ASYNC_SMALL_CAP: i64 = 65536; // 64 KiB per slot for Create/Start/Stop/Remove/Pull replies
let ASYNC_REPLY_CAP: i64 = 16777216; // 16 MiB per slot reserved exclusively for ExecSync replies

// Per-connection serialized RFC 7541 HPACK dynamic table state (lazy-grown, 0 bytes when empty).
root struct H2DynPool {
    max_size: i64[256] = [4096; 256],
    used: i64[256] = [0; 256],
    buf: u8[>..] = [],
}

fn h2_dyn_clear(p: H2DynPool&, slot: i64) {
    p.max_size[slot] = 4096;
    p.used[slot] = 0;
}

fn h2_dyn_load(p: const H2DynPool&, slot: i64, dt: krun_cri::HpackDynTable&) {
    krun_cri::hpack_dyn_set_max(dt, p.max_size[slot]);
    let u = p.used[slot];
    if u <= 0 { return; }
    let base = slot * H2_DYN_SLOT_CAP;
    var off: i64 = 0;
    while off + 8 <= u {
        let nlen = get_u32_be(p.buf[..], base + off) as i64;
        let vlen = get_u32_be(p.buf[..], base + off + 4) as i64;
        off += 8;
        if nlen < 0 || vlen < 0 || off + nlen + vlen > u { break; }
        krun_cri::hpack_dyn_add(dt, p.buf[(base + off)..(base + off + nlen)],
                                p.buf[(base + off + nlen)..(base + off + nlen + vlen)]);
        off += nlen + vlen;
    }
}

fn h2_dyn_save(p: H2DynPool&, slot: i64, dt: const krun_cri::HpackDynTable&) {
    p.max_size[slot] = dt.max_size;
    p.used[slot] = 0;
    if dt.head >= dt.ns.len { return; }
    var tmp: u8[>..] = [];
    for i in dt.head..dt.ns.len {
        let nlen = dt.ne[i] - dt.ns[i];
        let vlen = dt.ve[i] - dt.vs[i];
        if tmp.len + 8 + nlen + vlen > H2_DYN_SLOT_CAP { break; }
        put_u32_be(tmp, nlen as u32);
        put_u32_be(tmp, vlen as u32);
        tmp.append(dt.names[dt.ns[i]..dt.ne[i]]);
        tmp.append(dt.vals[dt.vs[i]..dt.ve[i]]);
    }
    if tmp.len > 0 {
        let base = slot * H2_DYN_SLOT_CAP;
        if p.buf.len < base + tmp.len { p.buf.resize(base + tmp.len, 0); }
        for i in tmp.len { p.buf[base + i] = tmp[i]; }
        p.used[slot] = tmp.len;
    }
}

root struct H2StreamTable {
    limit: i64 = 32,
    active: bool[128] = [false; 128],
    sid: u32[128] = [0; 128],
    headers_done: bool[128] = [false; 128],
    path_len: i64[128] = [0; 128],
    hdr_len: i64[128] = [0; 128],
    data_len: i64[128] = [0; 128],
    path_pool: u8[>..] = [],
    hdr_pool: u8[>..] = [],
    data_pool: u8[>..] = [],
}

// Single-writer Async Worker Job Table (PullImage single-flight, ExecSync, StopContainer).
// Workers run in forked child processes and stream framed completion over non-blocking pipes into poll().
root struct AsyncJobTable {
    job_limit: i64 = 32,
    waiter_limit: i64 = 32,
    reply_pool: u8[>..] = [],
    exec_pool: u8[>..] = [],
    reply_len: i64[128] = [0; 128],
    active: bool[128] = [false; 128],
    rfd: i32[128] = [-1; 128],
    pid: i32[128] = [-1; 128],
    is_pull: bool[128] = [false; 128],
    is_exec: bool[128] = [false; 128],
    key_len: i64[128] = [0; 128],
    key_pool: u8[>..] = [],
    n_waiters: i64[128] = [0; 128],
    w_fds: i32[>..] = [],   // [job * MAX_JOB_WAITERS + w]
    w_sids: u32[>..] = [],
}

fn async_jobs_init(aj: AsyncJobTable&, max_jobs: i64 = 32, max_waiters: i64 = 32) {
    aj.job_limit = if max_jobs <= 0 { 32 } else if max_jobs > MAX_ASYNC_JOBS { MAX_ASYNC_JOBS } else { max_jobs };
    aj.waiter_limit = if max_waiters <= 0 { 32 } else if max_waiters > MAX_JOB_WAITERS { MAX_JOB_WAITERS } else { max_waiters };
    for i in MAX_ASYNC_JOBS {
        aj.active[i] = false; aj.rfd[i] = -1; aj.pid[i] = -1;
        aj.is_pull[i] = false; aj.is_exec[i] = false; aj.key_len[i] = 0; aj.reply_len[i] = 0; aj.n_waiters[i] = 0;
    }
    aj.w_fds.resize(aj.job_limit * MAX_JOB_WAITERS, -1);
    aj.w_sids.resize(aj.job_limit * MAX_JOB_WAITERS, 0);
    aj.key_pool.resize(aj.job_limit * JOB_KEY_CAP, 0);
}

fn async_job_add_waiter(aj: AsyncJobTable&, jidx: i64, fd: i32, sid: u32) -> bool {
    if !krun_cri::can_admit_slot(aj.n_waiters[jidx], aj.waiter_limit, MAX_JOB_WAITERS) { return false; }
    let off = jidx * MAX_JOB_WAITERS + aj.n_waiters[jidx];
    aj.w_fds[off] = fd;
    aj.w_sids[off] = sid;
    aj.n_waiters[jidx] += 1;
    return true;
}

fn async_job_detach_fd(aj: AsyncJobTable&, closed_fd: i32) {
    for i in aj.job_limit {
        if !aj.active[i] { continue; }
        for w in aj.n_waiters[i] {
            let off = i * MAX_JOB_WAITERS + w;
            if aj.w_fds[off] == closed_fd { aj.w_fds[off] = -1; }
        }
    }
}

fn async_find_pull(aj: const AsyncJobTable&, img_ref: const u8[:]) -> i64 {
    if img_ref.len == 0 || img_ref.len > JOB_KEY_CAP { return -1; }
    for i in aj.job_limit {
        if aj.active[i] && aj.is_pull[i] && aj.key_len[i] == img_ref.len {
            let base = i * JOB_KEY_CAP;
            if aj.key_pool[base..(base + img_ref.len)] == img_ref { return i; }
        }
    }
    return -1;
}

fn extract_pull_image_ref(req: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var pos: i64 = 0;
    while pos < req.len {
        let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
        if !ok { return false; }
        pos = np;
        if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
            let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
            if !ok2 { return false; }
            var sp = s;
            while sp < s + l {
                let sf, swt, snp, sok = krun_cri::pb_read_tag(req, sp, s + l);
                if !sok { break; }
                sp = snp;
                if sf == 1 && swt == krun_cri::PB_WIRE_BYTES {
                    let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, sp, s + l);
                    if vok { out.append(req[vs..(vs + vl)]); return out.len > 0; }
                    sp = vn;
                } else {
                    let vn, _ = krun_cri::pb_skip_field(req, sp, s + l, swt, 2);
                    sp = vn;
                }
            }
            pos = n2;
        } else {
            let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
            if !ok2 { return false; }
            pos = n2;
        }
    }
    return false;
}

fn put_u32_be(out: u8[>..]&, v: u32) {
    out.push(((v >> 24) & 0xff) as u8);
    out.push(((v >> 16) & 0xff) as u8);
    out.push(((v >> 8) & 0xff) as u8);
    out.push((v & 0xff) as u8);
}

fn get_u32_be(b: const u8[:], off: i64) -> u32 {
    return ((b[off] as u32) << 24) | ((b[off + 1] as u32) << 16) |
           ((b[off + 2] as u32) << 8) | b[off + 3];
}

fn is_async_cri_rpc(path: const u8[:]) -> bool {
    return path == "/runtime.v1.ImageService/PullImage" ||
           path == "/runtime.v1.RuntimeService/ExecSync" ||
           path == "/runtime.v1.RuntimeService/CreateContainer" ||
           path == "/runtime.v1.RuntimeService/StartContainer" ||
           path == "/runtime.v1.RuntimeService/StopContainer" ||
           path == "/runtime.v1.RuntimeService/RemoveContainer";
}

// Dispatch either synchronously (fast control-plane RPCs < 1ms) or via non-blocking async worker pipe.
fn h2_dispatch_rpc(gw: krun_cri_gateway::CriGateway&, stoks: krun_cri_stream::StreamTokenTable&,
                   aj: AsyncJobTable&, fd: i32, sid: u32, path: const u8[:], req_pb: const u8[:]) -> bool {
    if is_async_cri_rpc(path) && (krun_posix::is_linux() || krun_posix::is_macos()) {
        let is_pull = path == "/runtime.v1.ImageService/PullImage";
        var pull_ref: u8[>..] = [];
        if is_pull && extract_pull_image_ref(req_pb, pull_ref) {
            let existing = async_find_pull(aj, pull_ref[..]);
            if existing >= 0 {
                if async_job_add_waiter(aj, existing, fd, sid) {
                    return true; // Single-flight deduplicated! Zero extra download/unpack.
                }
                return h2_send_grpc_response(fd, sid, 8, "pull waiter queue saturated", "");
            }
        }
        var jslot: i64 = -1;
        for i in aj.job_limit { if !aj.active[i] { jslot = i; break; } }
        if jslot < 0 {
            return h2_send_grpc_response(fd, sid, 8, "async CRI worker pool exhausted", "");
        }
        if jslot >= 0 {
            var rfd: i32 = -1; var wfd: i32 = -1;
            let gateway_pid = getpid();
            if path == "/runtime.v1.RuntimeService/CreateContainer" { gw.seq += 1; }
            let pid = krun_posix::c_async_fork_pipe(-1, rfd, wfd);
            if pid == 0 {
                if is_pull { krun_posix::bind_pull_owner(gateway_pid); }
                var resp_pb: u8[>..] = []; var emsg: u8[>..] = [];
                let st = krun_cri_gateway::gw_handle_cri_rpc(gw, stoks, path, req_pb, resp_pb, emsg);
                var pkt: u8[>..] = [];
                put_u32_be(pkt, st as u32);
                put_u32_be(pkt, emsg.len as u32);
                put_u32_be(pkt, resp_pb.len as u32);
                pkt.append(emsg[..]);
                pkt.append(resp_pb[..]);
                let _ = krun_posix::write_all_fd(wfd, pkt[..]);
                let _ = krun_posix::c_close(wfd);
                krun_posix::c_fast_exit(0);
            }
            if pid > 0 {
                aj.active[jslot] = true;
                aj.rfd[jslot] = rfd;
                aj.pid[jslot] = pid;
                aj.is_pull[jslot] = is_pull && pull_ref.len > 0 && pull_ref.len <= JOB_KEY_CAP;
                aj.is_exec[jslot] = path == "/runtime.v1.RuntimeService/ExecSync";
                aj.key_len[jslot] = 0;
                if aj.is_pull[jslot] {
                    let base = jslot * JOB_KEY_CAP;
                    for k in pull_ref.len { aj.key_pool[base + k] = pull_ref[k]; }
                    aj.key_len[jslot] = pull_ref.len;
                }
                aj.n_waiters[jslot] = 0;
                let _ = async_job_add_waiter(aj, jslot, fd, sid);
                return true;
            }
        }
    }
    var resp_pb: u8[>..] = []; var emsg: u8[>..] = [];
    let prev = gw.jobs.len;
    let st = krun_cri_gateway::gw_handle_cri_rpc(gw, stoks, path, req_pb, resp_pb, emsg);
    if krun_posix::is_windows() && st == 0 && gw.jobs.len == prev+1 && gw.jobs[prev].launching {
        gw.jobs[prev].reply_fd = fd;
        gw.jobs[prev].reply_stream = sid;
        return true;
    }
    return h2_send_grpc_response(fd, sid, st, emsg[..], resp_pb[..]);
}

fn poll_windows_launches(gw: krun_cri_gateway::CriGateway&) {
    for i in gw.jobs.len {
        if !gw.jobs[i].launching { continue; }
        let status = krun_posix::c_check_cri_job(gw.jobs[i].jid,0);
        if status == 0 { continue; }
        let fd = gw.jobs[i].reply_fd;
        let sid = gw.jobs[i].reply_stream;
        gw.jobs[i].reply_fd = -1;
        let ok = krun_cri_gateway::finish_windows_start(gw.state_dir[..],gw.jobs[i],status > 0);
        if fd >= 0 {
            if ok { let _ = h2_send_grpc_response(fd,sid,0,"",""); }
            else { let _ = h2_send_grpc_response(fd,sid,13,"knix job launch failed",""); }
        }
    }
}

fn detach_windows_launches(gw: krun_cri_gateway::CriGateway&, fd: i32) {
    for i in gw.jobs.len {
        if gw.jobs[i].reply_fd == fd { gw.jobs[i].reply_fd = -1; }
    }
}

fn async_job_complete(aj: AsyncJobTable&, jslot: i64) {
    let rfd = aj.rfd[jslot];
    // A readable nonblocking pipe can contain only a prefix of a reply.
    // Consume one bounded chunk per poll so other jobs keep making progress.
    var chunk: u8[65536] = [0; 65536];
    let n = krun_posix::c_read(rfd, chunk[0], 65536);
    if n < 0 { return; }
    let use_exec = aj.is_exec[jslot];
    let cap: i64 = if use_exec { ASYNC_REPLY_CAP } else { ASYNC_SMALL_CAP };
    let start = jslot * cap;
    let fits = if use_exec {
        h2_append(aj.exec_pool, aj.reply_len[..], jslot, cap, chunk[..n])
    } else {
        h2_append(aj.reply_pool, aj.reply_len[..], jslot, cap, chunk[..n])
    };
    let received = aj.reply_len[jslot];
    var st: i32 = 13;
    var emsg: u8[>..] = []; var resp_pb: u8[>..] = [];
    if received < 12 {
        if n > 0 { return; }
        emsg.append("async worker crashed or closed pipe");
    } else {
        let pool: const u8[:] = if use_exec { aj.exec_pool[..] } else { aj.reply_pool[..] };
        let mlen = get_u32_be(pool[start..(start+12)], 4) as i64;
        let plen = get_u32_be(pool[start..(start+12)], 8) as i64;
        let expected = 12 + mlen + plen;
        if !fits || mlen > 65536 || plen > (cap - 12) || received > expected || (n == 0 && received < expected) {
            emsg.append("truncated or oversized async worker response");
        } else if received < expected {
            return;
        } else {
            st = get_u32_be(pool[start..(start+12)], 0) as i32;
            emsg.append(pool[(start+12)..(start+12+mlen)]);
            resp_pb.append(pool[(start+12+mlen)..(start+expected)]);
        }
    }
    aj.reply_len[jslot] = 0;
    aj.is_exec[jslot] = false;
    if rfd >= 0 { let _ = krun_posix::c_close(rfd); }
    var ec: i32 = 0;
    if aj.pid[jslot] > 0 { let _ = krun_posix::c_waitpid_nonblock(aj.pid[jslot], ec); }
    for w in aj.n_waiters[jslot] {
        let off = jslot * MAX_JOB_WAITERS + w;
        let wfd = aj.w_fds[off];
        if wfd >= 0 {
            let _ = h2_send_grpc_response(wfd, aj.w_sids[off], st, emsg[..], resp_pb[..]);
        }
        aj.w_fds[off] = -1;
        aj.w_sids[off] = 0;
    }
    aj.active[jslot] = false;
    aj.rfd[jslot] = -1;
    aj.pid[jslot] = -1;
    aj.is_pull[jslot] = false;
    aj.key_len[jslot] = 0;
    aj.n_waiters[jslot] = 0;
}

fn h2_clear_slot(t: H2StreamTable&, idx: i64) {
    t.active[idx] = false; t.sid[idx] = 0; t.headers_done[idx] = false;
    t.path_len[idx] = 0; t.hdr_len[idx] = 0; t.data_len[idx] = 0;
}

fn h2_any_active(t: const H2StreamTable&) -> bool {
    for i in t.limit { if t.active[i] { return true; } }
    return false;
}

fn h2_find_stream(t: const H2StreamTable&, sid: u32) -> i64 {
    for i in t.limit { if t.active[i] && t.sid[i] == sid { return i; } }
    return -1;
}

fn h2_alloc_stream(t: H2StreamTable&, sid: u32) -> i64 {
    let existing = h2_find_stream(t, sid);
    if existing >= 0 { h2_clear_slot(t, existing); return existing; }
    for i in t.limit {
        if !t.active[i] { h2_clear_slot(t, i); return i; }
    }
    return -1;
}

// Each drain starts with empty vectors. Grow only through the last byte
// received, so forked supervisors do not inherit 8 MiB of zeroed payloads.
// A stream may reuse its slot, but may only expose its current prefix.
fn h2_append(pool: u8[>..]&, lengths: i64[:], idx: i64, cap: i64, src: const u8[:]) -> bool {
    let used = lengths[idx];
    if src.len > cap - used { return false; }
    let start = idx * cap + used;
    let end = start + src.len;
    if pool.len < end { pool.resize(end,0); }
    for i in src.len { pool[start+i] = src[i]; }
    lengths[idx] = used + src.len;
    return true;
}

fn h2_finish_headers(t: H2StreamTable&, idx: i64, dt: krun_cri::HpackDynTable&) -> bool {
    var meth: u8[>..] = []; var path: u8[>..] = []; var ctype: u8[>..] = [];
    let start = idx * H2_HDR_CAP;
    let encoded = t.hdr_pool[start..start+t.hdr_len[idx]];
    if !krun_cri::hpack_decode_request_headers(encoded,dt,meth,path,ctype) ||
       !h2_append(t.path_pool,t.path_len[..],idx,H2_PATH_CAP,path[..]) { return false; }
    t.headers_done[idx] = true;
    return true;
}

// Drain all currently-ready HTTP/2 frames on an established h2c connection (supports 32 concurrent streams).
// Returns false if the peer closed/errored/sent GOAWAY (caller should close fd).
fn h2c_drain_ready(gw: krun_cri_gateway::CriGateway&, stoks: krun_cri_stream::StreamTokenTable&,
                   aj: AsyncJobTable&, dt: krun_cri::HpackDynTable&, fd: i32, max_streams: i64 = 32) -> bool {
    let eff_lim = if max_streams <= 0 { 32 } else if max_streams > H2_MAX_STREAMS_CAP { H2_MAX_STREAMS_CAP } else { max_streams };
    var stbl = H2StreamTable { limit: eff_lim };
    var fhdr_raw: u8[9] = [0; 9];
    var fpayload: u8[>..] = [];

    while true {
        // If no partial RPC is in-flight and no more bytes are buffered, yield back to main poll loop!
        if !h2_any_active(stbl) && krun_posix::poll_readable_fd(fd, 0) <= 0 {
            return true;
        }
        if !krun_posix::read_exact_fd(fd, fhdr_raw[..]) { return false; }
        let fh, ok = krun_cri::h2_parse_frame_header(fhdr_raw[..]);
        if !ok { return false; }

        fpayload.clear();
        if fh.length > 0 {
            fpayload.resize(fh.length as i64, 0);
            if !krun_posix::read_exact_fd(fd, fpayload[..]) { return false; }
        }

        if fh.ftype == krun_cri::H2_SETTINGS {
            if (fh.flags & krun_cri::H2_FLAG_ACK) == 0 {
                if !h2_send_frame(fd, krun_cri::H2_SETTINGS, krun_cri::H2_FLAG_ACK, 0, "") { return false; }
            }
            continue;
        }
        if fh.ftype == krun_cri::H2_PING {
            if (fh.flags & krun_cri::H2_FLAG_ACK) == 0 && fpayload.len == 8 {
                if !h2_send_frame(fd, krun_cri::H2_PING, krun_cri::H2_FLAG_ACK, 0, fpayload[..]) { return false; }
            }
            continue;
        }
        if fh.ftype == krun_cri::H2_WINDOW_UPDATE || fh.ftype == krun_cri::H2_PRIORITY {
            continue;
        }
        if fh.ftype == krun_cri::H2_RST_STREAM {
            let idx = h2_find_stream(stbl, fh.stream_id);
            if idx >= 0 { h2_clear_slot(stbl, idx); }
            continue;
        }
        if fh.ftype == krun_cri::H2_GOAWAY {
            return false;
        }

        if fh.ftype == krun_cri::H2_HEADERS {
            if fh.stream_id == 0 { return false; }
            var start: i64 = 0;
            var end: i64 = fpayload.len;
            if (fh.flags & krun_cri::H2_FLAG_PADDED) != 0 {
                if start >= end { return false; }
                let plen = fpayload[start] as i64;
                start += 1;
                if end - start < plen { return false; }
                end -= plen;
            }
            if (fh.flags & krun_cri::H2_FLAG_PRIORITY) != 0 {
                if end - start < 5 { return false; }
                start += 5;
            }
            let idx = h2_alloc_stream(stbl, fh.stream_id);
            if idx < 0 {
                let _ = h2_send_grpc_response(fd, fh.stream_id, 8, "MAX_CONCURRENT_STREAMS exceeded", "");
                continue;
            }
            stbl.active[idx] = true;
            stbl.sid[idx] = fh.stream_id;
            if !h2_append(stbl.hdr_pool,stbl.hdr_len[..],idx,H2_HDR_CAP,fpayload[start..end]) {
                let _ = h2_send_grpc_response(fd, fh.stream_id, 8, "header block too large", "");
                h2_clear_slot(stbl, idx);
                continue;
            }

            if (fh.flags & krun_cri::H2_FLAG_END_HEADERS) != 0 && !h2_finish_headers(stbl,idx,dt) {
                let _ = h2_send_grpc_response(fd,fh.stream_id,3,"HPACK decode error","");
                h2_clear_slot(stbl,idx);
                continue;
            }
            if (fh.flags & krun_cri::H2_FLAG_END_STREAM) != 0 {
                let _ = h2_send_grpc_response(fd,fh.stream_id,3,"missing unary gRPC message","");
                h2_clear_slot(stbl,idx);
            }
            continue;
        }

        if fh.ftype == krun_cri::H2_CONTINUATION {
            if fh.stream_id == 0 { return false; }
            let idx = h2_find_stream(stbl, fh.stream_id);
            if idx >= 0 {
                if stbl.headers_done[idx] { return false; }
                if !h2_append(stbl.hdr_pool,stbl.hdr_len[..],idx,H2_HDR_CAP,fpayload[..]) {
                    let _ = h2_send_grpc_response(fd, stbl.sid[idx], 8, "header block too large", "");
                    h2_clear_slot(stbl, idx);
                    continue;
                }
                if (fh.flags & krun_cri::H2_FLAG_END_HEADERS) != 0 && !h2_finish_headers(stbl,idx,dt) {
                    let _ = h2_send_grpc_response(fd,fh.stream_id,3,"HPACK decode error","");
                    h2_clear_slot(stbl,idx);
                }
            }
            continue;
        }

        if fh.ftype == krun_cri::H2_DATA {
            if fh.stream_id == 0 { return false; }
            if fh.length > 0 {
                let _ = h2_send_window_update(fd, 0, fh.length);
                let _ = h2_send_window_update(fd, fh.stream_id, fh.length);
            }
            var start: i64 = 0;
            var end: i64 = fpayload.len;
            if (fh.flags & krun_cri::H2_FLAG_PADDED) != 0 {
                if start >= end { return false; }
                let plen = fpayload[start] as i64;
                start += 1;
                if end - start < plen { return false; }
                end -= plen;
            }
            let idx = h2_find_stream(stbl, fh.stream_id);
            if idx >= 0 {
                if !stbl.headers_done[idx] { return false; }
                if !h2_append(stbl.data_pool,stbl.data_len[..],idx,H2_DATA_CAP,fpayload[start..end]) {
                    let _ = h2_send_grpc_response(fd, stbl.sid[idx], 8, "gRPC payload too large", "");
                    h2_clear_slot(stbl, idx);
                    continue;
                }
                if (fh.flags & krun_cri::H2_FLAG_END_STREAM) != 0 {
                    let db = idx * H2_DATA_CAP;
                    let dlen = stbl.data_len[idx];
                    let _, mlen, gok = krun_cri::grpc_parse_frame_header(stbl.data_pool[db..db+dlen]);
                    if !gok || 5 + (mlen as i64) != dlen {
                        let _ = h2_send_grpc_response(fd, stbl.sid[idx], 3, "invalid gRPC DATA frame", "");
                        h2_clear_slot(stbl, idx);
                        continue;
                    }
                    let pb_off = idx * H2_PATH_CAP;
                    if !h2_dispatch_rpc(gw, stoks, aj, fd, stbl.sid[idx], stbl.path_pool[pb_off..(pb_off + stbl.path_len[idx])], stbl.data_pool[db+5..db+dlen]) { return false; }
                    h2_clear_slot(stbl, idx);
                }
            }
            continue;
        }
    }
    return true;
}

fn h2c_accept_handshake(fd: i32, max_streams: i64 = 32) -> bool {
    let _ = krun_posix::c_socket_set_timeouts(fd, 30000, 30000);
    var pre: u8[24] = [0; 24];
    if !krun_posix::read_exact_fd(fd, pre[..]) { return false; }
    if pre[..] != krun_cri::H2_PREFACE { return false; }
    if !h2_send_settings(fd, max_streams) { return false; }
    let _ = h2_send_window_update(fd, 0, 1048576);
    return true;
}

fn check_peer_acl(state_dir: const u8[:], cfd: i32, own_uid: i32, allowed_uid: i32, allowed_gid: i32) -> bool {
    var puid: i32 = -1; var pgid: i32 = -1; var ppid: i32 = -1;
    if !krun_posix::unix_peer_cred(cfd, puid, pgid, ppid) {
        // Fail closed when SO_PEERCRED/getpeereid is unavailable on Unix
        krun_cri_store::append_audit_event(state_dir, "PeerDenied", "unknown", "peer_cred_unavailable");
        return false;
    }
    let eff_uid: i32 = if allowed_uid >= 0 { allowed_uid } else { own_uid };
    if krun_cri::is_peer_authorized(puid, pgid, true, eff_uid, allowed_gid) || (own_uid >= 0 && puid == own_uid) {
        return true;
    }
    krun_cri_store::append_audit_event(state_dir, "PeerDenied", str("uid=", puid, ",gid=", pgid), str("pid=", ppid));
    return false;
}

fn start_dns(gw: krun_cri_gateway::CriGateway&, config: const u8[:], key: u8[>..]&) -> bool {
    var colon: i64 = 0;
    while colon < config.len && config[colon] != ':' { colon += 1; }
    var ip: u32 = 0;
    if colon >= config.len || !krun_cri::parse_ipv4_u32(config[..colon],ip) { return false; }
    let port, valid = krun_knix::parse_dec_i32(config[colon+1..]);
    if gw.prefix < 1 || gw.prefix > 30 { return false; }
    let mask: u32 = 0xffffffff << ((32-gw.prefix) as u32);
    if !valid || port <= 0 || port > 65535 || (ip & mask) == gw.net_u32 ||
       ip >> 24 == 127 || ip >> 24 == 0 || ip >> 24 >= 224 { return false; }
    if !krun_cri_gateway::ensure_network(gw) { return false; }
    key = krun_cri_net::route(gw.network[..],ip,"00000000000000000000000000000000");
    if !krun_cri_net::manage_directory(key[..],1) && !krun_cri_net::manage_directory(key[..],0) { return false; }
    var path = krun_cri_net::directory(key[..]);
    path.push(0);
    return krun_posix::c_dns_start(path[0],port) == 0;
}

fn start_api_proxy(gw: krun_cri_gateway::CriGateway&, config: const u8[:], key: u8[>..]&) -> bool {
    var colon: i64 = 0;
    while colon < config.len && config[colon] != ':' { colon += 1; }
    var ip: u32 = 0;
    if colon >= config.len || !krun_cri::parse_ipv4_u32(config[..colon],ip) { return false; }
    let port, valid = krun_knix::parse_dec_i32(config[colon+1..]);
    if gw.prefix < 1 || gw.prefix > 30 { return false; }
    let mask: u32 = 0xffffffff << ((32-gw.prefix) as u32);
    if !valid || port <= 0 || port > 65535 || (ip & mask) == gw.net_u32 ||
       ip >> 24 == 127 || ip >> 24 == 0 || ip >> 24 >= 224 { return false; }
    if !krun_cri_gateway::ensure_network(gw) { return false; }
    key = krun_cri_net::route(gw.network[..],ip,"00000000000000000000000000000000");
    if !krun_cri_net::manage_directory(key[..],1) && !krun_cri_net::manage_directory(key[..],0) { return false; }
    var path = krun_cri_net::directory(key[..]);
    path.push(0);
    return krun_posix::c_api_start(path[0],port) == 0;
}

struct OverlayRouteEntry {
    key: u8[..64] = "",
    vip: u32 = 0,
    vport: i32 = 0,
    hip: u8[..31] = "",
    hport: i32 = 0,
    flags: i32 = 0,
    handle: i64 = 0,
    source_fd: i32 = -1,
    udp_fd: i32 = -1,
    has_udp: bool = false,
}

fn stop_overlay_bridge(route: OverlayRouteEntry&) {
    if route.udp_fd >= 0 {
        krun_cri_net::stop_udp_relay(route.key[..],route.vport,route.udp_fd,route.handle);
    } else if route.handle > 0 {
        let _ = krun_posix::c_vip_bridge_stop(route.handle);
    }
}

fn sync_overlay_routes(gw: krun_cri_gateway::CriGateway&, active: OverlayRouteEntry[>..]&, last_raw: u8[>..]&,
                       dns_key: const u8[:], api_key: const u8[:]) {
    if gw.state_dir.len == 0 || krun_posix::is_windows() { return; }
    let rpath = str(gw.state_dir[..], "/overlay-routes.txt");
    var raw: u8[>..] = [];
    if !os::read_file(rpath[..], raw) {
        if active.len == 0 { return; }
    }
    if raw[..] == last_raw[..] { return; }
    last_raw.clear();
    last_raw.append(raw[..]);

    var wanted: OverlayRouteEntry[>..] = [];
    var pos: i64 = 0;
    while pos < raw.len {
        var e = pos;
        while e < raw.len && raw[e] != 10 { e += 1; }
        let line = raw[pos..e];
        pos = e + 1;
        if line.len == 0 || line[0] == 35 { continue; }
        var s1: i64 = 0; while s1 < line.len && line[s1] != 32 { s1 += 1; }
        if s1 >= line.len { continue; }
        var s2 = s1 + 1; while s2 < line.len && line[s2] != 32 { s2 += 1; }
        if s2 >= line.len { continue; }
        var s3 = s2 + 1; while s3 < line.len && line[s3] != 32 { s3 += 1; }
        if s3 >= line.len { continue; }
        var s4 = s3 + 1; while s4 < line.len && line[s4] != 32 && line[s4] != 13 { s4 += 1; }
        var flags: i32 = 0;
        if s4 < line.len && line[s4] == 32 {
            var s5 = line.len;
            if s5 > s4 + 1 && line[s5 - 1] == 13 { s5 -= 1; }
            if line[s4 + 1..s5] == "src" { flags = 1; }
            else if line[s4 + 1..s5] == "udp" { flags = 2; }
            else if line[s4 + 1..s5] == "udpsrc" { flags = 3; }
        }
        var vip: u32 = 0;
        let vp, ok1 = krun_knix::parse_dec_i32(line[s1 + 1..s2]);
        let hp, ok2 = krun_knix::parse_dec_i32(line[s3 + 1..s4]);
        let hip = line[s2 + 1..s3];
        if !krun_cri::parse_ipv4_u32(line[..s1], vip) || !ok1 || !ok2 || vp <= 0 || vp > 65535 || hp <= 0 || hp > 65535 || hip.len == 0 || hip.len > 31 {
            continue;
        }
        if !krun_cri_gateway::ensure_network(gw) { continue; }
        let key = krun_cri_net::route(gw.network[..], vip, "00000000000000000000000000000000");
        // Directory cleanup removes every socket for a VIP. Never let the
        // overlay acquire a directory owned by a built-in proxy, even for
        // a different port. The legacy K3s DNS address also publishes .10.
        if key[..] == dns_key || key[..] == api_key ||
           (dns_key.len == 64 && dns_key[24..32] == "0a2b0002" && vip == 0x0a2b000a) {
            continue;
        }
        wanted.push(OverlayRouteEntry { key: key[..], vip: vip, vport: vp, hip: hip, hport: hp, flags: flags, handle: 0 });
    }

    // Reconcile a real UDP owner before publishing any source-only peer.
    for w in wanted.len {
        if wanted[w].flags != 1 { continue; }
        for u in wanted.len {
            if (wanted[u].flags == 2 || wanted[u].flags == 3) && wanted[u].vip == wanted[w].vip && wanted[u].vport == wanted[w].vport {
                wanted[w].has_udp = true;
                break;
            }
        }
    }

    // Stop removed or changed routes
    var keep: OverlayRouteEntry[>..] = [];
    for i in active.len {
        var found = false;
        for w in wanted.len {
            if wanted[w].vip == active[i].vip && wanted[w].vport == active[i].vport &&
               wanted[w].hip[..] == active[i].hip[..] && wanted[w].hport == active[i].hport &&
               wanted[w].flags == active[i].flags {
                wanted[w].handle = active[i].handle;
                active[i].has_udp = wanted[w].has_udp;
                if active[i].source_fd >= 0 && wanted[w].has_udp {
                    krun_cri_net::close_source_peer(active[i].key[..],active[i].vport,active[i].source_fd);
                    active[i].source_fd = -1;
                }
                found = true;
                break;
            }
        }
        if found {
            keep.push(active[i]);
        } else {
            if active[i].source_fd >= 0 { krun_cri_net::close_source_peer(active[i].key[..],active[i].vport,active[i].source_fd); }
            stop_overlay_bridge(active[i]);
            // Only remove the route directory if no other active route shares the same virtual IP
            var shared_ip = false;
            for w in wanted.len { if wanted[w].vip == active[i].vip { shared_ip = true; break; } }
            if !shared_ip && active[i].key.len == 64 {
                let _ = krun_cri_net::manage_directory(active[i].key[..], 2);
            }
        }
    }
    active.clear();
    for i in keep.len { active.push(keep[i]); }

    // Start newly added routes (never cache manifest as synced if any route failed to mount)
    var all_mounted = true;
    for w in wanted.len {
        if wanted[w].handle > 0 { continue; }
        if !krun_cri_net::manage_directory(wanted[w].key[..], 1) && !krun_cri_net::manage_directory(wanted[w].key[..], 0) {
            all_mounted = false;
            continue;
        }
        if active.len >= 2048 { all_mounted = false; continue; }
        if (wanted[w].flags == 2 || wanted[w].flags == 3) && krun_posix::is_linux() {
            var guest: i32 = -1;
            let relay = krun_cri_net::start_udp_relay(wanted[w].key[..],wanted[w].vport,wanted[w].hip[..],wanted[w].hport,guest, wanted[w].flags == 3);
            if relay > 0 {
                wanted[w].handle = relay;
                wanted[w].udp_fd = guest;
                active.push(wanted[w]);
            } else {
                all_mounted = false;
            }
            continue;
        }
        var dir = krun_cri_net::directory(wanted[w].key[..]);
        dir.push(0);
        var chost: u8[>..] = []; chost.append(wanted[w].hip[..]); chost.push(0);
        let h = krun_posix::c_vip_bridge_start(dir[0], wanted[w].vport, chost[0], wanted[w].hport, wanted[w].flags);
        if h > 0 {
            wanted[w].handle = h;
            active.push(wanted[w]);
        } else {
            all_mounted = false;
        }
    }
    if !all_mounted { last_raw.clear(); }
    if krun_posix::is_linux() {
        for i in active.len {
            if active[i].source_fd < 0 && krun_cri::needs_source_peer(active[i].flags,active[i].has_udp,active[i].handle > 0) {
                active[i].source_fd = krun_cri_net::open_source_peer(active[i].key[..],active[i].vport);
            }
        }
    }
}

fn stop_all_overlay_routes(active: OverlayRouteEntry[>..]&) {
    for i in active.len {
        if active[i].source_fd >= 0 { krun_cri_net::close_source_peer(active[i].key[..],active[i].vport,active[i].source_fd); }
        stop_overlay_bridge(active[i]);
        if active[i].key.len == 64 { let _ = krun_cri_net::manage_directory(active[i].key[..], 2); }
    }
    active.clear();
}

fn serve_cri_gateway(cri_sock: const u8[:],
                     state_dir: const u8[:], cidr: const u8[:],
                     socket_mode: u32 = 0x1b0, allowed_uid: i32 = -1, allowed_gid: i32 = -1,
                     stream_addr: const u8[:] = "127.0.0.1:0",
                     max_log_bytes: i64 = 10485760, max_log_files: i32 = 5,
                     capacity_tier: i32 = 0) -> i32 {
    var owner: i32 = 0;
    var parent: u8[>..] = [];
    if env("KRUN_CRI_PARENT",parent) {
        let pid, valid = krun_knix::parse_dec_i32(parent[..]);
        if !valid || pid <= 0 || pid != krun_posix::c_parent_pid() {
            write_stderr("krun cri serve: invalid parent\n");
            return 1;
        }
        owner = pid;
        let _ = unsetenv("KRUN_CRI_PARENT");
    }
    install_cancel_handlers();
    if owner > 0 && krun_posix::c_cri_install_stop() != 0 { return 1; }
    var cri_pdir: u8[>..] = [];
    krun_posix::parent_dir(cri_sock, cri_pdir);
    if !os::make_dir_all(state_dir) || (cri_pdir.len > 0 && !os::make_dir_all(cri_pdir[..])) { return 1; }
    var state_lock: i32 = -1;
    var socket_lock: i32 = -1;
    defer {
        if socket_lock >= 0 { let _ = krun_posix::c_close(socket_lock); }
        if state_lock >= 0 { let _ = krun_posix::c_close(state_lock); }
    }
    if state_dir.len > 0 {
        var path: u8[>..] = [];
        krun_posix::make_cstr(str(state_dir,"/.gateway.lock"),path);
        state_lock = krun_posix::c_cri_lock(path[0]);
        path.clear();
        krun_posix::make_cstr(str(cri_sock,".lock"),path);
        socket_lock = krun_posix::c_cri_lock(path[0]);
        path.clear();
        krun_posix::make_cstr(cri_sock,path);
        if state_lock < 0 || socket_lock < 0 || krun_posix::c_cri_prepare_socket(path[0]) != 0 {
            write_stderr("krun cri serve: state or socket unavailable\n");
            return 1;
        }
    }
    var gw = krun_cri_gateway::CriGateway {};
    var err: u8[>..] = [];
    if !krun_cri_gateway::gw_init(gw, state_dir, cidr, err) {
        write_stderr(str("krun cri serve init failed: ", err[..], "\n"));
        return 1;
    }
    gw.max_log_bytes = if krun_cri::validate_log_rotation_config(max_log_bytes, max_log_files) { max_log_bytes } else { 10485760 };
    gw.max_log_files = if krun_cri::validate_log_rotation_config(max_log_bytes, max_log_files) { max_log_files } else { 5 };
    defer { if gw.state_dir.len > 0 { krun_knix::shutdown_mux_if_idle(gw.state_dir[..]); } }

    let own_uid = krun_posix::c_getuid();
    let eff_mode: u32 = if socket_mode > 0 { socket_mode } else { 0x1b0 }; // default 0660

    let cri_lfd = krun_posix::unix_listen(cri_sock,false);
    if cri_lfd < 0 {
        write_stderr(str("krun cri serve: failed to bind CRI socket ", cri_sock, "\n"));
        return 1;
    }
    defer {
        let _ = krun_posix::c_close(cri_lfd);
        var cs: u8[>..] = []; krun_posix::make_cstr(cri_sock, cs);
        let _ = krun_posix::c_unlink(cs[0]);
    }
    let _ = krun_posix::chmod_path(cri_sock, eff_mode);

    var eff_tier = capacity_tier;
    var tier_env: u8[>..] = [];
    if eff_tier == 0 && env("KRUN_CAPACITY_TIER", tier_env) && tier_env.len > 0 {
        let pt, pok = krun_cri::parse_capacity_tier(tier_env[..]);
        if pok { eff_tier = pt; }
    }
    let cap_prof = krun_cri::capacity_profile_for_tier(eff_tier);

    // CRI Streaming Server (Exec PTY / Attach / PortForward)
    var stoks = krun_cri_stream::StreamTokenTable {};
    krun_cri_stream::token_table_init(stoks, cap_prof.max_stream_tokens);
    var stream_lfd: i32 = -1;
    if stream_addr.len > 0 && stream_addr != "off" {
        var colon: i64 = -1;
        for i in stream_addr.len { if stream_addr[i] == 58 { colon = i; } }
        let sip: const u8[:] = if colon > 0 { stream_addr[..colon] } else { "127.0.0.1" };
        var sport: i32 = 0;
        if colon >= 0 && colon + 1 < stream_addr.len {
            let pv, pok = krun_knix::parse_dec_i32(stream_addr[(colon + 1)..]);
            if pok && pv >= 0 && pv <= 65535 { sport = pv; }
        }
        var actual_port: i32 = 0;
        stream_lfd = krun_posix::tcp_listen(sip, sport, actual_port);
        if stream_lfd >= 0 && actual_port > 0 {
            gw.stream_base_url.clear();
            gw.stream_base_url.append("http://");
            gw.stream_base_url.append(sip);
            gw.stream_base_url.push(58);
            gw.stream_base_url.append(str(actual_port));
        }
    }
    defer { if stream_lfd >= 0 { let _ = krun_posix::c_close(stream_lfd); } }

    var dns: u8[>..] = []; var key: u8[>..] = [];
    if env("KRUN_DNS_PROXY",dns) && dns.len > 0 && !start_dns(gw,dns[..],key) {
        write_stderr("krun cri serve: cannot publish KRUN_DNS_PROXY (virtual IPv4:loopback port)\n");
        return 1;
    }
    defer if key.len > 0 {
        let _ = krun_posix::c_dns_stop();
        let _ = krun_cri_net::manage_directory(key[..],2);
    };
    var api_cfg: u8[>..] = []; var api_key: u8[>..] = [];
    if env("KRUN_API_PROXY",api_cfg) && api_cfg.len > 0 && !start_api_proxy(gw,api_cfg[..],api_key) {
        write_stderr("krun cri serve: cannot publish KRUN_API_PROXY (virtual IPv4:loopback port)\n");
        return 1;
    }
    defer if api_key.len > 0 {
        let _ = krun_posix::c_api_stop();
        let _ = krun_cri_net::manage_directory(api_key[..],2);
    };
    let st_note: u8[>..] = if gw.stream_base_url.len > 0 { str(" stream=", gw.stream_base_url[..]) } else { "" };
    write_stderr(str("krun cri serve listening on cri=", cri_sock, st_note[..],
                     " cidr=", gw.cidr[..], " state=", gw.state_dir[..], "\n"));

    var aj = AsyncJobTable {};
    async_jobs_init(aj, cap_prof.max_async_jobs, cap_prof.max_job_waiters);

    let h2_conn_limit = cap_prof.max_h2_conns;
    let h2_stream_limit: i64 = if eff_tier >= 1 { H2_MAX_STREAMS_CAP } else { 32 };
    var h2_fds: i32[256] = [-1; 256];
    var h2_dyn = H2DynPool {};
    defer {
        for k in MAX_H2_CONNS {
            if h2_fds[k] >= 0 { let _ = krun_posix::c_close(h2_fds[k]); h2_fds[k] = -1; }
        }
    }
    var pfds: krun_posix::PollFd[390] = [krun_posix::PollFd {}; 390];
    var pmap: i32[390] = [-1; 390];
    var overlay_routes: OverlayRouteEntry[>..] = [];
    var overlay_last: u8[>..] = [];
    defer stop_all_overlay_routes(overlay_routes);
    var pod_dial_started = false;
    if !krun_posix::is_windows() && gw.state_dir.len > 0 {
        var pds: u8[>..] = [];
        krun_posix::make_cstr(str(gw.state_dir[..], "/pod-dial.sock"), pds);
        if krun_posix::c_pod_dial_start(pds[0]) == 0 { pod_dial_started = true; }
    }
    defer if pod_dial_started { let _ = krun_posix::c_pod_dial_stop(); };
    // The managed parent relies on both listeners when routing service traffic.
    if owner > 0 && !krun_posix::is_windows() && !pod_dial_started {
        write_stderr("krun cri serve: pod dial socket unavailable\n");
        return 1;
    }
    if owner > 0 && !krun_posix::write_all_fd(1,"krun-cri-v1\n") { return 1; }
    defer { if gw.jobs.len > 0 { krun_knix::drain_jobs(gw.jobs); } }
    var next_overlay_ns: i64 = 0;
    var needs_trim = false;

    while !os::is_cancelled() && (owner == 0 ||
          (krun_posix::c_cri_stopping() == 0 && krun_posix::c_parent_pid() == owner)) {
        if gw.jobs.len > 0 { poll_windows_launches(gw); krun_knix::pump_jobs(gw.jobs); }
        // Reap any completed streaming/worker child processes non-blockingly
        var ign_ec: i32 = 0;
        while krun_posix::c_waitpid_nonblock(-1, ign_ec) > 0 {}
        let now_ov = clock_ns();
        if now_ov >= next_overlay_ns {
            next_overlay_ns = now_ov + 250000000;
            sync_overlay_routes(gw, overlay_routes, overlay_last, key[..], api_key[..]);
        }

        var nfds: u32 = 0;
        pfds[nfds] = krun_posix::PollFd { fd: cri_lfd, events: 1, revents: 0 };
        pmap[nfds] = -10; // CRI listener
        nfds += 1;
        if stream_lfd >= 0 {
            pfds[nfds] = krun_posix::PollFd { fd: stream_lfd, events: 1, revents: 0 };
            pmap[nfds] = -30; // CRI Streaming listener
            nfds += 1;
        }
        for k in h2_conn_limit {
            if h2_fds[k] >= 0 {
                pfds[nfds] = krun_posix::PollFd { fd: h2_fds[k], events: 1, revents: 0 };
                pmap[nfds] = k as i32;
                nfds += 1;
            }
        }
        for j in aj.job_limit {
            if aj.active[j] && aj.rfd[j] >= 0 {
                pfds[nfds] = krun_posix::PollFd { fd: aj.rfd[j], events: 1, revents: 0 };
                pmap[nfds] = (1000 + j) as i32;
                nfds += 1;
            }
        }
        let pr = krun_posix::c_poll(pfds[0], nfds, if gw.jobs.len > 0 { 5 } else { 100 });
        if pr <= 0 {
            if needs_trim {
                var any_job = false;
                for j in aj.job_limit { if aj.active[j] { any_job = true; break; } }
                if !any_job {
                    let _ = trim_memory();
                    needs_trim = false;
                }
            }
            continue;
        }
        for i in 0..(nfds as i64) {
            if pfds[i].revents == 0 { continue; }
            let kind = pmap[i];
            if kind == -10 {
                let cfd = krun_posix::c_accept(cri_lfd, 0, 0);
                if cfd >= 0 {
                    if !check_peer_acl(gw.state_dir[..], cfd, own_uid, allowed_uid, allowed_gid) || !h2c_accept_handshake(cfd, h2_stream_limit) {
                        let _ = krun_posix::c_close(cfd);
                    } else {
                        var slot: i64 = -1;
                        var active_conns: i64 = 0;
                        for k in h2_conn_limit {
                            if h2_fds[k] >= 0 { active_conns += 1; }
                            else if slot < 0 { slot = k; }
                        }
                        if slot >= 0 && krun_cri::can_admit_slot(active_conns, h2_conn_limit, MAX_H2_CONNS) {
                            h2_fds[slot] = cfd;
                            h2_dyn_clear(h2_dyn, slot);
                            var dt = krun_cri::HpackDynTable {};
                            if !h2c_drain_ready(gw, stoks, aj, dt, cfd, h2_stream_limit) {
                                detach_windows_launches(gw, cfd); async_job_detach_fd(aj, cfd);
                                let _ = krun_posix::c_close(cfd);
                                h2_fds[slot] = -1;
                                h2_dyn_clear(h2_dyn, slot);
                            } else {
                                h2_dyn_save(h2_dyn, slot, dt);
                            }
                        } else {
                            // Saturated fail-closed: send GOAWAY(ENHANCE_YOUR_CALM=0xb) and close without leaking FD.
                            var goaway: u8[8] = [0, 0, 0, 0, 0, 0, 0, 11];
                            let _ = h2_send_frame(cfd, krun_cri::H2_GOAWAY, 0, 0, goaway[..]);
                            let _ = krun_posix::c_close(cfd);
                        }
                    }
                }
            } else if kind == -30 {
                let sfd = krun_posix::c_accept(stream_lfd, 0, 0);
                if sfd >= 0 {
                    krun_cri_stream::handle_stream_session(stoks, sfd, gw.state_dir[..]);
                    let _ = krun_posix::c_close(sfd);
                }
            } else if kind >= 1000 && kind < 1000 + (MAX_ASYNC_JOBS as i32) {
                let jslot = (kind - 1000) as i64;
                if aj.active[jslot] {
                    async_job_complete(aj, jslot);
                    if !aj.active[jslot] { needs_trim = true; }
                }
            } else if kind >= 0 && kind < (MAX_H2_CONNS as i32) {
                let cfd = h2_fds[kind];
                if cfd >= 0 {
                    let has_in = (pfds[i].revents & 1) != 0;
                    let has_err = (pfds[i].revents & (16 | 8 | 32)) != 0;
                    var dt = krun_cri::HpackDynTable {};
                    h2_dyn_load(h2_dyn, kind, dt);
                    if (!has_in && has_err) || !h2c_drain_ready(gw, stoks, aj, dt, cfd, h2_stream_limit) {
                        detach_windows_launches(gw, cfd); async_job_detach_fd(aj, cfd);
                        let _ = krun_posix::c_close(cfd);
                        h2_fds[kind] = -1;
                        h2_dyn_clear(h2_dyn, kind);
                    } else {
                        h2_dyn_save(h2_dyn, kind, dt);
                    }
                }
            }
        }
    }
    return 0;
}

fn cmd_cri_status(sock_path: const u8[:]) -> i32 {
    var vresp: u8[>..] = []; var err: u8[>..] = [];
    let version_rc = if krun_posix::is_windows() {
        krun_cri_native::call(sock_path, "/runtime.v1.RuntimeService/Version", "", vresp, err)
    } else {
        krun_client::call(sock_path, "/runtime.v1.RuntimeService/Version", "", vresp, err)
    };
    if version_rc != 0 {
        write_stderr(str("krun cri status: ", err[..], "\n"));
        return 1;
    }
    var rname: u8[>..] = []; var rver: u8[>..] = []; var rapi: u8[>..] = [];
    var pos: i64 = 0;
    while pos < vresp.len {
        let f, wt, np, ok = krun_cri::pb_read_tag(vresp[..], pos, vresp.len);
        if !ok { break; }
        pos = np;
        if wt == krun_cri::PB_WIRE_BYTES {
            let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(vresp[..], pos, vresp.len);
            if !ok2 { break; }
            if f == 2 { rname.append(vresp[s..(s + l)]); }
            else if f == 3 { rver.append(vresp[s..(s + l)]); }
            else if f == 4 { rapi.append(vresp[s..(s + l)]); }
            pos = n2;
        } else {
            let n2, _ = krun_cri::pb_skip_field(vresp[..], pos, vresp.len, wt, 1);
            pos = n2;
        }
    }
    var runtime_ok = false;
    var network_ok = false;
    let status_ok = if krun_posix::is_windows() {
        krun_cri_native::status(sock_path, runtime_ok, network_ok, err)
    } else {
        krun_client::status(sock_path, runtime_ok, network_ok, err)
    };
    if !status_ok {
        write_stderr(str("krun cri status: ", err[..], "\n"));
        return 1;
    }
    let ready = runtime_ok && network_ok && rname.len > 0 && rapi[..] == "v1";
    var out: u8[>..] = [];
    out.push(123);
    krun_posix::json_kv_str(out, "socket", sock_path, false);
    krun_posix::json_kv_str(out, "runtime_name", rname[..]);
    krun_posix::json_kv_str(out, "runtime_version", rver[..]);
    krun_posix::json_kv_str(out, "runtime_api_version", rapi[..]);
    krun_posix::json_kv_bool(out, "runtime_ready", runtime_ok);
    krun_posix::json_kv_bool(out, "network_ready", network_ok);
    krun_posix::json_kv_bool(out, "ready", ready);
    out.append("}\n");
    write_stdout(out[..]);
    return if ready { 0 } else { 1 };
}
