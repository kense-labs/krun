namespace krun_cri_transport;

import std;
import os;
import json;
import domain.cri;
import infrastructure.posix;
import infrastructure.cri_store;
import infrastructure.cri_stream;
import application.cri_gateway;

// Pure-K Dual-Protocol Unix Socket Transport:
//   1. Kubernetes CRI v1 over HTTP/2 (h2c) + HPACK + gRPC + Protobuf v3
//   2. Optional K3s/Kiri/Docker Engine HTTP/1.1 compatibility socket
// Both protocols feed the exact same CriGateway state machine in one poll loop.

fn h2_send_frame(fd: i32, ftype: u8, flags: u8, sid: u32, payload: const u8[:]) -> bool {
    var hdr: u8[>..] = [];
    if !krun_cri::h2_encode_frame_header(hdr, payload.len as u32, ftype, flags, sid) { return false; }
    if !krun_posix::write_all_fd(fd, hdr[..]) { return false; }
    if payload.len > 0 { return krun_posix::write_all_fd(fd, payload); }
    return true;
}

fn h2_send_settings(fd: i32) -> bool {
    // SETTINGS: HEADER_TABLE_SIZE(1)=0 (stateless HPACK across frames),
    // MAX_CONCURRENT_STREAMS(3)=32, INITIAL_WINDOW_SIZE(4)=1048576, MAX_FRAME_SIZE(5)=1048576
    var p: u8[24] = [
        0, 1, 0, 0, 0, 0,
        0, 3, 0, 0, 0, 32,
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

let H2_MAX_STREAMS: i64 = 32;
let H2_PATH_CAP: i64 = 256;
let H2_HDR_CAP: i64 = 8192;
let H2_DATA_CAP: i64 = 262144; // 256 KiB per concurrent stream (supports large ConfigMaps/Envs)
let MAX_H2_CONNS: i64 = 64;
let MAX_ASYNC_JOBS: i64 = 16;
let MAX_JOB_WAITERS: i64 = 16;
let JOB_KEY_CAP: i64 = 256;

root struct H2StreamTable {
    active: bool[32] = [false; 32],
    sid: u32[32] = [0; 32],
    headers_done: bool[32] = [false; 32],
    path_len: i64[32] = [0; 32],
    hdr_len: i64[32] = [0; 32],
    data_len: i64[32] = [0; 32],
    path_pool: u8[>..] = [],
    hdr_pool: u8[>..] = [],
    data_pool: u8[>..] = [],
}

// Single-writer Async Worker Job Table (PullImage single-flight, ExecSync, StopContainer).
// Workers run in forked child processes and stream framed completion over non-blocking pipes into poll().
root struct AsyncJobTable {
    active: bool[16] = [false; 16],
    rfd: i32[16] = [-1; 16],
    pid: i32[16] = [-1; 16],
    is_pull: bool[16] = [false; 16],
    key_len: i64[16] = [0; 16],
    key_pool: u8[>..] = [],
    n_waiters: i64[16] = [0; 16],
    w_fds: i32[256] = [-1; 256],   // [job * 16 + w]
    w_sids: u32[256] = [0; 256],
}

fn async_jobs_init(aj: AsyncJobTable&) {
    for i in MAX_ASYNC_JOBS {
        aj.active[i] = false; aj.rfd[i] = -1; aj.pid[i] = -1;
        aj.is_pull[i] = false; aj.key_len[i] = 0; aj.n_waiters[i] = 0;
    }
    for i in 256 { aj.w_fds[i] = -1; aj.w_sids[i] = 0; }
    aj.key_pool.resize(MAX_ASYNC_JOBS * JOB_KEY_CAP, 0);
}

fn async_job_add_waiter(aj: AsyncJobTable&, jidx: i64, fd: i32, sid: u32) -> bool {
    if aj.n_waiters[jidx] >= MAX_JOB_WAITERS { return false; }
    let off = jidx * MAX_JOB_WAITERS + aj.n_waiters[jidx];
    aj.w_fds[off] = fd;
    aj.w_sids[off] = sid;
    aj.n_waiters[jidx] += 1;
    return true;
}

fn async_job_detach_fd(aj: AsyncJobTable&, closed_fd: i32) {
    for i in MAX_ASYNC_JOBS {
        if !aj.active[i] { continue; }
        for w in aj.n_waiters[i] {
            let off = i * MAX_JOB_WAITERS + w;
            if aj.w_fds[off] == closed_fd { aj.w_fds[off] = -1; }
        }
    }
}

fn async_find_pull(aj: const AsyncJobTable&, img_ref: const u8[:]) -> i64 {
    if img_ref.len == 0 || img_ref.len > JOB_KEY_CAP { return -1; }
    for i in MAX_ASYNC_JOBS {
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
           path == "/runtime.v1.RuntimeService/StopContainer";
}

// Dispatch either synchronously (fast control-plane RPCs < 1ms) or via non-blocking async worker pipe.
fn h2_dispatch_rpc(gw: krun_cri_gateway::CriGateway&, stoks: krun_cri_stream::StreamTokenTable&,
                   aj: AsyncJobTable&, fd: i32, sid: u32, path: const u8[:], req_pb: const u8[:]) -> bool {
    if is_async_cri_rpc(path) && (krun_posix::is_linux() || krun_posix::is_macos()) {
        let is_pull = path == "/runtime.v1.ImageService/PullImage";
        var pull_ref: u8[>..] = [];
        if is_pull && extract_pull_image_ref(req_pb, pull_ref) {
            let existing = async_find_pull(aj, pull_ref[..]);
            if existing >= 0 && async_job_add_waiter(aj, existing, fd, sid) {
                return true; // Single-flight deduplicated! Zero extra download/unpack.
            }
        }
        var jslot: i64 = -1;
        for i in MAX_ASYNC_JOBS { if !aj.active[i] { jslot = i; break; } }
        if jslot >= 0 {
            var rfd: i32 = -1; var wfd: i32 = -1;
            let pid = krun_posix::c_async_fork_pipe(-1, rfd, wfd);
            if pid == 0 {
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
    let st = krun_cri_gateway::gw_handle_cri_rpc(gw, stoks, path, req_pb, resp_pb, emsg);
    return h2_send_grpc_response(fd, sid, st, emsg[..], resp_pb[..]);
}

fn async_job_complete(aj: AsyncJobTable&, jslot: i64) {
    let rfd = aj.rfd[jslot];
    var hdr12: u8[12] = [0; 12];
    var st: i32 = 13;
    var emsg: u8[>..] = [];
    var resp_pb: u8[>..] = [];
    if rfd >= 0 && krun_posix::read_exact_fd(rfd, hdr12[..]) {
        st = get_u32_be(hdr12[..], 0) as i32;
        let mlen = get_u32_be(hdr12[..], 4) as i64;
        let plen = get_u32_be(hdr12[..], 8) as i64;
        if mlen > 0 && mlen <= 65536 {
            emsg.resize(mlen, 0);
            let _ = krun_posix::read_exact_fd(rfd, emsg[..]);
        }
        if plen > 0 && plen <= 4194304 {
            resp_pb.resize(plen, 0);
            let _ = krun_posix::read_exact_fd(rfd, resp_pb[..]);
        }
    } else {
        emsg.append("async worker crashed or closed pipe");
    }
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

fn h2_table_init(t: H2StreamTable&) {
    for i in H2_MAX_STREAMS {
        t.active[i] = false; t.sid[i] = 0; t.headers_done[i] = false;
        t.path_len[i] = 0; t.hdr_len[i] = 0; t.data_len[i] = 0;
    }
    t.path_pool.resize(H2_MAX_STREAMS * H2_PATH_CAP, 0);
    t.hdr_pool.resize(H2_MAX_STREAMS * H2_HDR_CAP, 0);
    t.data_pool.resize(H2_MAX_STREAMS * H2_DATA_CAP, 0);
}

fn h2_clear_slot(t: H2StreamTable&, idx: i64) {
    t.active[idx] = false; t.sid[idx] = 0; t.headers_done[idx] = false;
    t.path_len[idx] = 0; t.hdr_len[idx] = 0; t.data_len[idx] = 0;
}

fn h2_any_active(t: const H2StreamTable&) -> bool {
    for i in H2_MAX_STREAMS { if t.active[i] { return true; } }
    return false;
}

fn h2_find_stream(t: const H2StreamTable&, sid: u32) -> i64 {
    for i in H2_MAX_STREAMS { if t.active[i] && t.sid[i] == sid { return i; } }
    return -1;
}

fn h2_alloc_stream(t: H2StreamTable&, sid: u32) -> i64 {
    let existing = h2_find_stream(t, sid);
    if existing >= 0 { h2_clear_slot(t, existing); return existing; }
    for i in H2_MAX_STREAMS {
        if !t.active[i] { h2_clear_slot(t, i); return i; }
    }
    return -1;
}

fn h2_append_hdr(t: H2StreamTable&, idx: i64, src: const u8[:]) -> bool {
    if t.hdr_len[idx] + src.len > H2_HDR_CAP { return false; }
    let base = idx * H2_HDR_CAP + t.hdr_len[idx];
    for i in src.len { t.hdr_pool[base + i] = src[i]; }
    t.hdr_len[idx] += src.len;
    return true;
}

fn h2_append_data(t: H2StreamTable&, idx: i64, src: const u8[:]) -> bool {
    if t.data_len[idx] + src.len > H2_DATA_CAP { return false; }
    let base = idx * H2_DATA_CAP + t.data_len[idx];
    for i in src.len { t.data_pool[base + i] = src[i]; }
    t.data_len[idx] += src.len;
    return true;
}

fn h2_set_path(t: H2StreamTable&, idx: i64, src: const u8[:]) -> bool {
    if src.len > H2_PATH_CAP { return false; }
    let base = idx * H2_PATH_CAP;
    for i in src.len { t.path_pool[base + i] = src[i]; }
    t.path_len[idx] = src.len;
    return true;
}

// Drain all currently-ready HTTP/2 frames on an established h2c connection (supports 32 concurrent streams).
// Returns false if the peer closed/errored/sent GOAWAY (caller should close fd).
fn h2c_drain_ready(gw: krun_cri_gateway::CriGateway&, stoks: krun_cri_stream::StreamTokenTable&,
                   aj: AsyncJobTable&, fd: i32) -> bool {
    var dt = krun_cri::HpackDynTable {};
    var stbl = H2StreamTable {};
    h2_table_init(stbl);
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
            if !h2_append_hdr(stbl, idx, fpayload[start..end]) {
                let _ = h2_send_grpc_response(fd, fh.stream_id, 8, "header block too large", "");
                h2_clear_slot(stbl, idx);
                continue;
            }

            if (fh.flags & krun_cri::H2_FLAG_END_HEADERS) != 0 {
                var meth: u8[>..] = []; var path_tmp: u8[>..] = []; var ctype: u8[>..] = [];
                let hb = idx * H2_HDR_CAP;
                if !krun_cri::hpack_decode_request_headers(stbl.hdr_pool[hb..(hb + stbl.hdr_len[idx])], dt, meth, path_tmp, ctype) ||
                   !h2_set_path(stbl, idx, path_tmp[..]) {
                    let _ = h2_send_grpc_response(fd, stbl.sid[idx], 3, "HPACK decode error", "");
                    h2_clear_slot(stbl, idx);
                    continue;
                }
                stbl.headers_done[idx] = true;
            }
            if (fh.flags & krun_cri::H2_FLAG_END_STREAM) != 0 && stbl.headers_done[idx] {
                let pb_off = idx * H2_PATH_CAP;
                if !h2_dispatch_rpc(gw, stoks, aj, fd, stbl.sid[idx], stbl.path_pool[pb_off..(pb_off + stbl.path_len[idx])], "") { return false; }
                h2_clear_slot(stbl, idx);
            }
            continue;
        }

        if fh.ftype == krun_cri::H2_CONTINUATION {
            let idx = h2_find_stream(stbl, fh.stream_id);
            if idx >= 0 {
                if !h2_append_hdr(stbl, idx, fpayload[..]) {
                    let _ = h2_send_grpc_response(fd, stbl.sid[idx], 8, "header block too large", "");
                    h2_clear_slot(stbl, idx);
                    continue;
                }
                if (fh.flags & krun_cri::H2_FLAG_END_HEADERS) != 0 {
                    var meth: u8[>..] = []; var path_tmp: u8[>..] = []; var ctype: u8[>..] = [];
                    let hb = idx * H2_HDR_CAP;
                    if !krun_cri::hpack_decode_request_headers(stbl.hdr_pool[hb..(hb + stbl.hdr_len[idx])], dt, meth, path_tmp, ctype) ||
                       !h2_set_path(stbl, idx, path_tmp[..]) {
                        let _ = h2_send_grpc_response(fd, stbl.sid[idx], 3, "HPACK decode error", "");
                        h2_clear_slot(stbl, idx);
                    } else {
                        stbl.headers_done[idx] = true;
                    }
                }
            }
            continue;
        }

        if fh.ftype == krun_cri::H2_DATA {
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
                if !h2_append_data(stbl, idx, fpayload[start..end]) {
                    let _ = h2_send_grpc_response(fd, stbl.sid[idx], 8, "gRPC payload too large", "");
                    h2_clear_slot(stbl, idx);
                    continue;
                }
                if (fh.flags & krun_cri::H2_FLAG_END_STREAM) != 0 {
                    let db = idx * H2_DATA_CAP;
                    let dlen = stbl.data_len[idx];
                    var pb_s: i64 = db;
                    var pb_e: i64 = db;
                    if dlen >= 5 {
                        let _, mlen, gok = krun_cri::grpc_parse_frame_header(stbl.data_pool[db..(db + dlen)]);
                        if !gok || 5 + (mlen as i64) > dlen {
                            let _ = h2_send_grpc_response(fd, stbl.sid[idx], 3, "invalid gRPC DATA frame", "");
                            h2_clear_slot(stbl, idx);
                            continue;
                        }
                        pb_s = db + 5;
                        pb_e = db + 5 + mlen;
                    }
                    let pb_off = idx * H2_PATH_CAP;
                    if !h2_dispatch_rpc(gw, stoks, aj, fd, stbl.sid[idx], stbl.path_pool[pb_off..(pb_off + stbl.path_len[idx])], stbl.data_pool[pb_s..pb_e]) { return false; }
                    h2_clear_slot(stbl, idx);
                }
            }
            continue;
        }
    }
    return true;
}

fn h2c_accept_handshake(fd: i32) -> bool {
    let _ = krun_posix::c_socket_set_timeouts(fd, 30000, 30000);
    var pre: u8[24] = [0; 24];
    if !krun_posix::read_exact_fd(fd, pre[..]) { return false; }
    if pre[..] != krun_cri::H2_PREFACE { return false; }
    if !h2_send_settings(fd) { return false; }
    let _ = h2_send_window_update(fd, 0, 1048576);
    return true;
}

// ── HTTP/1.1 Docker/Kiri Unix Socket Handler ──

fn ascii_lo(b: u8) -> u8 { return if b >= 65 && b <= 90 { b + 32 } else { b }; }

fn ci_starts_with(s: const u8[:], pfx: const u8[:]) -> bool {
    if s.len < pfx.len { return false; }
    for i in pfx.len { if ascii_lo(s[i]) != ascii_lo(pfx[i]) { return false; } }
    return true;
}

fn http_status_text(code: i32) -> const u8[:] {
    if code == 200 { return "OK"; }
    if code == 201 { return "Created"; }
    if code == 204 { return "No Content"; }
    if code == 400 { return "Bad Request"; }
    if code == 404 { return "Not Found"; }
    return "Internal Server Error";
}

fn serve_docker_http_connection(gw: krun_cri_gateway::CriGateway&, fd: i32) {
    let _ = krun_posix::c_socket_set_timeouts(fd, 60000, 60000);
    var req_line: u8[>..] = [];
    if !krun_posix::read_line_fd(fd, req_line, 8192) || req_line.len == 0 { return; }

    // Parse "METHOD TARGET HTTP/1.x"
    var sp1: i64 = -1; var sp2: i64 = -1;
    for i in req_line.len {
        if req_line[i] == 32 {
            if sp1 < 0 { sp1 = i; }
            else if sp2 < 0 { sp2 = i; break; }
        }
    }
    if sp1 <= 0 || sp2 <= sp1 + 1 { return; }
    let method = req_line[..sp1];
    let target = req_line[(sp1 + 1)..sp2];

    var content_len: i64 = 0;
    var is_chunked = false;
    var hline: u8[>..] = [];
    while krun_posix::read_line_fd(fd, hline, 16384) {
        if hline.len == 0 { break; }
        if ci_starts_with(hline[..], "content-length:") {
            var p: i64 = 15;
            while p < hline.len && (hline[p] == 32 || hline[p] == 9) { p += 1; }
            var cl: i64 = 0;
            while p < hline.len && hline[p] >= 48 && hline[p] <= 57 {
                cl = cl * 10 + (hline[p] - 48);
                p += 1;
            }
            content_len = cl;
        } else if ci_starts_with(hline[..], "transfer-encoding:") {
            // Check for chunked
            for i in hline.len {
                if i + 7 <= hline.len && ci_starts_with(hline[i..(i + 7)], "chunked") {
                    is_chunked = true;
                    break;
                }
            }
        }
    }

    var body: u8[>..] = [];
    if content_len > 0 && content_len <= 16777216 {
        body.resize(content_len, 0);
        if !krun_posix::read_exact_fd(fd, body[..]) { return; }
    } else if is_chunked {
        var cline: u8[>..] = [];
        while krun_posix::read_line_fd(fd, cline, 1024) {
            var sz: i64 = 0;
            for i in cline.len {
                let c = cline[i];
                if c >= 48 && c <= 57 { sz = (sz << 4) | (c - 48); }
                else if c >= 97 && c <= 102 { sz = (sz << 4) | (c - 87); }
                else if c >= 65 && c <= 70 { sz = (sz << 4) | (c - 55); }
                else { break; }
            }
            if sz <= 0 {
                let _ = krun_posix::read_line_fd(fd, cline, 1024);
                break;
            }
            if body.len + sz > 16777216 { return; }
            let old_len = body.len;
            body.resize(old_len + sz, 0);
            if !krun_posix::read_exact_fd(fd, body[old_len..(old_len + sz)]) { return; }
            let _ = krun_posix::read_line_fd(fd, cline, 1024);
        }
    }

    var ctype: u8[>..] = [];
    var resp_body: u8[>..] = [];
    let status = krun_cri_gateway::gw_handle_docker_http(gw, method, target, body[..], ctype, resp_body);

    var hdr: u8[>..] = [];
    hdr.append("HTTP/1.1 ");
    hdr.append(str(status));
    hdr.push(32);
    hdr.append(http_status_text(status));
    hdr.append("\r\n");
    if status != 204 {
        hdr.append("Content-Type: "); hdr.append(ctype[..]); hdr.append("\r\n");
        hdr.append("Content-Length: "); hdr.append(str(resp_body.len)); hdr.append("\r\n");
    }
    hdr.append("Connection: close\r\n\r\n");
    let _ = krun_posix::write_all_fd(fd, hdr[..]);
    if status != 204 && resp_body.len > 0 {
        let _ = krun_posix::write_all_fd(fd, resp_body[..]);
    }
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

// Main dual-protocol server loop: CRI v1 (h2c gRPC) + optional Docker/Kiri HTTP/1.1 + CRI Streaming Server.
fn serve_cri_gateway(cri_sock: const u8[:], docker_sock: const u8[:],
                     state_dir: const u8[:], cidr: const u8[:],
                     socket_mode: u32 = 0x1b0, allowed_uid: i32 = -1, allowed_gid: i32 = -1,
                     stream_addr: const u8[:] = "127.0.0.1:0",
                     cni_conf_dir: const u8[:] = "/etc/cni/net.d",
                     cni_bin_dir: const u8[:] = "/opt/cni/bin",
                     max_log_bytes: i64 = 10485760, max_log_files: i32 = 5,
                     use_userns: bool = false) -> i32 {
    var gw = krun_cri_gateway::CriGateway {};
    var err: u8[>..] = [];
    if !krun_cri_gateway::gw_init(gw, state_dir, cidr, err) {
        write_stderr(str("krun cri serve init failed: ", err[..], "\n"));
        return 1;
    }
    gw.cni_conf_dir.clear(); gw.cni_conf_dir.append(cni_conf_dir);
    gw.cni_bin_dir.clear(); gw.cni_bin_dir.append(cni_bin_dir);
    gw.max_log_bytes = if krun_cri::validate_log_rotation_config(max_log_bytes, max_log_files) { max_log_bytes } else { 10485760 };
    gw.max_log_files = if krun_cri::validate_log_rotation_config(max_log_bytes, max_log_files) { max_log_files } else { 5 };
    gw.use_userns = use_userns;

    let own_uid = krun_posix::c_getuid();
    let eff_mode: u32 = if socket_mode > 0 { socket_mode } else { 0x1b0 }; // default 0660

    var cri_pdir: u8[>..] = [];
    krun_posix::parent_dir(cri_sock, cri_pdir);
    let _ = os::make_dir_all(cri_pdir[..]);
    let cri_lfd = krun_posix::unix_listen(cri_sock);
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

    var doc_lfd: i32 = -1;
    if docker_sock.len > 0 {
        var doc_pdir: u8[>..] = [];
        krun_posix::parent_dir(docker_sock, doc_pdir);
        let _ = os::make_dir_all(doc_pdir[..]);
        doc_lfd = krun_posix::unix_listen(docker_sock);
        if doc_lfd < 0 {
            write_stderr(str("krun cri serve: failed to bind Docker socket ", docker_sock, "\n"));
            return 1;
        }
        let _ = krun_posix::chmod_path(docker_sock, eff_mode);
    }
    defer {
        if doc_lfd >= 0 {
            let _ = krun_posix::c_close(doc_lfd);
            var ds: u8[>..] = []; krun_posix::make_cstr(docker_sock, ds);
            let _ = krun_posix::c_unlink(ds[0]);
        }
    }

    // CRI Streaming Server (Exec PTY / Attach / PortForward)
    var stoks = krun_cri_stream::StreamTokenTable {};
    krun_cri_stream::token_table_init(stoks);
    var stream_lfd: i32 = -1;
    if stream_addr.len > 0 && stream_addr != "off" {
        var colon: i64 = -1;
        for i in stream_addr.len { if stream_addr[i] == 58 { colon = i; } }
        let sip: const u8[:] = if colon > 0 { stream_addr[..colon] } else { "127.0.0.1" };
        var sport: i32 = 0;
        if colon >= 0 && colon + 1 < stream_addr.len {
            let pv, pok = krun_linux_container::parse_dec_i32(stream_addr[(colon + 1)..]);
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

    let ds_note: u8[>..] = if docker_sock.len > 0 { str(" docker=", docker_sock) } else { "" };
    let st_note: u8[>..] = if gw.stream_base_url.len > 0 { str(" stream=", gw.stream_base_url[..]) } else { "" };
    write_stderr(str("krun cri serve listening on cri=", cri_sock, ds_note[..], st_note[..],
                     " cidr=", gw.cidr[..], " state=", gw.state_dir[..], "\n"));

    var aj = AsyncJobTable {};
    async_jobs_init(aj);

    var h2_fds: i32[64] = [-1; 64];
    defer {
        for k in MAX_H2_CONNS {
            if h2_fds[k] >= 0 { let _ = krun_posix::c_close(h2_fds[k]); h2_fds[k] = -1; }
        }
    }
    var pfds: krun_posix::PollFd[84] = [krun_posix::PollFd {}; 84];
    var pmap: i32[84] = [-1; 84];
    while !os::is_cancelled() {
        // Reap any completed streaming/worker child processes non-blockingly
        var ign_ec: i32 = 0;
        let _ = krun_posix::c_waitpid_nonblock(-1, ign_ec);

        var nfds: u32 = 0;
        pfds[nfds] = krun_posix::PollFd { fd: cri_lfd, events: 1, revents: 0 };
        pmap[nfds] = -10; // CRI listener
        nfds += 1;
        if doc_lfd >= 0 {
            pfds[nfds] = krun_posix::PollFd { fd: doc_lfd, events: 1, revents: 0 };
            pmap[nfds] = -20; // Docker listener
            nfds += 1;
        }
        if stream_lfd >= 0 {
            pfds[nfds] = krun_posix::PollFd { fd: stream_lfd, events: 1, revents: 0 };
            pmap[nfds] = -30; // CRI Streaming listener
            nfds += 1;
        }
        for k in MAX_H2_CONNS {
            if h2_fds[k] >= 0 {
                pfds[nfds] = krun_posix::PollFd { fd: h2_fds[k], events: 1, revents: 0 };
                pmap[nfds] = k as i32;
                nfds += 1;
            }
        }
        for j in MAX_ASYNC_JOBS {
            if aj.active[j] && aj.rfd[j] >= 0 {
                pfds[nfds] = krun_posix::PollFd { fd: aj.rfd[j], events: 1, revents: 0 };
                pmap[nfds] = (1000 + j) as i32;
                nfds += 1;
            }
        }
        let pr = krun_posix::c_poll(pfds[0], nfds, 100);
        if pr <= 0 { continue; }
        for i in 0..(nfds as i64) {
            if pfds[i].revents == 0 { continue; }
            let kind = pmap[i];
            if kind == -10 {
                let cfd = krun_posix::c_accept(cri_lfd, 0, 0);
                if cfd >= 0 {
                    if !check_peer_acl(gw.state_dir[..], cfd, own_uid, allowed_uid, allowed_gid) || !h2c_accept_handshake(cfd) {
                        let _ = krun_posix::c_close(cfd);
                    } else {
                        var slot: i64 = -1;
                        for k in MAX_H2_CONNS { if h2_fds[k] < 0 { slot = k; break; } }
                        if slot >= 0 {
                            h2_fds[slot] = cfd;
                            if !h2c_drain_ready(gw, stoks, aj, cfd) {
                                async_job_detach_fd(aj, cfd);
                                let _ = krun_posix::c_close(cfd);
                                h2_fds[slot] = -1;
                            }
                        } else {
                            let _ = h2c_drain_ready(gw, stoks, aj, cfd);
                            async_job_detach_fd(aj, cfd);
                            let _ = krun_posix::c_close(cfd);
                        }
                    }
                }
            } else if kind == -20 {
                let cfd = krun_posix::c_accept(doc_lfd, 0, 0);
                if cfd >= 0 {
                    if check_peer_acl(gw.state_dir[..], cfd, own_uid, allowed_uid, allowed_gid) {
                        serve_docker_http_connection(gw, cfd);
                    }
                    let _ = krun_posix::c_close(cfd);
                }
            } else if kind == -30 {
                let sfd = krun_posix::c_accept(stream_lfd, 0, 0);
                if sfd >= 0 {
                    krun_cri_stream::handle_stream_session(stoks, sfd);
                    let _ = krun_posix::c_close(sfd);
                }
            } else if kind >= 1000 && kind < 1000 + (MAX_ASYNC_JOBS as i32) {
                let jslot = (kind - 1000) as i64;
                if aj.active[jslot] {
                    async_job_complete(aj, jslot);
                }
            } else if kind >= 0 && kind < (MAX_H2_CONNS as i32) {
                let cfd = h2_fds[kind];
                if cfd >= 0 {
                    if (pfds[i].revents & (16 | 8 | 32)) != 0 || !h2c_drain_ready(gw, stoks, aj, cfd) {
                        async_job_detach_fd(aj, cfd);
                        let _ = krun_posix::c_close(cfd);
                        h2_fds[kind] = -1;
                    }
                }
            }
        }
    }
    return 0;
}

// Pure-K CRI v1 gRPC Client for `krun cri status --socket <cri.sock>`.
fn cri_client_unary_call(sock_path: const u8[:], rpc_path: const u8[:], req_pb: const u8[:],
                         resp_pb_out: u8[>..]&, err_out: u8[>..]&) -> bool {
    resp_pb_out.clear(); err_out.clear();
    let fd = krun_posix::unix_connect(sock_path);
    if fd < 0 { err_out.append(str("cannot connect to CRI socket: ", sock_path)); return false; }
    defer { let _ = krun_posix::c_close(fd); }
    let _ = krun_posix::c_socket_set_timeouts(fd, 10000, 10000);

    if !krun_posix::write_all_fd(fd, krun_cri::H2_PREFACE) { err_out.append("failed sending h2c preface"); return false; }
    if !h2_send_settings(fd) { err_out.append("failed sending h2c settings"); return false; }

    // Encode request HEADERS for stream 1
    var hblk: u8[>..] = [];
    hblk.push(0x83); // :method POST
    hblk.push(0x86); // :scheme http
    krun_cri::hpack_append_literal(hblk, ":path", rpc_path);
    krun_cri::hpack_append_literal(hblk, ":authority", "localhost");
    krun_cri::hpack_append_literal(hblk, "content-type", "application/grpc");
    krun_cri::hpack_append_literal(hblk, "te", "trailers");
    if !h2_send_frame(fd, krun_cri::H2_HEADERS, krun_cri::H2_FLAG_END_HEADERS, 1, hblk[..]) {
        err_out.append("failed sending gRPC HEADERS"); return false;
    }

    var gframe: u8[>..] = [];
    let _ = krun_cri::grpc_encode_frame(gframe, req_pb);
    if !h2_send_frame(fd, krun_cri::H2_DATA, krun_cri::H2_FLAG_END_STREAM, 1, gframe[..]) {
        err_out.append("failed sending gRPC DATA"); return false;
    }

    var raw_data: u8[>..] = [];
    var fhdr_raw: u8[9] = [0; 9];
    var fpayload: u8[>..] = [];
    while true {
        if !krun_posix::read_exact_fd(fd, fhdr_raw[..]) { break; }
        let fh, ok = krun_cri::h2_parse_frame_header(fhdr_raw[..]);
        if !ok { err_out.append("malformed server h2c frame"); return false; }
        fpayload.clear();
        if fh.length > 0 {
            fpayload.resize(fh.length as i64, 0);
            if !krun_posix::read_exact_fd(fd, fpayload[..]) { break; }
        }
        if fh.ftype == krun_cri::H2_SETTINGS && (fh.flags & krun_cri::H2_FLAG_ACK) == 0 {
            let _ = h2_send_frame(fd, krun_cri::H2_SETTINGS, krun_cri::H2_FLAG_ACK, 0, "");
        } else if fh.ftype == krun_cri::H2_PING && (fh.flags & krun_cri::H2_FLAG_ACK) == 0 && fpayload.len == 8 {
            let _ = h2_send_frame(fd, krun_cri::H2_PING, krun_cri::H2_FLAG_ACK, 0, fpayload[..]);
        } else if fh.ftype == krun_cri::H2_DATA && fh.stream_id == 1 {
            raw_data.append(fpayload[..]);
        } else if fh.ftype == krun_cri::H2_HEADERS && fh.stream_id == 1 && (fh.flags & krun_cri::H2_FLAG_END_STREAM) != 0 {
            break;
        }
    }
    if raw_data.len >= 5 {
        let _, mlen, gok = krun_cri::grpc_parse_frame_header(raw_data[..]);
        if gok && 5 + (mlen as i64) <= raw_data.len {
            resp_pb_out.append(raw_data[5..(5 + (mlen as i64))]);
        }
    }
    return true;
}

fn cmd_cri_status(sock_path: const u8[:]) -> i32 {
    var vresp: u8[>..] = []; var err: u8[>..] = [];
    if !cri_client_unary_call(sock_path, "/runtime.v1.RuntimeService/Version", "", vresp, err) {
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
    var out: u8[>..] = [];
    out.push(123);
    krun_posix::json_kv_str(out, "socket", sock_path, false);
    krun_posix::json_kv_str(out, "runtime_name", rname[..]);
    krun_posix::json_kv_str(out, "runtime_version", rver[..]);
    krun_posix::json_kv_str(out, "runtime_api_version", rapi[..]);
    krun_posix::json_kv_bool(out, "ready", rname.len > 0);
    out.append("}\n");
    write_stdout(out[..]);
    return if rname.len > 0 { 0 } else { 1 };
}
