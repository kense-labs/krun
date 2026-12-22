namespace krun_client;

import std;
import net;
import json;
import .wire;

// Unary CRI over a dedicated local h2c connection. Negative status denotes a
// transport/protocol failure, positive status is the server's gRPC status.
fn frame(fd: i64, kind: u8, flags: u8, sid: u32, data: const u8[:]) -> bool {
    var hdr: u8[>..] = [];
    return krun_cri::h2_encode_frame_header(hdr, data.len as u32, kind, flags, sid) &&
           net::write_all(fd, hdr[..]) && (data.len == 0 || net::write_all(fd, data));
}

fn read_full(fd: i64, n: i64, buf: u8[>..]&) -> bool {
    buf.clear();
    while buf.len < n {
        if net::read(fd, buf, n - buf.len) <= 0 { return false; }
    }
    return true;
}

let CONNECTION_FAILED: i32 = -2;

fn call(socket: const u8[:], path: const u8[:], req: const u8[:],
        resp: u8[>..]&, err: u8[>..]&, timeout_ms: i32 = 10000, require_krun: bool = false) -> i32 {
    resp.clear(); err.clear();
    let fd = net::connect_unix(socket);
    if fd <= 0 { err.append("CRI connection failed"); return CONNECTION_FAILED; }
    defer net::close(fd);
    err.append("incomplete CRI exchange");
    if !net::set_timeout(fd, timeout_ms, timeout_ms) || !net::write_all(fd, krun_cri::H2_PREFACE) ||
       !frame(fd, krun_cri::H2_SETTINGS, 0, 0, "") { return -1; }
    var dt = krun_cri::HpackDynTable {};
    var sid: u32 = 1;
    if require_krun {
        // A new connection can reach a different process at the same path.
        // Verify stream 1 before sending the operation on stream 3. Never
        // interpret a Version failure as a workload-level gRPC status.
        let probe = "/runtime.v1.RuntimeService/Version";
        if exchange(fd,1,dt,probe,"",resp,err) != 0 { return -1; }
        var version: u8[>..] = [];
        if !krun_version(resp[..],version) {
            resp.clear(); err.append("krun CRI v1 required"); return -1;
        }
        if path == probe { return 0; }
        sid = 3;
        resp.clear(); err.append("incomplete CRI exchange");
    }
    return exchange(fd,sid,dt,path,req,resp,err);
}

fn exchange(fd: i64, sid: u32, dt: krun_cri::HpackDynTable&, path: const u8[:],
            req: const u8[:], resp: u8[>..]&, err: u8[>..]&) -> i32 {
    var hdr: u8[>..] = [];
    hdr.push(0x83); hdr.push(0x86);
    krun_cri::hpack_append_literal(hdr, ":path", path);
    krun_cri::hpack_append_literal(hdr, ":authority", "localhost");
    krun_cri::hpack_append_literal(hdr, "content-type", "application/grpc");
    krun_cri::hpack_append_literal(hdr, "te", "trailers");
    if !frame(fd, krun_cri::H2_HEADERS, krun_cri::H2_FLAG_END_HEADERS, sid, hdr[..]) { return -1; }
    var data: u8[>..] = [];
    if !krun_cri::grpc_encode_frame(data, req) { return -1; }
    var offset: i64 = 0;
    while offset < data.len {
        let end = min(offset + 16384, data.len);
        if !frame(fd, krun_cri::H2_DATA, if end == data.len { 1 } else { 0 }, sid, data[offset..end]) { return -1; }
        offset = end;
    }
    data.clear();
    var payload: u8[>..] = [];
    var initial = false;
    loop {
        if !read_full(fd, 9, hdr) { return -1; }
        let h, valid = krun_cri::h2_parse_frame_header(hdr[..]);
        if !valid || h.length > 16384 || !read_full(fd, h.length, payload) { return -1; }
        if h.ftype == krun_cri::H2_GOAWAY || h.ftype == krun_cri::H2_RST_STREAM { return -1; }
        if h.ftype == krun_cri::H2_SETTINGS || h.ftype == krun_cri::H2_PING {
            if h.stream_id != 0 { return -1; }
            if (h.flags & 1) == 0 {
                if h.ftype == krun_cri::H2_SETTINGS { payload.clear(); }
                if !frame(fd, h.ftype, 1, 0, payload[..]) { return -1; }
            }
            continue;
        }
        if h.ftype == krun_cri::H2_WINDOW_UPDATE { continue; }
        if h.stream_id != sid { return -1; }
        if h.ftype == krun_cri::H2_DATA {
            if !initial || h.flags != 0 || data.len + payload.len > krun_cri::GRPC_MAX_MSG_LEN + 5 { return -1; }
            data.append(payload[..]);
            if payload.len > 0 {
                let inc: u8[4] = [0, 0, (payload.len >> 8) as u8, (payload.len & 255) as u8];
                if !frame(fd, krun_cri::H2_WINDOW_UPDATE, 0, 0, inc[..]) ||
                   !frame(fd, krun_cri::H2_WINDOW_UPDATE, 0, sid, inc[..]) { return -1; }
            }
            continue;
        }
        if h.ftype != krun_cri::H2_HEADERS || (h.flags & 4) == 0 { return -1; }
        var status: u8[>..] = []; var message: u8[>..] = []; var http: u8[>..] = [];
        if !krun_cri::hpack_fields(payload[..], dt, "grpc-status", "grpc-message", ":status", status, message, http) { return -1; }
        if !initial && http[..] != "200" { return -1; }
        if (h.flags & 1) == 0 {
            if initial || status.len != 0 { return -1; }
            initial = true;
            continue;
        }
        if status.len == 0 || status.len > 2 { return -1; }
        var code: i32 = 0;
        for ch in status[..] {
            if ch < 48 || ch > 57 { return -1; }
            code = code * 10 + (ch - 48);
        }
        if code > 0 {
            err.clear(); err.append(str("gRPC ", code, " ", message[..]));
            return code;
        }
        let _, n, ok = krun_cri::grpc_parse_frame_header(data[..]);
        if !ok || data.len != 5 + (n as i64) { return -1; }
        resp.append(data[5..]); err.clear(); return 0;
    }
}

fn field(buf: const u8[:], pos: i64&, tag: u32&, number: u64&, bytes: u8[>..]&) -> bool {
    bytes.clear(); number = 0;
    let f, wt, np, ok = krun_cri::pb_read_tag(buf, pos, buf.len);
    if !ok { return false; }
    tag = f;
    if wt == krun_cri::PB_WIRE_BYTES {
        let start, n, end, good = krun_cri::pb_read_bytes_range(buf, np, buf.len);
        if !good { return false; }
        bytes.append(buf[start..start + n]); pos = end;
    } else if wt == krun_cri::PB_WIRE_VARINT {
        let v, end, good = krun_cri::pb_decode_varint(buf, np, buf.len);
        if !good { return false; }
        number = v; pos = end;
    } else {
        let end, good = krun_cri::pb_skip_field(buf, np, buf.len, wt, 1);
        if !good { return false; }
        pos = end;
    }
    return true;
}

fn krun_version(msg: const u8[:], version: u8[>..]&) -> bool {
    version.clear();
    var pos: i64 = 0; var tag: u32 = 0; var n: u64 = 0;
    var data: u8[>..] = [];
    var named = false; var api = false;
    while pos < msg.len {
        if !field(msg,pos,tag,n,data) { return false; }
        if tag == 2 {
            if named || data[..] != "krun" { return false; }
            named = true;
        } else if tag == 3 {
            if version.len > 0 || data.len == 0 || data.len > 56 || contains(data[..],0) { return false; }
            version.append(data[..]);
        } else if tag == 4 {
            if api || data[..] != "v1" { return false; }
            api = true;
        }
    }
    return named && api && version.len > 0;
}

fn status(socket: const u8[:], runtime: bool&, network: bool&, err: u8[>..]&, require_krun: bool = false) -> bool {
    runtime = false; network = false;
    var resp: u8[>..] = [];
    if call(socket, "/runtime.v1.RuntimeService/Status", "", resp, err, 10000, require_krun) != 0 { return false; }
    err.append("invalid runtime conditions");
    var pos: i64     = 0; var tag: u32 = 0; var num: u64 = 0;
    var st:  u8[>..] = []; var cond: u8[>..] = []; var val: u8[>..] = [];
    var seen_runtime = false; var seen_network = false;
    while pos < resp.len {
        if !field(resp[..], pos, tag, num, st) { return false; }
        if tag != 1 { continue; }
        var i: i64 = 0;
        while i < st.len {
            if !field(st[..], i, tag, num, cond) { return false; }
            if tag != 1 { continue; }
            var j: i64 = 0; var ok = false; var name: u8[>..] = [];
            while j < cond.len {
                if !field(cond[..], j, tag, num, val) { return false; }
                if tag == 1 { name.append(val[..]); }
                if tag == 2 { ok = num == 1; }
            }
            if name[..] == "RuntimeReady" { runtime = ok; seen_runtime = true; }
            if name[..] == "NetworkReady" { network = ok; seen_network = true; }
        }
    }
    if !seen_runtime || !seen_network { return false; }
    err.clear(); return true;
}

// Local transport advertised in CRI PodSandboxStatus.info. Only dial the
// public listener of this exact sandbox generation, never a loopback socket.
fn dial_pod_tcp(info: const u8[:], sid: const u8[:], port: i32) -> i64 {
    if sid.len != 32 || port < 1 || port > 65535 { return -1; }
    var r = json::reader(info);
    var scratch: u8[>..] = [];
    let dir = json::read_string(r, scratch);
    if !json::finish(r) || dir.len != 79 || dir[..14] != "/tmp/knix-pod-" ||
       dir[38] != 47 || dir[47..] != sid { return -1; }
    for i in dir.len {
        if i < 14 || i == 38 { continue; }
        let c = dir[i];
        if !(c >= 48 && c <= 57 || c >= 97 && c <= 102) { return -1; }
    }
    return net::connect_unix(str(dir, "/t", port));
}

// Fluent CRI h2c client wrapper.
struct CriClient {
    socket:     u8[..255] = "",
    timeout_ms: i32       = 10000,
}

fn client(socket: const u8[:], timeout_ms: i32 = 10000) -> CriClient {
    return CriClient { socket: socket, timeout_ms: timeout_ms };
}

fn with_timeout(c: CriClient&, timeout_ms: i32) -> CriClient& {
    c.timeout_ms = timeout_ms;
    return c;
}

fn invoke(c: const CriClient&, path: const u8[:], req: const u8[:], resp: u8[>..]&, err: u8[>..]&) -> i32 {
    return call(c.socket[..], path, req, resp, err, c.timeout_ms);
}

fn check_status(c: const CriClient&, runtime: bool&, network: bool&, err: u8[>..]&) -> bool {
    return status(c.socket[..], runtime, network, err);
}
