namespace krun_cri;

import std;

// Pure DDD Domain Layer for Kubernetes CRI v1, PodSandbox/Container FSM,
// IPAM/Mount/Port Security Guards, Protobuf v3 Wire Codec, and HTTP/2 (h2c) + gRPC + HPACK Codec.
// Zero OS/IO dependencies; every parser, validator, and state machine is CBMC-verifiable.

// ── 1. PodSandbox & Container Composite State Machine ──

enum PodSandboxState {
    SandboxReady,
    SandboxNotReady,
    SandboxRemoved,
}

enum CriContainerState {
    ContainerCreated,
    ContainerRunning,
    ContainerExited,
    ContainerUnknown,
    ContainerRemoved,
}

fn sandbox_state_i32(s: PodSandboxState) -> i32 {
    if s == .SandboxReady { return 0; }
    if s == .SandboxNotReady { return 1; }
    return 2;
}

fn container_state_i32(s: CriContainerState) -> i32 {
    if s == .ContainerCreated { return 0; }
    if s == .ContainerRunning { return 1; }
    if s == .ContainerExited { return 2; }
    if s == .ContainerUnknown { return 3; }
    return 4;
}

// Invariant: Containers may ONLY be created inside a SANDBOX_READY PodSandbox.
fn can_create_container_in_sandbox(sb: PodSandboxState) -> bool {
    return sb == .SandboxReady;
}

// Sandbox events: 1=StopPodSandbox, 2=RemovePodSandbox
// Invariant: RemovePodSandbox requires live_containers == 0 (unless explicit cascade=true)
// and sandbox not already Removed.
fn sandbox_transition(cur: PodSandboxState, ev: u8, live_containers: i32, cascade: bool) -> PodSandboxState, bool {
    if ev == 1 {
        if cur == .SandboxReady || cur == .SandboxNotReady { return .SandboxNotReady, true; }
        return cur, false;
    }
    if ev == 2 {
        if cur == .SandboxRemoved { return cur, false; }
        if live_containers > 0 && !cascade { return cur, false; }
        if cur == .SandboxReady && !cascade { return cur, false; }
        return .SandboxRemoved, true;
    }
    return cur, false;
}

// Container events: 1=Start, 2=Stop/Exit, 3=Remove
// Invariant: Remove requires container not Running (unless stopped first).
fn container_transition(cur: CriContainerState, ev: u8) -> CriContainerState, bool {
    if ev == 1 {
        if cur == .ContainerCreated { return .ContainerRunning, true; }
        return cur, false;
    }
    if ev == 2 {
        if cur == .ContainerRunning || cur == .ContainerCreated || cur == .ContainerExited {
            return .ContainerExited, true;
        }
        return cur, false;
    }
    if ev == 3 {
        if cur == .ContainerCreated || cur == .ContainerExited || cur == .ContainerUnknown {
            return .ContainerRemoved, true;
        }
        return cur, false;
    }
    return cur, false;
}

// ── 2. Security Guards: Hex IDs, Host Bind Paths, Env Entries, Port Mappings, IPAM ──

fn is_hex_char(b: u8) -> bool {
    return (b >= 48 && b <= 57) || (b >= 97 && b <= 102) || (b >= 65 && b <= 70);
}

// Matches both CRI ID requirements and k3s/kiri_runtime.k `is_safe_container_id` (12..64 hex chars).
fn is_valid_cri_hex_id(id: const u8[:]) -> bool {
    if id.len < 12 || id.len > 64 { return false; }
    for i in id.len {
        if !is_hex_char(id[i]) { return false; }
    }
    return true;
}

fn path_has_prefix_seg(path: const u8[:], prefix: const u8[:]) -> bool {
    if path.len < prefix.len { return false; }
    for i in prefix.len {
        if path[i] != prefix[i] { return false; }
    }
    return path.len == prefix.len || path[prefix.len] == 47;
}

// Fail-closed host bind-mount source guard: rejects relative paths, "..", NUL, backslash,
// root "/", and sensitive host kernel/credential/runtime directories.
fn validate_host_bind_path(host_path: const u8[:]) -> bool {
    if host_path.len < 2 || host_path.len > 512 || host_path[0] != 47 { return false; }
    for i in host_path.len {
        let c = host_path[i];
        if c == 0 || c == 92 || c == 10 || c == 13 || c == 9 { return false; }
        if i + 1 < host_path.len && c == 46 && host_path[i + 1] == 46 {
            let prev_ok = i == 0 || host_path[i - 1] == 47;
            let next_ok = i + 2 == host_path.len || host_path[i + 2] == 47;
            if prev_ok && next_ok { return false; }
        }
    }
    // Reject root-only paths like "//"
    var has_non_slash = false;
    for i in host_path.len { if host_path[i] != 47 { has_non_slash = true; break; } }
    if !has_non_slash { return false; }

    if path_has_prefix_seg(host_path, "/proc") ||
       path_has_prefix_seg(host_path, "/sys") ||
       path_has_prefix_seg(host_path, "/dev") ||
       path_has_prefix_seg(host_path, "/boot") ||
       path_has_prefix_seg(host_path, "/etc/shadow") ||
       path_has_prefix_seg(host_path, "/etc/passwd") ||
       path_has_prefix_seg(host_path, "/root/.ssh") ||
       path_has_prefix_seg(host_path, "/var/run/docker.sock") ||
       path_has_prefix_seg(host_path, "/var/run/containerd") {
        return false;
    }
    return true;
}

fn validate_port_mapping(host_port: i32, container_port: i32) -> bool {
    if container_port < 1 || container_port > 65535 { return false; }
    if host_port < 0 || host_port > 65535 { return false; }
    return true;
}

fn validate_env_entry(kv: const u8[:]) -> bool {
    if kv.len < 2 || kv.len > 16384 { return false; }
    var eq_pos: i64 = -1;
    for i in kv.len {
        let c = kv[i];
        if c == 0 || c == 10 || c == 13 { return false; }
        if c == 61 && eq_pos < 0 { eq_pos = i; }
    }
    return eq_pos > 0;
}

// ── 3. Pure IPv4 CIDR & IPAM Allocator ──

fn parse_ipv4_u32(s: const u8[:], out: u32&) -> bool {
    out = 0;
    if s.len < 7 || s.len > 15 { return false; }
    var parts: u32[4] = [0; 4];
    var p_idx: i64 = 0;
    var cur: u32 = 0;
    var digits: i64 = 0;
    for i in s.len {
        let c = s[i];
        if c == 46 {
            if digits == 0 || cur > 255 || p_idx >= 3 { return false; }
            parts[p_idx] = cur;
            p_idx += 1;
            cur = 0;
            digits = 0;
        } else if c >= 48 && c <= 57 {
            cur = cur * 10 + (c - 48);
            digits += 1;
            if digits > 3 || cur > 255 { return false; }
        } else {
            return false;
        }
    }
    if digits == 0 || cur > 255 || p_idx != 3 { return false; }
    parts[3] = cur;
    out = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return true;
}

// Parse IPv4 CIDR (e.g. "10.88.0.0/16"); accepts prefix 16..29.
fn parse_ipv4_cidr(cidr: const u8[:], net_u32_out: u32&, prefix_out: i32&) -> bool {
    net_u32_out = 0;
    prefix_out = 0;
    var slash: i64 = -1;
    for i in cidr.len { if cidr[i] == 47 { slash = i; break; } }
    if slash <= 0 || slash + 1 >= cidr.len { return false; }
    var ip: u32 = 0;
    if !parse_ipv4_u32(cidr[..slash], ip) { return false; }
    var pfx: i32 = 0;
    for i in (slash + 1)..cidr.len {
        let c = cidr[i];
        if c < 48 || c > 57 { return false; }
        pfx = pfx * 10 + (c - 48);
        if pfx > 32 { return false; }
    }
    if pfx < 16 || pfx > 29 { return false; }
    let host_bits: u32 = (32 - pfx) as u32;
    let mask: u32 = 0xffffffff << host_bits;
    net_u32_out = ip & mask;
    prefix_out = pfx;
    return true;
}

// Number of allocatable Pod IPs (excluding .0 network, .1 gateway, and broadcast), capped at 4096.
fn ipam_host_capacity(prefix: i32) -> i32 {
    if prefix < 16 || prefix > 29 { return 0; }
    let shift: u32 = (32 - prefix) as u32;
    let total: u32 = (1 as u32) << shift;
    if total <= 3 { return 0; }
    let avail: u32 = total - 3;
    return if avail > 4096 { 4096 } else { avail as i32 };
}

// Map 0-based slot index to Pod IPv4 (slot 0 -> net + 2, skipping .0 network & .1 gateway).
fn ipam_slot_to_ipv4(net_u32: u32, prefix: i32, slot: i32) -> u32, bool {
    let cap = ipam_host_capacity(prefix);
    if slot < 0 || slot >= cap { return 0, false; }
    return net_u32 + (slot as u32) + 2, true;
}

fn append_u8_dec(out: u8[>..]&, v: u32) {
    if v >= 100 { out.push((48 + (v / 100)) as u8); }
    if v >= 10 { out.push((48 + ((v / 10) % 10)) as u8); }
    out.push((48 + (v % 10)) as u8);
}

fn format_ipv4(ip: u32, out: u8[>..]&) {
    out.clear();
    append_u8_dec(out, (ip >> 24) & 0xff); out.push(46);
    append_u8_dec(out, (ip >> 16) & 0xff); out.push(46);
    append_u8_dec(out, (ip >> 8) & 0xff);  out.push(46);
    append_u8_dec(out, ip & 0xff);
}

// Allocate first free slot in `used` bitmap (`used[i] == 0` -> free, marks `1`). Returns -1 if exhausted.
fn ipam_alloc_slot(used: u8[:], cap: i32) -> i32 {
    let limit = if cap < used.len as i32 { cap } else { used.len as i32 };
    for i in 0..limit {
        if used[i] == 0 {
            used[i] = 1;
            return i;
        }
    }
    return -1;
}

fn ipam_release_slot(used: u8[:], slot: i32) -> bool {
    if slot < 0 || slot >= used.len as i32 { return false; }
    used[slot] = 0;
    return true;
}

// ── 4. Pure-K Protobuf v3 Wire Codec (Zero OS/IO, CBMC-Verifiable) ──

let PB_WIRE_VARINT: u8 = 0;
let PB_WIRE_FIXED64: u8 = 1;
let PB_WIRE_BYTES: u8 = 2;
let PB_WIRE_FIXED32: u8 = 5;

let PB_MAX_MSG_LEN: i64 = 16777216;
let PB_MAX_DEPTH: i32 = 16;

fn pb_decode_varint(buf: const u8[:], pos: i64, end: i64) -> u64, i64, bool {
    if pos < 0 || end < pos || end > buf.len { return 0, pos, false; }
    var res: u64 = 0;
    var shift: u32 = 0;
    var p = pos;
    var n: i32 = 0;
    while p < end && n < 10 {
        let b = buf[p];
        p += 1;
        n += 1;
        // On 10th byte, only bit 0 is valid for u64 (prevents 64-bit shift overflow).
        if n == 10 && b > 1 { return 0, pos, false; }
        res |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return res, p, true;
        }
        shift += 7;
    }
    return 0, pos, false;
}

fn pb_encode_varint(out: u8[>..]&, val_in: u64) {
    var v = val_in;
    while v >= 0x80 {
        out.push(((v & 0x7f) | 0x80) as u8);
        v >>= 7;
    }
    out.push(v as u8);
}

fn pb_read_tag(buf: const u8[:], pos: i64, end: i64) -> u32, u8, i64, bool {
    let raw, np, ok = pb_decode_varint(buf, pos, end);
    if !ok || raw == 0 || raw > 0xffffffff { return 0, 0, pos, false; }
    let fnum = (raw >> 3) as u32;
    let wtype = (raw & 7) as u8;
    if fnum == 0 { return 0, 0, pos, false; }
    if wtype != PB_WIRE_VARINT && wtype != PB_WIRE_FIXED64 && wtype != PB_WIRE_BYTES && wtype != PB_WIRE_FIXED32 {
        return 0, 0, pos, false;
    }
    return fnum, wtype, np, true;
}

fn pb_read_bytes_range(buf: const u8[:], pos: i64, end: i64) -> i64, i64, i64, bool {
    let l64, np, ok = pb_decode_varint(buf, pos, end);
    if !ok || l64 > PB_MAX_MSG_LEN as u64 { return 0, 0, pos, false; }
    let len_i = l64 as i64;
    if np < 0 || end < np || len_i > end - np { return 0, 0, pos, false; }
    return np, len_i, np + len_i, true;
}

fn pb_read_fixed32(buf: const u8[:], pos: i64, end: i64) -> u32, i64, bool {
    if pos < 0 || end < pos || end > buf.len || end - pos < 4 { return 0, pos, false; }
    let v: u32 = buf[pos] | ((buf[pos + 1] as u32) << 8) |
                 ((buf[pos + 2] as u32) << 16) | ((buf[pos + 3] as u32) << 24);
    return v, pos + 4, true;
}

fn pb_read_fixed64(buf: const u8[:], pos: i64, end: i64) -> u64, i64, bool {
    if pos < 0 || end < pos || end > buf.len || end - pos < 8 { return 0, pos, false; }
    var v: u64 = 0;
    for i in 8 {
        v |= (buf[pos + i] as u64) << ((i * 8) as u32);
    }
    return v, pos + 8, true;
}

fn pb_skip_field(buf: const u8[:], pos: i64, end: i64, wtype: u8, depth: i32) -> i64, bool {
    if depth > PB_MAX_DEPTH { return pos, false; }
    if wtype == PB_WIRE_VARINT {
        let _, np, ok = pb_decode_varint(buf, pos, end);
        return np, ok;
    }
    if wtype == PB_WIRE_FIXED64 {
        let _, np, ok = pb_read_fixed64(buf, pos, end);
        return np, ok;
    }
    if wtype == PB_WIRE_BYTES {
        let _, _, np, ok = pb_read_bytes_range(buf, pos, end);
        return np, ok;
    }
    if wtype == PB_WIRE_FIXED32 {
        let _, np, ok = pb_read_fixed32(buf, pos, end);
        return np, ok;
    }
    return pos, false;
}

fn pb_write_tag(out: u8[>..]&, field_num: u32, wtype: u8) {
    let tag: u64 = ((field_num as u64) << 3) | wtype;
    pb_encode_varint(out, tag);
}

fn pb_write_varint_field(out: u8[>..]&, field_num: u32, val: u64) {
    if val == 0 { return; }
    pb_write_tag(out, field_num, PB_WIRE_VARINT);
    pb_encode_varint(out, val);
}

fn pb_write_varint_always(out: u8[>..]&, field_num: u32, val: u64) {
    pb_write_tag(out, field_num, PB_WIRE_VARINT);
    pb_encode_varint(out, val);
}

fn pb_write_int64_field(out: u8[>..]&, field_num: u32, val: i64) {
    if val == 0 { return; }
    pb_write_tag(out, field_num, PB_WIRE_VARINT);
    pb_encode_varint(out, val as u64);
}

fn pb_write_bool_field(out: u8[>..]&, field_num: u32, val: bool) {
    if !val { return; }
    pb_write_tag(out, field_num, PB_WIRE_VARINT);
    out.push(1);
}

fn pb_write_bytes_field(out: u8[>..]&, field_num: u32, data: const u8[:]) {
    if data.len == 0 { return; }
    pb_write_tag(out, field_num, PB_WIRE_BYTES);
    pb_encode_varint(out, data.len as u64);
    out.append(data);
}

fn pb_write_submsg_always(out: u8[>..]&, field_num: u32, data: const u8[:]) {
    pb_write_tag(out, field_num, PB_WIRE_BYTES);
    pb_encode_varint(out, data.len as u64);
    out.append(data);
}

fn pb_write_string_field(out: u8[>..]&, field_num: u32, s: const u8[:]) {
    pb_write_bytes_field(out, field_num, s);
}

fn pb_write_kv_entry(out: u8[>..]&, map_field_num: u32, k: const u8[:], v: const u8[:]) {
    var entry: u8[>..] = [];
    pb_write_string_field(entry, 1, k);
    pb_write_string_field(entry, 2, v);
    pb_write_submsg_always(out, map_field_num, entry[..]);
}

// ── 5. Pure-K HTTP/2 (h2c) + gRPC Framing + RFC 7541 HPACK Codec ──

let H2_PREFACE: const u8[:] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

let H2_DATA: u8 = 0;
let H2_HEADERS: u8 = 1;
let H2_PRIORITY: u8 = 2;
let H2_RST_STREAM: u8 = 3;
let H2_SETTINGS: u8 = 4;
let H2_PUSH_PROMISE: u8 = 5;
let H2_PING: u8 = 6;
let H2_GOAWAY: u8 = 7;
let H2_WINDOW_UPDATE: u8 = 8;
let H2_CONTINUATION: u8 = 9;

let H2_FLAG_ACK: u8 = 0x01;
let H2_FLAG_END_STREAM: u8 = 0x01;
let H2_FLAG_END_HEADERS: u8 = 0x04;
let H2_FLAG_PADDED: u8 = 0x08;
let H2_FLAG_PRIORITY: u8 = 0x20;

let H2_MAX_INBOUND_FRAME: u32 = 4194304; // 4 MiB safety cap
let GRPC_MAX_MSG_LEN: u32 = 4194304;

struct H2FrameHeader {
    length: u32 = 0,
    ftype: u8 = 0,
    flags: u8 = 0,
    stream_id: u32 = 0,
}

fn h2_parse_frame_header(buf: const u8[:]) -> H2FrameHeader, bool {
    var h = H2FrameHeader {};
    if buf.len < 9 { return h, false; }
    h.length = ((buf[0] as u32) << 16) | ((buf[1] as u32) << 8) | buf[2];
    h.ftype = buf[3];
    h.flags = buf[4];
    h.stream_id = (((buf[5] as u32) & 0x7f) << 24) | ((buf[6] as u32) << 16) |
                  ((buf[7] as u32) << 8) | buf[8];
    if h.length > H2_MAX_INBOUND_FRAME { return h, false; }
    return h, true;
}

fn h2_encode_frame_header(out: u8[>..]&, length: u32, ftype: u8, flags: u8, stream_id: u32) -> bool {
    if length > 0xffffff { return false; }
    out.push(((length >> 16) & 0xff) as u8);
    out.push(((length >> 8) & 0xff) as u8);
    out.push((length & 0xff) as u8);
    out.push(ftype);
    out.push(flags);
    let sid = stream_id & 0x7fffffff;
    out.push(((sid >> 24) & 0xff) as u8);
    out.push(((sid >> 16) & 0xff) as u8);
    out.push(((sid >> 8) & 0xff) as u8);
    out.push((sid & 0xff) as u8);
    return true;
}

fn grpc_parse_frame_header(buf: const u8[:]) -> u8, u32, bool {
    if buf.len < 5 { return 0, 0, false; }
    let comp = buf[0];
    let mlen: u32 = ((buf[1] as u32) << 24) | ((buf[2] as u32) << 16) |
                    ((buf[3] as u32) << 8) | buf[4];
    if comp != 0 || mlen > GRPC_MAX_MSG_LEN { return comp, mlen, false; }
    return comp, mlen, true;
}

fn grpc_encode_frame(out: u8[>..]&, payload: const u8[:]) -> bool {
    if payload.len > GRPC_MAX_MSG_LEN { return false; }
    let n = payload.len as u32;
    out.push(0); // uncompressed
    out.push(((n >> 24) & 0xff) as u8);
    out.push(((n >> 16) & 0xff) as u8);
    out.push(((n >> 8) & 0xff) as u8);
    out.push((n & 0xff) as u8);
    out.append(payload);
    return true;
}

// RFC 7541 Appendix B Huffman decoder (complete printable ASCII + common header symbols).
fn hpack_huffman_match(code: u32, nbits: u32) -> i32 {
    if nbits == 5 {
        if code == 0x00 { return 48; } // '0'
        if code == 0x01 { return 49; } // '1'
        if code == 0x02 { return 50; } // '2'
        if code == 0x03 { return 97; } // 'a'
        if code == 0x04 { return 99; } // 'c'
        if code == 0x05 { return 101; } // 'e'
        if code == 0x06 { return 105; } // 'i'
        if code == 0x07 { return 111; } // 'o'
        if code == 0x08 { return 115; } // 's'
        if code == 0x09 { return 116; } // 't'
        return -1;
    }
    if nbits == 6 {
        if code == 0x14 { return 32; } // ' '
        if code == 0x15 { return 37; } // '%'
        if code == 0x16 { return 45; } // '-'
        if code == 0x17 { return 46; } // '.'
        if code == 0x18 { return 47; } // '/'
        if code >= 0x19 && code <= 0x1f { return (51 + (code - 0x19)) as i32; } // '3'..'9'
        if code == 0x20 { return 61; } // '='
        if code == 0x21 { return 65; } // 'A'
        if code == 0x22 { return 95; } // '_'
        if code == 0x23 { return 98; } // 'b'
        if code == 0x24 { return 100; } // 'd'
        if code == 0x25 { return 102; } // 'f'
        if code == 0x26 { return 103; } // 'g'
        if code == 0x27 { return 104; } // 'h'
        if code == 0x28 { return 108; } // 'l'
        if code == 0x29 { return 109; } // 'm'
        if code == 0x2a { return 110; } // 'n'
        if code == 0x2b { return 112; } // 'p'
        if code == 0x2c { return 114; } // 'r'
        if code == 0x2d { return 117; } // 'u'
        return -1;
    }
    if nbits == 7 {
        if code == 0x5c { return 58; } // ':'
        if code >= 0x5d && code <= 0x72 { return (66 + (code - 0x5d)) as i32; } // 'B'..'W'
        if code == 0x73 { return 89; } // 'Y'
        if code == 0x74 { return 106; } // 'j'
        if code == 0x75 { return 107; } // 'k'
        if code == 0x76 { return 113; } // 'q'
        if code == 0x77 { return 118; } // 'v'
        if code == 0x78 { return 119; } // 'w'
        if code == 0x79 { return 120; } // 'x'
        if code == 0x7a { return 121; } // 'y'
        if code == 0x7b { return 122; } // 'z'
        return -1;
    }
    if nbits == 8 {
        if code == 0xf8 { return 38; } // '&'
        if code == 0xf9 { return 42; } // '*'
        if code == 0xfa { return 44; } // ','
        if code == 0xfb { return 59; } // ';'
        if code == 0xfc { return 88; } // 'X'
        if code == 0xfd { return 90; } // 'Z'
        return -1;
    }
    if nbits == 10 {
        if code == 0x3f8 { return 33; } // '!'
        if code == 0x3f9 { return 34; } // '"'
        if code == 0x3fa { return 40; } // '('
        if code == 0x3fb { return 41; } // ')'
        if code == 0x3fc { return 63; } // '?'
        return -1;
    }
    if nbits == 11 {
        if code == 0x7fa { return 39; } // '\''
        if code == 0x7fb { return 43; } // '+'
        if code == 0x7fc { return 124; } // '|'
        return -1;
    }
    if nbits == 12 {
        if code == 0xffa { return 35; } // '#'
        if code == 0xffb { return 62; } // '>'
        return -1;
    }
    if nbits == 13 {
        if code == 0x1ff8 { return 0; }
        if code == 0x1ff9 { return 36; } // '$'
        if code == 0x1ffa { return 64; } // '@'
        if code == 0x1ffb { return 91; } // '['
        if code == 0x1ffc { return 93; } // ']'
        if code == 0x1ffd { return 126; } // '~'
        return -1;
    }
    if nbits == 14 {
        if code == 0x3ffc { return 94; } // '^'
        if code == 0x3ffd { return 125; } // '}'
        return -1;
    }
    if nbits == 15 {
        if code == 0x7ffc { return 60; } // '<'
        if code == 0x7ffd { return 96; } // '`'
        if code == 0x7ffe { return 123; } // '{'
        return -1;
    }
    if nbits == 19 && code == 0x7fff0 { return 92; } // '\\'
    return -1;
}

fn hpack_huffman_decode(src: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var acc: u32 = 0;
    var nbits: u32 = 0;
    for i in src.len {
        let byte = src[i];
        var b: i32 = 7;
        while b >= 0 {
            let bit: u32 = (byte >> (b as u32)) & 1;
            acc = (acc << 1) | bit;
            nbits += 1;
            if nbits >= 5 {
                let sym = hpack_huffman_match(acc, nbits);
                if sym >= 0 {
                    out.push(sym as u8);
                    acc = 0;
                    nbits = 0;
                } else if nbits > 19 {
                    return false;
                }
            }
            b -= 1;
        }
    }
    // RFC 7541 §5.2: remaining padding bits (<8) must all be 1s (prefix of EOS).
    if nbits > 7 { return false; }
    if nbits > 0 {
        let mask: u32 = ((1 as u32) << nbits) - 1;
        if acc != mask { return false; }
    }
    return true;
}

fn hpack_decode_int(buf: const u8[:], pos: i64, end: i64, prefix_bits: u32) -> u64, i64, bool {
    if pos < 0 || pos >= end || end > buf.len || prefix_bits < 1 || prefix_bits > 8 {
        return 0, pos, false;
    }
    let mask: u8 = (((1 as u32) << prefix_bits) - 1) as u8;
    var val: u64 = buf[pos] & mask;
    var p = pos + 1;
    if val < mask { return val, p, true; }
    var m: u32 = 0;
    while p < end && m < 35 {
        let b = buf[p];
        p += 1;
        val += ((b & 0x7f) as u64) << m;
        if (b & 0x80) == 0 { return val, p, true; }
        m += 7;
    }
    return 0, pos, false;
}

fn hpack_decode_string(buf: const u8[:], pos: i64, end: i64, out: u8[>..]&) -> i64, bool {
    out.clear();
    if pos < 0 || pos >= end || end > buf.len { return pos, false; }
    let huff = (buf[pos] & 0x80) != 0;
    let slen, np, ok = hpack_decode_int(buf, pos, end, 7);
    if !ok || slen > 65536 || np + (slen as i64) > end { return pos, false; }
    let raw = buf[np..(np + (slen as i64))];
    if huff {
        if !hpack_huffman_decode(raw, out) { return pos, false; }
    } else {
        out.append(raw);
    }
    return np + (slen as i64), true;
}

fn hpack_static_entry(idx: u64, name_out: u8[>..]&, val_out: u8[>..]&) -> bool {
    name_out.clear(); val_out.clear();
    if idx == 1 { name_out.append(":authority"); return true; }
    if idx == 2 { name_out.append(":method"); val_out.append("GET"); return true; }
    if idx == 3 { name_out.append(":method"); val_out.append("POST"); return true; }
    if idx == 4 { name_out.append(":path"); val_out.append("/"); return true; }
    if idx == 5 { name_out.append(":path"); val_out.append("/index.html"); return true; }
    if idx == 6 { name_out.append(":scheme"); val_out.append("http"); return true; }
    if idx == 7 { name_out.append(":scheme"); val_out.append("https"); return true; }
    if idx == 8 { name_out.append(":status"); val_out.append("200"); return true; }
    if idx == 31 { name_out.append("content-type"); return true; }
    if idx == 58 { name_out.append("user-agent"); return true; }
    if idx == 15 { name_out.append("accept-encoding"); val_out.append("gzip, deflate"); return true; }
    if idx == 28 { name_out.append("content-length"); return true; }
    if idx == 38 { name_out.append("host"); return true; }
    if idx >= 1 && idx <= 61 { name_out.append("x-static"); return true; }
    return false;
}

// Connection-scoped RFC 7541 HPACK dynamic table (most-recently-added entry is index 62).
root struct HpackDynTable {
    max_size: i64 = 4096,
    cur_size: i64 = 0,
    head: i64 = 0,
    names: u8[>..] = [],
    ns: i64[>..] = [],
    ne: i64[>..] = [],
    vals: u8[>..] = [],
    vs: i64[>..] = [],
    ve: i64[>..] = [],
}

fn hpack_dyn_evict(dt: HpackDynTable&, target_size: i64) {
    while dt.head < dt.ns.len && dt.cur_size > target_size {
        let esz = (dt.ne[dt.head] - dt.ns[dt.head]) + (dt.ve[dt.head] - dt.vs[dt.head]) + 32;
        dt.cur_size -= esz;
        dt.head += 1;
    }
    if dt.head == dt.ns.len && dt.head > 0 {
        dt.head = 0; dt.cur_size = 0;
        dt.names.clear(); dt.ns.clear(); dt.ne.clear();
        dt.vals.clear(); dt.vs.clear(); dt.ve.clear();
    }
}

fn hpack_dyn_set_max(dt: HpackDynTable&, new_max: i64) {
    dt.max_size = if new_max < 0 { 0 } else if new_max > 65536 { 65536 } else { new_max };
    hpack_dyn_evict(dt, dt.max_size);
}

fn hpack_dyn_add(dt: HpackDynTable&, name: const u8[:], val: const u8[:]) {
    let esz = name.len + val.len + 32;
    if esz > dt.max_size {
        hpack_dyn_evict(dt, 0);
        return;
    }
    hpack_dyn_evict(dt, dt.max_size - esz);
    dt.ns.push(dt.names.len); dt.names.append(name); dt.ne.push(dt.names.len);
    dt.vs.push(dt.vals.len);  dt.vals.append(val);   dt.ve.push(dt.vals.len);
    dt.cur_size += esz;
}

fn hpack_dyn_lookup(dt: const HpackDynTable&, idx: u64, name_out: u8[>..]&, val_out: u8[>..]&) -> bool {
    if idx <= 61 { return hpack_static_entry(idx, name_out, val_out); }
    let dyn_off = (idx - 62) as i64;
    let active = dt.ns.len - dt.head;
    if dyn_off < 0 || dyn_off >= active { return false; }
    // HPACK dynamic index 62 is the MOST RECENT entry (dt.ns.len - 1)
    let pos = dt.ns.len - 1 - dyn_off;
    name_out.clear(); val_out.clear();
    name_out.append(dt.names[dt.ns[pos]..dt.ne[pos]]);
    val_out.append(dt.vals[dt.vs[pos]..dt.ve[pos]]);
    return true;
}

// Decode an HPACK header block and extract `:method`, `:path`, and `content-type`.
fn hpack_decode_request_headers(hblock: const u8[:], dt: HpackDynTable&,
                                method_out: u8[>..]&, path_out: u8[>..]&, ctype_out: u8[>..]&) -> bool {
    method_out.clear(); path_out.clear(); ctype_out.clear();
    var pos: i64 = 0;
    let end = hblock.len;
    var name: u8[>..] = [];
    var val: u8[>..] = [];
    while pos < end {
        let b = hblock[pos];
        if (b & 0x80) != 0 {
            // Indexed Header Field (RFC 7541 §6.1)
            let idx, np, ok = hpack_decode_int(hblock, pos, end, 7);
            if !ok || idx == 0 { return false; }
            pos = np;
            if !hpack_dyn_lookup(dt, idx, name, val) { continue; }
        } else if (b & 0xc0) == 0x40 {
            // Literal Header Field with Incremental Indexing (§6.2.1)
            let idx, np, ok = hpack_decode_int(hblock, pos, end, 6);
            if !ok { return false; }
            pos = np;
            if idx > 0 {
                var ign: u8[>..] = [];
                if !hpack_dyn_lookup(dt, idx, name, ign) { name.clear(); }
            } else {
                let np2, ok2 = hpack_decode_string(hblock, pos, end, name);
                if !ok2 { return false; }
                pos = np2;
            }
            let np3, ok3 = hpack_decode_string(hblock, pos, end, val);
            if !ok3 { return false; }
            pos = np3;
            hpack_dyn_add(dt, name[..], val[..]);
        } else if (b & 0xe0) == 0x20 {
            // Dynamic Table Size Update (§6.3)
            let new_sz, np, ok = hpack_decode_int(hblock, pos, end, 5);
            if !ok { return false; }
            hpack_dyn_set_max(dt, new_sz as i64);
            pos = np;
            continue;
        } else {
            // Literal Header Field without Indexing / Never Indexed (§6.2.2 / §6.2.3)
            let idx, np, ok = hpack_decode_int(hblock, pos, end, 4);
            if !ok { return false; }
            pos = np;
            if idx > 0 {
                var ign: u8[>..] = [];
                if !hpack_dyn_lookup(dt, idx, name, ign) { name.clear(); }
            } else {
                let np2, ok2 = hpack_decode_string(hblock, pos, end, name);
                if !ok2 { return false; }
                pos = np2;
            }
            let np3, ok3 = hpack_decode_string(hblock, pos, end, val);
            if !ok3 { return false; }
            pos = np3;
        }
        if name[..] == ":method" { method_out.clear(); method_out.append(val[..]); }
        else if name[..] == ":path" { path_out.clear(); path_out.append(val[..]); }
        else if name[..] == "content-type" { ctype_out.clear(); ctype_out.append(val[..]); }
    }
    return true;
}

fn hpack_append_str(out: u8[>..]&, s: const u8[:]) {
    // Plain (uncompressed) HPACK string with 7-bit integer prefix
    if s.len < 127 {
        out.push(s.len as u8);
    } else {
        out.push(127);
        var rem = (s.len - 127) as u64;
        while rem >= 128 {
            out.push(((rem & 0x7f) | 0x80) as u8);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
    out.append(s);
}

fn hpack_append_literal(out: u8[>..]&, name: const u8[:], val: const u8[:]) {
    out.push(0x00); // Literal Header Field without Indexing - New Name
    hpack_append_str(out, name);
    hpack_append_str(out, val);
}

fn hpack_encode_grpc_resp_headers(out: u8[>..]&) {
    out.clear();
    out.push(0x88); // Indexed :status = 200
    hpack_append_literal(out, "content-type", "application/grpc");
}

fn hpack_encode_grpc_trailers(grpc_status: i32, grpc_msg: const u8[:], out: u8[>..]&) {
    out.clear();
    var st_s: u8[>..] = [];
    if grpc_status >= 10 { st_s.push((48 + (grpc_status / 10)) as u8); }
    st_s.push((48 + (grpc_status % 10)) as u8);
    hpack_append_literal(out, "grpc-status", st_s[..]);
    if grpc_msg.len > 0 {
        hpack_append_literal(out, "grpc-message", grpc_msg);
    }
}

// ── Enterprise GA Pure Domain Guards (100% CBMC-Verifiable, Zero OS/IO) ──

let PORT_PROTO_TCP: i32 = 0;
let PORT_PROTO_UDP: i32 = 1;
let LOG_MAX_BYTES_CEILING: i64 = 1073741824; // 1 GiB per file ceiling
let LOG_MAX_FILES_CEILING: i32 = 32;
let STREAM_TOKEN_HEX_LEN: i64 = 64;

// Fail-closed SO_PEERCRED / getpeereid authorization for Unix CRI & Docker sockets.
// Rejects negative/unknown credentials, permits uid==0 only when allow_root is true,
// and permits non-root only when matching explicit allowed_uid or allowed_gid.
fn is_peer_authorized(peer_uid: i32, peer_gid: i32, allow_root: bool,
                      allowed_uid: i32, allowed_gid: i32) -> bool {
    if peer_uid < 0 || peer_gid < 0 { return false; }
    if peer_uid == 0 { return allow_root; }
    if allowed_uid >= 0 && peer_uid == allowed_uid { return true; }
    if allowed_gid >= 0 && peer_gid == allowed_gid { return true; }
    return false;
}

// Reject any world permission bits (o+rwx), execute bits, or setuid/setgid modes on CRI sockets.
fn is_safe_socket_mode(mode: i32) -> bool {
    if mode < 0x180 || mode > 0x1b0 { return false; } // strictly 0600..0660
    if (mode & 0x007) != 0 { return false; } // forbid all world bits (o+rwx)
    if (mode & 0x049) != 0 { return false; } // forbid any execute bits (u+x/g+x/o+x)
    return true;
}

// Bounded CRI log rotation configuration & overflow-safe disk bound proof.
fn validate_log_rotation_config(max_bytes: i64, max_files: i32) -> bool {
    if max_bytes < 4096 || max_bytes > LOG_MAX_BYTES_CEILING { return false; }
    if max_files < 1 || max_files > LOG_MAX_FILES_CEILING { return false; }
    return true;
}

fn log_rotation_should_rotate(cur_bytes: i64, add_bytes: i64, max_bytes: i64) -> bool {
    if max_bytes <= 0 || cur_bytes < 0 || add_bytes < 0 { return false; }
    if cur_bytes >= max_bytes { return true; }
    return add_bytes > (max_bytes - cur_bytes);
}

// Total disk space upper bound = max_bytes * (max_files + 1) (active + rotated backups).
fn log_rotation_total_bound(max_bytes: i64, max_files: i32) -> i64, bool {
    if !validate_log_rotation_config(max_bytes, max_files) { return 0, false; }
    let mult: i64 = max_files + 1;
    return max_bytes * mult, true;
}

// Validate cgroup v2 resource parameters (0 means unset/default).
fn validate_cgroup_resources(mem_max: i64, cpu_quota: i64, cpu_period: i64, pids_max: i64) -> bool {
    if mem_max < 0 { return false; }
    if mem_max > 0 && mem_max < 4194304 { return false; } // minimum 4 MiB
    if pids_max < 0 || pids_max > 1048576 { return false; }
    if cpu_period < 0 || (cpu_period > 0 && (cpu_period < 1000 || cpu_period > 1000000)) { return false; }
    if cpu_quota < -1 { return false; }
    if cpu_quota > 0 && cpu_quota < 1000 { return false; }
    return true;
}

// Single-flight pull & ImageGC reference-count safety.
// An image can ONLY be garbage-collected when refcount == 0, not actively being pulled, and not pinned.
fn can_gc_image(refcount: i32, pull_in_flight: bool, pinned: bool) -> bool {
    if refcount != 0 { return false; }
    if pull_in_flight || pinned { return false; }
    return true;
}

fn image_ref_inc(refcount: i32) -> i32, bool {
    if refcount < 0 || refcount >= 1000000 { return refcount, false; }
    return refcount + 1, true;
}

fn image_ref_dec(refcount: i32) -> i32, bool {
    if refcount <= 0 { return 0, false; }
    return refcount - 1, true;
}

// Constant-time byte slice equality (no early exit on mismatch).
fn const_time_eq_bytes(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len || a.len == 0 { return false; }
    var diff: u8 = 0;
    for i in a.len {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}

// CRI Streaming Token guard: single-use, non-expired, exact 64-hex constant-time match.
fn is_stream_token_valid(now_ns: i64, exp_ns: i64, already_used: bool,
                         expected_tok: const u8[:], actual_tok: const u8[:]) -> bool {
    if already_used { return false; }
    if now_ns <= 0 || exp_ns <= 0 || now_ns >= exp_ns { return false; }
    if expected_tok.len != STREAM_TOKEN_HEX_LEN || actual_tok.len != STREAM_TOKEN_HEX_LEN { return false; }
    if !is_valid_cri_hex_id(expected_tok) || !is_valid_cri_hex_id(actual_tok) { return false; }
    return const_time_eq_bytes(expected_tok, actual_tok);
}

// Protocol-aware TCP/UDP hostPort mapping validator & conflict detector.
fn validate_port_proto_mapping(proto: i32, host_port: i32, container_port: i32) -> bool {
    if proto != PORT_PROTO_TCP && proto != PORT_PROTO_UDP { return false; }
    return validate_port_mapping(host_port, container_port);
}

fn port_proto_conflict(proto_a: i32, hp_a: i32, proto_b: i32, hp_b: i32) -> bool {
    if hp_a <= 0 || hp_b <= 0 { return false; }
    return proto_a == proto_b && hp_a == hp_b;
}

// Strict CNI plugin binary name & network name validator (blocks traversal & shell injection).
fn validate_cni_plugin_name(name: const u8[:]) -> bool {
    if name.len == 0 || name.len > 64 { return false; }
    if name[0] == 46 || name[0] == 45 { return false; } // no leading '.' or '-'
    for i in name.len {
        let c = name[i];
        let alnum = (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57);
        let punct = c == 45 || c == 95 || c == 46; // '-', '_', '.'
        if !alnum && !punct { return false; }
        if c == 46 && i + 1 < name.len && name[i + 1] == 46 { return false; } // no '..'
    }
    return true;
}
