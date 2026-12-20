namespace krun_cri;

import std;

// ── 4. Pure-K Protobuf v3 Wire Codec (Zero OS/IO, CBMC-Verifiable) ──

let PB_WIRE_VARINT:  u8 = 0;
let PB_WIRE_FIXED64: u8 = 1;
let PB_WIRE_BYTES:   u8 = 2;
let PB_WIRE_FIXED32: u8 = 5;

let PB_MAX_MSG_LEN: i64 = 16777216;
let PB_MAX_DEPTH:   i32 = 16;

fn pb_decode_varint(buf: const u8[:], pos: i64, end: i64) -> u64, i64, bool {
    if pos < 0 || end < pos || end > buf.len { return 0, pos, false; }
    var res:   u64 = 0;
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

let H2_DATA:          u8 = 0;
let H2_HEADERS:       u8 = 1;
let H2_PRIORITY:      u8 = 2;
let H2_RST_STREAM:    u8 = 3;
let H2_SETTINGS:      u8 = 4;
let H2_PUSH_PROMISE:  u8 = 5;
let H2_PING:          u8 = 6;
let H2_GOAWAY:        u8 = 7;
let H2_WINDOW_UPDATE: u8 = 8;
let H2_CONTINUATION:  u8 = 9;

let H2_FLAG_ACK:         u8 = 0x01;
let H2_FLAG_END_STREAM:  u8 = 0x01;
let H2_FLAG_END_HEADERS: u8 = 0x04;
let H2_FLAG_PADDED:      u8 = 0x08;
let H2_FLAG_PRIORITY:    u8 = 0x20;

let H2_MAX_INBOUND_FRAME: u32 = 4194304;  // 4 MiB per-frame cap (strictly < 24-bit max 0xffffff)
let GRPC_MAX_MSG_LEN:     u32 = 16777216; // 16 MiB reassembled gRPC message cap

struct H2FrameHeader {
    length:    u32 = 0,
    ftype:     u8  = 0,
    flags:     u8  = 0,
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
    var acc:   u32 = 0;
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
    max_size: i64      = 4096,
    cur_size: i64      = 0,
    head:     i64      = 0,
    names:    u8[>..]  = [],
    ns:       i64[>..] = [],
    ne:       i64[>..] = [],
    vals:     u8[>..]  = [],
    vs:       i64[>..] = [],
    ve:       i64[>..] = [],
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
    } else if dt.head >= 64 && dt.head * 2 >= dt.ns.len {
        var nn: u8[>..] = []; var nns: i64[>..] = []; var nne: i64[>..] = [];
        var nv: u8[>..] = []; var nvs: i64[>..] = []; var nve: i64[>..] = [];
        for i in dt.head..dt.ns.len {
            nns.push(nn.len); nn.append(dt.names[dt.ns[i]..dt.ne[i]]); nne.push(nn.len);
            nvs.push(nv.len); nv.append(dt.vals[dt.vs[i]..dt.ve[i]]); nve.push(nv.len);
        }
        dt.names.clear(); dt.names.append(nn[..]);
        dt.ns.clear(); for x in nns { dt.ns.push(x); }
        dt.ne.clear(); for x in nne { dt.ne.push(x); }
        dt.vals.clear(); dt.vals.append(nv[..]);
        dt.vs.clear(); for x in nvs { dt.vs.push(x); }
        dt.ve.clear(); for x in nve { dt.ve.push(x); }
        dt.head = 0;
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
    return hpack_fields(hblock, dt, ":method", ":path", "content-type", method_out, path_out, ctype_out);
}

fn hpack_fields(hblock: const u8[:], dt: HpackDynTable&,
                first: const u8[:], second: const u8[:], third: const u8[:],
                a: u8[>..]&, b_out: u8[>..]&, c: u8[>..]&) -> bool {
    a.clear(); b_out.clear(); c.clear();
    var pos: i64 = 0;
    let end = hblock.len;
    var name: u8[>..] = [];
    var val:  u8[>..] = [];
    while pos < end {
        let b = hblock[pos];
        if (b & 0x80) != 0 {
            // Indexed Header Field (RFC 7541 §6.1)
            let idx, np, ok = hpack_decode_int(hblock, pos, end, 7);
            if !ok || idx == 0 { return false; }
            pos = np;
            if !hpack_dyn_lookup(dt, idx, name, val) { return false; }
        } else if (b & 0xc0) == 0x40 {
            // Literal Header Field with Incremental Indexing (§6.2.1)
            let idx, np, ok = hpack_decode_int(hblock, pos, end, 6);
            if !ok { return false; }
            pos = np;
            if idx > 0 {
                var ign: u8[>..] = [];
                if !hpack_dyn_lookup(dt, idx, name, ign) { return false; }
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
                if !hpack_dyn_lookup(dt, idx, name, ign) { return false; }
            } else {
                let np2, ok2 = hpack_decode_string(hblock, pos, end, name);
                if !ok2 { return false; }
                pos = np2;
            }
            let np3, ok3 = hpack_decode_string(hblock, pos, end, val);
            if !ok3 { return false; }
            pos = np3;
        }
        if name[..] == first { if a.len > 0 { return false; } a.append(val[..]); }
        else if name[..] == second { if b_out.len > 0 { return false; } b_out.append(val[..]); }
        else if name[..] == third { if c.len > 0 { return false; } c.append(val[..]); }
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
    let st = if grpc_status < 0 || grpc_status > 16 { 13 } else { grpc_status };
    var st_s: u8[>..] = [];
    if st >= 10 { st_s.push((48 + (st / 10)) as u8); }
    st_s.push((48 + (st % 10)) as u8);
    hpack_append_literal(out, "grpc-status", st_s[..]);
    if grpc_msg.len > 0 {
        hpack_append_literal(out, "grpc-message", grpc_msg);
    }
}
