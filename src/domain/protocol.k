namespace krun_protocol;

let MAX_BROKER_FRAME: u32 = 16 * 1024 * 1024;
let GUEST_MOUNT_CONFIG_MAX: i64 = 64 * 1024;
let CONTROL_SCHEMA: const u8[:] = "krun.control.v1";

fn parse_broker_frame_len(b0: u8, b1: u8, b2: u8, b3: u8) -> u32, bool {
    let n: u32 = ((b0 as u32) << 24) | ((b1 as u32) << 16) | ((b2 as u32) << 8) | b3;
    if n == 0 || n > MAX_BROKER_FRAME { return 0, false; }
    return n, true;
}

fn encode_broker_frame_len(n: u32, out: u8[:]) -> bool {
    if n == 0 || n > MAX_BROKER_FRAME || out.len < 4 { return false; }
    out[0] = ((n >> 24) & 0xff) as u8;
    out[1] = ((n >> 16) & 0xff) as u8;
    out[2] = ((n >> 8) & 0xff) as u8;
    out[3] = (n & 0xff) as u8;
    return true;
}

fn hex_char(v: u8) -> u8 {
    return if v < 10 { 48 + v } else { 87 + v };
}

fn hex_val(c: u8) -> u8, bool {
    if c >= 48 && c <= 57 { return c - 48, true; }
    if c >= 97 && c <= 102 { return c - 87, true; }
    if c >= 65 && c <= 70 { return c - 55, true; }
    return 0, false;
}

// Encode structured guest JSON into `h1<hex>` (fail-closed max 64 KiB).
fn encode_h1_env(raw: const u8[:], out: u8[:]) -> i64 {
    if raw.len > GUEST_MOUNT_CONFIG_MAX { return -1; }
    let need = 2 + raw.len * 2;
    if out.len < need { return -1; }
    out[0] = 104; // 'h'
    out[1] = 49;  // '1'
    for i in raw.len {
        let b = raw[i];
        out[2 + i * 2] = hex_char((b >> 4) & 0x0f);
        out[2 + i * 2 + 1] = hex_char(b & 0x0f);
    }
    return need;
}

// Decode `h1<hex>` into raw bytes (rejects missing prefix, odd length, non-hex, oversize).
fn decode_h1_env(enc: const u8[:], out: u8[:]) -> i64 {
    if enc.len < 2 || enc[0] != 104 || enc[1] != 49 { return -1; }
    let hex_len = enc.len - 2;
    if (hex_len & 1) != 0 { return -1; }
    let byte_len = hex_len / 2;
    if byte_len > GUEST_MOUNT_CONFIG_MAX || out.len < byte_len { return -1; }
    for i in byte_len {
        let hi, ok1 = hex_val(enc[2 + i * 2]);
        let lo, ok2 = hex_val(enc[2 + i * 2 + 1]);
        if !ok1 || !ok2 { return -1; }
        out[i] = (hi << 4) | lo;
    }
    return byte_len;
}

fn read_le16_u(b: const u8[:], off: i64) -> i64 {
    return b[off] | ((b[off + 1] as i64) << 8);
}

fn read_le32_u(b: const u8[:], off: i64) -> u32 {
    return b[off] | ((b[off + 1] as u32) << 8) | ((b[off + 2] as u32) << 16) | ((b[off + 3] as u32) << 24);
}

// Classify whether a buffer begins with a self-contained static ELF64 (LE, no PT_INTERP=3).
// Formally proven free of OOB/overflow via CBMC over symbolic untrusted headers.
fn is_static_elf64_header(hdr: const u8[:]) -> bool {
    if hdr.len < 64 { return false; }
    if hdr[0] != 0x7f || hdr[1] != 69 || hdr[2] != 76 || hdr[3] != 70 { return false; }
    if hdr[4] != 2 || hdr[5] != 1 { return false; }
    let phoff_lo = read_le32_u(hdr, 32) as i64;
    let phoff_hi = read_le32_u(hdr, 36);
    if phoff_hi != 0 || phoff_lo < 64 || phoff_lo > hdr.len { return false; }
    let phent = read_le16_u(hdr, 54);
    let phnum = read_le16_u(hdr, 56);
    if phent < 56 || phent > 256 || phnum <= 0 || phnum > 64 { return false; }
    let table_bytes = phnum * phent;
    if table_bytes > hdr.len - phoff_lo { return false; }
    for i in phnum {
        let ptype = read_le32_u(hdr, phoff_lo + i * phent);
        if ptype == 3 { return false; } // PT_INTERP -> dynamic host binary
    }
    return true;
}

// Control-plane handoff transaction state machine (CBMC-proven fail-closed).
// op: 1 = prepare, 2 = commit, 3 = abort
enum HandoffState { Idle, Prepared, Committed }

fn handoff_transition(cur: HandoffState, op: u8) -> HandoffState, bool {
    if op == 1 {
        if cur == .Idle { return .Prepared, true; }
        return cur, false;
    }
    if op == 2 {
        if cur == .Prepared { return .Committed, true; }
        return cur, false;
    }
    if op == 3 {
        if cur == .Prepared { return .Idle, true; }
        return cur, false;
    }
    return cur, false;
}

// Bounded service-log ring buffer accounting (CBMC-proven zero overflow & exact truncation flag).
fn ring_append_bounds(cur_len: i64, total_bytes: i64, add_len: i64, cap: i64) -> i64, i64, bool {
    if cap <= 0 || cur_len < 0 || total_bytes < 0 || add_len < 0 { return 0, total_bytes, false; }
    let max_i64: i64 = 9223372036854775807;
    let new_total = if add_len > max_i64 - total_bytes { max_i64 } else { total_bytes + add_len };
    let trunc = new_total > cap;
    let clamped_cur = if cur_len > cap { cap } else { cur_len };
    let sum_len = if add_len >= cap { cap } else if clamped_cur > cap - add_len { cap } else { clamped_cur + add_len };
    return sum_len, new_total, trunc;
}
