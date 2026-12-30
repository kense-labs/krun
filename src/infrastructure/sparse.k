namespace krun_sparse;

import std;
import os;
import src.infrastructure.posix;

// Pure-K RFC 1952 (gzip) + RFC 1951 (DEFLATE inflate) streaming sparse-file unpacker.
// Preserves zero holes via FSCTL_SET_SPARSE + sparse seek on Windows NTFS & lseek holes on Unix.

let WIN_SIZE: i64 = 32768;
let WIN_MASK: i64 = 32767;
let MAX_BITS: i64 = 15;
let BLOCK_SZ: i64 = 65536;

struct HuffTable {
    counts: i32[16] = [0; 16],
    symbols: u16[320] = [0; 320],
}

fn huff_build(tbl: HuffTable&, lengths: const i32[:], num_syms: i64) -> bool {
    for i in 16 { tbl.counts[i] = 0; }
    for i in num_syms {
        let l = lengths[i];
        if l < 0 || l > MAX_BITS { return false; }
        tbl.counts[l] += 1;
    }
    if tbl.counts[0] == num_syms { return true; }
    var left: i32 = 1;
    for b in 1..16 {
        left = (left << 1) - tbl.counts[b];
        if left < 0 { return false; }
    }
    var offs: i32[16] = [0; 16];
    offs[1] = 0;
    for b in 1..15 { offs[b + 1] = offs[b] + tbl.counts[b]; }
    for sym in num_syms {
        let l = lengths[sym];
        if l != 0 {
            let pos = offs[l];
            if pos < 0 || pos >= 320 { return false; }
            tbl.symbols[pos] = sym as u16;
            offs[l] = pos + 1;
        }
    }
    return true;
}

root struct InflateState {
    src: u8[>..] = [],
    pos: i64 = 0,
    bitbuf: u64 = 0,
    bitcnt: i32 = 0,
    win: u8[32768] = [0; 32768],
    wpos: i64 = 0,
    out_blk: u8[65536] = [0; 65536],
    out_len: i64 = 0,
    out_fd: i64 = -1,
    to_mem: bool = false,
    max_mem_bytes: i64 = 536870912, // 512 MiB decompression-bomb ceiling
    mem_out: u8[>..] = [],
    total_written: i64 = 0,
    member_start: i64 = 0,
    gzip: bool = false,
    crc: u32 = 0,
    crc_table: u32[256] = [0; 256],
    err: bool = false,
}

fn need_bits(st: InflateState&, n: i32) -> bool {
    while st.bitcnt < n {
        if st.pos >= st.src.len { st.err = true; return false; }
        st.bitbuf |= (st.src[st.pos] as u64) << (st.bitcnt as u64);
        st.pos += 1;
        st.bitcnt += 8;
    }
    return true;
}

fn get_bits(st: InflateState&, n: i32) -> u32 {
    if n == 0 { return 0; }
    if !need_bits(st, n) { return 0; }
    let v = (st.bitbuf & ((1 as u64 << (n as u64)) - 1)) as u32;
    st.bitbuf >>= (n as u64);
    st.bitcnt -= n;
    return v;
}

fn huff_decode(st: InflateState&, tbl: const HuffTable&) -> i32 {
    var code: i32 = 0;
    var first: i32 = 0;
    var index: i32 = 0;
    for b in 1..16 {
        code |= get_bits(st, 1) as i32;
        if st.err { return -1; }
        let cnt = tbl.counts[b];
        if code - cnt < first {
            let sym_idx = index + (code - first);
            if sym_idx < 0 || sym_idx >= 320 { st.err = true; return -1; }
            return tbl.symbols[sym_idx] as i32;
        }
        index += cnt;
        first = (first + cnt) << 1;
        code <<= 1;
    }
    st.err = true;
    return -1;
}

fn flush_block(st: InflateState&) -> bool {
    if st.out_len == 0 { return true; }
    if st.gzip { st.crc = update_crc(st, st.crc, st.out_blk[..st.out_len]); }
    if st.to_mem {
        if st.max_mem_bytes > 0 && st.total_written + st.out_len > st.max_mem_bytes {
            st.err = true;
            return false;
        }
        st.mem_out.append(st.out_blk[..st.out_len]);
        st.total_written += st.out_len;
        st.out_len = 0;
        return true;
    }
    var all_zero = true;
    for i in st.out_len {
        if st.out_blk[i] != 0 { all_zero = false; break; }
    }
    let ok = if all_zero {
        krun_posix::c_sparse_skip(st.out_fd, st.out_len) == 0
    } else {
        krun_posix::c_sparse_write(st.out_fd, st.out_blk[0], st.out_len) == st.out_len
    };
    if !ok { st.err = true; return false; }
    st.total_written += st.out_len;
    st.out_len = 0;
    return true;
}

fn emit_byte(st: InflateState&, b: u8) -> bool {
    st.win[st.wpos] = b;
    st.wpos = (st.wpos + 1) & WIN_MASK;
    st.out_blk[st.out_len] = b;
    st.out_len += 1;
    if st.out_len == BLOCK_SZ { return flush_block(st); }
    return true;
}

fn decode_codes(st: InflateState&, lit_t: const HuffTable&, dist_t: const HuffTable&) -> bool {
    let len_base: i32[29] = [3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258];
    let len_ext: i32[29] = [0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0];
    let dist_base: i32[30] = [1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577];
    let dist_ext: i32[30] = [0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13];
    while true {
        let sym = huff_decode(st, lit_t);
        if st.err || sym < 0 { return false; }
        if sym < 256 {
            if !emit_byte(st, sym as u8) { return false; }
        } else if sym == 256 {
            return true;
        } else {
            let lidx = sym - 257;
            if lidx < 0 || lidx >= 29 { st.err = true; return false; }
            let length = len_base[lidx] + (get_bits(st, len_ext[lidx]) as i32);
            if st.err { return false; }
            let dsym = huff_decode(st, dist_t);
            if st.err || dsym < 0 || dsym >= 30 { st.err = true; return false; }
            let dist = dist_base[dsym] + (get_bits(st, dist_ext[dsym]) as i32);
            if st.err || dist <= 0 || dist > WIN_SIZE || dist > st.total_written - st.member_start + st.out_len {
                st.err = true;
                return false;
            }
            for _ in length {
                let b = st.win[(st.wpos - dist) & WIN_MASK];
                if !emit_byte(st, b) { return false; }
            }
        }
    }
    return false;
}

fn inflate_stream(st: InflateState&) -> bool {
    var bfinal: u32 = 0;
    while bfinal == 0 {
        bfinal = get_bits(st, 1);
        let btype = get_bits(st, 2);
        if st.err { return false; }
        if btype == 0 {
            // Stored block: discard partial bits in current byte, rewind whole pre-fetched bytes
            let whole_bytes = (st.bitcnt / 8) as i64;
            if whole_bytes > 0 && st.pos >= whole_bytes { st.pos -= whole_bytes; }
            st.bitbuf = 0;
            st.bitcnt = 0;
            if st.pos + 4 > st.src.len { return false; }
            let blen = st.src[st.pos] | ((st.src[st.pos + 1] as i64) << 8);
            let nlen = st.src[st.pos + 2] | ((st.src[st.pos + 3] as i64) << 8);
            if ((blen ^ 0xffff) & 0xffff) != nlen { return false; }
            st.pos += 4;
            if st.pos + blen > st.src.len { return false; }
            for _ in blen {
                if !emit_byte(st, st.src[st.pos]) { return false; }
                st.pos += 1;
            }
        } else if btype == 1 {
            // Fixed Huffman
            var llit: i32[288] = [0; 288];
            for i in 0..144 { llit[i] = 8; }
            for i in 144..256 { llit[i] = 9; }
            for i in 256..280 { llit[i] = 7; }
            for i in 280..288 { llit[i] = 8; }
            var ldist: i32[30] = [5; 30];
            var lt = HuffTable {};
            var dt = HuffTable {};
            if !huff_build(lt, llit[..], 288) || !huff_build(dt, ldist[..], 30) { return false; }
            if !decode_codes(st, lt, dt) { return false; }
        } else if btype == 2 {
            // Dynamic Huffman
            let hlit = (get_bits(st, 5) as i64) + 257;
            let hdist = (get_bits(st, 5) as i64) + 1;
            let hclen = (get_bits(st, 4) as i64) + 4;
            if st.err || hlit > 286 || hdist > 30 { return false; }
            let order: i64[19] = [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15];
            var clens: i32[19] = [0; 19];
            for i in hclen { clens[order[i]] = get_bits(st, 3) as i32; }
            var ct = HuffTable {};
            if !huff_build(ct, clens[..], 19) { return false; }
            var all_l: i32[320] = [0; 320];
            var idx: i64 = 0;
            let total = hlit + hdist;
            while idx < total {
                let sym = huff_decode(st, ct);
                if st.err || sym < 0 { return false; }
                if sym < 16 {
                    all_l[idx] = sym;
                    idx += 1;
                } else if sym == 16 {
                    if idx == 0 { return false; }
                    let rep = (get_bits(st, 2) as i64) + 3;
                    if st.err { return false; }
                    let prev = all_l[idx - 1];
                    for _ in rep {
                        if idx >= total { return false; }
                        all_l[idx] = prev; idx += 1;
                    }
                } else if sym == 17 {
                    let rep = (get_bits(st, 3) as i64) + 3;
                    if st.err { return false; }
                    for _ in rep {
                        if idx >= total { return false; }
                        all_l[idx] = 0; idx += 1;
                    }
                } else if sym == 18 {
                    let rep = (get_bits(st, 7) as i64) + 11;
                    if st.err { return false; }
                    for _ in rep {
                        if idx >= total { return false; }
                        all_l[idx] = 0; idx += 1;
                    }
                } else { return false; }
            }
            var lt = HuffTable {};
            var dt = HuffTable {};
            if !huff_build(lt, all_l[..hlit], hlit) || !huff_build(dt, all_l[hlit..total], hdist) { return false; }
            if !decode_codes(st, lt, dt) { return false; }
        } else {
            return false;
        }
    }
    return flush_block(st);
}

fn update_crc(st: const InflateState&, initial: u32, data: const u8[:]) -> u32 {
    var crc = initial;
    for byte in data { crc = st.crc_table[(crc ^ (byte as u32)) & 255] ^ (crc >> 8); }
    return crc;
}

fn parse_gzip_header(st: InflateState&) -> bool {
    let base = st.pos;
    if st.src.len - base < 18 || st.src[base] != 0x1f || st.src[base+1] != 0x8b || st.src[base+2] != 8 { return false; }
    let flg = st.src[base+3];
    if (flg & 224) != 0 { return false; }
    st.pos += 10;
    if (flg & 4) != 0 {
        if st.pos + 2 > st.src.len { return false; }
        let xlen = st.src[st.pos] | ((st.src[st.pos + 1] as i64) << 8);
        st.pos += 2 + xlen;
    }
    if (flg & 8) != 0 {
        while st.pos < st.src.len && st.src[st.pos] != 0 { st.pos += 1; }
        st.pos += 1;
    }
    if (flg & 16) != 0 {
        while st.pos < st.src.len && st.src[st.pos] != 0 { st.pos += 1; }
        st.pos += 1;
    }
    if (flg & 2) != 0 {
        if st.pos + 2 > st.src.len { return false; }
        let crc = update_crc(st, 0xffffffff, st.src[base..st.pos]) ^ 0xffffffff;
        if (crc & 65535) != get_bits(st, 16) { return false; }
    }
    return st.pos < st.src.len;
}

// Each RFC 1952 member starts a new DEFLATE window. The output position
// and memory ceiling span the entire concatenated stream.
fn inflate_members(st: InflateState&) -> bool {
    st.gzip = true;
    for i in 256 {
        var c = i as u32;
        for bit in 8 {
            c = if (c & 1) != 0 { (c >> 1) ^ 0xedb88320 } else { c >> 1 };
        }
        st.crc_table[i] = c;
    }
    if st.src.len == 0 { return false; }
    while st.pos < st.src.len {
        st.wpos = 0; st.crc = 0xffffffff;
        st.member_start = st.total_written;
        if !parse_gzip_header(st) || !inflate_stream(st) || st.err { return false; }
        st.pos -= st.bitcnt / 8;
        st.bitbuf = 0; st.bitcnt = 0;
        if st.src.len - st.pos < 8 { return false; }
        let checksum = get_bits(st, 32);
        let size = get_bits(st, 32);
        if checksum != (st.crc ^ 0xffffffff) || size != ((st.total_written - st.member_start) as u32) { return false; }
        // Some writers align completed gzip members with zero padding.
        while st.pos < st.src.len && st.src[st.pos] == 0 { st.pos += 1; }
    }
    return true;
}

fn unpack_gzip_sparse(src_path: const u8[:], dst_path: const u8[:]) -> i64 {
    var st = InflateState {};
    if !os::read_file(src_path, st.src) {
        write_stderr("krun-vm: cannot read sparse gzip source\n");
        return 1;
    }
    var pdir: u8[>..] = [];
    krun_posix::parent_dir(dst_path, pdir);
    let _ = os::make_dir_all(pdir[..]);
    var cdst: u8[>..] = [];
    let tmp = str(dst_path, ".tmp-", getpid(), "-", clock_ns());
    krun_posix::make_cstr(tmp, cdst);
    st.out_fd = krun_posix::c_sparse_open(cdst[0]);
    if st.out_fd < 0 {
        write_stderr("krun-vm: cannot create sparse destination\n");
        return 1;
    }
    let ok = inflate_members(st);
    let fin = krun_posix::c_sparse_close(st.out_fd, st.total_written);
    if !ok || fin != 0 || !krun_posix::rename_path(tmp, dst_path) {
        let _ = os::delete_file(tmp);
        write_stderr("krun-vm: gzip sparse inflate failed\n");
        return 1;
    }
    return 0;
}

// Pure-K in-memory RFC 1952 gzip decompression (reused by OCI .tar.gz layer unpacker).
fn inflate_gzip_bytes(raw: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var st = InflateState { to_mem: true };
    st.src.append(raw);
    if !inflate_members(st) { return false; }
    out.append(st.mem_out[..]);
    return true;
}

// Persistent zlib streaming inflater with optional preset dictionary (RFC 1950 + SPDY/3.1 header block).
fn inflate_zlib_init(st: InflateState&, dict: const u8[:]) {
    st.src.clear();
    st.pos = 0;
    st.bitbuf = 0;
    st.bitcnt = 0;
    st.wpos = 0;
    st.out_len = 0;
    st.out_fd = -1;
    st.to_mem = true;
    st.max_mem_bytes = 1048576;
    st.mem_out.clear();
    st.err = false;
    for i in dict.len {
        st.win[st.wpos] = dict[i];
        st.wpos = (st.wpos + 1) & WIN_MASK;
    }
    st.total_written = dict.len;
}

fn inflate_zlib_sync_chunk(st: InflateState&, chunk: const u8[:], first: bool, out: u8[>..]&) -> bool {
    out.clear();
    if chunk.len == 0 { return true; }
    st.src.clear();
    st.src.append(chunk);
    st.pos = 0;
    st.err = false;
    st.mem_out.clear();
    st.out_len = 0;
    if first {
        if st.src.len < 2 { return false; }
        let cmf = st.src[0];
        let flg = st.src[1];
        if (cmf & 0x0f) != 8 || (((cmf as u32) * 256 + flg) % 31) != 0 { return false; }
        st.pos = 2;
        if (flg & 0x20) != 0 {
            if st.src.len < 6 { return false; }
            st.pos = 6; // skip preset dictionary Adler-32
        }
    }
    while st.pos < st.src.len || st.bitcnt >= 3 {
        let bfinal = get_bits(st, 1);
        let btype = get_bits(st, 2);
        if st.err { return false; }
        if btype == 0 {
            let whole_bytes = (st.bitcnt / 8) as i64;
            if whole_bytes > 0 && st.pos >= whole_bytes { st.pos -= whole_bytes; }
            st.bitbuf = 0;
            st.bitcnt = 0;
            if st.pos + 4 > st.src.len { return false; }
            let blen = st.src[st.pos] | ((st.src[st.pos + 1] as i64) << 8);
            let nlen = st.src[st.pos + 2] | ((st.src[st.pos + 3] as i64) << 8);
            if ((blen ^ 0xffff) & 0xffff) != nlen { return false; }
            st.pos += 4;
            if st.pos + blen > st.src.len { return false; }
            for _ in blen {
                if !emit_byte(st, st.src[st.pos]) { return false; }
                st.pos += 1;
            }
            if blen == 0 { break; } // Z_SYNC_FLUSH boundary
        } else if btype == 1 {
            var llit: i32[288] = [0; 288];
            for i in 0..144 { llit[i] = 8; }
            for i in 144..256 { llit[i] = 9; }
            for i in 256..280 { llit[i] = 7; }
            for i in 280..288 { llit[i] = 8; }
            var ldist: i32[30] = [5; 30];
            var lt = HuffTable {};
            var dt = HuffTable {};
            if !huff_build(lt, llit[..], 288) || !huff_build(dt, ldist[..], 30) { return false; }
            if !decode_codes(st, lt, dt) { return false; }
        } else if btype == 2 {
            let hlit = (get_bits(st, 5) as i64) + 257;
            let hdist = (get_bits(st, 5) as i64) + 1;
            let hclen = (get_bits(st, 4) as i64) + 4;
            if st.err || hlit > 286 || hdist > 30 { return false; }
            let order: i64[19] = [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15];
            var clens: i32[19] = [0; 19];
            for i in hclen { clens[order[i]] = get_bits(st, 3) as i32; }
            var ct = HuffTable {};
            if !huff_build(ct, clens[..], 19) { return false; }
            var all_l: i32[320] = [0; 320];
            var idx: i64 = 0;
            let total = hlit + hdist;
            while idx < total {
                let sym = huff_decode(st, ct);
                if st.err || sym < 0 { return false; }
                if sym < 16 { all_l[idx] = sym; idx += 1; }
                else if sym == 16 {
                    if idx == 0 { return false; }
                    let rep = (get_bits(st, 2) as i64) + 3;
                    if st.err { return false; }
                    let prev = all_l[idx - 1];
                    for _ in rep { if idx >= total { return false; } all_l[idx] = prev; idx += 1; }
                } else if sym == 17 {
                    let rep = (get_bits(st, 3) as i64) + 3;
                    if st.err { return false; }
                    for _ in rep { if idx >= total { return false; } all_l[idx] = 0; idx += 1; }
                } else if sym == 18 {
                    let rep = (get_bits(st, 7) as i64) + 11;
                    if st.err { return false; }
                    for _ in rep { if idx >= total { return false; } all_l[idx] = 0; idx += 1; }
                } else { return false; }
            }
            var lt = HuffTable {};
            var dt = HuffTable {};
            if !huff_build(lt, all_l[..hlit], hlit) || !huff_build(dt, all_l[hlit..total], hdist) { return false; }
            if !decode_codes(st, lt, dt) { return false; }
        } else {
            return false;
        }
        if bfinal != 0 { break; }
    }
    if !flush_block(st) { return false; }
    out.append(st.mem_out[..]);
    return true;
}
