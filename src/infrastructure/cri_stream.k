namespace krun_cri_stream;

import std;
import os;
import json;
import domain.cri;
import infrastructure.posix;
import infrastructure.cri_net;
import infrastructure.cri_store;
import infrastructure.knix_session;

// Pure-K CRI v1 Streaming Server (RFC 6455 WebSocket v5.channel.k8s.io):
//   - Single-use, 64-hex CSPRNG tokens with 60s TTL (constant-time verified via domain/cri.k)
//   - Interactive Exec (PTY via knix + channel 4 TIOCSWINSZ resize)
//   - Attach (container log stream)
//   - PortForward (bidirectional sandbox TCP relay)
// Runs each streaming session in an isolated child process so long-lived TTY/port-forward
// streams NEVER block the single-writer CRI control plane.

let STREAM_OP_EXEC: i32 = 1;
let STREAM_OP_ATTACH: i32 = 2;
let STREAM_OP_PORTFWD: i32 = 3;
let MAX_STREAM_TOKENS: i64 = 64;
let TOK_STR_CAP: i64 = 64;
let ID_STR_CAP: i64 = 64;
let ARGV_STR_CAP: i64 = 2048;

root struct StreamTokenTable {
    used: bool[64] = [false; 64],
    consumed: bool[64] = [false; 64],
    op_kind: i32[64] = [0; 64],
    exp_ns: i64[64] = [0; 64],
    tty: bool[64] = [false; 64],
    port: i32[64] = [0; 64],
    tok_pool: u8[>..] = [],
    id_len: i64[64] = [0; 64],
    id_pool: u8[>..] = [],
    argv_len: i64[64] = [0; 64],
    argv_pool: u8[>..] = [],
    log_len: i64[64] = [0; 64],
    log_pool: u8[>..] = [],
}

fn token_table_init(t: StreamTokenTable&) {
    for i in MAX_STREAM_TOKENS {
        t.used[i] = false; t.consumed[i] = false; t.op_kind[i] = 0; t.exp_ns[i] = 0;
        t.tty[i] = false; t.port[i] = 0;
        t.id_len[i] = 0; t.argv_len[i] = 0; t.log_len[i] = 0;
    }
    t.tok_pool.resize(MAX_STREAM_TOKENS * TOK_STR_CAP, 0);
    t.id_pool.resize(MAX_STREAM_TOKENS * ID_STR_CAP, 0);
    t.argv_pool.resize(MAX_STREAM_TOKENS * ARGV_STR_CAP, 0);
    t.log_pool.resize(MAX_STREAM_TOKENS * 512, 0);
}

fn copy_slot(pool: u8[>..]&, slot: i64, cap: i64, src: const u8[:]) -> i64 {
    let n = if src.len > cap { cap } else { src.len };
    let base = slot * cap;
    for i in n { pool[base + i] = src[i]; }
    return n;
}

fn issue_token(t: StreamTokenTable&, op_kind: i32, target_id: const u8[:],
               log_path: const u8[:],
               argv_nul: const u8[:], tty: bool, port: i32, tok_out: u8[>..]&) -> bool {
    tok_out.clear();
    let now_ns = krun_cri_store::wall_now_ns();
    var slot: i64 = -1;
    for i in MAX_STREAM_TOKENS {
        if !t.used[i] || t.consumed[i] || t.exp_ns[i] <= now_ns {
            slot = i; break;
        }
    }
    if slot < 0 {
        // Evict earliest-expiring slot under saturation
        slot = 0;
        for i in 1..MAX_STREAM_TOKENS {
            if t.exp_ns[i] < t.exp_ns[slot] { slot = i; }
        }
    }
    if !krun_posix::random_hex(TOK_STR_CAP, tok_out) || tok_out.len != TOK_STR_CAP { return false; }
    t.used[slot] = true;
    t.consumed[slot] = false;
    t.op_kind[slot] = op_kind;
    t.exp_ns[slot] = now_ns + 60000000000; // 60s single-use TTL
    t.tty[slot] = tty;
    t.port[slot] = port;
    let _ = copy_slot(t.tok_pool, slot, TOK_STR_CAP, tok_out[..]);
    t.id_len[slot] = copy_slot(t.id_pool, slot, ID_STR_CAP, target_id);
    t.argv_len[slot] = copy_slot(t.argv_pool, slot, ARGV_STR_CAP, argv_nul);
    t.log_len[slot] = copy_slot(t.log_pool, slot, 512, log_path);
    return true;
}

fn consume_token(t: StreamTokenTable&, expected_op: i32, actual_tok: const u8[:]) -> i64 {
    let now_ns = krun_cri_store::wall_now_ns();
    for i in MAX_STREAM_TOKENS {
        if !t.used[i] || t.op_kind[i] != expected_op { continue; }
        let base = i * TOK_STR_CAP;
        if krun_cri::is_stream_token_valid(now_ns, t.exp_ns[i], t.consumed[i],
                                           t.tok_pool[base..(base + TOK_STR_CAP)], actual_tok) {
            t.consumed[i] = true;
            return i;
        }
    }
    return -1;
}

// ── Minimal RFC 3174 SHA-1 + Base64 for RFC 6455 Sec-WebSocket-Accept ──

fn rotl32(x: u32, n: u32) -> u32 { return (x << n) | (x >> (32 - n)); }

fn sha1_digest(msg: const u8[:], out20: u8[:]) {
    var h0: u32 = 0x67452301;
    var h1: u32 = 0xefcdab89;
    var h2: u32 = 0x98badcfe;
    var h3: u32 = 0x10325476;
    var h4: u32 = 0xc3d2e1f0;
    var padded: u8[>..] = [];
    padded.append(msg);
    padded.push(0x80);
    while (padded.len % 64) != 56 { padded.push(0); }
    let bit_len = (msg.len as u64) * 8;
    for s in 8 { padded.push(((bit_len >> ((7 - s) * 8)) & 0xff) as u8); }
    var w: u32[80] = [0; 80];
    var blk: i64 = 0;
    while blk < padded.len {
        for i in 16 {
            let o = blk + i * 4;
            w[i] = ((padded[o] as u32) << 24) | ((padded[o + 1] as u32) << 16) |
                   ((padded[o + 2] as u32) << 8) | padded[o + 3];
        }
        for i in 16..80 { w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1); }
        var a = h0; var b = h1; var c = h2; var d = h3; var e = h4;
        for i in 80 {
            var f: u32 = 0; var k: u32 = 0;
            if i < 20 { f = (b & c) | ((~b) & d); k = 0x5a827999; }
            else if i < 40 { f = b ^ c ^ d; k = 0x6ed9eba1; }
            else if i < 60 { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
            else { f = b ^ c ^ d; k = 0xca62c1d6; }
            let tmp = rotl32(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl32(b, 30); b = a; a = tmp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
        blk += 64;
    }
    let hs: u32[5] = [h0, h1, h2, h3, h4];
    for i in 5 {
        out20[i * 4] = ((hs[i] >> 24) & 0xff) as u8;
        out20[i * 4 + 1] = ((hs[i] >> 16) & 0xff) as u8;
        out20[i * 4 + 2] = ((hs[i] >> 8) & 0xff) as u8;
        out20[i * 4 + 3] = (hs[i] & 0xff) as u8;
    }
}

fn base64_encode(src: const u8[:], out: u8[>..]&) {
    out.clear();
    let tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    var i: i64 = 0;
    while i < src.len {
        let b0 = src[i] as u32;
        let b1: u32 = if i + 1 < src.len { src[i + 1] } else { 0 };
        let b2: u32 = if i + 2 < src.len { src[i + 2] } else { 0 };
        let v = (b0 << 16) | (b1 << 8) | b2;
        out.push(tbl[(v >> 18) & 63]);
        out.push(tbl[(v >> 12) & 63]);
        out.push(if i + 1 < src.len { tbl[(v >> 6) & 63] } else { 61 });
        out.push(if i + 2 < src.len { tbl[v & 63] } else { 61 });
        i += 3;
    }
}

fn ws_send_frame(fd: i32, opcode: u8, payload: const u8[:]) -> bool {
    var hdr: u8[>..] = [];
    hdr.push(0x80 | (opcode & 0x0f));
    let n = payload.len as u64;
    if n < 126 {
        hdr.push(n as u8);
    } else if n < 65536 {
        hdr.push(126);
        hdr.push(((n >> 8) & 0xff) as u8);
        hdr.push((n & 0xff) as u8);
    } else {
        hdr.push(127);
        for s in 8 { hdr.push(((n >> ((7 - s) * 8)) & 0xff) as u8); }
    }
    if !krun_posix::write_all_fd(fd, hdr[..]) { return false; }
    if payload.len > 0 { return krun_posix::write_all_fd(fd, payload); }
    return true;
}

fn ws_send_channel(fd: i32, chan: u8, data: const u8[:]) -> bool {
    var pkt: u8[>..] = [];
    pkt.push(chan);
    pkt.append(data);
    return ws_send_frame(fd, 2, pkt[..]); // binary frame
}

fn ws_read_frame(fd: i32, opcode_out: u8&, payload_out: u8[>..]&) -> bool {
    opcode_out = 0;
    payload_out.clear();
    var h2: u8[2] = [0; 2];
    if !krun_posix::read_exact_fd(fd, h2[..]) { return false; }
    opcode_out = h2[0] & 0x0f;
    let masked = (h2[1] & 0x80) != 0;
    var plen: i64 = h2[1] & 0x7f;
    if plen == 126 {
        var ext: u8[2] = [0; 2];
        if !krun_posix::read_exact_fd(fd, ext[..]) { return false; }
        plen = ((ext[0] as i64) << 8) | ext[1];
    } else if plen == 127 {
        var ext: u8[8] = [0; 8];
        if !krun_posix::read_exact_fd(fd, ext[..]) { return false; }
        if (ext[0] & 0x80) != 0 { return false; } // RFC 6455 §5.2 MSB must be 0
        var plen64: u64 = 0;
        for i in 8 { plen64 = (plen64 << 8) | ext[i]; }
        if plen64 > 4194304 { return false; }
        plen = plen64 as i64;
    }
    if plen < 0 || plen > 4194304 { return false; }
    var mask: u8[4] = [0; 4];
    if masked && !krun_posix::read_exact_fd(fd, mask[..]) { return false; }
    if plen > 0 {
        payload_out.resize(plen, 0);
        if !krun_posix::read_exact_fd(fd, payload_out[..]) { return false; }
        if masked {
            for i in plen { payload_out[i] ^= mask[i & 3]; }
        }
    }
    return true;
}

fn ascii_lo_s(b: u8) -> u8 { return if b >= 65 && b <= 90 { b + 32 } else { b }; }

fn ci_pfx(s: const u8[:], pfx: const u8[:]) -> bool {
    if s.len < pfx.len { return false; }
    for i in pfx.len { if ascii_lo_s(s[i]) != ascii_lo_s(pfx[i]) { return false; } }
    return true;
}

// Serve an accepted TCP connection on the CRI Streaming Server inside a forked child worker.
fn handle_stream_session(t: StreamTokenTable&, cfd: i32, state: const u8[:]) {
    let _ = krun_posix::c_socket_set_timeouts(cfd, 5000, 5000);
    var req_line: u8[>..] = [];
    if !krun_posix::read_line_fd(cfd, req_line, 4096) || req_line.len == 0 { return; }

    var sp1: i64 = -1; var sp2: i64 = -1;
    for i in req_line.len {
        if req_line[i] == 32 {
            if sp1 < 0 { sp1 = i; } else if sp2 < 0 { sp2 = i; break; }
        }
    }
    if sp1 <= 0 || sp2 <= sp1 + 1 { return; }
    let full_target = req_line[(sp1 + 1)..sp2];
    var qpos: i64 = full_target.len;
    for i in full_target.len { if full_target[i] == 63 { qpos = i; break; } }
    let path = full_target[..qpos];

    var ws_key: u8[>..] = [];
    var ws_proto: u8[>..] = [];
    var hline: u8[>..] = [];
    var hdr_count: i64 = 0;
    while hdr_count < 64 && krun_posix::read_line_fd(cfd, hline, 8192) {
        if hline.len == 0 { break; }
        hdr_count += 1;
        if ci_pfx(hline[..], "sec-websocket-key:") {
            var p: i64 = 18;
            while p < hline.len && hline[p] == 32 { p += 1; }
            ws_key.clear(); ws_key.append(hline[p..]);
        } else if ci_pfx(hline[..], "sec-websocket-protocol:") {
            var p: i64 = 23;
            while p < hline.len && hline[p] == 32 { p += 1; }
            ws_proto.clear(); ws_proto.append(hline[p..]);
        }
    }
    if hdr_count >= 64 { return; }

    var op: i32 = 0;
    var tok: u8[>..] = [];
    if path.len > 6 && path[..6] == "/exec/" { op = STREAM_OP_EXEC; tok.append(path[6..]); }
    else if path.len > 8 && path[..8] == "/attach/" { op = STREAM_OP_ATTACH; tok.append(path[8..]); }
    else if path.len > 13 && path[..13] == "/portforward/" { op = STREAM_OP_PORTFWD; tok.append(path[13..]); }

    let slot = consume_token(t, op, tok[..]);
    if slot < 0 {
        let _ = krun_posix::write_all_fd(cfd, "HTTP/1.1 404 Not Found\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninvalid token\n");
        return;
    }

    // Complete RFC 6455 WebSocket handshake (supports v5.channel.k8s.io / v4.channel.k8s.io)
    if ws_key.len == 0 {
        let _ = krun_posix::write_all_fd(cfd, "HTTP/1.1 400 Bad Request\r\nContent-Length: 21\r\nConnection: close\r\n\r\nwebsocket key needed\n");
        return;
    }
    var acc_in: u8[>..] = [];
    acc_in.append(ws_key[..]);
    acc_in.append("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    var dig: u8[20] = [0; 20];
    sha1_digest(acc_in[..], dig[..]);
    var accept_b64: u8[>..] = [];
    base64_encode(dig[..], accept_b64);

    var resp: u8[>..] = [];
    resp.append("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ");
    resp.append(accept_b64[..]);
    resp.append("\r\n");
    if ws_proto.len > 0 {
        // Select first offered subprotocol (e.g. v5.channel.k8s.io), strictly validating RFC 7230 token chars (no CRLF).
        var comma: i64 = ws_proto.len;
        for i in ws_proto.len { if ws_proto[i] == 44 { comma = i; break; } }
        var p_end = comma;
        while p_end > 0 && ws_proto[p_end - 1] == 32 { p_end -= 1; }
        var proto_ok = p_end > 0 && p_end <= 128;
        for i in p_end {
            let c = ws_proto[i];
            if c <= 32 || c >= 127 || c == 59 { proto_ok = false; break; }
        }
        if proto_ok {
            resp.append("Sec-WebSocket-Protocol: ");
            resp.append(ws_proto[..p_end]);
            resp.append("\r\n");
        }
    }
    resp.append("\r\n");
    if !krun_posix::write_all_fd(cfd, resp[..]) { return; }

    // Fork session worker so interactive streams never block main CRI poll loop!
    var rfd: i32 = -1; var wfd: i32 = -1;
    let pid = krun_posix::c_async_fork_pipe(cfd, rfd, wfd);
    if pid < 0 { return; }
    if pid > 0 {
        if rfd >= 0 { let _ = krun_posix::c_close(rfd); }
        return; // parent returns immediately to poll()
    }
    // Child worker owns cfd
    if wfd >= 0 { let _ = krun_posix::c_close(wfd); }
    let _ = krun_posix::c_socket_set_timeouts(cfd, 0, 0);

    if op == STREAM_OP_EXEC {
        let ab = slot * ARGV_STR_CAP;
        let ib = slot * ID_STR_CAP;
        var ctr = krun_cri_store::ContainerRecord {};
        var flat: u8[>..] = []; var err: u8[>..] = [];
        var job: i64 = -1;
        if krun_cri_store::load_container(state, t.id_pool[ib..ib+t.id_len[slot]], ctr) {
            let _ = krun_cri_store::refresh_container_status(state, ctr);
            if ctr.state == .ContainerRunning && krun_knix::command(ctr, t.argv_pool[ab..ab+t.argv_len[slot]], "", t.tty[slot], flat, err) {
                job = krun_posix::pty_spawn(flat[..], "", "", t.tty[slot], 80, 24, -1, false, "");
            }
        }
        if job <= 0 {
            let _ = ws_send_channel(cfd, 3, "{\"status\":\"Failure\",\"message\":\"exec pty failed\"}");
            let _ = ws_send_frame(cfd, 8, "");
            krun_posix::c_fast_exit(0);
        }
        var done = false;
        var ecode: i32 = 0;
        var finished = false;
        var chunk: u8[>..] = [];
        while !done {
            chunk.clear();
            let so = krun_posix::proc_read_out_vec(job, chunk, 8192);
            if so > 0 && !ws_send_channel(cfd, 1, chunk[..]) { break; }
            chunk.clear();
            let se = krun_posix::proc_read_err_vec(job, chunk, 8192);
            if se > 0 && !ws_send_channel(cfd, 2, chunk[..]) { break; }
            if finished {
                if so <= 0 && se <= 0 { break; }
                continue;
            }
            if krun_posix::c_proc_poll_exit(job, ecode) != 0 { finished = true; continue; }
            if krun_posix::poll_readable_fd(cfd, 5) > 0 {
                var wop: u8 = 0; var pl: u8[>..] = [];
                if !ws_read_frame(cfd, wop, pl) || wop == 8 { done = true; }
                else if wop == 9 { let _ = ws_send_frame(cfd, 10, pl[..]); }
                else if (wop == 2 || wop == 1) && pl.len >= 1 {
                    let ch = pl[0];
                    if ch == 0 && pl.len > 1 {
                        let _ = krun_posix::c_pty_write(job, pl[1], pl.len-1);
                    } else if ch == 4 && pl.len > 1 {
                        var cols: i64 = 0; var rows: i64 = 0;
                        var jr = json::reader(pl[1..]);
                        json::each_member(jr) { k =>
                            if k == "Width" { cols = json::read_int(jr); }
                            else if k == "Height" { rows = json::read_int(jr); }
                            else { json::skip_value(jr); }
                        }
                        let _ = json::finish(jr);
                        if cols > 0 && rows > 0 {
                            let _ = krun_posix::c_pty_resize(job, cols as i32, rows as i32);
                        }
                    }
                }
            }
        }
        if !finished { let _ = krun_posix::c_proc_signal(job, 9); }
        krun_posix::c_proc_close(job);
        if ecode == 0 {
            let _ = ws_send_channel(cfd, 3, "{\"status\":\"Success\"}");
        } else {
            let _ = ws_send_channel(cfd, 3, str("{\"status\":\"Failure\",\"reason\":\"NonZeroExitCode\",\"details\":{\"causes\":[{\"reason\":\"ExitCode\",\"message\":\"", ecode, "\"}]}}"));
        }
        let _ = ws_send_frame(cfd, 8, "");
        krun_posix::c_fast_exit(0);
    }

    if op == STREAM_OP_ATTACH {
        let lb = slot * 512;
        let lpath = t.log_pool[lb..(lb + t.log_len[slot])];
        var raw: u8[>..] = [];
        if lpath.len > 0 && os::read_file(lpath, raw) && raw.len > 0 {
            let _ = ws_send_channel(cfd, 1, raw[..]);
        }
        let _ = ws_send_frame(cfd, 8, "");
        krun_posix::c_fast_exit(0);
    }

    if op == STREAM_OP_PORTFWD {
        let offset = slot * ID_STR_CAP;
        let id = t.id_pool[offset..offset+t.id_len[slot]];
        var sb = krun_cri_store::SandboxRecord {};
        if !krun_cri_store::load_sandbox(state,id,sb) || sb.state != .SandboxReady || sb.route.len != 64 {
            let _ = ws_send_frame(cfd,8,"");
            krun_posix::c_fast_exit(1);
        }
        let dir = krun_cri_net::directory(sb.route[..]);
        var bfd = krun_posix::unix_connect(str(dir[..],"/l",t.port[slot]));
        if bfd < 0 { bfd = krun_posix::unix_connect(str(dir[..],"/t",t.port[slot])); }
        if bfd < 0 {
            let _ = ws_send_channel(cfd, 1, str("portforward dial failed rc=", bfd));
            let _ = ws_send_frame(cfd, 8, "");
            krun_posix::c_fast_exit(0);
        }
        var pfds: krun_posix::PollFd[2] = [krun_posix::PollFd {}; 2];
        var buf: u8[16384] = [0; 16384];
        var done = false;
        while !done {
            pfds[0] = krun_posix::PollFd { fd: cfd, events: 1, revents: 0 };
            pfds[1] = krun_posix::PollFd { fd: bfd, events: 1, revents: 0 };
            let pr = krun_posix::c_poll(pfds[0], 2, 1000);
            if pr < 0 { done = true; continue; }
            if pr > 0 {
                let err0 = (pfds[0].revents & (8 | 16 | 32)) != 0 && (pfds[0].revents & 1) == 0;
                let err1 = (pfds[1].revents & (8 | 16 | 32)) != 0 && (pfds[1].revents & 1) == 0;
                if err0 || err1 { done = true; continue; }
            }
            if pr > 0 && (pfds[1].revents & 1) != 0 {
                let n = krun_posix::c_read(bfd, buf[0], 16384);
                if n > 0 { if !ws_send_channel(cfd, 0, buf[..n]) { done = true; } }
                else { done = true; }
            }
            if pr > 0 && (pfds[0].revents & 1) != 0 {
                var wop: u8 = 0; var pl: u8[>..] = [];
                if !ws_read_frame(cfd, wop, pl) || wop == 8 { done = true; }
                else if wop == 9 { let _ = ws_send_frame(cfd, 10, pl[..]); }
                else if wop == 2 && pl.len > 1 && pl[0] == 0 {
                    if !krun_posix::write_all_fd(bfd, pl[1..]) { done = true; }
                }
            }
        }
        let _ = krun_posix::c_close(bfd);
        let _ = ws_send_frame(cfd, 8, "");
        krun_posix::c_fast_exit(0);
    }
    krun_posix::c_fast_exit(0);
}
