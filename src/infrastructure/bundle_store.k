namespace krun_bundle;

import std;
import os;
import json;
import crypto;
import src.infrastructure.posix;

// Deterministic bundle sealing & fail-closed SHA-256 + symlink tamper verification.
// Supports `krun.native-runtime.v1` (Unix) and `krun.native-windows-runtime.v1` (Windows).

fn hex_lower_nibble(n: u8) -> u8 {
    return if n < 10 { 48 + n } else { 87 + n };
}

fn hmac_sha256_hex(key: const u8[:], msg: const u8[:], hex_out: u8[>..]&) {
    hex_out.clear();
    var kblock: u8[64] = [0; 64];
    if key.len > 64 {
        var ks = crypto::sha256_init();
        crypto::sha256_update(ks, key);
        let kd = crypto::sha256_final(ks);
        for i in 32 { kblock[i] = kd[i]; }
    } else {
        for i in key.len { kblock[i] = key[i]; }
    }
    var ipad: u8[64] = [0; 64];
    var opad: u8[64] = [0; 64];
    for i in 64 {
        ipad[i] = kblock[i] ^ 0x36;
        opad[i] = kblock[i] ^ 0x5c;
    }
    var inner = crypto::sha256_init();
    crypto::sha256_update(inner, ipad[..]);
    crypto::sha256_update(inner, msg);
    let idig = crypto::sha256_final(inner);

    var outer = crypto::sha256_init();
    crypto::sha256_update(outer, opad[..]);
    crypto::sha256_update(outer, idig[..]);
    let odig = crypto::sha256_final(outer);

    for i in 32 {
        hex_out.push(hex_lower_nibble((odig[i] >> 4) & 0x0f));
        hex_out.push(hex_lower_nibble(odig[i] & 0x0f));
    }
}

fn ct_equal(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    var diff: u8 = 0;
    for i in a.len { diff = diff | (a[i] ^ b[i]); }
    return diff == 0;
}

fn bytes_lt(a: const u8[:], b: const u8[:]) -> bool {
    let n = if a.len < b.len { a.len } else { b.len };
    for i in n {
        if a[i] != b[i] { return a[i] < b[i]; }
    }
    return a.len < b.len;
}

fn build_canonical_transcript(names: const u8[:], ns: const i64[:], ne: const i64[:],
                              shas: const u8[:], ss: const i64[:], se: const i64[:],
                              out: u8[>..]&) {
    out.clear();
    let n = ns.len;
    var order: i64[>..] = [];
    for i in n { order.push(i); }
    for i in 1..n {
        let cur = order[i];
        var j = i;
        while j > 0 && bytes_lt(names[ns[cur]..ne[cur]], names[ns[order[j - 1]]..ne[order[j - 1]]]) {
            order[j] = order[j - 1];
            j -= 1;
        }
        order[j] = cur;
    }
    for i in n {
        let idx = order[i];
        out.append(names[ns[idx]..ne[idx]]);
        out.push(9);
        out.append(shas[ss[idx]..se[idx]]);
        out.push(10);
    }
}

fn collect_files(base: const u8[:], rel_buf: u8[>..]&, starts: i64[>..]&, ends: i64[>..]&) -> bool {
    var q_buf: u8[>..] = [];
    var q_s: i64[>..] = [0];
    var q_e: i64[>..] = [0];
    var q_idx: i64 = 0;
    var dir_path: u8[>..] = [];
    var listing: u8[>..] = [];
    var sub_rel: u8[>..] = [];
    var full: u8[>..] = [];
    while q_idx < q_s.len {
        let rel = q_buf[q_s[q_idx]..q_e[q_idx]];
        q_idx += 1;
        dir_path.clear();
        if rel.len == 0 { dir_path.append(base); }
        else { krun_posix::join_path(base, rel, dir_path); }
        listing.clear();
        if !os::list_dir(dir_path[..], listing) { return false; }
        var pos: i64 = 0;
        while pos < listing.len {
            var nl = pos;
            while nl < listing.len && listing[nl] != 10 { nl += 1; }
            let name = listing[pos..nl];
            pos = nl + 1;
            if name.len == 0 { continue; }
            if rel.len == 0 && name == "bundle.json" { continue; }
            sub_rel.clear();
            if rel.len == 0 { sub_rel.append(name); }
            else { krun_posix::join_path(rel, name, sub_rel); }
            krun_posix::join_path(base, sub_rel[..], full);
            let kind = stat_kind(full[..], false);
            if kind == 3 { return false; }
            if kind == 2 {
                q_s.push(q_buf.len);
                q_buf.append(sub_rel[..]);
                q_e.push(q_buf.len);
            } else if kind == 1 {
                starts.push(rel_buf.len);
                rel_buf.append(sub_rel[..]);
                ends.push(rel_buf.len);
            }
        }
    }
    return true;
}

fn seal_bundle(dir: const u8[:], chunk_mib: i64, root_disk_mode: const u8[:]) -> i64 {
    if !os::is_dir(dir) {
        write_stderr(str("krun-vm: bundle directory not found: ", dir, "\n"));
        return 1;
    }
    var rel_buf: u8[>..] = [];
    var starts: i64[>..] = [];
    var ends: i64[>..] = [];
    if !collect_files(dir, rel_buf, starts, ends) {
        write_stderr("krun-vm: bundle contains symlink or unreadable entry (fail-closed)\n");
        return 1;
    }

    var is_win_bundle = false;
    var ext4_path: u8[>..] = [];
    krun_posix::join_path(dir, "rootfs.ext4", ext4_path);
    if os::file_exists(ext4_path[..]) { is_win_bundle = true; }

    var out: u8[>..] = [];
    out.append("{\n  \"schema\": ");
    json::format_string(out, if is_win_bundle { "krun.native-windows-runtime.v1" } else { "krun.native-runtime.v1" });
    out.append(",\n  \"backend\": \"knix\"");
    if is_win_bundle {
        let cbytes = if chunk_mib > 0 { chunk_mib * 1024 * 1024 } else { 0 };
        out.append(",\n  \"rootfs_chunk_bytes\": ");
        json::format_int(out, cbytes);
        if root_disk_mode.len > 0 {
            out.append(",\n  \"root_disk_mode\": ");
            json::format_string(out, root_disk_mode);
        }
        out.append(",\n  \"rootfs_chunk_sha256\": [");
        if cbytes > 0 {
            let rid = os_reader::open(ext4_path[..]);
            if rid != 0 {
                defer os_reader::close(rid);
                var first = true;
                var cbuf: u8[>..] = [];
                while true {
                    cbuf.clear();
                    let got = os_reader::read(rid, cbuf, cbytes);
                    if got <= 0 { break; }
                    if !first { out.push(44); }
                    first = false;
                    var hex_d: u8[>..] = [];
                    crypto::sha256_hex(cbuf[..], hex_d);
                    json::format_string(out, hex_d[..]);
                }
            }
        }
        out.push(93);
    }
    out.append(",\n  \"files\": {\n");
    var sha_buf: u8[>..] = [];
    var sha_s: i64[>..] = [];
    var sha_e: i64[>..] = [];
    for i in starts.len {
        let rel = rel_buf[starts[i]..ends[i]];
        var full: u8[>..] = [];
        krun_posix::join_path(dir, rel, full);
        var digest: u8[>..] = [];
        if !krun_posix::sha256_file_hex(full[..], digest) {
            write_stderr(str("krun-vm: failed to hash bundle file: ", rel, "\n"));
            return 1;
        }
        sha_s.push(sha_buf.len);
        sha_buf.append(digest[..]);
        sha_e.push(sha_buf.len);
        let sz = stat_size(full[..], false);
        if i > 0 { out.append(",\n"); }
        out.append("    ");
        json::format_key(out, rel);
        out.append(" {\"sha256\": ");
        json::format_string(out, digest[..]);
        out.append(", \"size\": ");
        json::format_int(out, sz);
        out.push(125);
    }
    out.append("\n  }");
    var skey: u8[>..] = [];
    if env("KRUN_BUNDLE_SIGNING_KEY", skey) && skey.len > 0 {
        var transcript: u8[>..] = [];
        build_canonical_transcript(rel_buf[..], starts[..], ends[..], sha_buf[..], sha_s[..], sha_e[..], transcript);
        var sig_hex: u8[>..] = [];
        hmac_sha256_hex(skey[..], transcript[..], sig_hex);
        out.append(",\n  \"signature_alg\": \"hmac-sha256\",\n  \"signature\": ");
        json::format_string(out, sig_hex[..]);
    }
    out.append("\n}\n");

    var manifest_path: u8[>..] = [];
    krun_posix::join_path(dir, "bundle.json", manifest_path);
    if !os::write_file_atomic(manifest_path[..], out[..]) {
        write_stderr("krun-vm: failed to write bundle.json\n");
        return 1;
    }
    print(str("sealed ", manifest_path[..], " (", starts.len, " files)"));
    return 0;
}

fn is_safe_bundle_rel_path(p: const u8[:]) -> bool {
    if p.len == 0 || p.len > 512 || p[0] == 47 || p[0] == 92 { return false; }
    if p.len >= 2 && p[1] == 58 { return false; } // Windows drive prefix
    for i in p.len {
        let c = p[i];
        if c < 0x20 || c == 0x7f || c == 92 { return false; }
        if c == 47 && i + 1 < p.len && p[i + 1] == 47 { return false; }
        if c == 46 {
            let prev_ok = i == 0 || p[i - 1] == 47;
            let next_dot = i + 1 == p.len || p[i + 1] == 47;
            if prev_ok && next_dot { return false; }
            if i + 1 < p.len && p[i + 1] == 46 {
                let next_ok = i + 2 == p.len || p[i + 2] == 47;
                if prev_ok && next_ok { return false; }
            }
        }
    }
    return true;
}

// Verify `bundle.json` inside `rt_dir` (fail-closed on 1-byte flip or symlink replacement!).
fn verify_bundle_dir(rt_dir: const u8[:], err_out: u8[>..]&) -> bool {
    err_out.clear();
    if rt_dir.len == 0 { return true; }
    var mpath: u8[>..] = [];
    krun_posix::join_path(rt_dir, "bundle.json", mpath);
    if !os::file_exists(mpath[..]) {
        var strict_v: u8[>..] = [];
        if env("KRUN_STRICT_BUNDLE", strict_v) && (strict_v[..] == "1" || strict_v[..] == "true") {
            err_out.append("bundle.json missing (strict fail-closed)");
            return false;
        }
        return true;
    }
    if stat_kind(mpath[..], false) == 3 {
        err_out.append("bundle.json is a symlink (fail-closed)");
        return false;
    }
    var raw: u8[>..] = [];
    if !os::read_file(mpath[..], raw) {
        err_out.append("cannot read bundle.json");
        return false;
    }
    var r = json::reader(raw[..]);
    var ok = true;
    var scratch: u8[>..] = [];
    var expected_sha: u8[>..] = [];
    var rel_name: u8[>..] = [];
    var sig_val: u8[>..] = [];
    var sig_alg: u8[>..] = [];
    var v_names: u8[>..] = [];
    var v_ns: i64[>..] = [];
    var v_ne: i64[>..] = [];
    var v_shas: u8[>..] = [];
    var v_ss: i64[>..] = [];
    var v_se: i64[>..] = [];
    json::each_member(r) { key =>
        if key == "signature" {
            sig_val.clear();
            sig_val.append(json::read_string(r, scratch));
        } else if key == "signature_alg" {
            sig_alg.clear();
            sig_alg.append(json::read_string(r, scratch));
        } else if key == "files" {
            json::each_member(r) { fname =>
                rel_name.clear();
                rel_name.append(fname);
                expected_sha.clear();
                let ch = json::peek(r);
                if ch == 34 {
                    // Direct string form: "file": "<sha256>"
                    let s = json::read_string(r, scratch);
                    expected_sha.append(s);
                } else if ch == 123 {
                    // Object form: "file": {"sha256": "...", "size": ...}
                    json::each_member(r) { fk =>
                        if fk == "sha256" {
                            let s = json::read_string(r, scratch);
                            expected_sha.append(s);
                        } else {
                            json::skip_value(r);
                        }
                    }
                } else {
                    json::skip_value(r);
                }
                if !is_safe_bundle_rel_path(rel_name[..]) {
                    if ok { err_out.append(str("bundle tamper: unsafe path ", rel_name[..])); }
                    ok = false;
                } else if expected_sha.len != 64 {
                    if ok { err_out.append(str("bundle tamper: malformed sha256 at ", rel_name[..])); }
                    ok = false;
                } else {
                    v_ns.push(v_names.len);
                    v_names.append(rel_name[..]);
                    v_ne.push(v_names.len);
                    v_ss.push(v_shas.len);
                    v_shas.append(expected_sha[..]);
                    v_se.push(v_shas.len);
                }
                if ok && expected_sha.len == 64 {
                    var full: u8[>..] = [];
                    krun_posix::join_path(rt_dir, rel_name[..], full);
                    let kind = stat_kind(full[..], false);
                    if kind == 3 {
                        err_out.append(str("bundle tamper: symlink escape at ", rel_name[..]));
                        ok = false;
                    } else if kind != 1 {
                        err_out.append(str("bundle tamper: missing file ", rel_name[..]));
                        ok = false;
                    } else if krun_posix::file_nlink(full[..]) > 1 {
                        err_out.append(str("bundle tamper: hardlink alias at ", rel_name[..]));
                        ok = false;
                    } else {
                        var actual: u8[>..] = [];
                        if !krun_posix::sha256_file_hex(full[..], actual) || actual[..] != expected_sha[..] {
                            err_out.append(str("bundle tamper: sha256 mismatch at ", rel_name[..]));
                            ok = false;
                        }
                    }
                }
            }
        } else {
            json::skip_value(r);
        }
    }
    if !json::finish(r) {
        if err_out.len == 0 { err_out.append("malformed bundle.json"); }
        return false;
    }
    if !ok { return false; }
    if v_ns.len == 0 {
        err_out.append("bundle.json contains no file entries (fail-closed)");
        return false;
    }
    if sig_alg.len > 0 && sig_alg[..] != "hmac-sha256" {
        err_out.append("unsupported bundle signature_alg (fail-closed)");
        return false;
    }
    var skey: u8[>..] = [];
    let has_key = env("KRUN_BUNDLE_SIGNING_KEY", skey) && skey.len > 0;
    if has_key || sig_val.len > 0 {
        if !has_key {
            err_out.append("bundle signature present but KRUN_BUNDLE_SIGNING_KEY not set (fail-closed)");
            return false;
        }
        if sig_val.len != 64 {
            err_out.append("bundle signature missing or malformed (fail-closed)");
            return false;
        }
        var transcript: u8[>..] = [];
        build_canonical_transcript(v_names[..], v_ns[..], v_ne[..], v_shas[..], v_ss[..], v_se[..], transcript);
        var want_sig: u8[>..] = [];
        hmac_sha256_hex(skey[..], transcript[..], want_sig);
        if !ct_equal(sig_val[..], want_sig[..]) {
            err_out.append("bundle HMAC-SHA256 signature mismatch (fail-closed)");
            return false;
        }
    }
    return true;
}
