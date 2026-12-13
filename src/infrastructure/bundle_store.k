namespace krun_bundle;

import std;
import os;
import json;
import crypto;
import infrastructure.posix;

// Deterministic bundle sealing & fail-closed SHA-256 + symlink tamper verification.
// Supports `krun.native-runtime.v1` (Unix) and `krun.native-windows-runtime.v1` (Windows).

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
    for i in starts.len {
        let rel = rel_buf[starts[i]..ends[i]];
        var full: u8[>..] = [];
        krun_posix::join_path(dir, rel, full);
        var digest: u8[>..] = [];
        if !krun_posix::sha256_file_hex(full[..], digest) {
            write_stderr(str("krun-vm: failed to hash bundle file: ", rel, "\n"));
            return 1;
        }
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
    out.append("\n  }\n}\n");

    var manifest_path: u8[>..] = [];
    krun_posix::join_path(dir, "bundle.json", manifest_path);
    if !os::write_file_atomic(manifest_path[..], out[..]) {
        write_stderr("krun-vm: failed to write bundle.json\n");
        return 1;
    }
    print(str("sealed ", manifest_path[..], " (", starts.len, " files)"));
    return 0;
}

// Verify `bundle.json` inside `rt_dir` (fail-closed on 1-byte flip or symlink replacement!).
fn verify_bundle_dir(rt_dir: const u8[:], err_out: u8[>..]&) -> bool {
    err_out.clear();
    if rt_dir.len == 0 { return true; }
    var mpath: u8[>..] = [];
    krun_posix::join_path(rt_dir, "bundle.json", mpath);
    if !os::file_exists(mpath[..]) { return true; }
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
    json::each_member(r) { key =>
        if key == "files" {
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
    return ok && json::finish(r);
}
