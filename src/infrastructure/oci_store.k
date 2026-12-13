namespace krun_oci_store;

import std;
import os;
import net;
import json;
import crypto;
import domain.oci;
import infrastructure.posix;
import infrastructure.machine_store;
import infrastructure.sparse;

// Pure-K Infrastructure Adapter for OCI Image Layout (v1.0.0) & OCI Runtime Spec (v1.0.2/v1.2.0).
// Handles TAR/TAR.GZ layer extraction, OCI whiteouts (.wh.* / .wh..wh..opq),
// SHA-256 content-addressed blob verification, config.json, and container state.json persistence.

let MAX_OCI_ARGS: i64 = 32;
let MAX_OCI_ENV: i64 = 32;
let MAX_OCI_MOUNTS: i64 = 16;

struct OciMount {
    source: krun_machine::FixedStr = krun_machine::FixedStr {},
    destination: krun_machine::FixedStr = krun_machine::FixedStr {},
    read_only: bool = false,
}

struct OciSpec {
    oci_version: krun_machine::FixedStr = krun_machine::FixedStr {},
    root_path: krun_machine::FixedStr = krun_machine::FixedStr {},
    root_readonly: bool = false,
    cwd: krun_machine::FixedStr = krun_machine::FixedStr {},
    uid: i64 = 2000,
    gid: i64 = 2000,
    no_new_privs: bool = true,
    memory_limit: i64 = 0,
    pids_limit: i64 = 0,
    net_mode: krun_machine::FixedStr = krun_machine::FixedStr {},
    args: krun_machine::FixedStr[MAX_OCI_ARGS] = [krun_machine::FixedStr {}; MAX_OCI_ARGS],
    arg_count: i64 = 0,
    env: krun_machine::FixedStr[MAX_OCI_ENV] = [krun_machine::FixedStr {}; MAX_OCI_ENV],
    env_count: i64 = 0,
    mounts: OciMount[MAX_OCI_MOUNTS] = [OciMount {}; MAX_OCI_MOUNTS],
    mount_count: i64 = 0,
}

struct OciContainerRecord {
    oci_version: krun_machine::FixedStr = krun_machine::FixedStr {},
    id: krun_machine::FixedStr = krun_machine::FixedStr {},
    status: krun_oci::OciStatus = .Creating,
    pid: i32 = 0,
    bundle: krun_machine::FixedStr = krun_machine::FixedStr {},
    exit_code: i32 = 0,
}

fn oci_containers_root(out: u8[>..]&) {
    var sd: u8[>..] = [];
    krun_posix::state_dir(sd);
    krun_posix::join_path(sd[..], "oci", out);
}

fn oci_container_dir(id: const u8[:], out: u8[>..]&) {
    var root: u8[>..] = [];
    oci_containers_root(root);
    krun_posix::join_path(root[..], id, out);
}

fn oci_state_json_path(id: const u8[:], out: u8[>..]&) {
    var cd: u8[>..] = [];
    oci_container_dir(id, cd);
    krun_posix::join_path(cd[..], "state.json", out);
}

fn serialize_container_state(rec: const OciContainerRecord&, out: u8[>..]&) {
    out.clear();
    out.push(123);
    krun_posix::json_kv_str(out, "ociVersion",
        if rec.oci_version.len > 0 { krun_machine::fs_view(rec.oci_version) } else { "1.0.2" }, false);
    krun_posix::json_kv_str(out, "id", krun_machine::fs_view(rec.id));
    krun_posix::json_kv_str(out, "status", krun_oci::oci_status_str(rec.status));
    krun_posix::json_kv_int(out, "pid", rec.pid);
    krun_posix::json_kv_str(out, "bundle", krun_machine::fs_view(rec.bundle));
    krun_posix::json_kv_int(out, "exitCode", rec.exit_code);
    out.append(",\"annotations\":{\"org.krun.backend\":\"knix\",\"org.krun.zero_hv\":\"true\"}}\n");
}

fn save_container_state(rec: const OciContainerRecord&) -> bool {
    let id = krun_machine::fs_view(rec.id);
    var cd: u8[>..] = [];
    oci_container_dir(id, cd);
    if !os::make_dir_all(cd[..]) { return false; }
    var sp: u8[>..] = [];
    oci_state_json_path(id, sp);
    var raw: u8[>..] = [];
    serialize_container_state(rec, raw);
    return os::write_file_atomic(sp[..], raw[..]);
}

fn parse_status(s: const u8[:]) -> krun_oci::OciStatus {
    if s == "creating" { return .Creating; }
    if s == "created" { return .Created; }
    if s == "running" { return .Running; }
    if s == "stopped" { return .Stopped; }
    return .Deleted;
}

fn load_container_state(id: const u8[:], rec: OciContainerRecord&) -> bool {
    rec = OciContainerRecord {};
    var sp: u8[>..] = [];
    oci_state_json_path(id, sp);
    var raw: u8[>..] = [];
    if !os::read_file(sp[..], raw) { return false; }
    var r = json::reader(raw[..]);
    var scratch: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "ociVersion" { krun_machine::fs_set(rec.oci_version, json::read_string(r, scratch)); }
        else if k == "id" { krun_machine::fs_set(rec.id, json::read_string(r, scratch)); }
        else if k == "status" { rec.status = parse_status(json::read_string(r, scratch)); }
        else if k == "pid" { rec.pid = json::read_int(r) as i32; }
        else if k == "bundle" { krun_machine::fs_set(rec.bundle, json::read_string(r, scratch)); }
        else if k == "exitCode" { rec.exit_code = json::read_int(r) as i32; }
        else { json::skip_value(r); }
    }
    return json::finish(r) && rec.id.len > 0;
}

// Parse OCI Runtime Spec `config.json`.
fn load_oci_config(config_path: const u8[:], spec: OciSpec&, err_out: u8[>..]&) -> bool {
    spec = OciSpec {};
    err_out.clear();
    krun_machine::fs_set(spec.oci_version, "1.0.2");
    krun_machine::fs_set(spec.root_path, "rootfs");
    krun_machine::fs_set(spec.cwd, "/");
    krun_machine::fs_set(spec.net_mode, "offline");

    var raw: u8[>..] = [];
    if !os::read_file(config_path, raw) {
        err_out.append("cannot read OCI config.json");
        return false;
    }
    var r = json::reader(raw[..]);
    var scratch: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "ociVersion" {
            krun_machine::fs_set(spec.oci_version, json::read_string(r, scratch));
        } else if k == "root" {
            json::each_member(r) { rk =>
                if rk == "path" { krun_machine::fs_set(spec.root_path, json::read_string(r, scratch)); }
                else if rk == "readonly" { spec.root_readonly = json::read_bool(r); }
                else { json::skip_value(r); }
            }
        } else if k == "process" {
            json::each_member(r) { pk =>
                if pk == "cwd" { krun_machine::fs_set(spec.cwd, json::read_string(r, scratch)); }
                else if pk == "noNewPrivileges" { spec.no_new_privs = json::read_bool(r); }
                else if pk == "user" {
                    json::each_member(r) { uk =>
                        if uk == "uid" { spec.uid = json::read_int(r); }
                        else if uk == "gid" { spec.gid = json::read_int(r); }
                        else { json::skip_value(r); }
                    }
                } else if pk == "args" {
                    json::each_element(r) {
                        let a = json::read_string(r, scratch);
                        if spec.arg_count < MAX_OCI_ARGS {
                            krun_machine::fs_set(spec.args[spec.arg_count], a);
                            spec.arg_count += 1;
                        }
                    }
                } else if pk == "env" {
                    json::each_element(r) {
                        let e = json::read_string(r, scratch);
                        if spec.env_count < MAX_OCI_ENV {
                            krun_machine::fs_set(spec.env[spec.env_count], e);
                            spec.env_count += 1;
                        }
                    }
                } else { json::skip_value(r); }
            }
        } else if k == "mounts" {
            json::each_element(r) {
                var m = OciMount {};
                var mtype: u8[>..] = [];
                json::each_member(r) { mk =>
                    if mk == "source" { krun_machine::fs_set(m.source, json::read_string(r, scratch)); }
                    else if mk == "destination" { krun_machine::fs_set(m.destination, json::read_string(r, scratch)); }
                    else if mk == "type" { mtype.append(json::read_string(r, scratch)); }
                    else if mk == "options" {
                        json::each_element(r) {
                            let opt = json::read_string(r, scratch);
                            if opt == "ro" { m.read_only = true; }
                        }
                    } else { json::skip_value(r); }
                }
                if spec.mount_count < MAX_OCI_MOUNTS && m.destination.len > 0 &&
                   m.source.len > 0 && (mtype[..] == "bind" || mtype[..] == "none" || mtype.len == 0) {
                    if !krun_oci::validate_oci_mount_dest(krun_machine::fs_view(m.destination)) {
                        err_out.append("unsafe OCI mount destination rejected");
                        return false;
                    }
                    spec.mounts[spec.mount_count] = m;
                    spec.mount_count += 1;
                }
            }
        } else if k == "linux" {
            json::each_member(r) { lk =>
                if lk == "resources" {
                    json::each_member(r) { rk =>
                        if rk == "memory" {
                            json::each_member(r) { mk =>
                                if mk == "limit" { spec.memory_limit = json::read_int(r); }
                                else { json::skip_value(r); }
                            }
                        } else if rk == "pids" {
                            json::each_member(r) { pk =>
                                if pk == "limit" { spec.pids_limit = json::read_int(r); }
                                else { json::skip_value(r); }
                            }
                        } else { json::skip_value(r); }
                    }
                } else { json::skip_value(r); }
            }
        } else if k == "annotations" {
            json::each_member(r) { ak =>
                if ak == "org.krun.network" {
                    krun_machine::fs_set(spec.net_mode, json::read_string(r, scratch));
                } else { json::skip_value(r); }
            }
        } else { json::skip_value(r); }
    }
    if !json::finish(r) {
        err_out.append("invalid JSON in OCI config.json");
        return false;
    }
    if !krun_oci::validate_oci_version(krun_machine::fs_view(spec.oci_version)) {
        err_out.append("unsupported ociVersion in config.json");
        return false;
    }
    if spec.arg_count == 0 {
        err_out.append("OCI config.json process.args must be non-empty");
        return false;
    }
    return true;
}

// Write canonical OCI Runtime Spec `config.json`.
fn write_oci_config_file(path: const u8[:], args_in: const u8[:][:], env_in: const u8[:][:],
                         cwd: const u8[:], root_readonly: bool, net_mode: const u8[:]) -> bool {
    var out: u8[>..] = [];
    out.append("{\n  \"ociVersion\": \"1.0.2\",\n  \"process\": {\n    \"terminal\": false,\n");
    out.append("    \"user\": { \"uid\": 2000, \"gid\": 2000 },\n    \"args\": [");
    if args_in.len == 0 {
        out.append("\"/bin/sh\"");
    } else {
        for i in args_in.len {
            if i > 0 { out.append(", "); }
            json::format_string(out, args_in[i]);
        }
    }
    out.append("],\n    \"env\": [");
    if env_in.len == 0 {
        out.append("\"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\", \"TERM=xterm-256color\"");
    } else {
        for i in env_in.len {
            if i > 0 { out.append(", "); }
            json::format_string(out, env_in[i]);
        }
    }
    out.append("],\n    \"cwd\": ");
    json::format_string(out, if cwd.len > 0 { cwd } else { "/" });
    out.append(",\n    \"noNewPrivileges\": true\n  },\n  \"root\": { \"path\": \"rootfs\", \"readonly\": ");
    json::format_bool(out, root_readonly);
    out.append(" },\n  \"hostname\": \"krun-oci\",\n  \"mounts\": [],\n  \"annotations\": { \"org.krun.network\": ");
    json::format_string(out, if net_mode.len > 0 { net_mode } else { "offline" });
    out.append(" }\n}\n");
    return os::write_file_atomic(path, out[..]);
}

fn parse_octal(buf: const u8[:]) -> i64 {
    var v: i64 = 0;
    var started = false;
    for i in buf.len {
        let c = buf[i];
        if c == 0 { break; }
        if c == 32 {
            if started { break; }
            continue;
        }
        if c >= 48 && c <= 55 {
            started = true;
            v = (v << 3) | (c - 48);
        } else {
            break;
        }
    }
    return v;
}

fn trim_cstr(buf: const u8[:]) -> const u8[:] {
    var n: i64 = 0;
    while n < buf.len && buf[n] != 0 { n += 1; }
    return buf[..n];
}

fn is_zero_block(buf: const u8[:]) -> bool {
    for i in buf.len { if buf[i] != 0 { return false; } }
    return true;
}

fn clear_dir_contents(dir_path: const u8[:]) {
    var listing: u8[>..] = [];
    if !os::list_dir(dir_path, listing) { return; }
    var pos: i64 = 0;
    var full: u8[>..] = [];
    while pos < listing.len {
        var nl = pos;
        while nl < listing.len && listing[nl] != 10 { nl += 1; }
        let name = listing[pos..nl];
        pos = nl + 1;
        if name.len == 0 { continue; }
        krun_posix::join_path(dir_path, name, full);
        if os::is_dir(full[..]) { let _ = os::remove_dir_all(full[..]); }
        else { let _ = os::delete_file(full[..]); }
    }
}

// Pure-K POSIX ustar/PAX TAR layer extractor with OCI whiteout & rootfs escape guards.
fn extract_tar_layer(tar_bytes: const u8[:], rootfs_dir: const u8[:], err_out: u8[>..]&) -> bool {
    err_out.clear();
    if !os::make_dir_all(rootfs_dir) {
        err_out.append("cannot create OCI rootfs dir");
        return false;
    }
    var off: i64 = 0;
    var pax_path: u8[>..] = [];
    var pax_link: u8[>..] = [];
    while off + 512 <= tar_bytes.len {
        let hdr = tar_bytes[off..(off + 512)];
        off += 512;
        if is_zero_block(hdr) { break; }

        let size = parse_octal(hdr[124..136]);
        let mode = parse_octal(hdr[100..108]);
        let tflag = hdr[156];
        let padded = ((size + 511) / 512) * 512;
        if size < 0 || off + size > tar_bytes.len || off + padded > tar_bytes.len {
            err_out.append("truncated TAR layer entry");
            return false;
        }
        let payload = tar_bytes[off..(off + size)];
        off += padded;

        // PAX extended header ('x') or GNU longname ('L')
        if tflag == 120 { // 'x'
            pax_path.clear();
            pax_link.clear();
            var p: i64 = 0;
            while p < payload.len {
                var rlen: i64 = 0;
                let p0 = p;
                while p < payload.len && payload[p] >= 48 && payload[p] <= 57 {
                    rlen = rlen * 10 + (payload[p] - 48);
                    p += 1;
                }
                if rlen <= 0 || p0 + rlen > payload.len || p >= payload.len || payload[p] != 32 { break; }
                let rec = payload[(p + 1)..(p0 + rlen)];
                p = p0 + rlen;
                let rtrim = if rec.len > 0 && rec[rec.len - 1] == 10 { rec[..(rec.len - 1)] } else { rec };
                if rtrim.len > 5 && rtrim[..5] == "path=" {
                    pax_path.clear(); pax_path.append(rtrim[5..]);
                } else if rtrim.len > 9 && rtrim[..9] == "linkpath=" {
                    pax_link.clear(); pax_link.append(rtrim[9..]);
                }
            }
            continue;
        }
        if tflag == 76 { // 'L' GNU longname
            pax_path.clear();
            pax_path.append(trim_cstr(payload));
            continue;
        }
        if tflag == 103 { continue; } // 'g' global PAX header

        var raw_name: u8[>..] = [];
        if pax_path.len > 0 {
            raw_name.append(pax_path[..]);
            pax_path.clear();
        } else {
            let pfx = trim_cstr(hdr[345..500]);
            let nm = trim_cstr(hdr[0..100]);
            if pfx.len > 0 {
                raw_name.append(pfx);
                raw_name.push(47);
            }
            raw_name.append(nm);
        }

        // Skip benign root "." or "./" directory entry
        if raw_name[..] == "." || raw_name[..] == "./" || raw_name[..] == "/" {
            pax_link.clear();
            continue;
        }

        var norm: u8[>..] = [];
        let kind = krun_oci::classify_tar_entry_path(raw_name[..], norm);
        if kind == 0 {
            err_out.append(str("unsafe OCI tar path rejected: ", raw_name[..]));
            return false;
        }

        var full: u8[>..] = [];
        if norm.len == 0 { full.append(rootfs_dir); }
        else { krun_posix::join_path(rootfs_dir, norm[..], full); }

        if kind == 3 {
            // OCI opaque directory whiteout: clear prior-layer children
            clear_dir_contents(full[..]);
            let _ = os::make_dir_all(full[..]);
            pax_link.clear();
            continue;
        }
        if kind == 2 {
            // OCI single-entry whiteout: delete target file or directory
            if os::is_dir(full[..]) { let _ = os::remove_dir_all(full[..]); }
            else { let _ = os::delete_file(full[..]); }
            pax_link.clear();
            continue;
        }

        // Normal entry
        if tflag == 53 { // '5' directory
            let _ = os::make_dir_all(full[..]);
        } else if tflag == 50 { // '2' symlink
            var ltarget: u8[>..] = [];
            if pax_link.len > 0 { ltarget.append(pax_link[..]); pax_link.clear(); }
            else { ltarget.append(trim_cstr(hdr[157..257])); }
            if !krun_oci::is_symlink_within_rootfs(norm[..], ltarget[..]) {
                err_out.append(str("OCI symlink escape rejected: ", norm[..]));
                return false;
            }
            var pdir: u8[>..] = [];
            krun_posix::parent_dir(full[..], pdir);
            let _ = os::make_dir_all(pdir[..]);
            let _ = krun_posix::symlink_path(ltarget[..], full[..]);
        } else if tflag == 0 || tflag == 48 { // regular file
            var pdir: u8[>..] = [];
            krun_posix::parent_dir(full[..], pdir);
            let _ = os::make_dir_all(pdir[..]);
            if !os::write_file(full[..], payload) {
                err_out.append(str("failed writing OCI file: ", norm[..]));
                return false;
            }
            if mode > 0 {
                let _ = krun_posix::chmod_path(full[..], (mode & 0x1ff) as u32);
            }
        }
        pax_link.clear();
    }
    return true;
}

// Verify content-addressed blob `layout/blobs/sha256/<hex>` against `sha256:<hex>` digest.
fn verify_and_read_blob(layout_dir: const u8[:], digest: const u8[:], out: u8[>..]&, err_out: u8[>..]&) -> bool {
    out.clear();
    if !krun_oci::validate_oci_digest(digest) {
        err_out.append(str("invalid OCI digest: ", digest));
        return false;
    }
    let hex = digest[7..];
    var bp: u8[>..] = [];
    krun_posix::join_path(layout_dir, str("blobs/sha256/", hex), bp);
    if !os::file_exists(bp[..]) {
        err_out.append(str("missing OCI blob: ", digest));
        return false;
    }
    var actual: u8[>..] = [];
    if !krun_posix::sha256_file_hex(bp[..], actual) || actual[..] != hex {
        err_out.append(str("OCI blob SHA-256 tamper detected: ", digest));
        return false;
    }
    if !os::read_file(bp[..], out) {
        err_out.append(str("cannot read OCI blob: ", digest));
        return false;
    }
    return true;
}

// Unpack an OCI Image Layout directory (`oci-layout` + `index.json` + `blobs/sha256/*`)
// into an OCI Runtime Bundle (`<bundle_dir>/rootfs` + `<bundle_dir>/config.json`).
fn unpack_oci_layout(layout_dir: const u8[:], bundle_dir: const u8[:], err_out: u8[>..]&) -> bool {
    err_out.clear();
    var lp: u8[>..] = [];
    krun_posix::join_path(layout_dir, "oci-layout", lp);
    var lraw: u8[>..] = [];
    if !os::read_file(lp[..], lraw) {
        err_out.append("missing oci-layout marker");
        return false;
    }
    var ip: u8[>..] = [];
    krun_posix::join_path(layout_dir, "index.json", ip);
    var iraw: u8[>..] = [];
    if !os::read_file(ip[..], iraw) {
        err_out.append("missing OCI index.json");
        return false;
    }
    // Extract first manifest digest from index.json
    var man_digest: u8[>..] = [];
    var scratch: u8[>..] = [];
    var ri = json::reader(iraw[..]);
    json::each_member(ri) { k =>
        if k == "manifests" {
            json::each_element(ri) {
                json::each_member(ri) { mk =>
                    if mk == "digest" && man_digest.len == 0 {
                        man_digest.append(json::read_string(ri, scratch));
                    } else { json::skip_value(ri); }
                }
            }
        } else { json::skip_value(ri); }
    }
    if !json::finish(ri) || man_digest.len == 0 {
        err_out.append("OCI index.json contains no manifest digest");
        return false;
    }

    var man_raw: u8[>..] = [];
    if !verify_and_read_blob(layout_dir, man_digest[..], man_raw, err_out) { return false; }

    var cfg_digest: u8[>..] = [];
    var layer_buf: u8[>..] = [];
    var layer_s: i64[>..] = [];
    var layer_e: i64[>..] = [];
    var rm = json::reader(man_raw[..]);
    json::each_member(rm) { k =>
        if k == "config" {
            json::each_member(rm) { ck =>
                if ck == "digest" { cfg_digest.append(json::read_string(rm, scratch)); }
                else { json::skip_value(rm); }
            }
        } else if k == "layers" {
            json::each_element(rm) {
                json::each_member(rm) { lk =>
                    if lk == "digest" {
                        let d = json::read_string(rm, scratch);
                        layer_s.push(layer_buf.len);
                        layer_buf.append(d);
                        layer_e.push(layer_buf.len);
                    } else { json::skip_value(rm); }
                }
            }
        } else { json::skip_value(rm); }
    }
    if !json::finish(rm) || cfg_digest.len == 0 {
        err_out.append("OCI manifest missing config digest");
        return false;
    }

    // Verify & parse image config JSON (Entrypoint, Cmd, Env, WorkingDir)
    var cfg_raw: u8[>..] = [];
    if !verify_and_read_blob(layout_dir, cfg_digest[..], cfg_raw, err_out) { return false; }

    var ep_buf: u8[>..] = []; var ep_s: i64[>..] = []; var ep_e: i64[>..] = [];
    var cmd_buf: u8[>..] = []; var cmd_s: i64[>..] = []; var cmd_e: i64[>..] = [];
    var env_buf: u8[>..] = []; var env_s: i64[>..] = []; var env_e: i64[>..] = [];
    var wdir: u8[>..] = [];
    var rc = json::reader(cfg_raw[..]);
    json::each_member(rc) { k =>
        if k == "config" {
            json::each_member(rc) { ck =>
                if ck == "WorkingDir" { wdir.append(json::read_string(rc, scratch)); }
                else if ck == "Entrypoint" {
                    json::each_element(rc) {
                        let v = json::read_string(rc, scratch);
                        ep_s.push(ep_buf.len); ep_buf.append(v); ep_e.push(ep_buf.len);
                    }
                } else if ck == "Cmd" {
                    json::each_element(rc) {
                        let v = json::read_string(rc, scratch);
                        cmd_s.push(cmd_buf.len); cmd_buf.append(v); cmd_e.push(cmd_buf.len);
                    }
                } else if ck == "Env" {
                    json::each_element(rc) {
                        let v = json::read_string(rc, scratch);
                        env_s.push(env_buf.len); env_buf.append(v); env_e.push(env_buf.len);
                    }
                } else { json::skip_value(rc); }
            }
        } else { json::skip_value(rc); }
    }
    if !json::finish(rc) {
        err_out.append("invalid OCI image config JSON");
        return false;
    }

    // Prepare bundle rootfs and unpack all layers in order
    if !os::make_dir_all(bundle_dir) { err_out.append("cannot create bundle dir"); return false; }
    var rootfs_dir: u8[>..] = [];
    krun_posix::join_path(bundle_dir, "rootfs", rootfs_dir);
    let _ = os::remove_dir_all(rootfs_dir[..]);
    if !os::make_dir_all(rootfs_dir[..]) { err_out.append("cannot create rootfs dir"); return false; }

    var blob_raw: u8[>..] = [];
    var tar_raw: u8[>..] = [];
    for i in layer_s.len {
        let ldig = layer_buf[layer_s[i]..layer_e[i]];
        if !verify_and_read_blob(layout_dir, ldig, blob_raw, err_out) { return false; }
        if blob_raw.len >= 2 && blob_raw[0] == 0x1f && blob_raw[1] == 0x8b {
            if !krun_sparse::inflate_gzip_bytes(blob_raw[..], tar_raw) {
                err_out.append(str("failed to decompress gzip OCI layer: ", ldig));
                return false;
            }
            if !extract_tar_layer(tar_raw[..], rootfs_dir[..], err_out) { return false; }
        } else {
            if !extract_tar_layer(blob_raw[..], rootfs_dir[..], err_out) { return false; }
        }
    }

    // Build combined Entrypoint + Cmd argv and write bundle config.json
    var all_args: const u8[:][>..] = [];
    for i in ep_s.len { all_args.push(ep_buf[ep_s[i]..ep_e[i]]); }
    for i in cmd_s.len { all_args.push(cmd_buf[cmd_s[i]..cmd_e[i]]); }
    var all_env: const u8[:][>..] = [];
    for i in env_s.len { all_env.push(env_buf[env_s[i]..env_e[i]]); }

    var out_cfg: u8[>..] = [];
    krun_posix::join_path(bundle_dir, "config.json", out_cfg);
    if !write_oci_config_file(out_cfg[..], all_args[..], all_env[..], wdir[..], false, "offline") {
        err_out.append("failed to write bundle config.json");
        return false;
    }
    return true;
}

// ── OCI Distribution Spec v1.1 / Registry HTTP API v2 Pull Client ──

fn sha256_bytes_hex(data: const u8[:], out: u8[>..]&) {
    var st = crypto::sha256_init();
    crypto::sha256_update(st, data);
    let dig = crypto::sha256_final(st);
    out.clear();
    let hx = "0123456789abcdef";
    for b in dig {
        out.push(hx[(b >> 4) & 0x0f]);
        out.push(hx[b & 0x0f]);
    }
}

fn is_loopback_registry(reg: const u8[:]) -> bool {
    if reg == "localhost" || reg == "127.0.0.1" { return true; }
    if reg.len > 10 && reg[..10] == "localhost:" { return true; }
    if reg.len > 10 && reg[..10] == "127.0.0.1:" { return true; }
    return false;
}

fn split_host_port(reg: const u8[:], default_port: i32, host_out: u8[>..]&) -> i32 {
    host_out.clear();
    var cpos: i64 = -1;
    for i in reg.len { if reg[i] == 58 { cpos = i; break; } }
    if cpos < 0 {
        host_out.append(reg);
        return default_port;
    }
    host_out.append(reg[..cpos]);
    var p: i32 = 0;
    for i in (cpos + 1)..reg.len {
        if reg[i] >= 48 && reg[i] <= 57 { p = p * 10 + (reg[i] - 48); }
    }
    return if p > 0 { p } else { default_port };
}

// Zero-dependency Pure-K HTTP/1.1 GET for loopback / insecure OCI v2 registries.
fn http_get_plain(reg: const u8[:], path: const u8[:], accept_hdr: const u8[:],
                  status_out: i32&, body_out: u8[>..]&, err_out: u8[>..]&) -> bool {
    body_out.clear();
    status_out = 0;
    var host: u8[>..] = [];
    let port = split_host_port(reg, 80, host);
    let ch = net::connect_tcp(host[..], port, 5000);
    if ch <= 0 {
        err_out.append(str("cannot connect to OCI registry ", reg));
        return false;
    }
    defer net::close(ch);
    var req: u8[>..] = [];
    req.append("GET "); req.append(path); req.append(" HTTP/1.1\r\nHost: ");
    req.append(reg); req.append("\r\nUser-Agent: krun-oci/2.0\r\n");
    if accept_hdr.len > 0 { req.append("Accept: "); req.append(accept_hdr); req.append("\r\n"); }
    req.append("Connection: close\r\n\r\n");
    if !net::write_all(ch, req[..]) {
        err_out.append("failed sending HTTP request to OCI registry");
        return false;
    }
    var raw: u8[>..] = [];
    var chunk: u8[>..] = [];
    while true {
        chunk.clear();
        let n = net::read(ch, chunk, 65536);
        if n <= 0 { break; }
        raw.append(chunk[..]);
    }
    // Locate \r\n\r\n header separator
    var sep: i64 = -1;
    var i: i64 = 0;
    while i + 3 < raw.len {
        if raw[i] == 13 && raw[i + 1] == 10 && raw[i + 2] == 13 && raw[i + 3] == 10 {
            sep = i;
            break;
        }
        i += 1;
    }
    if sep < 12 {
        err_out.append("malformed HTTP response from OCI registry");
        return false;
    }
    // Parse HTTP status code (e.g. "HTTP/1.1 200 OK")
    var sp: i64 = -1;
    for j in sep { if raw[j] == 32 { sp = j; break; } }
    if sp < 0 || sp + 4 > sep { err_out.append("invalid HTTP status line"); return false; }
    var code: i32 = 0;
    for j in (sp + 1)..(sp + 4) {
        if raw[j] >= 48 && raw[j] <= 57 { code = code * 10 + (raw[j] - 48); }
    }
    status_out = code;
    body_out.append(raw[(sep + 4)..]);
    return true;
}

fn ascii_lower(b: u8) -> u8 {
    return if b >= 65 && b <= 90 { b + 32 } else { b };
}

fn eq_ci(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len {
        if ascii_lower(a[i]) != ascii_lower(b[i]) { return false; }
    }
    return true;
}

fn build_curl_auth_stdin(basic_auth: const u8[:], stdin_out: u8[>..]&) {
    stdin_out.clear();
    stdin_out.append("user = \"");
    for b in basic_auth {
        if b == 34 || b == 92 { stdin_out.push(92); }
        if b != 10 && b != 13 { stdin_out.push(b); }
    }
    stdin_out.append("\"\n");
}

fn parse_quoted_param(line: const u8[:], key_eq: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if line.len < key_eq.len + 2 { return false; }
    for i in 0..(line.len - key_eq.len) {
        if eq_ci(line[i..(i + key_eq.len)], key_eq) {
            var p = i + key_eq.len;
            if p >= line.len || line[p] != 34 { continue; }
            p += 1;
            var e = p;
            while e < line.len && line[e] != 34 { e += 1; }
            if e > p && e < line.len {
                out.append(line[p..e]);
                return true;
            }
        }
    }
    return false;
}

// Parse RFC 6750 / OCI Distribution `WWW-Authenticate: Bearer realm="...",service="...",scope="..."`.
fn parse_www_authenticate_bearer(hdrs: const u8[:], realm_out: u8[>..]&, service_out: u8[>..]&, scope_out: u8[>..]&) -> bool {
    realm_out.clear(); service_out.clear(); scope_out.clear();
    var pos: i64 = 0;
    while pos < hdrs.len {
        var nl = pos;
        while nl < hdrs.len && hdrs[nl] != 10 { nl += 1; }
        var end = nl;
        if end > pos && hdrs[end - 1] == 13 { end -= 1; }
        let line = hdrs[pos..end];
        pos = nl + 1;
        if line.len >= 17 && eq_ci(line[..17], "www-authenticate:") {
            let val = line[17..];
            if parse_quoted_param(val, "realm=", realm_out) {
                let _ = parse_quoted_param(val, "service=", service_out);
                let _ = parse_quoted_param(val, "scope=", scope_out);
                return realm_out.len > 0;
            }
        }
    }
    return false;
}

// Fetch from HTTPS OCI Registry using native OS TLS (`curl`) with stdin credentials (`-K -`) and Bearer auth.
fn http_get_https(reg: const u8[:], repo: const u8[:], path: const u8[:], accept_hdr: const u8[:],
                  bearer_tok: const u8[:], body_out: u8[>..]&, err_out: u8[>..]&) -> bool {
    body_out.clear();
    let curl_bin: const u8[:] = if krun_posix::is_windows() { "curl.exe" } else { "curl" };
    var url: u8[>..] = [];
    url.append("https://"); url.append(reg); url.append(path);
    var argv: const u8[:][>..] = [];
    argv.push(curl_bin);
    argv.push("-fsSL");
    var acc_arg: u8[>..] = [];
    if accept_hdr.len > 0 {
        acc_arg.append("Accept: "); acc_arg.append(accept_hdr);
        argv.push("-H"); argv.push(acc_arg[..]);
    }
    var auth_arg: u8[>..] = [];
    var basic_auth: u8[>..] = [];
    var curl_stdin: u8[>..] = [];
    if bearer_tok.len > 0 {
        auth_arg.append("Authorization: Bearer "); auth_arg.append(bearer_tok);
        argv.push("-H"); argv.push(auth_arg[..]);
    } else if env("KRUN_REGISTRY_AUTH", basic_auth) && basic_auth.len > 0 {
        build_curl_auth_stdin(basic_auth[..], curl_stdin);
        argv.push("-K"); argv.push("-");
    }
    argv.push(url[..]);
    var eb: u8[>..] = [];
    var to = false;
    let rc = krun_posix::run_capture(argv[..], "", "", true, curl_stdin[..], 60000, body_out, eb, to);
    if rc != 0 {
        err_out.append(str("OCI HTTPS fetch failed (rc=", rc, ") for ", repo));
        return false;
    }
    return true;
}

// Standard OCI Distribution Bearer token negotiation via 401 `WWW-Authenticate` (works with Harbor/ECR/ACR/GCR/DockerHub/GHCR).
fn fetch_oci_bearer_token(reg: const u8[:], repo: const u8[:], probe_path: const u8[:], tok_out: u8[>..]&) {
    tok_out.clear();
    let curl_bin: const u8[:] = if krun_posix::is_windows() { "curl.exe" } else { "curl" };
    var realm: u8[>..] = [];
    var service: u8[>..] = [];
    var scope: u8[>..] = [];

    // 1. Probe registry manifest URL for standard 401 WWW-Authenticate: Bearer challenge
    var purl: u8[>..] = [];
    purl.append("https://"); purl.append(reg); purl.append(probe_path);
    let pargv: const u8[:][6] = [curl_bin, "-sS", "-D", "-", "-o", "/dev/null"];
    var full_pargv: const u8[:][>..] = [];
    for a in pargv { full_pargv.push(a); }
    if krun_posix::is_windows() { full_pargv[5] = "NUL"; }
    full_pargv.push("--max-time"); full_pargv.push("15");
    full_pargv.push(purl[..]);
    var hdrs: u8[>..] = [];
    var peb: u8[>..] = [];
    var pto = false;
    let _ = krun_posix::run_capture(full_pargv[..], "", "", true, "", 15000, hdrs, peb, pto);
    var have_challenge = parse_www_authenticate_bearer(hdrs[..], realm, service, scope);

    // 2. Fallback for well-known public registries if probe omitted challenge
    if !have_challenge {
        if reg == "registry-1.docker.io" {
            realm.append("https://auth.docker.io/token");
            service.append("registry.docker.io");
            scope.append("repository:"); scope.append(repo); scope.append(":pull");
            have_challenge = true;
        } else if reg == "ghcr.io" {
            realm.append("https://ghcr.io/token");
            service.append("ghcr.io");
            scope.append("repository:"); scope.append(repo); scope.append(":pull");
            have_challenge = true;
        }
    }
    if !have_challenge || realm.len == 0 { return; }
    if scope.len == 0 {
        scope.append("repository:"); scope.append(repo); scope.append(":pull");
    }

    var turl: u8[>..] = [];
    turl.append(realm[..]);
    turl.push(63); // '?'
    var has_q = false;
    if service.len > 0 {
        turl.append("service="); turl.append(service[..]);
        has_q = true;
    }
    if scope.len > 0 {
        if has_q { turl.push(38); } // '&'
        turl.append("scope="); turl.append(scope[..]);
    }

    var targv: const u8[:][>..] = [];
    targv.push(curl_bin);
    targv.push("-fsSL");
    var basic_auth: u8[>..] = [];
    var curl_stdin: u8[>..] = [];
    if env("KRUN_REGISTRY_AUTH", basic_auth) && basic_auth.len > 0 {
        build_curl_auth_stdin(basic_auth[..], curl_stdin);
        targv.push("-K"); targv.push("-");
    }
    targv.push(turl[..]);
    var ob: u8[>..] = [];
    var eb: u8[>..] = [];
    var to = false;
    if krun_posix::run_capture(targv[..], "", "", true, curl_stdin[..], 15000, ob, eb, to) != 0 { return; }
    var r = json::reader(ob[..]);
    var scratch: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "token" || k == "access_token" {
            if tok_out.len == 0 { tok_out.append(json::read_string(r, scratch)); }
            else { json::skip_value(r); }
        } else { json::skip_value(r); }
    }
}

fn registry_get(reg: const u8[:], repo: const u8[:], path: const u8[:], accept_hdr: const u8[:],
                use_plain: bool, bearer: const u8[:], body_out: u8[>..]&, err_out: u8[>..]&) -> bool {
    if use_plain {
        var st_code: i32 = 0;
        if !http_get_plain(reg, path, accept_hdr, st_code, body_out, err_out) { return false; }
        if st_code < 200 || st_code >= 300 {
            err_out.append(str("OCI registry returned HTTP ", st_code, " for ", path));
            return false;
        }
        return true;
    }
    return http_get_https(reg, repo, path, accept_hdr, bearer, body_out, err_out);
}

fn write_verified_blob(layout_dir: const u8[:], expected_digest: const u8[:], raw: const u8[:], err_out: u8[>..]&) -> bool {
    if !krun_oci::validate_oci_digest(expected_digest) {
        err_out.append(str("invalid OCI blob digest: ", expected_digest));
        return false;
    }
    let want_hex = expected_digest[7..];
    var got_hex: u8[>..] = [];
    sha256_bytes_hex(raw, got_hex);
    if got_hex[..] != want_hex {
        err_out.append(str("OCI remote blob SHA-256 mismatch (fail-closed): expected ", want_hex, " got ", got_hex[..]));
        return false;
    }
    var bdir: u8[>..] = [];
    krun_posix::join_path(layout_dir, "blobs/sha256", bdir);
    if !os::make_dir_all(bdir[..]) { err_out.append("cannot create blobs/sha256 dir"); return false; }
    var bp: u8[>..] = [];
    krun_posix::join_path(bdir[..], want_hex, bp);
    if !os::write_file(bp[..], raw) { err_out.append("cannot write OCI blob"); return false; }
    return true;
}

// Pull an OCI image from an OCI Distribution Spec v2 Registry into a verified local OCI Image Layout.
fn pull_oci_image(image_ref: const u8[:], layout_dir: const u8[:], insecure_http: bool, err_out: u8[>..]&) -> bool {
    err_out.clear();
    var reg: u8[>..] = [];
    var repo: u8[>..] = [];
    var ref_s: u8[>..] = [];
    if !krun_oci::parse_oci_image_ref(image_ref, reg, repo, ref_s) {
        err_out.append(str("invalid OCI image reference: ", image_ref));
        return false;
    }
    let use_plain = insecure_http || is_loopback_registry(reg[..]);
    let accept_man = "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json";
    var man_path: u8[>..] = [];
    man_path.append("/v2/"); man_path.append(repo[..]); man_path.append("/manifests/"); man_path.append(ref_s[..]);
    var bearer: u8[>..] = [];
    if !use_plain { fetch_oci_bearer_token(reg[..], repo[..], man_path[..], bearer); }

    var man_raw: u8[>..] = [];
    if !registry_get(reg[..], repo[..], man_path[..], accept_man, use_plain, bearer[..], man_raw, err_out) {
        return false;
    }

    // Check if response is an OCI Image Index / multi-arch Manifest List; if so, select matching arch manifest.
    var want_arch: u8[>..] = [];
    var harch: u8[>..] = [];
    let _ = host_arch(harch);
    if harch[..] == "arm64" || harch[..] == "aarch64" { want_arch.append("arm64"); }
    else { want_arch.append("amd64"); }

    var idx_first_dig: u8[>..] = [];
    var idx_arch_dig: u8[>..] = [];
    var scratch: u8[>..] = [];
    var r0 = json::reader(man_raw[..]);
    json::each_member(r0) { k =>
        if k == "manifests" {
            json::each_element(r0) {
                var md: u8[>..] = [];
                var pa: u8[>..] = [];
                var po: u8[>..] = [];
                json::each_member(r0) { mk =>
                    if mk == "digest" { md.append(json::read_string(r0, scratch)); }
                    else if mk == "platform" {
                        json::each_member(r0) { pk =>
                            if pk == "architecture" { pa.append(json::read_string(r0, scratch)); }
                            else if pk == "os" { po.append(json::read_string(r0, scratch)); }
                            else { json::skip_value(r0); }
                        }
                    } else { json::skip_value(r0); }
                }
                if md.len > 0 {
                    if idx_first_dig.len == 0 { idx_first_dig.append(md[..]); }
                    if idx_arch_dig.len == 0 && pa[..] == want_arch[..] && (po.len == 0 || po[..] == "linux") {
                        idx_arch_dig.append(md[..]);
                    }
                }
            }
        } else { json::skip_value(r0); }
    }
    let _ = json::finish(r0);

    if idx_arch_dig.len > 0 || idx_first_dig.len > 0 {
        let sel_dig: const u8[:] = if idx_arch_dig.len > 0 { idx_arch_dig[..] } else { idx_first_dig[..] };
        if !krun_oci::validate_oci_digest(sel_dig) {
            err_out.append("invalid manifest digest in OCI image index");
            return false;
        }
        man_path.clear();
        man_path.append("/v2/"); man_path.append(repo[..]); man_path.append("/manifests/"); man_path.append(sel_dig);
        if !registry_get(reg[..], repo[..], man_path[..], accept_man, use_plain, bearer[..], man_raw, err_out) {
            return false;
        }
        // Fail-closed verify manifest bytes against selected digest!
        var mhex: u8[>..] = [];
        sha256_bytes_hex(man_raw[..], mhex);
        if mhex[..] != sel_dig[7..] {
            err_out.append("OCI child manifest SHA-256 mismatch (fail-closed)");
            return false;
        }
    }

    // Parse image manifest: config digest + ordered layer digests
    var cfg_dig: u8[>..] = [];
    var lbuf: u8[>..] = [];
    var ls: i64[>..] = [];
    var le: i64[>..] = [];
    var rm = json::reader(man_raw[..]);
    json::each_member(rm) { k =>
        if k == "config" {
            json::each_member(rm) { ck =>
                if ck == "digest" { cfg_dig.append(json::read_string(rm, scratch)); }
                else { json::skip_value(rm); }
            }
        } else if k == "layers" {
            json::each_element(rm) {
                json::each_member(rm) { lk =>
                    if lk == "digest" {
                        let d = json::read_string(rm, scratch);
                        ls.push(lbuf.len); lbuf.append(d); le.push(lbuf.len);
                    } else { json::skip_value(rm); }
                }
            }
        } else { json::skip_value(rm); }
    }
    if !json::finish(rm) || cfg_dig.len == 0 {
        err_out.append("pulled OCI manifest missing config digest");
        return false;
    }

    if !os::make_dir_all(layout_dir) { err_out.append("cannot create OCI layout dir"); return false; }

    // Persist manifest blob
    var man_hex: u8[>..] = [];
    sha256_bytes_hex(man_raw[..], man_hex);
    var man_dig: u8[>..] = [];
    man_dig.append("sha256:"); man_dig.append(man_hex[..]);
    if !write_verified_blob(layout_dir, man_dig[..], man_raw[..], err_out) { return false; }

    // Fetch & verify config blob
    var bpath: u8[>..] = [];
    bpath.append("/v2/"); bpath.append(repo[..]); bpath.append("/blobs/"); bpath.append(cfg_dig[..]);
    var blob_raw: u8[>..] = [];
    if !registry_get(reg[..], repo[..], bpath[..], "", use_plain, bearer[..], blob_raw, err_out) { return false; }
    if !write_verified_blob(layout_dir, cfg_dig[..], blob_raw[..], err_out) { return false; }

    // Fetch & verify every layer blob
    for i in ls.len {
        let ldig = lbuf[ls[i]..le[i]];
        bpath.clear();
        bpath.append("/v2/"); bpath.append(repo[..]); bpath.append("/blobs/"); bpath.append(ldig);
        if !registry_get(reg[..], repo[..], bpath[..], "", use_plain, bearer[..], blob_raw, err_out) { return false; }
        if !write_verified_blob(layout_dir, ldig, blob_raw[..], err_out) { return false; }
    }

    // Write OCI Image Layout v1.0.0 marker & index.json
    var lp: u8[>..] = [];
    krun_posix::join_path(layout_dir, "oci-layout", lp);
    if !os::write_file_atomic(lp[..], "{\"imageLayoutVersion\":\"1.0.0\"}\n") { return false; }

    var idx: u8[>..] = [];
    idx.append("{\"schemaVersion\":2,\"manifests\":[{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"digest\":");
    json::format_string(idx, man_dig[..]);
    idx.append(",\"size\":");
    json::format_int(idx, man_raw.len);
    idx.append("}]}\n");
    var ip: u8[>..] = [];
    krun_posix::join_path(layout_dir, "index.json", ip);
    return os::write_file_atomic(ip[..], idx[..]);
}
