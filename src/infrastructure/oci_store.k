namespace krun_oci_store;

import std;
import os;
import net;
import json;
import crypto;
import src.domain.oci;
import src.domain.policy;
import src.infrastructure.posix;
import src.infrastructure.image_tree;
import src.infrastructure.machine_store;
import src.infrastructure.sparse;

// Pure-K Infrastructure Adapter for OCI Image Layout (v1.0.0) & OCI Runtime Spec (v1.0.2/v1.2.0).
// Handles TAR/TAR.GZ layer extraction, OCI whiteouts (.wh.* / .wh..wh..opq),
// SHA-256 content-addressed blob verification, config.json, and container state.json persistence.

let MAX_OCI_ARGS: i64 = 128;
let MAX_OCI_ENV: i64 = 128;
let MAX_OCI_MOUNTS: i64 = 64;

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
    owner: i32 = 0,
    signal_sent: i32 = 0,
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
    krun_posix::json_kv_int(out, "owner", rec.owner);
    krun_posix::json_kv_int(out, "signalSent", rec.signal_sent);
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
        else if k == "owner" { rec.owner = json::read_int(r) as i32; }
        else if k == "signalSent" { rec.signal_sent = json::read_int(r) as i32; }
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
    var has_custom_seccomp = false;
    var has_apparmor = false;
    var adds_priv_cap = false;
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
                } else if pk == "apparmorProfile" {
                    let ap = json::read_string(r, scratch);
                    if ap.len > 0 && ap != "unconfined" { has_apparmor = true; }
                } else if pk == "capabilities" {
                    json::each_member(r) { ck =>
                        if ck == "bounding" || ck == "effective" || ck == "permitted" {
                            json::each_element(r) {
                                let cap = json::read_string(r, scratch);
                                if cap == "CAP_SYS_ADMIN" || cap == "CAP_NET_ADMIN" || cap == "CAP_SYS_PTRACE" || cap == "CAP_SYS_MODULE" {
                                    adds_priv_cap = true;
                                }
                            }
                        } else { json::skip_value(r); }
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
                } else if lk == "seccomp" {
                    has_custom_seccomp = true;
                    json::skip_value(r);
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
    var strict_env: u8[>..] = [];
    let strict_mode = env("KRUN_STRICT_SECURITY", strict_env) && (strict_env[..] == "1" || strict_env[..] == "true");
    if !krun_policy::oci_security_allowed(strict_mode, has_custom_seccomp, has_apparmor, adds_priv_cap) {
        err_out.append("strict security policy rejected unsupported OCI seccomp/apparmor/privileged capabilities");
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
    if stat_kind(dir_path, false) != 2 { return; }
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
        if stat_kind(full[..], false) == 2 { let _ = os::remove_dir_all(full[..]); }
        else { let _ = os::delete_file(full[..]); }
    }
}

// Fail-closed guard: ensure no existing ancestor path component under rootfs_dir is a symlink.
// Prevents a prior TAR symlink entry (e.g. "escape -> /etc") from redirecting subsequent
// file/dir/whiteout operations outside rootfs_dir onto the host filesystem.
fn has_symlink_ancestor(rootfs_dir: const u8[:], norm_rel: const u8[:], check_leaf: bool) -> bool {
    var cur: u8[>..] = [];
    cur.append(rootfs_dir);
    var p: i64 = 0;
    while p < norm_rel.len {
        var e = p;
        while e < norm_rel.len && norm_rel[e] != 47 { e += 1; }
        let is_last = e >= norm_rel.len;
        if is_last && !check_leaf { break; }
        if e > p {
            cur.push(47);
            cur.append(norm_rel[p..e]);
            if stat_kind(cur[..], false) == 3 { return true; }
        }
        p = e + 1;
    }
    return false;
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
        var uid_v = parse_octal(hdr[108..116]);
        var gid_v = parse_octal(hdr[116..124]);
        let tflag = hdr[156];
        let padded = ((size + 511) / 512) * 512;
        if size < 0 || off + size > tar_bytes.len || off + padded > tar_bytes.len {
            err_out.append("truncated TAR layer entry");
            return false;
        }
        let payload = tar_bytes[off..(off + size)];
        off += padded;

        // PAX extended header ('x'), GNU longname ('L'), or GNU longlink ('K')
        if tflag == 120 { // 'x'
            pax_path.clear();
            pax_link.clear();
            var p: i64 = 0;
            while p < payload.len {
                var rlen: i64 = 0;
                let p0 = p;
                while p < payload.len && payload[p] >= 48 && payload[p] <= 57 {
                    rlen = rlen * 10 + (payload[p] - 48);
                    if rlen > 65536 { break; }
                    p += 1;
                }
                if rlen <= 0 || rlen > 65536 || p0 + rlen <= p + 1 || p0 + rlen > payload.len || p >= payload.len || payload[p] != 32 { break; }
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
        if tflag == 75 { // 'K' GNU longlink
            pax_link.clear();
            pax_link.append(trim_cstr(payload));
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

        if norm.len > 0 && has_symlink_ancestor(rootfs_dir, norm[..], kind == 3) {
            err_out.append(str("OCI tar symlink ancestor escape rejected: ", norm[..]));
            return false;
        }

        if kind == 3 {
            // OCI opaque directory whiteout: clear prior-layer children
            clear_dir_contents(full[..]);
            let _ = os::make_dir_all(full[..]);
            pax_link.clear();
            continue;
        }
        if kind == 2 {
            // OCI single-entry whiteout: delete target file/symlink or directory (never follow symlink)
            if stat_kind(full[..], false) == 2 { let _ = os::remove_dir_all(full[..]); }
            else { let _ = os::delete_file(full[..]); }
            pax_link.clear();
            continue;
        }

        // Normal entry
        if tflag == 53 { // '5' directory
            if stat_kind(full[..], false) == 3 { let _ = os::delete_file(full[..]); }
            let _ = os::make_dir_all(full[..]);
            if mode > 0 { let _ = krun_posix::chmod_path(full[..], (mode & 0xfff) as u32); }
            let _ = krun_posix::lchown_path(full[..], uid_v as u32, gid_v as u32);
        } else if tflag == 51 || tflag == 52 || tflag == 54 {
            // Safely skip char/block device nodes ('3'/'4') and fifos ('6')
        } else if tflag == 49 { // '1' hardlink
            var ltarget: u8[>..] = [];
            if pax_link.len > 0 { ltarget.append(pax_link[..]); pax_link.clear(); }
            else { ltarget.append(trim_cstr(hdr[157..257])); }
            var norm_target: u8[>..] = [];
            if !krun_oci::is_hardlink_within_rootfs(ltarget[..], norm_target) ||
               has_symlink_ancestor(rootfs_dir, norm_target[..], true) {
                err_out.append(str("OCI hardlink escape rejected: ", norm[..]));
                return false;
            }
            var full_target: u8[>..] = [];
            krun_posix::join_path(rootfs_dir, norm_target[..], full_target);
            var pdir: u8[>..] = [];
            krun_posix::parent_dir(full[..], pdir);
            let _ = os::make_dir_all(pdir[..]);
            if !krun_posix::link_path(full_target[..], full[..]) && krun_posix::is_windows() {
                if os::file_exists(full_target[..]) && !os::is_dir(full_target[..]) {
                    var hdata: u8[>..] = [];
                    if os::read_file(full_target[..], hdata) { let _ = os::write_file(full[..], hdata[..]); }
                }
            }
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
            let fk = stat_kind(full[..], false);
            if fk == 2 { let _ = os::remove_dir_all(full[..]); }
            else if fk != 0 { let _ = os::delete_file(full[..]); }
            if !krun_posix::symlink_path(ltarget[..], full[..]) && krun_posix::is_windows() {
                var resolved_t: u8[>..] = [];
                if ltarget.len > 0 && ltarget[0] == 47 {
                    krun_posix::join_path(rootfs_dir, ltarget[1..], resolved_t);
                } else {
                    krun_posix::join_path(pdir[..], ltarget[..], resolved_t);
                }
                if os::file_exists(resolved_t[..]) && !os::is_dir(resolved_t[..]) {
                    var sdata: u8[>..] = [];
                    if os::read_file(resolved_t[..], sdata) { let _ = os::write_file(full[..], sdata[..]); }
                }
            }
            let _ = krun_posix::lchown_path(full[..], uid_v as u32, gid_v as u32);
        } else if tflag == 0 || tflag == 48 { // regular file
            var pdir: u8[>..] = [];
            krun_posix::parent_dir(full[..], pdir);
            let _ = os::make_dir_all(pdir[..]);
            if stat_kind(full[..], false) == 2 { let _ = os::remove_dir_all(full[..]); }
            else { let _ = os::delete_file(full[..]); }
            if !os::write_file(full[..], payload) {
                err_out.append(str("failed writing OCI file: ", norm[..]));
                return false;
            }
            let _ = krun_posix::lchown_path(full[..], uid_v as u32, gid_v as u32);
            if mode > 0 {
                let _ = krun_posix::chmod_path(full[..], (mode & 0xfff) as u32);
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
    // Select platform-matching manifest digest (linux/<host_arch>) from index.json, falling back to first manifest
    var target_arch: u8[>..] = [];
    let _ = host_arch(target_arch);
    let want_arch: const u8[:] = if target_arch[..] == "arm64" || target_arch[..] == "aarch64" { "arm64" } else { "amd64" };
    var first_digest: u8[>..] = [];
    var man_digest: u8[>..] = [];
    var scratch: u8[>..] = [];
    var ri = json::reader(iraw[..]);
    json::each_member(ri) { k =>
        if k == "manifests" {
            json::each_element(ri) {
                var md: u8[>..] = [];
                var pos: u8[>..] = [];
                var parch: u8[>..] = [];
                json::each_member(ri) { mk =>
                    if mk == "digest" { md.append(json::read_string(ri, scratch)); }
                    else if mk == "platform" {
                        json::each_member(ri) { pk =>
                            if pk == "os" { pos.append(json::read_string(ri, scratch)); }
                            else if pk == "architecture" { parch.append(json::read_string(ri, scratch)); }
                            else { json::skip_value(ri); }
                        }
                    } else { json::skip_value(ri); }
                }
                if first_digest.len == 0 && md.len > 0 { first_digest.append(md[..]); }
                if man_digest.len == 0 && md.len > 0 && (pos.len == 0 || pos[..] == "linux") && parch[..] == want_arch {
                    man_digest.append(md[..]);
                }
            }
        } else { json::skip_value(ri); }
    }
    if man_digest.len == 0 && first_digest.len > 0 { man_digest.append(first_digest[..]); }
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

    // Never mix an existing bundle with a partial extraction. Publish a
    // complete sibling directory only after every layer and config succeeded.
    var dest: u8[>..] = [];
    dest.append(bundle_dir);
    while dest.len > 1 && krun_posix::is_path_sep(dest[dest.len-1]) { dest.resize(dest.len-1, 0); }
    var entries: u8[>..] = [];
    if dest.len == 0 || (os::is_dir(dest[..]) && (!os::list_dir(dest[..], entries) || entries.len > 0)) {
        err_out.append("bundle destination must be empty"); return false;
    }
    let tmp = str(dest[..], ".unpack-", getpid(), "-", clock_ns());
    if !krun_posix::reserve_dir(tmp) { err_out.append("cannot reserve bundle directory"); return false; }
    defer { if os::is_dir(tmp) { let _ = os::remove_dir_all(tmp); } }
    var rootfs_dir: u8[>..] = [];
    krun_posix::join_path(tmp, "rootfs", rootfs_dir);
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
    krun_posix::join_path(tmp, "config.json", out_cfg);
    if !write_oci_config_file(out_cfg[..], all_args[..], all_env[..], wdir[..], false, "offline") {
        err_out.append("failed to write bundle config.json");
        return false;
    }
    if !krun_posix::rename_path(tmp, dest[..]) {
        err_out.append("cannot publish completed bundle"); return false;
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
    var hs: i64 = 0;
    var he: i64 = 0;
    let p = krun_oci::parse_registry_host_port(reg, default_port, hs, he);
    if he > hs { host_out.append(reg[hs..he]); }
    return p;
}

fn yaml_unquote(raw: const u8[:]) -> const u8[:] {
    var s = trim(raw);
    if s.len >= 2 && ((s[0] == '"' && s[s.len - 1] == '"') || (s[0] == '\'' && s[s.len - 1] == '\'')) {
        s = s[1..s.len - 1];
    }
    return s;
}

fn reg_host_matches(key: const u8[:], orig_reg: const u8[:], eff_reg: const u8[:]) -> bool {
    if key == orig_reg || (eff_reg.len > 0 && key == eff_reg) { return true; }
    if orig_reg == "registry-1.docker.io" && key == "docker.io" { return true; }
    return key == "*";
}

fn b64_encode_str(src: const u8[:], out: u8[>..]&) {
    let tab: const u8[:] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    var i: i64 = 0;
    while i < src.len {
        let b0: u32 = src[i];
        let b1: u32 = if i + 1 < src.len { src[i + 1] } else { 0 };
        let b2: u32 = if i + 2 < src.len { src[i + 2] } else { 0 };
        let n: u32 = (b0 << 16) | (b1 << 8) | b2;
        out.push(tab[((n >> 18) & 63) as i64]);
        out.push(tab[((n >> 12) & 63) as i64]);
        out.push(if i + 1 < src.len { tab[((n >> 6) & 63) as i64] } else { '=' });
        out.push(if i + 2 < src.len { tab[(n & 63) as i64] } else { '=' });
        i += 3;
    }
}

// Apply a K3s `mirrors.<reg>.rewrite` rule like `"^rancher/(.*)$": "k3s-io/$1"` or `"^(.*)$": "mirror/$1"`.
fn apply_rewrite_rule(pat: const u8[:], tmpl: const u8[:], repo: const u8[:], out: u8[>..]&) -> bool {
    var p = pat;
    if p.len > 0 && p[0] == '^' { p = p[1..]; }
    if p.len > 0 && p[p.len - 1] == '$' { p = p[..p.len - 1]; }
    let cap = find(p, "(.*)");
    if cap >= 0 {
        let pfx = p[..cap];
        let sfx = p[cap + 4..];
        if repo.len < pfx.len + sfx.len { return false; }
        if pfx.len > 0 && !starts_with(repo, pfx) { return false; }
        if sfx.len > 0 && !ends_with(repo, sfx) { return false; }
        let mid = repo[pfx.len..repo.len - sfx.len];
        out.clear();
        let sub = find(tmpl, "$1");
        if sub >= 0 {
            out.append(tmpl[..sub]);
            out.append(mid);
            out.append(tmpl[sub + 2..]);
        } else {
            out.append(tmpl);
        }
        return out.len > 0;
    }
    if repo == p {
        out.clear();
        out.append(tmpl);
        return out.len > 0;
    }
    return false;
}

// Parse K3s-format `registries.yaml` (`mirrors:` endpoint + `rewrite:` rules + `configs:` Basic auth).
fn resolve_registries_yaml(orig_reg: const u8[:], eff_reg: u8[>..]&, repo_inout: u8[>..]&, force_plain: bool&,
                           auth_hdr: u8[>..]&, auth_userpass: u8[>..]&) {
    eff_reg.clear(); eff_reg.append(orig_reg);
    force_plain = false; auth_hdr.clear(); auth_userpass.clear();
    var cfg_path: u8[>..] = [];
    if !env("KRUN_REGISTRIES_CONFIG", cfg_path) || cfg_path.len == 0 {
        cfg_path.clear(); cfg_path.append("/etc/rancher/k3s/registries.yaml");
    }
    var raw: u8[>..] = [];
    if !os::read_file(cfg_path[..], raw) || raw.len == 0 { return; }

    var sec: i32 = 0;
    var cur_host: u8[>..] = [];
    var in_ep = false;
    var in_rw = false;
    var matched_exact = false;
    var rw_applied = false;
    var best_ep: u8[>..] = [];
    var new_repo: u8[>..] = [];
    var pos: i64 = 0;
    while pos < raw.len {
        var eol = pos;
        while eol < raw.len && raw[eol] != '\n' && raw[eol] != '\r' { eol += 1; }
        let line = raw[pos..eol];
        pos = eol + 1;
        var ind: i64 = 0;
        while ind < line.len && (line[ind] == ' ' || line[ind] == '\t') { ind += 1; }
        let body = trim(line[ind..]);
        if body.len == 0 || body[0] == '#' { continue; }
        if ind == 0 {
            in_ep = false; in_rw = false; cur_host.clear();
            if body == "mirrors:" { sec = 1; }
            else if body == "configs:" { sec = 2; }
            else { sec = 0; }
            continue;
        }
        if sec == 1 {
            if ind == 2 && body[body.len - 1] == ':' {
                cur_host.clear();
                cur_host.append(yaml_unquote(body[..body.len - 1]));
                in_ep = false;
                in_rw = false;
            } else if cur_host.len > 0 && starts_with(body, "endpoint:") {
                in_ep = true; in_rw = false;
            } else if cur_host.len > 0 && starts_with(body, "rewrite:") {
                in_rw = true; in_ep = false;
            } else if in_ep && starts_with(body, "- ") {
                let ep = yaml_unquote(body[2..]);
                let is_exact = cur_host[..] == orig_reg || (orig_reg == "registry-1.docker.io" && cur_host[..] == "docker.io");
                if is_exact && !matched_exact && ep.len > 0 {
                    best_ep.clear(); best_ep.append(ep); matched_exact = true;
                } else if cur_host[..] == "*" && !matched_exact && best_ep.len == 0 && ep.len > 0 {
                    best_ep.append(ep);
                }
            } else if in_rw && !rw_applied {
                let is_match = cur_host[..] == orig_reg || (orig_reg == "registry-1.docker.io" && cur_host[..] == "docker.io") || cur_host[..] == "*";
                if is_match {
                    let col = find(body, ":");
                    if col > 0 {
                        let rpat = yaml_unquote(body[..col]);
                        let rtmp = yaml_unquote(body[col + 1..]);
                        if rpat.len > 0 && rtmp.len > 0 && apply_rewrite_rule(rpat, rtmp, repo_inout[..], new_repo) {
                            rw_applied = true;
                        }
                    }
                }
            }
        }
    }
    if best_ep.len > 0 {
        var target = best_ep[..];
        if starts_with(target, "http://") { force_plain = true; target = target[7..]; }
        else if starts_with(target, "https://") { target = target[8..]; }
        while target.len > 0 && target[target.len - 1] == '/' { target = target[..target.len - 1]; }
        if target.len > 0 { eff_reg.clear(); eff_reg.append(target); }
    }
    if rw_applied && new_repo.len > 0 {
        repo_inout.clear();
        repo_inout.append(new_repo[..]);
    }

    sec = 0; cur_host.clear();
    var in_auth = false;
    var user: u8[>..] = []; var pass: u8[>..] = []; var raw_b64: u8[>..] = [];
    pos = 0;
    while pos < raw.len {
        var eol = pos;
        while eol < raw.len && raw[eol] != '\n' && raw[eol] != '\r' { eol += 1; }
        let line = raw[pos..eol];
        pos = eol + 1;
        var ind: i64 = 0;
        while ind < line.len && (line[ind] == ' ' || line[ind] == '\t') { ind += 1; }
        let body = trim(line[ind..]);
        if body.len == 0 || body[0] == '#' { continue; }
        if ind == 0 {
            in_auth = false; cur_host.clear();
            sec = if body == "configs:" { 2 } else { 0 };
            continue;
        }
        if sec == 2 {
            if ind == 2 && body[body.len - 1] == ':' {
                cur_host.clear();
                cur_host.append(yaml_unquote(body[..body.len - 1]));
                in_auth = false;
            } else if cur_host.len > 0 && reg_host_matches(cur_host[..], orig_reg, eff_reg[..]) {
                if body == "auth:" { in_auth = true; }
                else if in_auth && starts_with(body, "username:") { user.clear(); user.append(yaml_unquote(body[9..])); }
                else if in_auth && starts_with(body, "password:") { pass.clear(); pass.append(yaml_unquote(body[9..])); }
                else if in_auth && starts_with(body, "auth:") { raw_b64.clear(); raw_b64.append(yaml_unquote(body[5..])); }
            }
        }
    }
    if user.len > 0 || pass.len > 0 {
        auth_userpass.append(user[..]); auth_userpass.push(':'); auth_userpass.append(pass[..]);
        auth_hdr.append("Basic ");
        b64_encode_str(auth_userpass[..], auth_hdr);
    } else if raw_b64.len > 0 {
        auth_hdr.append("Basic ");
        auth_hdr.append(raw_b64[..]);
    }
}

// Zero-dependency Pure-K HTTP/1.1 GET for loopback / insecure OCI v2 registries.
fn http_get_plain(reg: const u8[:], path: const u8[:], accept_hdr: const u8[:],
                  status_out: i32&, body_out: u8[>..]&, err_out: u8[>..]&,
                  auth_hdr: const u8[:] = "") -> bool {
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
    if auth_hdr.len > 0 { req.append("Authorization: "); req.append(auth_hdr); req.append("\r\n"); }
    req.append("Connection: close\r\n\r\n");
    if !net::write_all(ch, req[..]) {
        err_out.append("failed sending HTTP request to OCI registry");
        return false;
    }
    var raw: u8[>..] = [];
    var chunk: u8[>..] = [];
    let deadline_ns = clock_ns() + 120000000000;
    let max_raw_bytes: i64 = 268435456; // 256 MiB ceiling for plain HTTP registry reads
    while true {
        if krun_posix::pull_abandoned() {
            err_out.append("registry read cancelled after gateway exit");
            return false;
        }
        if clock_ns() > deadline_ns {
            err_out.append("registry HTTP read timed out");
            return false;
        }
        let ready = net::poll_read(ch,100);
        if ready == 0 { continue; }
        if ready < 0 { err_out.append("registry read failed"); return false; }
        chunk.clear();
        let n = net::read(ch, chunk, 65536);
        if n <= 0 { break; }
        if raw.len + chunk.len > max_raw_bytes {
            err_out.append("registry HTTP response exceeds 256 MiB limit");
            return false;
        }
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
        if raw[j] < 48 || raw[j] > 57 { err_out.append("invalid HTTP status code"); return false; }
        code = code * 10 + (raw[j] - 48);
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
        if b != 10 && b != 13 && b != 0 { stdin_out.push(b); }
    }
    stdin_out.append("\"\n");
}

fn build_curl_bearer_stdin(bearer_tok: const u8[:], stdin_out: u8[>..]&) {
    stdin_out.clear();
    stdin_out.append("header = \"Authorization: Bearer ");
    for b in bearer_tok {
        if b == 34 || b == 92 { stdin_out.push(92); }
        if b != 10 && b != 13 && b != 0 { stdin_out.push(b); }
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

// Parse HTTP status code and Location header from raw HTTP response headers.
fn parse_http_status_and_location(hdrs: const u8[:], status_out: i32&, loc_out: u8[>..]&) {
    status_out = 0;
    loc_out.clear();
    var pos: i64 = 0;
    while pos < hdrs.len {
        var nl = pos;
        while nl < hdrs.len && hdrs[nl] != 10 { nl += 1; }
        var end = nl;
        if end > pos && hdrs[end - 1] == 13 { end -= 1; }
        let line = hdrs[pos..end];
        pos = nl + 1;
        if line.len >= 10 && eq_ci(line[..5], "http/") {
            var sp: i64 = -1;
            for i in line.len { if line[i] == 32 { sp = i; break; } }
            if sp > 0 && sp + 4 <= line.len {
                var code: i32 = 0;
                for i in (sp + 1)..(sp + 4) {
                    if line[i] >= 48 && line[i] <= 57 { code = code * 10 + (line[i] - 48); }
                }
                status_out = code;
            }
        } else if line.len >= 9 && eq_ci(line[..9], "location:") {
            var vstart: i64 = 9;
            while vstart < line.len && (line[vstart] == 32 || line[vstart] == 9) { vstart += 1; }
            loc_out.clear();
            loc_out.append(line[vstart..]);
        }
    }
}

// Two-step HTTPS fetch streaming directly to `dest_file`.
// Security invariant: NEVER forwards `Authorization` or basic credentials across 301/302/303/307/308 CDN redirects!
fn http_get_https_to_file(reg: const u8[:], repo: const u8[:], path: const u8[:], accept_hdr: const u8[:],
                          bearer_tok: const u8[:], dest_file: const u8[:], err_out: u8[>..]&,
                          cfg_userpass: const u8[:] = "") -> bool {
    let curl_bin: const u8[:] = if krun_posix::is_windows() { "curl.exe" } else { "curl" };
    var url: u8[>..] = [];
    url.append("https://"); url.append(reg); url.append(path);
    var hdr_file: u8[>..] = [];
    hdr_file.append(dest_file);
    hdr_file.append(".hdr");
    let _ = os::delete_file(hdr_file[..]);
    let _ = os::delete_file(dest_file);

    var argv: const u8[:][>..] = [];
    argv.push(curl_bin);
    argv.push("-sS");
    argv.push("--proto"); argv.push("=https");
    argv.push("--max-time"); argv.push("300");
    argv.push("--speed-limit"); argv.push("200000");
    argv.push("--speed-time"); argv.push("15");
    argv.push("--retry"); argv.push("2");
    argv.push("--retry-delay"); argv.push("1");
    argv.push("-D"); argv.push(hdr_file[..]);
    argv.push("-o"); argv.push(dest_file);
    var acc_arg: u8[>..] = [];
    if accept_hdr.len > 0 {
        acc_arg.append("Accept: "); acc_arg.append(accept_hdr);
        argv.push("-H"); argv.push(acc_arg[..]);
    }
    var basic_auth: u8[>..] = [];
    var curl_stdin: u8[>..] = [];
    if bearer_tok.len > 0 {
        build_curl_bearer_stdin(bearer_tok, curl_stdin);
        argv.push("-K"); argv.push("-");
    } else if cfg_userpass.len > 0 {
        build_curl_auth_stdin(cfg_userpass, curl_stdin);
        argv.push("-K"); argv.push("-");
    } else if env("KRUN_REGISTRY_AUTH", basic_auth) && basic_auth.len > 0 {
        build_curl_auth_stdin(basic_auth[..], curl_stdin);
        argv.push("-K"); argv.push("-");
    }
    argv.push("--");
    argv.push(url[..]);
    var ob: u8[>..] = [];
    var eb: u8[>..] = [];
    var to = false;
    let rc = krun_posix::run_capture(argv[..], "", "", true, curl_stdin[..], 300000, ob, eb, to);
    var hdr_raw: u8[>..] = [];
    let _ = os::read_file(hdr_file[..], hdr_raw);
    let _ = os::delete_file(hdr_file[..]);
    if rc != 0 {
        err_out.append(str("OCI HTTPS fetch failed (rc=", rc, ") for ", repo));
        return false;
    }
    var status: i32 = 0;
    var loc: u8[>..] = [];
    parse_http_status_and_location(hdr_raw[..], status, loc);

    if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) && loc.len > 0 {
        var rurl: u8[>..] = [];
        if loc[0] == 47 {
            rurl.append("https://"); rurl.append(reg); rurl.append(loc[..]);
        } else {
            rurl.append(loc[..]);
        }
        // Fail-closed: only permit HTTPS redirect URLs (block file://, http:// downgrade, control bytes).
        if rurl.len <= 8 || rurl[..8] != "https://" {
            err_out.append("OCI CDN redirect rejected: non-HTTPS redirect scheme");
            return false;
        }
        for b in rurl[..] {
            if b <= 32 || b >= 127 {
                err_out.append("OCI CDN redirect rejected: invalid character in Location");
                return false;
            }
        }
        // Step 2: Follow CDN redirect WITHOUT Authorization header or credentials, locked to HTTPS!
        let _ = os::delete_file(dest_file);
        var rargv: const u8[:][>..] = [];
        rargv.push(curl_bin);
        rargv.push("-fsSL");
        rargv.push("--proto"); rargv.push("=https");
        rargv.push("--max-time"); rargv.push("300");
        rargv.push("--speed-limit"); rargv.push("200000");
        rargv.push("--speed-time"); rargv.push("15");
        rargv.push("--retry"); rargv.push("2");
        rargv.push("--retry-delay"); rargv.push("1");
        rargv.push("-o"); rargv.push(dest_file);
        rargv.push("--");
        rargv.push(rurl[..]);
        ob.clear(); eb.clear(); to = false;
        let rc2 = krun_posix::run_capture(rargv[..], "", "", true, "", 300000, ob, eb, to);
        if rc2 != 0 {
            err_out.append(str("OCI CDN redirect fetch failed (rc=", rc2, ") for ", repo));
            return false;
        }
        return true;
    }
    if status < 200 || status >= 300 {
        err_out.append(str("OCI HTTPS registry returned HTTP ", status, " for ", repo));
        return false;
    }
    return true;
}

// Fetch from HTTPS OCI Registry using two-step credential-safe redirect handling.
fn http_get_https(reg: const u8[:], repo: const u8[:], path: const u8[:], accept_hdr: const u8[:],
                  bearer_tok: const u8[:], body_out: u8[>..]&, err_out: u8[>..]&,
                  cfg_userpass: const u8[:] = "") -> bool {
    body_out.clear();
    var td: u8[>..] = [];
    if !temp_dir(td) || td.len == 0 { td.append("/tmp"); }
    var tmpf: u8[>..] = [];
    krun_posix::join_path(td[..], str("krun-oci-get-", clock_ns(), ".tmp"), tmpf);
    if !http_get_https_to_file(reg, repo, path, accept_hdr, bearer_tok, tmpf[..], err_out, cfg_userpass) {
        let _ = os::delete_file(tmpf[..]);
        return false;
    }
    let ok = os::read_file(tmpf[..], body_out);
    let _ = os::delete_file(tmpf[..]);
    if !ok { err_out.append("cannot read downloaded OCI response"); return false; }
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
    full_pargv.push("--proto"); full_pargv.push("=https");
    full_pargv.push("--max-time"); full_pargv.push("15");
    full_pargv.push("--");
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
    if !have_challenge || !krun_oci::validate_bearer_realm_url(realm[..]) ||
       !krun_oci::validate_bearer_param(service[..]) || !krun_oci::validate_bearer_param(scope[..]) {
        return;
    }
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
    targv.push("--proto"); targv.push("=https");
    var basic_auth: u8[>..] = [];
    var curl_stdin: u8[>..] = [];
    if env("KRUN_REGISTRY_AUTH", basic_auth) && basic_auth.len > 0 {
        build_curl_auth_stdin(basic_auth[..], curl_stdin);
        targv.push("-K"); targv.push("-");
    }
    targv.push("--");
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
                use_plain: bool, bearer: const u8[:], body_out: u8[>..]&, err_out: u8[>..]&,
                auth_hdr: const u8[:] = "", cfg_userpass: const u8[:] = "") -> bool {
    if use_plain {
        var st_code: i32 = 0;
        if !http_get_plain(reg, path, accept_hdr, st_code, body_out, err_out, auth_hdr) { return false; }
        if st_code < 200 || st_code >= 300 {
            err_out.append(str("OCI registry returned HTTP ", st_code, " for ", path));
            return false;
        }
        return true;
    }
    return http_get_https(reg, repo, path, accept_hdr, bearer, body_out, err_out, cfg_userpass);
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
fn fetch_manifest(reg: const u8[:], repo: const u8[:], ref_s: const u8[:], use_plain: bool,
                  bearer: u8[>..]&, man_raw: u8[>..]&, err_out: u8[>..]&,
                  auth_hdr: const u8[:] = "", cfg_userpass: const u8[:] = "") -> bool {
    let accept_man = "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json";
    var man_path: u8[>..] = [];
    man_path.append("/v2/"); man_path.append(repo); man_path.append("/manifests/"); man_path.append(ref_s);
    if !use_plain && cfg_userpass.len == 0 { fetch_oci_bearer_token(reg, repo, man_path[..], bearer); }

    if !registry_get(reg, repo, man_path[..], accept_man, use_plain, bearer[..], man_raw, err_out, auth_hdr, cfg_userpass) {
        return false;
    }

    if starts_with(ref_s,"sha256:") {
        var digest: u8[>..] = [];
        sha256_bytes_hex(man_raw[..],digest);
        if digest[..] != ref_s[7..] { err_out.append("OCI manifest SHA-256 mismatch"); return false; }
    }

    // Check if response is an OCI Image Index / multi-arch Manifest List; if so, select matching arch manifest.
    var want_arch: u8[>..] = [];
    var harch: u8[>..] = [];
    let _ = host_arch(harch);
    if harch[..] == "arm64" || harch[..] == "aarch64" { want_arch.append("arm64"); }
    else { want_arch.append("amd64"); }

    var index_found = false;
    var idx_arch_dig: u8[>..] = [];
    var scratch: u8[>..] = [];
    var r0 = json::reader(man_raw[..]);
    json::each_member(r0) { k =>
        if k == "manifests" {
            index_found = true;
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
                    if idx_arch_dig.len == 0 && pa[..] == want_arch[..] && po[..] == "linux" {
                        idx_arch_dig.append(md[..]);
                    }
                }
            }
        } else { json::skip_value(r0); }
    }
    if !json::finish(r0) { err_out.append("invalid OCI registry manifest JSON"); return false; }

    if index_found {
        if idx_arch_dig.len == 0 { err_out.append(str("no linux/",want_arch[..]," manifest in image index")); return false; }
        let sel_dig = idx_arch_dig[..];
        if !krun_oci::validate_oci_digest(sel_dig) {
            err_out.append("invalid manifest digest in OCI image index");
            return false;
        }
        man_path.clear();
        man_path.append("/v2/"); man_path.append(repo); man_path.append("/manifests/"); man_path.append(sel_dig);
        if !registry_get(reg, repo, man_path[..], accept_man, use_plain, bearer[..], man_raw, err_out, auth_hdr, cfg_userpass) {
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
    return true;
}

fn pull_oci_image(image_ref: const u8[:], layout_dir: const u8[:], insecure_http: bool, err_out: u8[>..]&) -> bool {
    err_out.clear();
    var orig_reg: u8[>..] = [];
    var repo: u8[>..] = [];
    var ref_s: u8[>..] = [];
    if !krun_oci::parse_oci_image_ref(image_ref, orig_reg, repo, ref_s) {
        err_out.append(str("invalid OCI image reference: ", image_ref));
        return false;
    }
    var orig_repo: u8[>..] = [];
    orig_repo.append(repo[..]);
    var reg: u8[>..] = []; var force_plain = false; var auth_hdr: u8[>..] = []; var auth_up: u8[>..] = [];
    resolve_registries_yaml(orig_reg[..], reg, repo, force_plain, auth_hdr, auth_up);
    var use_plain = insecure_http || force_plain || is_loopback_registry(reg[..]);
    var bearer: u8[>..] = []; var man_raw: u8[>..] = [];
    if !fetch_manifest(reg[..],repo[..],ref_s[..],use_plain,bearer,man_raw,err_out,auth_hdr[..],auth_up[..]) {
        if reg[..] != orig_reg[..] || repo[..] != orig_repo[..] {
            var ok_fb = false;
            if orig_reg[..] == "registry-1.docker.io" && reg[..] != "mirror.gcr.io" {
                reg.clear(); reg.append("mirror.gcr.io");
                repo.clear(); repo.append(orig_repo[..]);
                use_plain = insecure_http;
                bearer.clear(); man_raw.clear(); err_out.clear();
                ok_fb = fetch_manifest(reg[..],repo[..],ref_s[..],use_plain,bearer,man_raw,err_out,"","");
            }
            if !ok_fb {
                reg.clear(); reg.append(orig_reg[..]);
                repo.clear(); repo.append(orig_repo[..]);
                use_plain = insecure_http || is_loopback_registry(reg[..]);
                bearer.clear(); man_raw.clear(); err_out.clear();
                if !fetch_manifest(reg[..],repo[..],ref_s[..],use_plain,bearer,man_raw,err_out,"","") { return false; }
            }
        } else {
            return false;
        }
    }
    var scratch: u8[>..] = [];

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
    var req_sig_env: u8[>..] = [];
    let require_signed = env("KRUN_REQUIRE_SIGNED_IMAGES", req_sig_env) && (req_sig_env[..] == "1" || req_sig_env[..] == "true");
    var has_valid_sig = false;
    if require_signed {
        var trust_path: u8[>..] = [];
        var trust_raw: u8[>..] = [];
        if env("KRUN_TRUSTED_DIGESTS_FILE", trust_path) && trust_path.len > 0 && os::read_file(trust_path[..], trust_raw) {
            if find(trust_raw[..], man_dig[..]) >= 0 { has_valid_sig = true; }
        }
    }
    if !krun_policy::image_signature_allowed(require_signed, has_valid_sig, man_hex.len == 64) {
        err_out.append("image manifest digest rejected by KRUN_REQUIRE_SIGNED_IMAGES trust policy");
        return false;
    }
    if !write_verified_blob(layout_dir, man_dig[..], man_raw[..], err_out) { return false; }

    // Fetch & verify config blob
    var bpath: u8[>..] = [];
    bpath.append("/v2/"); bpath.append(repo[..]); bpath.append("/blobs/"); bpath.append(cfg_dig[..]);
    var blob_raw: u8[>..] = [];
    if !registry_get(reg[..], repo[..], bpath[..], "", use_plain, bearer[..], blob_raw, err_out, auth_hdr[..], auth_up[..]) { return false; }
    if !write_verified_blob(layout_dir, cfg_dig[..], blob_raw[..], err_out) { return false; }

    // Fetch & verify every layer blob
    for i in ls.len {
        let ldig = lbuf[ls[i]..le[i]];
        bpath.clear();
        bpath.append("/v2/"); bpath.append(repo[..]); bpath.append("/blobs/"); bpath.append(ldig);
        if !registry_get(reg[..], repo[..], bpath[..], "", use_plain, bearer[..], blob_raw, err_out, auth_hdr[..], auth_up[..]) { return false; }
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

// ── Streaming Large-Layer TAR Extractor & Content-Addressed CRI Image Store ──

root struct OciImageRecord {
    digest: u8[>..] = [],
    id_hex: u8[>..] = [],
    size_bytes: i64 = 0,
    rootfs_dir: u8[>..] = [],
    tree_sha256: u8[>..] = [],
    entrypoint_nul: u8[>..] = [],
    cmd_nul: u8[>..] = [],
    env_nul: u8[>..] = [],
    working_dir: u8[>..] = [],
    user: u8[>..] = [],
    exposed_ports_nul: u8[>..] = [],
    volumes_nul: u8[>..] = [],
    tags_nul: u8[>..] = [],
}

fn parse_dec_i64(s: const u8[:]) -> i64 {
    var v: i64 = 0;
    for i in s.len {
        let c = s[i];
        if c < 48 || c > 57 { break; }
        v = v * 10 + (c - 48);
    }
    return v;
}

fn clear_image_record(rec: OciImageRecord&) {
    rec.digest.clear();
    rec.id_hex.clear();
    rec.size_bytes = 0;
    rec.rootfs_dir.clear(); rec.tree_sha256.clear();
    rec.entrypoint_nul.clear();
    rec.cmd_nul.clear();
    rec.env_nul.clear();
    rec.working_dir.clear();
    rec.user.clear();
    rec.exposed_ports_nul.clear();
    rec.volumes_nul.clear();
    rec.tags_nul.clear();
}

fn read_exact_os_reader(rid: u64, nbytes: i64, out: u8[>..]&) -> bool {
    out.clear();
    var chunk: u8[>..] = [];
    while out.len < nbytes {
        chunk.clear();
        let want = nbytes - out.len;
        let got = os_reader::read(rid, chunk, if want > 65536 { 65536 } else { want });
        if got <= 0 { return false; }
        out.append(chunk[..]);
    }
    return true;
}

fn skip_exact_os_reader(rid: u64, nbytes: i64) -> bool {
    var rem = nbytes;
    var chunk: u8[>..] = [];
    while rem > 0 {
        chunk.clear();
        let want = if rem > 65536 { 65536 } else { rem };
        let got = os_reader::read(rid, chunk, want);
        if got <= 0 { return false; }
        rem -= got;
    }
    return true;
}

fn copy_exact_to_file(rid: u64, nbytes: i64, dst_path: const u8[:]) -> bool {
    var cpath: u8[>..] = [];
    krun_posix::make_cstr(dst_path, cpath);
    let fd = krun_posix::c_sparse_open(cpath[0]);
    if fd < 0 { return false; }
    var rem = nbytes;
    var chunk: u8[>..] = [];
    while rem > 0 {
        chunk.clear();
        let want = if rem > 65536 { 65536 } else { rem };
        let got = os_reader::read(rid, chunk, want);
        if got <= 0 { let _ = krun_posix::c_sparse_close(fd, nbytes - rem); return false; }
        if krun_posix::c_sparse_write(fd, chunk[0], chunk.len) != chunk.len {
            let _ = krun_posix::c_sparse_close(fd, nbytes - rem);
            return false;
        }
        rem -= got;
    }
    return krun_posix::c_sparse_close(fd, nbytes) == 0;
}

// Streaming POSIX ustar/PAX TAR extractor supporting multi-hundred-MB layers with low RAM usage.
// Only a real directory in the private layer staging tree may be opened for
// population. In particular, do not chmod a file shared by a hard link.
fn can_stage_directory(kind: i32, safe_parent: bool) -> bool
    ensures directory: !result || kind == 2
    ensures confined: !result || safe_parent
    ensures accepts_directory: kind != 2 || !safe_parent || result
{
    return kind == 2 && safe_parent;
}

fn extract_tar_file_streaming(tar_path: const u8[:], rootfs_dir: const u8[:], err_out: u8[>..]&) -> bool {
    err_out.clear();
    if !os::make_dir_all(rootfs_dir) { err_out.append("cannot create rootfs dir"); return false; }
    let rid = os_reader::open(tar_path);
    if rid == 0 { err_out.append(str("cannot open tar file: ", tar_path)); return false; }
    defer os_reader::close(rid);

    var hdr: u8[>..] = [];
    var pax_path: u8[>..] = [];
    var pax_link: u8[>..] = [];
    var pax_uid: i64 = -1;
    var pax_gid: i64 = -1;
    var pax_size: i64 = -1;

    // Defer directory mode/uid restoration to end (reverse order) so read-only dirs don't block child writes.
    var d_paths: u8[>..] = [];
    var d_s: i64[>..] = [];
    var d_e: i64[>..] = [];
    var d_mode: u32[>..] = [];
    var d_uid: u32[>..] = [];
    var d_gid: u32[>..] = [];

    while read_exact_os_reader(rid, 512, hdr) {
        if is_zero_block(hdr[..]) { break; }
        var size = parse_octal(hdr[124..136]);
        if pax_size >= 0 { size = pax_size; pax_size = -1; }
        let mode = parse_octal(hdr[100..108]);
        var uid_v = parse_octal(hdr[108..116]);
        var gid_v = parse_octal(hdr[116..124]);
        if pax_uid >= 0 { uid_v = pax_uid; pax_uid = -1; }
        if pax_gid >= 0 { gid_v = pax_gid; pax_gid = -1; }
        let tflag = hdr[156];
        if size < 0 { err_out.append("negative TAR entry size"); return false; }
        let pad_n = (512 - (size % 512)) % 512;

        if tflag == 120 { // 'x' PAX
            if size > 1048576 { err_out.append("oversized PAX header"); return false; }
            var payload: u8[>..] = [];
            if !read_exact_os_reader(rid, size, payload) || !skip_exact_os_reader(rid, pad_n) {
                err_out.append("truncated PAX header"); return false;
            }
            pax_path.clear(); pax_link.clear(); pax_uid = -1; pax_gid = -1; pax_size = -1;
            var p: i64 = 0;
            while p < payload.len {
                var rlen: i64 = 0;
                let p0 = p;
                while p < payload.len && payload[p] >= 48 && payload[p] <= 57 {
                    rlen = rlen * 10 + (payload[p] - 48);
                    if rlen > 65536 { break; }
                    p += 1;
                }
                if rlen <= 0 || rlen > 65536 || p0 + rlen <= p + 1 || p0 + rlen > payload.len || p >= payload.len || payload[p] != 32 { break; }
                let rec = payload[(p + 1)..(p0 + rlen)];
                p = p0 + rlen;
                let rt = if rec.len > 0 && rec[rec.len - 1] == 10 { rec[..(rec.len - 1)] } else { rec };
                if rt.len > 5 && rt[..5] == "path=" { pax_path.clear(); pax_path.append(rt[5..]); }
                else if rt.len > 9 && rt[..9] == "linkpath=" { pax_link.clear(); pax_link.append(rt[9..]); }
                else if rt.len > 4 && rt[..4] == "uid=" { pax_uid = parse_dec_i64(rt[4..]); }
                else if rt.len > 4 && rt[..4] == "gid=" { pax_gid = parse_dec_i64(rt[4..]); }
                else if rt.len > 5 && rt[..5] == "size=" { pax_size = parse_dec_i64(rt[5..]); }
            }
            continue;
        }
        if tflag == 76 { // 'L' GNU longname
            if size > 65536 { err_out.append("oversized GNU longname"); return false; }
            var payload: u8[>..] = [];
            if !read_exact_os_reader(rid, size, payload) || !skip_exact_os_reader(rid, pad_n) {
                err_out.append("truncated GNU longname"); return false;
            }
            pax_path.clear(); pax_path.append(trim_cstr(payload[..]));
            continue;
        }
        if tflag == 75 { // 'K' GNU longlink
            if size > 65536 { err_out.append("oversized GNU longlink"); return false; }
            var payload: u8[>..] = [];
            if !read_exact_os_reader(rid, size, payload) || !skip_exact_os_reader(rid, pad_n) {
                err_out.append("truncated GNU longlink"); return false;
            }
            pax_link.clear(); pax_link.append(trim_cstr(payload[..]));
            continue;
        }
        if tflag == 103 { // 'g' global PAX
            if !skip_exact_os_reader(rid, size + pad_n) { return false; }
            continue;
        }

        var raw_name: u8[>..] = [];
        if pax_path.len > 0 {
            raw_name.append(pax_path[..]);
            pax_path.clear();
        } else {
            let pfx = trim_cstr(hdr[345..500]);
            let nm = trim_cstr(hdr[0..100]);
            if pfx.len > 0 { raw_name.append(pfx); raw_name.push(47); }
            raw_name.append(nm);
        }

        if raw_name[..] == "." || raw_name[..] == "./" || raw_name[..] == "/" {
            pax_link.clear();
            if !skip_exact_os_reader(rid, size + pad_n) { return false; }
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

        if norm.len > 0 && has_symlink_ancestor(rootfs_dir, norm[..], kind == 3) {
            err_out.append(str("OCI tar symlink ancestor escape rejected: ", norm[..]));
            return false;
        }

        if kind == 3 {
            clear_dir_contents(full[..]);
            let _ = os::make_dir_all(full[..]);
            pax_link.clear();
            if !skip_exact_os_reader(rid, size + pad_n) { return false; }
            continue;
        }
        if kind == 2 {
            if stat_kind(full[..], false) == 2 { let _ = os::remove_dir_all(full[..]); }
            else { let _ = os::delete_file(full[..]); }
            pax_link.clear();
            if !skip_exact_os_reader(rid, size + pad_n) { return false; }
            continue;
        }

        if tflag == 53 { // '5' directory
            if stat_kind(full[..], false) == 3 { let _ = os::delete_file(full[..]); }
            // Lower layers may already contain a 0555 directory. Keep it
            // owner-only until all children have been installed, then restore
            // the upper layer mode below. Never publish an incomplete tree.
            if !os::make_dir_all(full[..]) ||
               !can_stage_directory(stat_kind(full[..],false) as i32, !has_symlink_ancestor(rootfs_dir,norm[..],true)) ||
               !krun_posix::chmod_path(full[..],448) {
                err_out.append("cannot stage OCI directory"); return false;
            }
            d_s.push(d_paths.len); d_paths.append(full[..]); d_e.push(d_paths.len);
            d_mode.push((mode & 0xfff) as u32);
            d_uid.push(uid_v as u32);
            d_gid.push(gid_v as u32);
            if !skip_exact_os_reader(rid, size + pad_n) { return false; }
        } else if tflag == 51 || tflag == 52 || tflag == 54 {
            // Safely skip char/block device nodes and fifos
            if !skip_exact_os_reader(rid, size + pad_n) { return false; }
        } else if tflag == 49 { // '1' hardlink
            var ltarget: u8[>..] = [];
            if pax_link.len > 0 { ltarget.append(pax_link[..]); pax_link.clear(); }
            else { ltarget.append(trim_cstr(hdr[157..257])); }
            var norm_target: u8[>..] = [];
            if !krun_oci::is_hardlink_within_rootfs(ltarget[..], norm_target) ||
               has_symlink_ancestor(rootfs_dir, norm_target[..], true) {
                err_out.append(str("OCI hardlink escape rejected: ", norm[..]));
                return false;
            }
            var full_target: u8[>..] = [];
            krun_posix::join_path(rootfs_dir, norm_target[..], full_target);
            var pdir: u8[>..] = [];
            krun_posix::parent_dir(full[..], pdir);
            let _ = os::make_dir_all(pdir[..]);
            let _ = krun_posix::link_path(full_target[..], full[..]);
            if !skip_exact_os_reader(rid, size + pad_n) { return false; }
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
            let fk = stat_kind(full[..], false);
            if fk == 2 { let _ = os::remove_dir_all(full[..]); }
            else if fk != 0 { let _ = os::delete_file(full[..]); }
            let _ = krun_posix::symlink_path(ltarget[..], full[..]);
            let _ = krun_posix::lchown_path(full[..], uid_v as u32, gid_v as u32);
            if !skip_exact_os_reader(rid, size + pad_n) { return false; }
        } else if tflag == 0 || tflag == 48 { // regular file
            var pdir: u8[>..] = [];
            krun_posix::parent_dir(full[..], pdir);
            let _ = os::make_dir_all(pdir[..]);
            if stat_kind(full[..], false) == 2 { let _ = os::remove_dir_all(full[..]); }
            else { let _ = os::delete_file(full[..]); }
            if !copy_exact_to_file(rid, size, full[..]) {
                err_out.append(str("failed streaming OCI file: ", norm[..]));
                return false;
            }
            if !skip_exact_os_reader(rid, pad_n) { err_out.append("truncated TAR padding"); return false; }
            let _ = krun_posix::lchown_path(full[..], uid_v as u32, gid_v as u32);
            if mode > 0 { let _ = krun_posix::chmod_path(full[..], (mode & 0xfff) as u32); }
        } else {
            if !skip_exact_os_reader(rid, size + pad_n) { return false; }
        }
        pax_link.clear();
    }

    // Apply directory ownership and permission bits in reverse order (children before parents)
    var idx = d_s.len - 1;
    while idx >= 0 {
        let dp = d_paths[d_s[idx]..d_e[idx]];
        if has_symlink_ancestor(rootfs_dir,dp[rootfs_dir.len+1..],true) || stat_kind(dp,false) != 2 {
            err_out.append("OCI directory changed during extraction"); return false;
        }
        let _ = krun_posix::lchown_path(dp, d_uid[idx], d_gid[idx]);
        if !krun_posix::chmod_path(dp,d_mode[idx]) {
            err_out.append("cannot restore OCI directory permissions"); return false;
        }
        idx -= 1;
    }
    return true;
}

// Decompress (if gzip/zstd) and stream-extract an OCI layer blob file into `rootfs_dir`.
fn verified_tar(path: const u8[:], root: const u8[:], err: u8[>..]&, diff: const u8[:]) -> bool {
    var hex: u8[>..] = [];
    if diff.len > 0 && (!krun_posix::sha256_file_hex(path,hex) || hex[..] != diff) {
        err.append("image layer diff_id mismatch");
        return false;
    }
    return extract_tar_file_streaming(path,root,err);
}

fn extract_layer_blob_file(blob_path: const u8[:], rootfs_dir: const u8[:], err_out: u8[>..]&, diff: const u8[:] = "") -> bool {
    var magic: u8[>..] = [];
    let rid = os_reader::open(blob_path);
    if rid == 0 { err_out.append(str("cannot open layer blob: ", blob_path)); return false; }
    let _ = os_reader::read(rid, magic, 4);
    os_reader::close(rid);

    if magic.len >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        var tmp_tar: u8[>..] = [];
        tmp_tar.append(blob_path);
        tmp_tar.append(str(".", clock_ns(), ".tar"));
        var sh_cmd: u8[>..] = [];
        sh_cmd.append("ulimit -f 4194304 2>/dev/null || true; exec gzip -dc \"$1\" > \"$2\"");
        let argv: const u8[:][5] = ["/bin/sh", "-c", sh_cmd[..], "krun-ungz", blob_path];
        var full_argv: const u8[:][>..] = [];
        for a in argv { full_argv.push(a); }
        full_argv.push(tmp_tar[..]);
        var ob: u8[>..] = []; var eb: u8[>..] = []; var to = false;
        let rc = krun_posix::run_capture(full_argv[..], "", "", true, "", 180000, ob, eb, to);
        if rc != 0 {
            let _ = os::delete_file(tmp_tar[..]);
            if rc > 0 && rc != 127 {
                err_out.append(str("failed to decompress gzip layer: ", blob_path));
                return false;
            }
            // Fallback to pure-K gzip inflate only when /bin/sh or gzip binary is unavailable
            var raw: u8[>..] = [];
            var tar_raw: u8[>..] = [];
            if !os::read_file(blob_path, raw) || !krun_sparse::inflate_gzip_bytes(raw[..], tar_raw) {
                err_out.append(str("failed to decompress gzip layer: ", blob_path));
                return false;
            }
            var hex: u8[>..] = [];
            if diff.len > 0 {
                sha256_bytes_hex(tar_raw[..],hex);
                if hex[..] != diff { err_out.append("image layer diff_id mismatch"); return false; }
            }
            return extract_tar_layer(tar_raw[..], rootfs_dir, err_out);
        }
        let ok = verified_tar(tmp_tar[..], rootfs_dir, err_out, diff);
        let _ = os::delete_file(tmp_tar[..]);
        return ok;
    }
    if magic.len >= 4 && magic[0] == 0x28 && magic[1] == 0xb5 && magic[2] == 0x2f && magic[3] == 0xfd {
        var tmp_tar: u8[>..] = [];
        tmp_tar.append(blob_path);
        tmp_tar.append(str(".", clock_ns(), ".tar"));
        let argv: const u8[:][6] = ["/bin/sh", "-c", "ulimit -f 4194304 2>/dev/null || true; exec zstd -dc \"$1\" > \"$2\"", "krun-unzstd", blob_path, tmp_tar[..]];
        var ob: u8[>..] = []; var eb: u8[>..] = []; var to = false;
        let rc = krun_posix::run_capture(argv[..], "", "", true, "", 180000, ob, eb, to);
        if rc != 0 {
            let _ = os::delete_file(tmp_tar[..]);
            err_out.append("failed to decompress zstd OCI layer");
            return false;
        }
        let ok = verified_tar(tmp_tar[..], rootfs_dir, err_out, diff);
        let _ = os::delete_file(tmp_tar[..]);
        return ok;
    }
    return verified_tar(blob_path, rootfs_dir, err_out, diff);
}

// Parse full OCI Image Config JSON into OciImageRecord (Entrypoint, Cmd, Env, WorkingDir, User, ExposedPorts, Volumes).
fn parse_image_config_json(cfg_raw: const u8[:], rec: OciImageRecord&) -> bool {
    var scratch: u8[>..] = [];
    var rc = json::reader(cfg_raw);
    json::each_member(rc) { k =>
        if k == "config" && json::peek(rc) == 123 {
            json::each_member(rc) { ck =>
                if ck == "WorkingDir" && json::peek(rc) == 34 {
                    rec.working_dir.clear();
                    rec.working_dir.append(json::read_string(rc, scratch));
                } else if ck == "User" && json::peek(rc) == 34 {
                    rec.user.clear();
                    rec.user.append(json::read_string(rc, scratch));
                } else if ck == "Entrypoint" && json::peek(rc) == 91 {
                    json::each_element(rc) {
                        let v = json::read_string(rc, scratch);
                        rec.entrypoint_nul.append(v); rec.entrypoint_nul.push(0);
                    }
                } else if ck == "Cmd" && json::peek(rc) == 91 {
                    json::each_element(rc) {
                        let v = json::read_string(rc, scratch);
                        rec.cmd_nul.append(v); rec.cmd_nul.push(0);
                    }
                } else if ck == "Env" && json::peek(rc) == 91 {
                    json::each_element(rc) {
                        let v = json::read_string(rc, scratch);
                        rec.env_nul.append(v); rec.env_nul.push(0);
                    }
                } else if ck == "ExposedPorts" && json::peek(rc) == 123 {
                    json::each_member(rc) { pk =>
                        rec.exposed_ports_nul.append(pk); rec.exposed_ports_nul.push(0);
                        json::skip_value(rc);
                    }
                } else if ck == "Volumes" && json::peek(rc) == 123 {
                    json::each_member(rc) { vk =>
                        rec.volumes_nul.append(vk); rec.volumes_nul.push(0);
                        json::skip_value(rc);
                    }
                } else { json::skip_value(rc); }
            }
        } else { json::skip_value(rc); }
    }
    return json::finish(rc);
}

fn json_append_nul_array(out: u8[>..]&, key: const u8[:], nul_buf: const u8[:]) {
    out.push(44);
    json::format_key(out, key);
    out.push(91);
    var first = true;
    var i: i64 = 0;
    while i < nul_buf.len {
        var e = i;
        while e < nul_buf.len && nul_buf[e] != 0 { e += 1; }
        if e > i {
            if !first { out.push(44); }
            json::format_string(out, nul_buf[i..e]);
            first = false;
        }
        i = e + 1;
    }
    out.push(93);
}

fn save_image_meta(state_dir: const u8[:], rec: const OciImageRecord&) -> bool {
    var mdir: u8[>..] = [];
    krun_posix::join_path(state_dir, "images/meta", mdir);
    if !os::make_dir_all(mdir[..]) { return false; }
    var mp: u8[>..] = [];
    krun_posix::join_path(mdir[..], str(rec.id_hex[..], ".json"), mp);
    var out: u8[>..] = [];
    out.push(123);
    krun_posix::json_kv_str(out, "digest", rec.digest[..], false);
    krun_posix::json_kv_str(out, "id_hex", rec.id_hex[..]);
    krun_posix::json_kv_str(out, "tree_sha256", rec.tree_sha256[..]);
    krun_posix::json_kv_int(out, "size_bytes", rec.size_bytes);
    krun_posix::json_kv_str(out, "working_dir", rec.working_dir[..]);
    krun_posix::json_kv_str(out, "user", rec.user[..]);
    json_append_nul_array(out, "entrypoint", rec.entrypoint_nul[..]);
    json_append_nul_array(out, "cmd", rec.cmd_nul[..]);
    json_append_nul_array(out, "env", rec.env_nul[..]);
    json_append_nul_array(out, "exposed_ports", rec.exposed_ports_nul[..]);
    json_append_nul_array(out, "volumes", rec.volumes_nul[..]);
    json_append_nul_array(out, "tags", rec.tags_nul[..]);
    out.append("}\n");
    return os::write_file_atomic(mp[..], out[..]);
}

fn load_image_meta_by_hex(state_dir: const u8[:], id_hex: const u8[:], rec: OciImageRecord&) -> bool {
    clear_image_record(rec);
    let expected = str("sha256:",id_hex);
    if !krun_oci::validate_oci_digest(expected[..]) { return false; }
    var mp: u8[>..] = [];
    krun_posix::join_path(state_dir, str("images/meta/", id_hex, ".json"), mp);
    var raw: u8[>..] = [];
    if !os::read_file(mp[..], raw) { return false; }
    var r = json::reader(raw[..]);
    var scratch: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "digest" { rec.digest.append(json::read_string(r, scratch)); }
        else if k == "tree_sha256" { rec.tree_sha256.append(json::read_string(r, scratch)); }
        else if k == "id_hex" { rec.id_hex.append(json::read_string(r, scratch)); }
        else if k == "size_bytes" { rec.size_bytes = json::read_int(r); }
        else if k == "working_dir" { rec.working_dir.append(json::read_string(r, scratch)); }
        else if k == "user" { rec.user.append(json::read_string(r, scratch)); }
        else if k == "entrypoint" { json::each_element(r) { let v = json::read_string(r, scratch); rec.entrypoint_nul.append(v); rec.entrypoint_nul.push(0); } }
        else if k == "cmd" { json::each_element(r) { let v = json::read_string(r, scratch); rec.cmd_nul.append(v); rec.cmd_nul.push(0); } }
        else if k == "env" { json::each_element(r) { let v = json::read_string(r, scratch); rec.env_nul.append(v); rec.env_nul.push(0); } }
        else if k == "exposed_ports" { json::each_element(r) { let v = json::read_string(r, scratch); rec.exposed_ports_nul.append(v); rec.exposed_ports_nul.push(0); } }
        else if k == "volumes" { json::each_element(r) { let v = json::read_string(r, scratch); rec.volumes_nul.append(v); rec.volumes_nul.push(0); } }
        else if k == "tags" { json::each_element(r) { let v = json::read_string(r, scratch); rec.tags_nul.append(v); rec.tags_nul.push(0); } }
        else { json::skip_value(r); }
    }
    if !json::finish(r) || rec.id_hex[..] != id_hex || rec.digest[..] != expected[..] { return false; }
    krun_posix::join_path(state_dir,str("images/rootfs/",id_hex),rec.rootfs_dir);
    return true;
}

fn nul_contains_item(nul_buf: const u8[:], needle: const u8[:]) -> bool {
    var i: i64 = 0;
    while i < nul_buf.len {
        var e = i;
        while e < nul_buf.len && nul_buf[e] != 0 { e += 1; }
        if nul_buf[i..e] == needle { return true; }
        i = e + 1;
    }
    return false;
}

fn image_tags_index_path(state_dir: const u8[:], out: u8[>..]&) {
    krun_posix::join_path(state_dir, "images/tags.json", out);
}

// All changes to tags.json must hold the same OS lock across read, merge and rename.
fn acquire_image_index(state_dir: const u8[:]) -> i32 {
    var path: u8[>..] = [];
    krun_posix::join_path(state_dir, "images/index.lock", path);
    var buf: u8[>..] = [];
    krun_posix::make_cstr(path[..], buf);
    return krun_posix::c_image_index_lock(buf[0]);
}

fn register_image_tag(state_dir: const u8[:], tag: const u8[:], id_hex: const u8[:]) -> bool {
    var idir: u8[>..] = [];
    krun_posix::join_path(state_dir, "images", idir);
    let _ = os::make_dir_all(idir[..]);
    let fd = acquire_image_index(state_dir);
    if fd < 0 { return false; }
    defer { let _ = krun_posix::c_close(fd); }
    var tp: u8[>..] = [];
    image_tags_index_path(state_dir, tp);
    var keys: u8[>..] = []; var ks: i64[>..] = []; var ke: i64[>..] = [];
    var vals: u8[>..] = []; var vs: i64[>..] = []; var ve: i64[>..] = [];
    var raw: u8[>..] = [];
    if os::file_exists(tp[..]) {
        if !os::read_file(tp[..], raw) || raw.len < 2 { return false; }
        var r = json::reader(raw[..]);
        var sc: u8[>..] = [];
        json::each_member(r) { k =>
            let v = json::read_string(r, sc);
            if k != tag {
                ks.push(keys.len); keys.append(k); ke.push(keys.len);
                vs.push(vals.len); vals.append(v); ve.push(vals.len);
            }
        }
        if !json::finish(r) { return false; }
    }
    ks.push(keys.len); keys.append(tag); ke.push(keys.len);
    vs.push(vals.len); vals.append(id_hex); ve.push(vals.len);
    var out: u8[>..] = [];
    out.push(123);
    for i in ks.len {
        if i > 0 { out.push(44); }
        json::format_key(out, keys[ks[i]..ke[i]]);
        json::format_string(out, vals[vs[i]..ve[i]]);
    }
    out.append("}\n");
    return os::write_file_atomic(tp[..], out[..]);
}

fn lookup_image_hex_by_ref(state_dir: const u8[:], ref_or_id: const u8[:], hex_out: u8[>..]&) -> bool {
    hex_out.clear();
    if ref_or_id.len == 0 { return false; }
    // Direct sha256:<hex> or 64-hex match (strict lowercase hex validation prevents path traversal)
    var cand_hex: const u8[:] = ref_or_id;
    if ref_or_id.len == 71 && ref_or_id[..7] == "sha256:" { cand_hex = ref_or_id[7..]; }
    if cand_hex.len == 64 && krun_oci::validate_oci_digest(str("sha256:", cand_hex)) {
        var mp: u8[>..] = [];
        krun_posix::join_path(state_dir, str("images/meta/", cand_hex, ".json"), mp);
        if os::file_exists(mp[..]) { hex_out.append(cand_hex); return true; }
    }
    var tp: u8[>..] = [];
    image_tags_index_path(state_dir, tp);
    var raw: u8[>..] = [];
    if !os::read_file(tp[..], raw) || raw.len < 2 { return false; }
    // Also prepare normalized Docker Hub canonical ref (e.g. "redis:7-alpine" <-> "docker.io/library/redis:7-alpine")
    var reg: u8[>..] = []; var repo: u8[>..] = []; var rref: u8[>..] = [];
    let parsed = krun_oci::parse_oci_image_ref(ref_or_id, reg, repo, rref);
    var canon: u8[>..] = [];
    if parsed {
        canon.append(reg[..]); canon.push(47); canon.append(repo[..]);
        if rref.len == 71 && rref[..7] == "sha256:" { canon.push(64); } else { canon.push(58); }
        canon.append(rref[..]);
    }
    var r = json::reader(raw[..]);
    var sc: u8[>..] = [];
    var found = false;
    json::each_member(r) { k =>
        let v = json::read_string(r, sc);
        if !found && (k == ref_or_id || (canon.len > 0 && k == canon[..])) {
            hex_out.append(v);
            found = true;
        }
    }
    let _ = json::finish(r);
    return found;
}

fn image_store_find(state_dir: const u8[:], ref_or_id: const u8[:], rec: OciImageRecord&) -> bool {
    var hx: u8[>..] = [];
    if !lookup_image_hex_by_ref(state_dir, ref_or_id, hx) { return false; }
    return load_image_meta_by_hex(state_dir, hx[..], rec);
}

fn image_store_list_hexes(state_dir: const u8[:], out_nul: u8[>..]&) {
    out_nul.clear();
    var mdir: u8[>..] = [];
    krun_posix::join_path(state_dir, "images/meta", mdir);
    var listing: u8[>..] = [];
    if !os::list_dir(mdir[..], listing) { return; }
    var pos: i64 = 0;
    while pos < listing.len {
        var nl = pos;
        while nl < listing.len && listing[nl] != 10 { nl += 1; }
        let name = listing[pos..nl];
        pos = nl + 1;
        if name.len > 5 && name[(name.len - 5)..] == ".json" {
            out_nul.append(name[..(name.len - 5)]);
            out_nul.push(0);
        }
    }
}

fn image_store_remove(state_dir: const u8[:], ref_or_id: const u8[:]) -> bool {
    let fd = acquire_image_index(state_dir);
    if fd < 0 { return false; }
    defer { let _ = krun_posix::c_close(fd); }
    var hx: u8[>..] = [];
    if !lookup_image_hex_by_ref(state_dir, ref_or_id, hx) { return false; }
    if !krun_oci::validate_oci_digest(str("sha256:", hx[..])) { return false; }
    // Stage tag changes so a failed physical cleanup can still be retried by name.
    var out: u8[>..] = [];
    var tp: u8[>..] = [];
    image_tags_index_path(state_dir, tp);
    var raw: u8[>..] = [];
    if os::file_exists(tp[..]) {
        if !os::read_file(tp[..], raw) || raw.len < 2 { return false; }
        var keys: u8[>..] = []; var ks: i64[>..] = []; var ke: i64[>..] = [];
        var vals: u8[>..] = []; var vs: i64[>..] = []; var ve: i64[>..] = [];
        var r = json::reader(raw[..]);
        var sc: u8[>..] = [];
        json::each_member(r) { k =>
            let v = json::read_string(r, sc);
            if v != hx[..] && k != ref_or_id {
                ks.push(keys.len); keys.append(k); ke.push(keys.len);
                vs.push(vals.len); vals.append(v); ve.push(vals.len);
            }
        }
        if !json::finish(r) { return false; }
        out.push(123);
        for i in ks.len {
            if i > 0 { out.push(44); }
            json::format_key(out, keys[ks[i]..ke[i]]);
            json::format_string(out, vals[vs[i]..ve[i]]);
        }
        out.append("}\n");
    }
    var mp: u8[>..] = [];
    krun_posix::join_path(state_dir, str("images/meta/", hx[..], ".json"), mp);
    var rf: u8[>..] = [];
    krun_posix::join_path(state_dir, str("images/rootfs/", hx[..]), rf);
    var rv: u8[>..] = [];
    krun_posix::join_path(state_dir, str("images/ro-view/", hx[..]), rv);
    let stamp = str(rv[..], ".sha256");
    if os::is_dir(rf[..]) && !os::remove_dir_all(rf[..]) { return false; }
    if os::is_dir(rv[..]) && !os::remove_dir_all(rv[..]) { return false; }
    if os::file_exists(stamp) && !os::delete_file(stamp) { return false; }
    if out.len > 0 && !os::write_file_atomic(tp[..], out[..]) { return false; }
    return os::delete_file(mp[..]);
}

// Download a blob to `<state_dir>/images/blobs/sha256/<hex>` with SHA-256 verification and deduplication.
fn fetch_blob_to_store(state_dir: const u8[:], reg: const u8[:], repo: const u8[:],
                       digest: const u8[:], use_plain: bool, bearer: const u8[:],
                       blob_path_out: u8[>..]&, size_out: i64&, err_out: u8[>..]&,
                       auth_hdr: const u8[:] = "", cfg_userpass: const u8[:] = "") -> bool {
    blob_path_out.clear();
    size_out = 0;
    if !krun_oci::validate_oci_digest(digest) {
        err_out.append(str("invalid OCI blob digest: ", digest));
        return false;
    }
    let hex = digest[7..];
    var bdir: u8[>..] = [];
    krun_posix::join_path(state_dir, "images/blobs/sha256", bdir);
    if !os::make_dir_all(bdir[..]) { err_out.append("cannot create image blobs dir"); return false; }
    krun_posix::join_path(bdir[..], hex, blob_path_out);

    // Content-addressed cache hit!
    if os::file_exists(blob_path_out[..]) {
        var got_hex: u8[>..] = [];
        if krun_posix::sha256_file_hex(blob_path_out[..], got_hex) && got_hex[..] == hex {
            size_out = krun_posix::file_size_bytes(blob_path_out[..]);
            return true;
        }
        let _ = os::delete_file(blob_path_out[..]);
    }

    var bpath: u8[>..] = [];
    bpath.append("/v2/"); bpath.append(repo); bpath.append("/blobs/"); bpath.append(digest);
    var tmpf: u8[>..] = [];
    tmpf.append(blob_path_out[..]);
    tmpf.append(str(".", clock_ns(), ".tmp"));
    if use_plain {
        var body: u8[>..] = [];
        var st: i32 = 0;
        if !http_get_plain(reg, bpath[..], "", st, body, err_out, auth_hdr) { return false; }
        if st < 200 || st >= 300 { err_out.append(str("OCI blob HTTP ", st)); return false; }
        if !os::write_file(tmpf[..], body[..]) { err_out.append("cannot write blob tmp"); return false; }
    } else {
        if !http_get_https_to_file(reg, repo, bpath[..], "", bearer, tmpf[..], err_out, cfg_userpass) {
            let _ = os::delete_file(tmpf[..]);
            return false;
        }
    }
    var got_hex: u8[>..] = [];
    if !krun_posix::sha256_file_hex(tmpf[..], got_hex) || got_hex[..] != hex {
        let _ = os::delete_file(tmpf[..]);
        err_out.append(str("OCI blob SHA-256 mismatch (fail-closed): expected ", hex, " got ", got_hex[..]));
        return false;
    }
    size_out = krun_posix::file_size_bytes(tmpf[..]);
    var cold: u8[>..] = []; krun_posix::make_cstr(tmpf[..], cold);
    var cnew: u8[>..] = []; krun_posix::make_cstr(blob_path_out[..], cnew);
    if krun_posix::c_rename(cold[0], cnew[0]) != 0 {
        let _ = os::delete_file(tmpf[..]);
        err_out.append("cannot finalize OCI blob rename");
        return false;
    }
    return true;
}

// Pull an OCI image into `<state_dir>/images/` (deduplicated blobs + read-only unpacked rootfs).
fn image_store_pull(state_dir: const u8[:], image_ref: const u8[:], insecure_http: bool,
                    rec_out: OciImageRecord&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    clear_image_record(rec_out);
    var orig_reg: u8[>..] = []; var repo: u8[>..] = []; var ref_s: u8[>..] = [];
    if !krun_oci::parse_oci_image_ref(image_ref, orig_reg, repo, ref_s) {
        err_out.append(str("invalid OCI image reference: ", image_ref));
        return false;
    }
    var orig_repo: u8[>..] = [];
    orig_repo.append(repo[..]);
    var reg: u8[>..] = []; var force_plain = false; var auth_hdr: u8[>..] = []; var auth_up: u8[>..] = [];
    resolve_registries_yaml(orig_reg[..], reg, repo, force_plain, auth_hdr, auth_up);
    var use_plain = insecure_http || force_plain || is_loopback_registry(reg[..]);
    var bearer: u8[>..] = []; var man_raw: u8[>..] = [];
    if !fetch_manifest(reg[..],repo[..],ref_s[..],use_plain,bearer,man_raw,err_out,auth_hdr[..],auth_up[..]) {
        if reg[..] != orig_reg[..] || repo[..] != orig_repo[..] {
            var ok_fb = false;
            if orig_reg[..] == "registry-1.docker.io" && reg[..] != "mirror.gcr.io" {
                reg.clear(); reg.append("mirror.gcr.io");
                repo.clear(); repo.append(orig_repo[..]);
                use_plain = insecure_http;
                bearer.clear(); man_raw.clear(); err_out.clear();
                ok_fb = fetch_manifest(reg[..],repo[..],ref_s[..],use_plain,bearer,man_raw,err_out,"","");
            }
            if !ok_fb {
                reg.clear(); reg.append(orig_reg[..]);
                repo.clear(); repo.append(orig_repo[..]);
                use_plain = insecure_http || is_loopback_registry(reg[..]);
                bearer.clear(); man_raw.clear(); err_out.clear();
                if !fetch_manifest(reg[..],repo[..],ref_s[..],use_plain,bearer,man_raw,err_out,"","") { return false; }
            }
        } else {
            return false;
        }
    }
    var scratch: u8[>..] = [];

    var cfg_dig: u8[>..] = [];
    var lbuf: u8[>..] = []; var ls: i64[>..] = []; var le: i64[>..] = [];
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

    var man_hex: u8[>..] = [];
    sha256_bytes_hex(man_raw[..], man_hex);
    var man_dig: u8[>..] = [];
    man_dig.append("sha256:"); man_dig.append(man_hex[..]);

    // Fetch & verify config blob
    var cfg_path: u8[>..] = [];
    var total_size: i64 = man_raw.len;
    var bsz: i64 = 0;
    if !fetch_blob_to_store(state_dir, reg[..], repo[..], cfg_dig[..], use_plain, bearer[..], cfg_path, bsz, err_out, auth_hdr[..], auth_up[..]) {
        return false;
    }
    total_size += bsz;
    var cfg_raw: u8[>..] = [];
    if !os::read_file(cfg_path[..], cfg_raw) { err_out.append("cannot read image config blob"); return false; }

    rec_out.digest.append(man_dig[..]);
    rec_out.id_hex.append(man_hex[..]);
    if !parse_image_config_json(cfg_raw[..], rec_out) {
        err_out.append("invalid OCI image config JSON");
        return false;
    }

    // Fetch & verify every layer blob (streamed to disk)
    var lp_buf: u8[>..] = []; var lps: i64[>..] = []; var lpe: i64[>..] = [];
    for i in ls.len {
        let ldig = lbuf[ls[i]..le[i]];
        var lpath: u8[>..] = [];
        if !fetch_blob_to_store(state_dir, reg[..], repo[..], ldig, use_plain, bearer[..], lpath, bsz, err_out, auth_hdr[..], auth_up[..]) {
            return false;
        }
        total_size += bsz;
        lps.push(lp_buf.len); lp_buf.append(lpath[..]); lpe.push(lp_buf.len);
    }
    rec_out.size_bytes = total_size;

    // Unpack layers once into immutable read-only image rootfs
    var rf_parent: u8[>..] = [];
    krun_posix::join_path(state_dir, "images/rootfs", rf_parent);
    let _ = os::make_dir_all(rf_parent[..]);
    krun_posix::join_path(rf_parent[..], man_hex[..], rec_out.rootfs_dir);

    var cached = OciImageRecord {};
    if os::is_dir(rec_out.rootfs_dir[..]) && load_image_meta_by_hex(state_dir,man_hex[..],cached) &&
       cached.tree_sha256.len == 64 {
        if !krun_image_tree::matches(rec_out.rootfs_dir[..],true,cached.tree_sha256[..]) {
            err_out.append("image tree mismatch"); return false;
        }
        rec_out.tree_sha256.append(cached.tree_sha256[..]);
    } else {
        var tmp_rf: u8[>..] = [];
        tmp_rf.append(rec_out.rootfs_dir[..]);
        tmp_rf.append(str(".", clock_ns(), ".tmp"));
        let _ = os::remove_dir_all(tmp_rf[..]);
        if !os::make_dir_all(tmp_rf[..]) { err_out.append("cannot create tmp image rootfs"); return false; }
        var diff_ids_buf: u8[>..] = [];
        let has_diffs = krun_image_tree::diff_ids(cfg_raw[..], lps.len, diff_ids_buf);
        for i in lps.len {
            let expected_diff: const u8[:] = if has_diffs && (i + 1) * 64 <= diff_ids_buf.len {
                diff_ids_buf[(i * 64)..((i + 1) * 64)]
            } else { "" };
            if !extract_layer_blob_file(lp_buf[lps[i]..lpe[i]], tmp_rf[..], err_out, expected_diff) {
                let _ = os::remove_dir_all(tmp_rf[..]);
                return false;
            }
        }
        if !krun_image_tree::fingerprint(tmp_rf[..],true,rec_out.tree_sha256) {
            let _ = os::remove_dir_all(tmp_rf[..]);
            err_out.append("cannot fingerprint image tree"); return false;
        }
        var cold: u8[>..] = []; krun_posix::make_cstr(tmp_rf[..], cold);
        var cnew: u8[>..] = []; krun_posix::make_cstr(rec_out.rootfs_dir[..], cnew);
        if krun_posix::c_rename(cold[0], cnew[0]) != 0 {
            let _ = os::remove_dir_all(tmp_rf[..]);
            var cached = OciImageRecord {};
    if os::is_dir(rec_out.rootfs_dir[..]) && load_image_meta_by_hex(state_dir,man_hex[..],cached) &&
       cached.tree_sha256.len == 64 {
        if !krun_image_tree::matches(rec_out.rootfs_dir[..],true,cached.tree_sha256[..]) {
            err_out.append("image tree mismatch"); return false;
        }
        rec_out.tree_sha256.append(cached.tree_sha256[..]);
    } else {
                err_out.append("cannot finalize image rootfs");
                return false;
            }
        }
    }

    // Merge tags with any existing metadata for this digest
    var existing = OciImageRecord {};
    if load_image_meta_by_hex(state_dir, man_hex[..], existing) {
        rec_out.tags_nul.append(existing.tags_nul[..]);
    }
    var canon: u8[>..] = [];
    canon.append(orig_reg[..]); canon.push(47); canon.append(repo[..]);
    if ref_s.len == 71 && ref_s[..7] == "sha256:" { canon.push(64); } else { canon.push(58); }
    canon.append(ref_s[..]);
    if !nul_contains_item(rec_out.tags_nul[..], image_ref) {
        rec_out.tags_nul.append(image_ref); rec_out.tags_nul.push(0);
    }
    if !nul_contains_item(rec_out.tags_nul[..], canon[..]) {
        rec_out.tags_nul.append(canon[..]); rec_out.tags_nul.push(0);
    }
    if !save_image_meta(state_dir,rec_out) { err_out.append("cannot save image metadata"); return false; }
    if !register_image_tag(state_dir, image_ref, man_hex[..]) ||
       !register_image_tag(state_dir, canon[..], man_hex[..]) {
        err_out.append("cannot register image tag"); return false;
    }
    return true;
}

// Import a local OCI layout directory OR `docker save` tar archive into `<state_dir>/images/`.
fn image_store_import_local(state_dir: const u8[:], src_path: const u8[:], tag_override: const u8[:],
                            rec_out: OciImageRecord&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    clear_image_record(rec_out);
    var work_dir: u8[>..] = [];
    var cleanup_work = false;
    if os::is_dir(src_path) {
        work_dir.append(src_path);
    } else if os::file_exists(src_path) {
        krun_posix::join_path(state_dir, str("images/import-", clock_ns()), work_dir);
        if !os::make_dir_all(work_dir[..]) { err_out.append("cannot create import dir"); return false; }
        cleanup_work = true;
        if !extract_layer_blob_file(src_path, work_dir[..], err_out) {
            let _ = os::remove_dir_all(work_dir[..]);
            return false;
        }
    } else {
        err_out.append(str("local image source not found: ", src_path));
        return false;
    }

    // Detect `docker save` manifest.json vs OCI layout index.json
    var dman: u8[>..] = [];
    krun_posix::join_path(work_dir[..], "manifest.json", dman);
    var oman: u8[>..] = [];
    krun_posix::join_path(work_dir[..], "index.json", oman);

    var cfg_file: u8[>..] = [];
    var lbuf: u8[>..] = []; var ls: i64[>..] = []; var le: i64[>..] = [];
    var repo_tag: u8[>..] = [];
    if tag_override.len > 0 { repo_tag.append(tag_override); }

    if os::file_exists(dman[..]) {
        var mraw: u8[>..] = [];
        if !os::read_file(dman[..], mraw) {
            if cleanup_work { let _ = os::remove_dir_all(work_dir[..]); }
            err_out.append("cannot read docker save manifest.json");
            return false;
        }
        var sc: u8[>..] = [];
        var r = json::reader(mraw[..]);
        var got_first = false;
        var bad_manifest_path = false;
        json::each_element(r) {
            if got_first { json::skip_value(r); }
            else {
                got_first = true;
                json::each_member(r) { k =>
                    if k == "Config" {
                        let cfg_raw_s = json::read_string(r, sc);
                        var cfg_norm: u8[>..] = [];
                        if krun_oci::classify_tar_entry_path(cfg_raw_s, cfg_norm) != 1 || cfg_norm.len == 0 ||
                           has_symlink_ancestor(work_dir[..], cfg_norm[..], true) {
                            bad_manifest_path = true;
                        } else {
                            cfg_file.clear();
                            krun_posix::join_path(work_dir[..], cfg_norm[..], cfg_file);
                        }
                    } else if k == "RepoTags" {
                        json::each_element(r) {
                            let t = json::read_string(r, sc);
                            if repo_tag.len == 0 && t.len > 0 { repo_tag.append(t); }
                        }
                    } else if k == "Layers" {
                        json::each_element(r) {
                            let l = json::read_string(r, sc);
                            var l_norm: u8[>..] = [];
                            if krun_oci::classify_tar_entry_path(l, l_norm) != 1 || l_norm.len == 0 ||
                               has_symlink_ancestor(work_dir[..], l_norm[..], true) {
                                bad_manifest_path = true;
                            } else {
                                var lp: u8[>..] = [];
                                krun_posix::join_path(work_dir[..], l_norm[..], lp);
                                ls.push(lbuf.len); lbuf.append(lp[..]); le.push(lbuf.len);
                            }
                        }
                    } else { json::skip_value(r); }
                }
            }
        }
        if !json::finish(r) || bad_manifest_path {
            if cleanup_work { let _ = os::remove_dir_all(work_dir[..]); }
            err_out.append("unsafe or malformed docker save manifest.json");
            return false;
        }
    } else if os::file_exists(oman[..]) {
        var iraw: u8[>..] = [];
        if !os::read_file(oman[..], iraw) {
            if cleanup_work { let _ = os::remove_dir_all(work_dir[..]); }
            err_out.append("cannot read OCI index.json");
            return false;
        }
        var man_dig: u8[>..] = [];
        var sc: u8[>..] = [];
        var ri = json::reader(iraw[..]);
        json::each_member(ri) { k =>
            if k == "manifests" {
                json::each_element(ri) {
                    json::each_member(ri) { mk =>
                        if mk == "digest" && man_dig.len == 0 { man_dig.append(json::read_string(ri, sc)); }
                        else { json::skip_value(ri); }
                    }
                }
            } else { json::skip_value(ri); }
        }
        let _ = json::finish(ri);
        var mraw: u8[>..] = [];
        if !verify_and_read_blob(work_dir[..], man_dig[..], mraw, err_out) {
            if cleanup_work { let _ = os::remove_dir_all(work_dir[..]); }
            return false;
        }
        var rm = json::reader(mraw[..]);
        json::each_member(rm) { k =>
            if k == "config" {
                json::each_member(rm) { ck =>
                    if ck == "digest" {
                            var dcopy: u8[>..] = [];
                            dcopy.append(json::read_string(rm, sc));
                            if krun_oci::validate_oci_digest(dcopy[..]) {
                                var sub: u8[>..] = [];
                                sub.append("blobs/sha256/"); sub.append(dcopy[7..]);
                                krun_posix::join_path(work_dir[..], sub[..], cfg_file);
                            }
                    } else { json::skip_value(rm); }
                }
            } else if k == "layers" {
                json::each_element(rm) {
                    json::each_member(rm) { lk =>
                        if lk == "digest" {
                            let d = json::read_string(rm, sc);
                            if krun_oci::validate_oci_digest(d) {
                                var lp: u8[>..] = [];
                                krun_posix::join_path(work_dir[..], str("blobs/sha256/", d[7..]), lp);
                                ls.push(lbuf.len); lbuf.append(lp[..]); le.push(lbuf.len);
                            }
                        } else { json::skip_value(rm); }
                    }
                }
            } else { json::skip_value(rm); }
        }
        let _ = json::finish(rm);
    } else {
        if cleanup_work { let _ = os::remove_dir_all(work_dir[..]); }
        err_out.append("archive has neither manifest.json nor index.json");
        return false;
    }

    if cfg_file.len == 0 || !os::file_exists(cfg_file[..]) {
        if cleanup_work { let _ = os::remove_dir_all(work_dir[..]); }
        err_out.append("imported image missing config JSON");
        return false;
    }
    var cfg_raw: u8[>..] = [];
    if !os::read_file(cfg_file[..], cfg_raw) {
        if cleanup_work { let _ = os::remove_dir_all(work_dir[..]); }
        err_out.append("cannot read imported config JSON");
        return false;
    }
    var id_hex: u8[>..] = [];
    sha256_bytes_hex(cfg_raw[..], id_hex);
    rec_out.id_hex.append(id_hex[..]);
    rec_out.digest.append("sha256:"); rec_out.digest.append(id_hex[..]);
    let _ = parse_image_config_json(cfg_raw[..], rec_out);

    var rf_parent: u8[>..] = [];
    krun_posix::join_path(state_dir, "images/rootfs", rf_parent);
    let _ = os::make_dir_all(rf_parent[..]);
    krun_posix::join_path(rf_parent[..], id_hex[..], rec_out.rootfs_dir);

    defer { if cleanup_work { let _ = os::remove_dir_all(work_dir[..]); } }
    var ids: u8[>..] = [];
    if !krun_image_tree::diff_ids(cfg_raw[..],ls.len,ids) {
        err_out.append("invalid image layer diff_ids"); return false;
    }
    // Never bless an existing cache on re-import. A fresh extraction must
    // agree with the existing tree, even when the config ID is unchanged.
    var total_size: i64 = cfg_raw.len;
    let tmp_rf = str(rec_out.rootfs_dir[..],".",clock_ns(),".tmp");
    if !os::make_dir_all(tmp_rf[..]) { err_out.append("cannot stage image"); return false; }
    defer { let _ = os::remove_dir_all(tmp_rf[..]); }
    for i in ls.len {
        let lp = lbuf[ls[i]..le[i]];
        total_size += krun_posix::file_size_bytes(lp);
        if !extract_layer_blob_file(lp,tmp_rf[..],err_out,ids[i*64..(i+1)*64]) { return false; }
    }
    if !krun_image_tree::fingerprint(tmp_rf[..],true,rec_out.tree_sha256) {
        err_out.append("cannot fingerprint image tree"); return false;
    }
    var cold: u8[>..] = []; krun_posix::make_cstr(tmp_rf[..],cold);
    var cnew: u8[>..] = []; krun_posix::make_cstr(rec_out.rootfs_dir[..],cnew);
    if krun_posix::c_rename(cold[0],cnew[0]) != 0 &&
       !krun_image_tree::matches(rec_out.rootfs_dir[..],true,rec_out.tree_sha256[..]) {
        err_out.append("image tree mismatch"); return false;
    }
    rec_out.size_bytes = total_size;
    if repo_tag.len > 0 {
        rec_out.tags_nul.append(repo_tag[..]); rec_out.tags_nul.push(0);
    }
    if !save_image_meta(state_dir,rec_out) { err_out.append("cannot save image metadata"); return false; }
    if repo_tag.len > 0 && !register_image_tag(state_dir,repo_tag[..],id_hex[..]) {
        err_out.append("cannot register image tag"); return false;
    }
    return true;
}
