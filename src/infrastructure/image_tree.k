namespace krun_image_tree;

import std;
import os;
import crypto;
import json;
import src.domain.oci;
import src.infrastructure.posix;

// Project absolute guest links into the same relative form as the Knix copy.
// parent is either empty or starts with '/' and has no trailing slash.
fn project_link(parent: const u8[:], target: const u8[:], link: u8[>..]&) {
    if target[0] != 47 { link.append(target); }
    else if target.len > parent.len+1 && target[..parent.len] == parent && target[parent.len] == 47 {
        link.append(target[parent.len+1..]);
    } else {
        for ch in parent { if ch == 47 { link.append("../"); } }
        link.push(46); link.append(target);
    }
}

// Canonical breadth-first traversal in the byte order of os::list_dir.
// The snapshot copies regular-file permission bits, not directory metadata.
// Length prefixes keep filenames and link targets unambiguous.
fn fingerprint(root: const u8[:], image: bool, out: u8[>..]&) -> bool {
    if stat_kind(root,false) != 2 { return false; }
    var hash = crypto::sha256_init();
    crypto::sha256_update(hash,"krun-knix-tree-v1");
    var dirs: u8[>..] = [];
    dirs.push(0);
    var start: i64 = 0;
    while start < dirs.len {
        var end = start;
        while end < dirs.len && dirs[end] != 0 { end += 1; }
        let dir = str(root,dirs[start..end]);
        start = end+1;
        var names: u8[>..] = [];
        if !os::list_dir(dir[..],names) { return false; }
        var pos: i64 = 0;
        while pos < names.len {
            var nl = pos;
            while nl < names.len && names[nl] != 10 { nl += 1; }
            let path = str(dir[..],"/",names[pos..nl]);
            pos = nl+1;
            let rel = path[root.len..];
            let kind = stat_kind(path[..],false);
            var data: u8[>..] = [];
            var mode: i64 = 0;
            if kind == 1 {
                mode = stat_mode(path[..],false) & 511;
                if !krun_posix::sha256_file_hex(path[..],data) { return false; }
            } else if kind == 2 {
                dirs.append(rel); dirs.push(0);
            } else if kind == 3 {
                var raw: u8[>..] = [];
                if !krun_posix::read_link_target(path[..],raw) || raw.len == 0 { return false; }
                if image { project_link(dir[root.len..],raw[..],data); }
                else { data.append(raw[..]); }
            } else { return false; }
            let prefix = str(kind,"/",mode,"/",rel.len,"/",data.len,"/");
            crypto::sha256_update(hash,prefix[..]);
            crypto::sha256_update(hash,rel);
            crypto::sha256_update(hash,data[..]);
        }
    }
    let digest = crypto::sha256_final(hash);
    let hex = "0123456789abcdef";
    out.clear();
    for b in digest { out.push(hex[b>>4]); out.push(hex[b&15]); }
    return true;
}

fn sidecar_path(root: const u8[:], image: bool) -> u8[] {
    return if image { str(root, ".krun-img-sha256") } else { str(root, ".krun-tree-sha256") };
}

fn write_sidecar(root: const u8[:], image: bool, digest: const u8[:]) {
    if digest.len != 64 { return; }
    let sc = sidecar_path(root, image);
    let _ = os::write_file_atomic(sc[..], digest);
}

fn matches(root: const u8[:], image: bool, expected: const u8[:]) -> bool {
    if expected.len != 64 { return false; }
    var verify_always: u8[>..] = [];
    let force_scan = env("KRUN_VERIFY_TREE_ALWAYS", verify_always) && verify_always[..] == "1";
    if !force_scan {
        let sc = sidecar_path(root, image);
        var cached: u8[>..] = [];
        if os::read_file(sc[..], cached) && cached[..] == expected && stat_kind(root, false) == 2 {
            return true;
        }
    }
    var found: u8[>..] = [];
    if !fingerprint(root, image, found) || found[..] != expected { return false; }
    write_sidecar(root, image, expected);
    return true;
}

// A local Docker/OCI load is addressed by its config, whose ordered diff_ids
// name the uncompressed layer streams. Never infer those IDs from filenames.
fn diff_ids(cfg: const u8[:], layers: i64, ids: u8[>..]&) -> bool {
    var r = json::reader(cfg);
    var scratch: u8[>..] = [];
    var seen = false;
    var valid = true;
    json::each_member(r) { key =>
        if key == "rootfs" {
            json::each_member(r) { k =>
                if k == "diff_ids" {
                    if seen { valid = false; }
                    seen = true;
                    json::each_element(r) {
                        let id = json::read_string(r,scratch);
                        if !krun_oci::validate_oci_digest(id) { valid = false; }
                        else { ids.append(id[7..]); }
                    }
                } else { json::skip_value(r); }
            }
        } else { json::skip_value(r); }
    }
    return json::finish(r) && valid && seen && ids.len == 64*layers;
}
