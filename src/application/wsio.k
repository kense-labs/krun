namespace krun_wsio;

import std;
import os;
import json;
import src.domain.policy;
import src.infrastructure.posix;

let MAX_LEASES: i64 = 64;

struct LeaseEntry {
    active: bool = false,
    token: u8[64] = [0; 64],
    token_len: i64 = 0,
    root: u8[512] = [0; 512],
    root_len: i64 = 0,
    read_only: bool = false,
    ro_files: u8[512] = [0; 512],
    ro_files_len: i64 = 0,
}

root struct LeaseStore {
    entries: LeaseEntry[MAX_LEASES] = [LeaseEntry {}; MAX_LEASES],
}

fn copy_into(dst: u8[:], src: const u8[:]) -> i64 {
    let n = min(dst.len, src.len);
    for i in n { dst[i] = src[i]; }
    return n;
}

fn find_lease(st: const LeaseStore&, token: const u8[:]) -> i64 {
    for i in MAX_LEASES {
        if st.entries[i].active && st.entries[i].token[..st.entries[i].token_len] == token {
            return i;
        }
    }
    return -1;
}

fn save_leases_file(store: const LeaseStore&, path: const u8[:]) {
    var out: u8[>..] = [];
    out.append("{\"leases\":[");
    var first = true;
    for i in MAX_LEASES {
        if !store.entries[i].active { continue; }
        if !first { out.push(44); }
        first = false;
        let e: const LeaseEntry& = store.entries[i];
        out.push(123);
        krun_posix::json_kv_str(out, "token", e.token[..e.token_len], false);
        krun_posix::json_kv_str(out, "root", e.root[..e.root_len]);
        krun_posix::json_kv_bool(out, "readOnly", e.read_only);
        krun_posix::json_kv_str(out, "readOnlyFiles", e.ro_files[..e.ro_files_len]);
        out.push(125);
    }
    out.append("]}\n");
    let _ = os::write_file_atomic(path, out[..]);
    let _ = krun_posix::chmod_path(path, 0x180);
}

fn resolve_lease_from_file(leases_file: const u8[:], token: const u8[:],
                           root_out: u8[>..]&, ro_out: bool&, ro_files_out: u8[>..]&) -> bool {
    root_out.clear();
    ro_out = false;
    ro_files_out.clear();
    var raw: u8[>..] = [];
    if !os::read_file(leases_file, raw) { return false; }
    var r = json::reader(raw[..]);
    var scratch: u8[>..] = [];
    var found = false;
    json::each_member(r) { k =>
        if k == "leases" {
            json::each_element(r) {
                var tok: u8[>..] = [];
                var rt: u8[>..] = [];
                var ro = false;
                var rof: u8[>..] = [];
                json::each_member(r) { ek =>
                    if ek == "token" { tok.append(json::read_string(r, scratch)); }
                    else if ek == "root" { rt.append(json::read_string(r, scratch)); }
                    else if ek == "readOnly" { ro = json::read_bool(r); }
                    else if ek == "readOnlyFiles" { rof.append(json::read_string(r, scratch)); }
                    else { json::skip_value(r); }
                }
                if !found && tok[..] == token {
                    root_out.append(rt[..]);
                    ro_out = ro;
                    ro_files_out.append(rof[..]);
                    found = true;
                }
            }
        } else { json::skip_value(r); }
    }
    return found;
}

fn serve_wsio(endpoint: const u8[:]) -> i64 {
    var pdir: u8[>..] = [];
    krun_posix::parent_dir(endpoint, pdir);
    let _ = os::make_dir_all(pdir[..]);
    // On Unix, bind a real AF_UNIX socket at `endpoint` (self-heals stale socket with 0 EADDRINUSE
    // and provides a fresh (dev, inode) for Unix inode pinning).
    var lfd: i32 = -1;
    if !krun_posix::is_windows() {
        lfd = krun_posix::unix_listen(endpoint);
        if lfd < 0 {
            write_stderr(str("krun-vm: failed to bind workspace-io endpoint: ", endpoint, "\n"));
            return 1;
        }
        let _ = krun_posix::chmod_path(endpoint, 0x180);
    }
    var leases_file: u8[>..] = [];
    leases_file.append(endpoint);
    leases_file.append(".leases.json");
    defer {
        let _ = os::delete_file(leases_file[..]);
        if lfd >= 0 {
            let _ = krun_posix::c_close(lfd);
            let _ = os::delete_file(endpoint);
        }
    }

    var store = LeaseStore {};
    save_leases_file(store, leases_file[..]);

    // Signal readiness on stdout (exact WsIoServer handshake)
    let _ = krun_posix::write_all_fd(1, "KRUN_WORKSPACE_IO_READY\n");

    var line: u8[>..] = [];
    var resp: u8[>..] = [];
    var scratch: u8[>..] = [];
    while krun_posix::read_line_fd(0, line) {
        if line.len == 0 { continue; }
        var op: u8[>..] = [];
        var tok: u8[>..] = [];
        var root_p: u8[>..] = [];
        var ro = false;
        var rof: u8[>..] = [];
        var r = json::reader(line[..]);
        json::each_member(r) { k =>
            if k == "op" { op.append(json::read_string(r, scratch)); }
            else if k == "token" { tok.append(json::read_string(r, scratch)); }
            else if k == "path" || k == "root" { root_p.append(json::read_string(r, scratch)); }
            else if k == "readOnly" || k == "read_only" { ro = json::read_bool(r); }
            else if k == "readOnlyFiles" || k == "read_only_files" {
                json::each_element(r) {
                    if rof.len > 0 { rof.push(44); }
                    rof.append(json::read_string(r, scratch));
                }
            } else { json::skip_value(r); }
        }
        if !json::finish(r) {
            resp.append("{\"ok\":false,\"error\":\"malformed json\"}\n");
            let _ = krun_posix::write_all_fd(1, resp[..]);
            continue;
        }
        resp.clear();
        if op[..] == "add_lease" {
            var rp_root: u8[>..] = [];
            var rp_epdir: u8[>..] = [];
            let r_cand: const u8[:] = if realpath(root_p[..], rp_root) { rp_root[..] } else { root_p[..] };
            let ep_cand: const u8[:] = if realpath(pdir[..], rp_epdir) { rp_epdir[..] } else { pdir[..] };
            let ci = krun_posix::is_windows() || krun_posix::is_macos();
            let overlaps = krun_policy::path_matches_prefix_ci(r_cand, ep_cand, ci) || krun_policy::path_matches_prefix_ci(ep_cand, r_cand, ci);
            if !krun_policy::validate_fuse_token(tok[..]) || root_p.len == 0 || root_p.len > 512 || rof.len > 512 || overlaps {
                resp.append("{\"ok\":false,\"error\":\"invalid lease token, root, or transport dir overlap\"}\n");
            } else {
                var idx = find_lease(store, tok[..]);
                if idx < 0 {
                    for j in MAX_LEASES {
                        if !store.entries[j].active { idx = j; break; }
                    }
                }
                if idx < 0 {
                    resp.append("{\"ok\":false,\"error\":\"lease table full\"}\n");
                } else {
                    store.entries[idx].active = true;
                    store.entries[idx].token_len = copy_into(store.entries[idx].token[..], tok[..]);
                    store.entries[idx].root_len = copy_into(store.entries[idx].root[..], root_p[..]);
                    store.entries[idx].read_only = ro;
                    store.entries[idx].ro_files_len = copy_into(store.entries[idx].ro_files[..], rof[..]);
                    save_leases_file(store, leases_file[..]);
                    resp.append("{\"ok\":true}\n");
                }
            }
        } else if op[..] == "remove_lease" {
            let idx = find_lease(store, tok[..]);
            if idx >= 0 {
                store.entries[idx] = LeaseEntry {};
                save_leases_file(store, leases_file[..]);
            }
            resp.append("{\"ok\":true}\n");
        } else if op[..] == "ping" || op[..] == "list_leases" {
            resp.append("{\"ok\":true}\n");
        } else {
            resp.append("{\"ok\":false,\"error\":\"unknown op\"}\n");
        }
        let _ = krun_posix::write_all_fd(1, resp[..]);
    }
    return 0;
}
