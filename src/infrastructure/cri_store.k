namespace krun_cri_store;

import std;
import os;
import json;
import time;
import crypto;
import src.domain.cri;
import src.infrastructure.posix;

// Atomic per-object state persistence & crash recovery store for CRI Sandboxes,
// Containers, IPAM leases, and Port mappings.
// Files live under:
//   <state_dir>/sandboxes/<id>.json
//   <state_dir>/containers/<id>.json
//   <state_dir>/audit.jsonl

root struct SandboxRecord {
    id: u8[>..] = [],
    route: u8[>..] = [],
    name: u8[>..] = [],
    uid: u8[>..] = [],
    ns: u8[>..] = [],
    attempt: u32 = 0,
    hostname: u8[>..] = [],
    resolver: u8[>..] = [],
    state: krun_cri::PodSandboxState = .SandboxReady,
    created_at_ns: i64 = 0,
    pod_ip: u8[>..] = [],
    ipam_slot: i32 = -1,
    log_directory: u8[>..] = [],
    runtime_handler: u8[>..] = [],
    labels_nul: u8[>..] = [],
    annotations_nul: u8[>..] = [],
    // Encoded as "host_ip\thost_port\tcontainer_port\0..."
    ports_nul: u8[>..] = [],
}

root struct ContainerRecord {
    hostname: u8[>..] = [],
    id: u8[>..] = [],
    route: u8[>..] = [],
    sandbox_id: u8[>..] = [],
    name: u8[>..] = [],
    attempt: u32 = 0,
    image_ref: u8[>..] = [],
    image_id: u8[>..] = [],
    volume_ids: u8[>..] = [],
    state: krun_cri::CriContainerState = .ContainerCreated,
    created_at_ns: i64 = 0,
    started_at_ns: i64 = 0,
    launch_id: u8[>..] = [],
    // Positive evidence that execution has not been authorized. Absent in legacy records.
    launch_prepared: bool = false,
    finished_at_ns: i64 = 0,
    exit_code: i32 = 0,
    rootfs_merged: u8[>..] = [],
    snapshot_sha256: u8[>..] = [],
    log_path: u8[>..] = [],
    workdir: u8[>..] = [],
    user_spec: u8[>..] = [],
    argv_nul: u8[>..] = [],
    env_nul: u8[>..] = [],
    binds_nul: u8[>..] = [],
    extra_hosts_nul: u8[>..] = [],
    labels_nul: u8[>..] = [],
    annotations_nul: u8[>..] = [],
    no_new_privs: bool = true,
    readonly_rootfs: bool = false,
    oom_killed: bool = false,
    pids_max: i64 = 512,
    mem_max: i64 = 0,
    cpu_quota: i64 = 0,
    cpu_period: i64 = 100000,
    cpu_shares: i64 = 0,
}

fn clear_sandbox(r: SandboxRecord&) {
    r.id.clear(); r.route.clear(); r.name.clear(); r.uid.clear(); r.ns.clear(); r.attempt = 0;
    r.hostname.clear(); r.resolver.clear(); r.state = .SandboxReady; r.created_at_ns = 0;
    r.pod_ip.clear(); r.ipam_slot = -1;
    r.log_directory.clear();
    r.runtime_handler.clear();
    r.labels_nul.clear(); r.annotations_nul.clear(); r.ports_nul.clear();
}

fn clear_container(r: ContainerRecord&) {
    r.id.clear(); r.route.clear(); r.hostname.clear(); r.sandbox_id.clear(); r.name.clear(); r.attempt = 0;
    r.image_ref.clear(); r.image_id.clear(); r.volume_ids.clear(); r.state = .ContainerCreated;
    r.created_at_ns = 0; r.started_at_ns = 0; r.finished_at_ns = 0;
    r.launch_id.clear(); r.launch_prepared = false;
    r.exit_code = 0;
    r.rootfs_merged.clear(); r.snapshot_sha256.clear();
    r.log_path.clear(); r.workdir.clear(); r.user_spec.clear();
    r.argv_nul.clear(); r.env_nul.clear(); r.binds_nul.clear();
    r.extra_hosts_nul.clear(); r.labels_nul.clear(); r.annotations_nul.clear();
    r.no_new_privs = true; r.readonly_rootfs = false; r.oom_killed = false;
    r.pids_max = 512; r.mem_max = 0; r.cpu_quota = 0; r.cpu_period = 100000; r.cpu_shares = 0;
}

fn gen_hex_id(seed: const u8[:], seq: i64, out: u8[>..]&) {
    var msg: u8[>..] = [];
    msg.append(seed);
    msg.push(58);
    msg.append(str(clock_ns(), ":", seq));
    var st = crypto::sha256_init();
    crypto::sha256_update(st, msg[..]);
    let dig = crypto::sha256_final(st);
    out.clear();
    let hx = "0123456789abcdef";
    for i in 16 {
        let b = dig[i];
        out.push(hx[(b >> 4) & 0x0f]);
        out.push(hx[b & 0x0f]);
    }
}

fn json_put_nul_arr(out: u8[>..]&, key: const u8[:], nul_buf: const u8[:]) {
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

fn sandbox_state_from_i32(v: i64) -> krun_cri::PodSandboxState {
    if v == 0 { return .SandboxReady; }
    if v == 1 { return .SandboxNotReady; }
    return .SandboxRemoved;
}

fn container_state_from_i32(v: i64) -> krun_cri::CriContainerState {
    if v == 0 { return .ContainerCreated; }
    if v == 1 { return .ContainerRunning; }
    if v == 2 { return .ContainerExited; }
    if v == 3 { return .ContainerUnknown; }
    return .ContainerRemoved;
}

fn save_sandbox(state_dir: const u8[:], sb: const SandboxRecord&) -> bool {
    var dir: u8[>..] = [];
    krun_posix::join_path(state_dir, "sandboxes", dir);
    if !os::make_dir_all(dir[..]) { return false; }
    var fp: u8[>..] = [];
    krun_posix::join_path(dir[..], str(sb.id[..], ".json"), fp);
    var out: u8[>..] = [];
    out.push(123);
    krun_posix::json_kv_str(out, "id", sb.id[..], false);
    krun_posix::json_kv_str(out, "route", sb.route[..]);
    krun_posix::json_kv_str(out, "name", sb.name[..]);
    krun_posix::json_kv_str(out, "uid", sb.uid[..]);
    krun_posix::json_kv_str(out, "ns", sb.ns[..]);
    krun_posix::json_kv_int(out, "attempt", sb.attempt);
    krun_posix::json_kv_str(out, "hostname", sb.hostname[..]);
    krun_posix::json_kv_str(out, "resolver", sb.resolver[..]);
    krun_posix::json_kv_int(out, "state", krun_cri::sandbox_state_i32(sb.state));
    krun_posix::json_kv_int(out, "created_at_ns", sb.created_at_ns);
    krun_posix::json_kv_str(out, "pod_ip", sb.pod_ip[..]);
    krun_posix::json_kv_int(out, "ipam_slot", sb.ipam_slot);
    krun_posix::json_kv_str(out, "log_directory", sb.log_directory[..]);
    krun_posix::json_kv_str(out, "runtime_handler", sb.runtime_handler[..]);
    json_put_nul_arr(out, "labels", sb.labels_nul[..]);
    json_put_nul_arr(out, "annotations", sb.annotations_nul[..]);
    json_put_nul_arr(out, "ports", sb.ports_nul[..]);
    out.append("}\n");
    return os::write_file_atomic(fp[..], out[..]);
}

fn load_sandbox(state_dir: const u8[:], id: const u8[:], sb: SandboxRecord&) -> bool {
    clear_sandbox(sb);
    if !krun_cri::is_valid_cri_hex_id(id) { return false; }
    var fp: u8[>..] = [];
    krun_posix::join_path(state_dir, str("sandboxes/", id, ".json"), fp);
    var raw: u8[>..] = [];
    if !os::read_file(fp[..], raw) { return false; }
    var r = json::reader(raw[..]);
    var sc: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "id" { sb.id.append(json::read_string(r, sc)); }
        else if k == "route" { sb.route.append(json::read_string(r, sc)); }
        else if k == "name" { sb.name.append(json::read_string(r, sc)); }
        else if k == "uid" { sb.uid.append(json::read_string(r, sc)); }
        else if k == "ns" { sb.ns.append(json::read_string(r, sc)); }
        else if k == "attempt" { sb.attempt = json::read_int(r) as u32; }
        else if k == "resolver" { sb.resolver.append(json::read_string(r, sc)); }
        else if k == "hostname" { sb.hostname.append(json::read_string(r, sc)); }
        else if k == "state" { sb.state = sandbox_state_from_i32(json::read_int(r)); }
        else if k == "created_at_ns" { sb.created_at_ns = json::read_int(r); }
        else if k == "pod_ip" { sb.pod_ip.append(json::read_string(r, sc)); }
        else if k == "ipam_slot" { sb.ipam_slot = json::read_int(r) as i32; }
        else if k == "log_directory" { sb.log_directory.append(json::read_string(r, sc)); }
        else if k == "runtime_handler" { sb.runtime_handler.append(json::read_string(r, sc)); }
        else if k == "labels" { json::each_element(r) { sb.labels_nul.append(json::read_string(r, sc)); sb.labels_nul.push(0); } }
        else if k == "annotations" { json::each_element(r) { sb.annotations_nul.append(json::read_string(r, sc)); sb.annotations_nul.push(0); } }
        else if k == "ports" { json::each_element(r) { sb.ports_nul.append(json::read_string(r, sc)); sb.ports_nul.push(0); } }
        else { json::skip_value(r); }
    }
    return json::finish(r) && sb.id[..] == id && id.len > 0;
}

fn delete_sandbox_file(state_dir: const u8[:], id: const u8[:]) -> bool {
    if !krun_cri::is_valid_cri_hex_id(id) { return false; }
    var fp: u8[>..] = [];
    krun_posix::join_path(state_dir, str("sandboxes/", id, ".json"), fp);
    return os::delete_file(fp[..]);
}

fn list_json_ids(dir: const u8[:], out_nul: u8[>..]&) -> bool {
    out_nul.clear();
    var listing: u8[>..] = [];
    if !os::list_dir(dir, listing) { return false; }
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
    return true;
}

fn list_sandbox_ids(state_dir: const u8[:], out_nul: u8[>..]&) -> bool {
    var dir: u8[>..] = [];
    krun_posix::join_path(state_dir, "sandboxes", dir);
    return list_json_ids(dir[..], out_nul);
}

fn save_container(state_dir: const u8[:], c: const ContainerRecord&) -> bool {
    var dir: u8[>..] = [];
    krun_posix::join_path(state_dir, "containers_meta", dir);
    if !os::make_dir_all(dir[..]) { return false; }
    var fp: u8[>..] = [];
    krun_posix::join_path(dir[..], str(c.id[..], ".json"), fp);
    var out: u8[>..] = [];
    out.push(123);
    krun_posix::json_kv_str(out, "id", c.id[..], false);
    krun_posix::json_kv_str(out, "hostname", c.hostname[..]);
    krun_posix::json_kv_str(out, "route", c.route[..]);
    krun_posix::json_kv_str(out, "sandbox_id", c.sandbox_id[..]);
    krun_posix::json_kv_str(out, "name", c.name[..]);
    krun_posix::json_kv_int(out, "attempt", c.attempt);
    krun_posix::json_kv_str(out, "image_ref", c.image_ref[..]);
    krun_posix::json_kv_str(out, "image_id", c.image_id[..]);
    krun_posix::json_kv_int(out, "state", krun_cri::container_state_i32(c.state));
    krun_posix::json_kv_int(out, "created_at_ns", c.created_at_ns);
    krun_posix::json_kv_int(out, "started_at_ns", c.started_at_ns);
    if c.launch_id.len > 0 { krun_posix::json_kv_str(out, "launch_id", c.launch_id[..]); }
    if c.launch_prepared { krun_posix::json_kv_bool(out, "launch_prepared", true); }
    krun_posix::json_kv_int(out, "finished_at_ns", c.finished_at_ns);
    krun_posix::json_kv_int(out, "exit_code", c.exit_code);
    krun_posix::json_kv_str(out, "rootfs_merged", c.rootfs_merged[..]);
    krun_posix::json_kv_str(out, "snapshot_sha256", c.snapshot_sha256[..]);
    krun_posix::json_kv_str(out, "log_path", c.log_path[..]);
    krun_posix::json_kv_str(out, "workdir", c.workdir[..]);
    krun_posix::json_kv_str(out, "user_spec", c.user_spec[..]);
    krun_posix::json_kv_bool(out, "no_new_privs", c.no_new_privs);
    krun_posix::json_kv_bool(out, "readonly_rootfs", c.readonly_rootfs);
    krun_posix::json_kv_bool(out, "oom_killed", c.oom_killed);
    krun_posix::json_kv_int(out, "pids_max", c.pids_max);
    krun_posix::json_kv_int(out, "mem_max", c.mem_max);
    krun_posix::json_kv_int(out, "cpu_quota", c.cpu_quota);
    krun_posix::json_kv_int(out, "cpu_period", c.cpu_period);
    krun_posix::json_kv_int(out, "cpu_shares", c.cpu_shares);
    json_put_nul_arr(out, "argv", c.argv_nul[..]);
    json_put_nul_arr(out, "env", c.env_nul[..]);
    json_put_nul_arr(out, "volume_ids", c.volume_ids[..]);
    json_put_nul_arr(out, "binds", c.binds_nul[..]);
    json_put_nul_arr(out, "extra_hosts", c.extra_hosts_nul[..]);
    json_put_nul_arr(out, "labels", c.labels_nul[..]);
    json_put_nul_arr(out, "annotations", c.annotations_nul[..]);
    out.append("}\n");
    return os::write_file_atomic(fp[..], out[..]);
}

fn load_container(state_dir: const u8[:], id: const u8[:], c: ContainerRecord&) -> bool {
    clear_container(c);
    if !krun_cri::is_valid_cri_hex_id(id) { return false; }
    var fp: u8[>..] = [];
    krun_posix::join_path(state_dir, str("containers_meta/", id, ".json"), fp);
    var raw: u8[>..] = [];
    if !os::read_file(fp[..], raw) { return false; }
    var r = json::reader(raw[..]);
    var sc: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "id" { c.id.append(json::read_string(r, sc)); }
        else if k == "sandbox_id" { c.sandbox_id.append(json::read_string(r, sc)); }
        else if k == "hostname" { c.hostname.append(json::read_string(r, sc)); }
        else if k == "route" { c.route.append(json::read_string(r, sc)); }
        else if k == "name" { c.name.append(json::read_string(r, sc)); }
        else if k == "attempt" { c.attempt = json::read_int(r) as u32; }
        else if k == "image_ref" { c.image_ref.append(json::read_string(r, sc)); }
        else if k == "image_id" { c.image_id.append(json::read_string(r, sc)); }
        else if k == "state" { c.state = container_state_from_i32(json::read_int(r)); }
        else if k == "created_at_ns" { c.created_at_ns = json::read_int(r); }
        else if k == "started_at_ns" { c.started_at_ns = json::read_int(r); }
        else if k == "launch_id" { c.launch_id.append(json::read_string(r, sc)); }
        else if k == "launch_prepared" { c.launch_prepared = json::read_bool(r); }
        else if k == "finished_at_ns" { c.finished_at_ns = json::read_int(r); }
        else if k == "exit_code" { c.exit_code = json::read_int(r) as i32; }
        else if k == "snapshot_sha256" { c.snapshot_sha256.append(json::read_string(r, sc)); }
        else if k == "rootfs_merged" { c.rootfs_merged.append(json::read_string(r, sc)); }
        else if k == "log_path" { c.log_path.append(json::read_string(r, sc)); }
        else if k == "workdir" { c.workdir.append(json::read_string(r, sc)); }
        else if k == "user_spec" { c.user_spec.append(json::read_string(r, sc)); }
        else if k == "no_new_privs" { c.no_new_privs = json::read_bool(r); }
        else if k == "readonly_rootfs" { c.readonly_rootfs = json::read_bool(r); }
        else if k == "oom_killed" { c.oom_killed = json::read_bool(r); }
        else if k == "pids_max" { c.pids_max = json::read_int(r); }
        else if k == "mem_max" { c.mem_max = json::read_int(r); }
        else if k == "cpu_quota" { c.cpu_quota = json::read_int(r); }
        else if k == "cpu_period" { c.cpu_period = json::read_int(r); }
        else if k == "cpu_shares" { c.cpu_shares = json::read_int(r); }
        else if k == "argv" { json::each_element(r) { c.argv_nul.append(json::read_string(r, sc)); c.argv_nul.push(0); } }
        else if k == "env" { json::each_element(r) { c.env_nul.append(json::read_string(r, sc)); c.env_nul.push(0); } }
        else if k == "volume_ids" { json::each_element(r) { c.volume_ids.append(json::read_string(r, sc)); c.volume_ids.push(0); } }
        else if k == "binds" { json::each_element(r) { c.binds_nul.append(json::read_string(r, sc)); c.binds_nul.push(0); } }
        else if k == "extra_hosts" { json::each_element(r) { c.extra_hosts_nul.append(json::read_string(r, sc)); c.extra_hosts_nul.push(0); } }
        else if k == "labels" { json::each_element(r) { c.labels_nul.append(json::read_string(r, sc)); c.labels_nul.push(0); } }
        else if k == "annotations" { json::each_element(r) { c.annotations_nul.append(json::read_string(r, sc)); c.annotations_nul.push(0); } }
        else { json::skip_value(r); }
    }
    return json::finish(r) && c.id[..] == id && id.len > 0 && c.sandbox_id.len > 0;
}

fn delete_container_file(state_dir: const u8[:], id: const u8[:]) -> bool {
    if !krun_cri::is_valid_cri_hex_id(id) { return false; }
    var fp: u8[>..] = [];
    krun_posix::join_path(state_dir, str("containers_meta/", id, ".json"), fp);
    return os::delete_file(fp[..]);
}

fn list_container_ids(state_dir: const u8[:], out_nul: u8[>..]&) -> bool {
    var dir: u8[>..] = [];
    krun_posix::join_path(state_dir, "containers_meta", dir);
    return list_json_ids(dir[..], out_nul);
}

// Resolve short prefix ID (e.g. 12-char prefix from `crictl` or Docker) to full stored ID.
// Exact matches win immediately; prefix matches require uniqueness (reject ambiguous prefixes).
fn resolve_id_prefix(ids_nul: const u8[:], query: const u8[:], full_out: u8[>..]&) -> bool {
    full_out.clear();
    if query.len == 0 { return false; }
    var matches: i64 = 0;
    var match_s: i64 = 0;
    var match_e: i64 = 0;
    var i: i64 = 0;
    while i < ids_nul.len {
        var e = i;
        while e < ids_nul.len && ids_nul[e] != 0 { e += 1; }
        let cand = ids_nul[i..e];
        if cand == query {
            full_out.append(cand);
            return true;
        }
        if query.len >= 4 && cand.len >= query.len && cand[..query.len] == query {
            matches += 1;
            match_s = i;
            match_e = e;
        }
        i = e + 1;
    }
    if matches == 1 {
        full_out.append(ids_nul[match_s..match_e]);
        return true;
    }
    return false;
}

fn is_hex32(s: const u8[:]) -> bool {
    if s.len != 32 { return false; }
    for b in s {
        if !((b >= 48 && b <= 57) || (b >= 97 && b <= 102)) { return false; }
    }
    return true;
}

// O(1) direct file check for exact 32-hex IDs (100% of kubelet RPCs); prefix fallback for short crictl IDs.
fn resolve_sandbox_id(state_dir: const u8[:], query: const u8[:], full_out: u8[>..]&, io_ok: bool&) -> bool {
    full_out.clear();
    io_ok = true;
    if is_hex32(query) {
        var fp: u8[>..] = [];
        krun_posix::join_path(state_dir, str("sandboxes/", query, ".json"), fp);
        if os::file_exists(fp[..]) {
            full_out.append(query);
            return true;
        }
        return false;
    }
    var all_ids: u8[>..] = [];
    if !list_sandbox_ids(state_dir, all_ids) { io_ok = false; return false; }
    return resolve_id_prefix(all_ids[..], query, full_out);
}

fn resolve_container_id(state_dir: const u8[:], query: const u8[:], full_out: u8[>..]&, io_ok: bool&) -> bool {
    full_out.clear();
    io_ok = true;
    if is_hex32(query) {
        var fp: u8[>..] = [];
        krun_posix::join_path(state_dir, str("containers_meta/", query, ".json"), fp);
        if os::file_exists(fp[..]) {
            full_out.append(query);
            return true;
        }
        return false;
    }
    var all_ids: u8[>..] = [];
    if !list_container_ids(state_dir, all_ids) { io_ok = false; return false; }
    return resolve_id_prefix(all_ids[..], query, full_out);
}

fn wall_now_ns() -> i64 {
    return time::now_unix() * 1000000000;
}

// Only a completed supervisor publishes this file, after draining both pipes.
fn refresh_container_status(state_dir: const u8[:], c: ContainerRecord&) -> bool {
    if c.state != .ContainerRunning && c.state != .ContainerUnknown { return false; }
    var raw: u8[>..] = [];
    if !os::read_file(str(state_dir, "/containers/", c.id[..], "/exit"), raw) { return false; }
    var code: i32 = 0;
    c.oom_killed = raw[..] == "137 OOMKilled";
    if c.oom_killed { raw.resize(3,0); }
    if raw.len == 0 || raw.len > 3 { return false; }
    for b in raw[..] {
        if b < 48 || b > 57 { return false; }
        code = code * 10 + (b-48);
    }
    c.exit_code = code;
    c.state = .ContainerExited;
    c.finished_at_ns = wall_now_ns();
    return save_container(state_dir, c);
}

fn append_audit_event(state_dir: const u8[:], event: const u8[:], resource_id: const u8[:], detail: const u8[:]) {
    var ap: u8[>..] = [];
    krun_posix::join_path(state_dir, "audit.jsonl", ap);
    var ts: u8[>..] = [];
    krun_posix::timestamp_rfc3339_ns(ts);
    var line: u8[>..] = [];
    line.push(123);
    krun_posix::json_kv_str(line, "schema", "krun.audit.v1", false);
    krun_posix::json_kv_str(line, "ts", ts[..]);
    krun_posix::json_kv_str(line, "event", event);
    krun_posix::json_kv_str(line, "resource_id", resource_id);
    krun_posix::json_kv_str(line, "detail", detail);
    line.append("}\n");
    let _ = os::append_file(ap[..], line[..]);
}
