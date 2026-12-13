namespace krun_cri_store;

import std;
import os;
import json;
import time;
import crypto;
import domain.cri;
import infrastructure.posix;
import infrastructure.linux_container;
import infrastructure.cri_net;

// Atomic per-object state persistence & crash recovery store for CRI Sandboxes,
// Containers, IPAM leases, and Port mappings.
// Files live under:
//   <state_dir>/sandboxes/<id>.json
//   <state_dir>/containers/<id>.json
//   <state_dir>/execs/<eid>.json
//   <state_dir>/audit.jsonl

root struct SandboxRecord {
    id: u8[>..] = [],
    name: u8[>..] = [],
    uid: u8[>..] = [],
    ns: u8[>..] = [],
    attempt: u32 = 0,
    hostname: u8[>..] = [],
    state: krun_cri::PodSandboxState = .SandboxReady,
    created_at_ns: i64 = 0,
    pod_ip: u8[>..] = [],
    ipam_slot: i32 = -1,
    netns_path: u8[>..] = [],
    veth_name: u8[>..] = [],
    net_mode: u8[>..] = [],
    log_directory: u8[>..] = [],
    cni_used: bool = false,
    labels_nul: u8[>..] = [],
    annotations_nul: u8[>..] = [],
    // Encoded as "host_ip\thost_port\tcontainer_port\0..."
    ports_nul: u8[>..] = [],
}

root struct ContainerRecord {
    id: u8[>..] = [],
    sandbox_id: u8[>..] = [],
    name: u8[>..] = [],
    attempt: u32 = 0,
    image_ref: u8[>..] = [],
    image_id: u8[>..] = [],
    state: krun_cri::CriContainerState = .ContainerCreated,
    created_at_ns: i64 = 0,
    started_at_ns: i64 = 0,
    finished_at_ns: i64 = 0,
    exit_code: i32 = 0,
    pid: i32 = 0,
    mon_pid: i32 = 0,
    rootfs_merged: u8[>..] = [],
    uses_overlay: bool = false,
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
}

root struct ExecRecord {
    id: u8[>..] = [],
    container_id: u8[>..] = [],
    argv_nul: u8[>..] = [],
    env_nul: u8[>..] = [],
    done: bool = false,
    exit_code: i32 = 0,
}

fn clear_sandbox(r: SandboxRecord&) {
    r.id.clear(); r.name.clear(); r.uid.clear(); r.ns.clear(); r.attempt = 0;
    r.hostname.clear(); r.state = .SandboxReady; r.created_at_ns = 0;
    r.pod_ip.clear(); r.ipam_slot = -1; r.netns_path.clear(); r.veth_name.clear();
    r.net_mode.clear(); r.log_directory.clear(); r.cni_used = false;
    r.labels_nul.clear(); r.annotations_nul.clear(); r.ports_nul.clear();
}

fn clear_container(r: ContainerRecord&) {
    r.id.clear(); r.sandbox_id.clear(); r.name.clear(); r.attempt = 0;
    r.image_ref.clear(); r.image_id.clear(); r.state = .ContainerCreated;
    r.created_at_ns = 0; r.started_at_ns = 0; r.finished_at_ns = 0;
    r.exit_code = 0; r.pid = 0; r.mon_pid = 0;
    r.rootfs_merged.clear(); r.uses_overlay = false;
    r.log_path.clear(); r.workdir.clear(); r.user_spec.clear();
    r.argv_nul.clear(); r.env_nul.clear(); r.binds_nul.clear();
    r.extra_hosts_nul.clear(); r.labels_nul.clear(); r.annotations_nul.clear();
    r.no_new_privs = true; r.readonly_rootfs = false; r.oom_killed = false;
    r.pids_max = 512; r.mem_max = 0; r.cpu_quota = 0; r.cpu_period = 100000;
}

fn clear_exec(r: ExecRecord&) {
    r.id.clear(); r.container_id.clear(); r.argv_nul.clear(); r.env_nul.clear();
    r.done = false; r.exit_code = 0;
}

// Generate deterministic-length 32-char lowercase hex ID (satisfies CRI + k3s 12..64 hex guard).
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
    krun_posix::json_kv_str(out, "name", sb.name[..]);
    krun_posix::json_kv_str(out, "uid", sb.uid[..]);
    krun_posix::json_kv_str(out, "ns", sb.ns[..]);
    krun_posix::json_kv_int(out, "attempt", sb.attempt);
    krun_posix::json_kv_str(out, "hostname", sb.hostname[..]);
    krun_posix::json_kv_int(out, "state", krun_cri::sandbox_state_i32(sb.state));
    krun_posix::json_kv_int(out, "created_at_ns", sb.created_at_ns);
    krun_posix::json_kv_str(out, "pod_ip", sb.pod_ip[..]);
    krun_posix::json_kv_int(out, "ipam_slot", sb.ipam_slot);
    krun_posix::json_kv_str(out, "netns_path", sb.netns_path[..]);
    krun_posix::json_kv_str(out, "veth_name", sb.veth_name[..]);
    krun_posix::json_kv_str(out, "net_mode", sb.net_mode[..]);
    krun_posix::json_kv_str(out, "log_directory", sb.log_directory[..]);
    krun_posix::json_kv_bool(out, "cni_used", sb.cni_used);
    json_put_nul_arr(out, "labels", sb.labels_nul[..]);
    json_put_nul_arr(out, "annotations", sb.annotations_nul[..]);
    json_put_nul_arr(out, "ports", sb.ports_nul[..]);
    out.append("}\n");
    return os::write_file_atomic(fp[..], out[..]);
}

fn load_sandbox(state_dir: const u8[:], id: const u8[:], sb: SandboxRecord&) -> bool {
    var fp: u8[>..] = [];
    krun_posix::join_path(state_dir, str("sandboxes/", id, ".json"), fp);
    clear_sandbox(sb);
    var raw: u8[>..] = [];
    if !os::read_file(fp[..], raw) { return false; }
    var r = json::reader(raw[..]);
    var sc: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "id" { sb.id.append(json::read_string(r, sc)); }
        else if k == "name" { sb.name.append(json::read_string(r, sc)); }
        else if k == "uid" { sb.uid.append(json::read_string(r, sc)); }
        else if k == "ns" { sb.ns.append(json::read_string(r, sc)); }
        else if k == "attempt" { sb.attempt = json::read_int(r) as u32; }
        else if k == "hostname" { sb.hostname.append(json::read_string(r, sc)); }
        else if k == "state" { sb.state = sandbox_state_from_i32(json::read_int(r)); }
        else if k == "created_at_ns" { sb.created_at_ns = json::read_int(r); }
        else if k == "pod_ip" { sb.pod_ip.append(json::read_string(r, sc)); }
        else if k == "ipam_slot" { sb.ipam_slot = json::read_int(r) as i32; }
        else if k == "netns_path" { sb.netns_path.append(json::read_string(r, sc)); }
        else if k == "veth_name" { sb.veth_name.append(json::read_string(r, sc)); }
        else if k == "net_mode" { sb.net_mode.append(json::read_string(r, sc)); }
        else if k == "log_directory" { sb.log_directory.append(json::read_string(r, sc)); }
        else if k == "cni_used" { sb.cni_used = json::read_bool(r); }
        else if k == "labels" { json::each_element(r) { sb.labels_nul.append(json::read_string(r, sc)); sb.labels_nul.push(0); } }
        else if k == "annotations" { json::each_element(r) { sb.annotations_nul.append(json::read_string(r, sc)); sb.annotations_nul.push(0); } }
        else if k == "ports" { json::each_element(r) { sb.ports_nul.append(json::read_string(r, sc)); sb.ports_nul.push(0); } }
        else { json::skip_value(r); }
    }
    return json::finish(r) && sb.id.len > 0;
}

fn delete_sandbox_file(state_dir: const u8[:], id: const u8[:]) {
    var fp: u8[>..] = [];
    krun_posix::join_path(state_dir, str("sandboxes/", id, ".json"), fp);
    let _ = os::delete_file(fp[..]);
}

fn list_json_ids(dir: const u8[:], out_nul: u8[>..]&) {
    out_nul.clear();
    var listing: u8[>..] = [];
    if !os::list_dir(dir, listing) { return; }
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

fn list_sandbox_ids(state_dir: const u8[:], out_nul: u8[>..]&) {
    var dir: u8[>..] = [];
    krun_posix::join_path(state_dir, "sandboxes", dir);
    list_json_ids(dir[..], out_nul);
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
    krun_posix::json_kv_str(out, "sandbox_id", c.sandbox_id[..]);
    krun_posix::json_kv_str(out, "name", c.name[..]);
    krun_posix::json_kv_int(out, "attempt", c.attempt);
    krun_posix::json_kv_str(out, "image_ref", c.image_ref[..]);
    krun_posix::json_kv_str(out, "image_id", c.image_id[..]);
    krun_posix::json_kv_int(out, "state", krun_cri::container_state_i32(c.state));
    krun_posix::json_kv_int(out, "created_at_ns", c.created_at_ns);
    krun_posix::json_kv_int(out, "started_at_ns", c.started_at_ns);
    krun_posix::json_kv_int(out, "finished_at_ns", c.finished_at_ns);
    krun_posix::json_kv_int(out, "exit_code", c.exit_code);
    krun_posix::json_kv_int(out, "pid", c.pid);
    krun_posix::json_kv_int(out, "mon_pid", c.mon_pid);
    krun_posix::json_kv_str(out, "rootfs_merged", c.rootfs_merged[..]);
    krun_posix::json_kv_bool(out, "uses_overlay", c.uses_overlay);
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
    json_put_nul_arr(out, "argv", c.argv_nul[..]);
    json_put_nul_arr(out, "env", c.env_nul[..]);
    json_put_nul_arr(out, "binds", c.binds_nul[..]);
    json_put_nul_arr(out, "extra_hosts", c.extra_hosts_nul[..]);
    json_put_nul_arr(out, "labels", c.labels_nul[..]);
    json_put_nul_arr(out, "annotations", c.annotations_nul[..]);
    out.append("}\n");
    return os::write_file_atomic(fp[..], out[..]);
}

fn load_container(state_dir: const u8[:], id: const u8[:], c: ContainerRecord&) -> bool {
    var fp: u8[>..] = [];
    krun_posix::join_path(state_dir, str("containers_meta/", id, ".json"), fp);
    clear_container(c);
    var raw: u8[>..] = [];
    if !os::read_file(fp[..], raw) { return false; }
    var r = json::reader(raw[..]);
    var sc: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "id" { c.id.append(json::read_string(r, sc)); }
        else if k == "sandbox_id" { c.sandbox_id.append(json::read_string(r, sc)); }
        else if k == "name" { c.name.append(json::read_string(r, sc)); }
        else if k == "attempt" { c.attempt = json::read_int(r) as u32; }
        else if k == "image_ref" { c.image_ref.append(json::read_string(r, sc)); }
        else if k == "image_id" { c.image_id.append(json::read_string(r, sc)); }
        else if k == "state" { c.state = container_state_from_i32(json::read_int(r)); }
        else if k == "created_at_ns" { c.created_at_ns = json::read_int(r); }
        else if k == "started_at_ns" { c.started_at_ns = json::read_int(r); }
        else if k == "finished_at_ns" { c.finished_at_ns = json::read_int(r); }
        else if k == "exit_code" { c.exit_code = json::read_int(r) as i32; }
        else if k == "pid" { c.pid = json::read_int(r) as i32; }
        else if k == "mon_pid" { c.mon_pid = json::read_int(r) as i32; }
        else if k == "rootfs_merged" { c.rootfs_merged.append(json::read_string(r, sc)); }
        else if k == "uses_overlay" { c.uses_overlay = json::read_bool(r); }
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
        else if k == "argv" { json::each_element(r) { c.argv_nul.append(json::read_string(r, sc)); c.argv_nul.push(0); } }
        else if k == "env" { json::each_element(r) { c.env_nul.append(json::read_string(r, sc)); c.env_nul.push(0); } }
        else if k == "binds" { json::each_element(r) { c.binds_nul.append(json::read_string(r, sc)); c.binds_nul.push(0); } }
        else if k == "extra_hosts" { json::each_element(r) { c.extra_hosts_nul.append(json::read_string(r, sc)); c.extra_hosts_nul.push(0); } }
        else if k == "labels" { json::each_element(r) { c.labels_nul.append(json::read_string(r, sc)); c.labels_nul.push(0); } }
        else if k == "annotations" { json::each_element(r) { c.annotations_nul.append(json::read_string(r, sc)); c.annotations_nul.push(0); } }
        else { json::skip_value(r); }
    }
    return json::finish(r) && c.id.len > 0;
}

fn delete_container_file(state_dir: const u8[:], id: const u8[:]) {
    var fp: u8[>..] = [];
    krun_posix::join_path(state_dir, str("containers_meta/", id, ".json"), fp);
    let _ = os::delete_file(fp[..]);
}

fn list_container_ids(state_dir: const u8[:], out_nul: u8[>..]&) {
    var dir: u8[>..] = [];
    krun_posix::join_path(state_dir, "containers_meta", dir);
    list_json_ids(dir[..], out_nul);
}

// Resolve short prefix ID (e.g. 12-char prefix from `crictl` or Docker) to full stored ID.
fn resolve_id_prefix(ids_nul: const u8[:], query: const u8[:], full_out: u8[>..]&) -> bool {
    full_out.clear();
    if query.len == 0 { return false; }
    var i: i64 = 0;
    while i < ids_nul.len {
        var e = i;
        while e < ids_nul.len && ids_nul[e] != 0 { e += 1; }
        let cand = ids_nul[i..e];
        if cand == query || (query.len >= 4 && cand.len >= query.len && cand[..query.len] == query) {
            full_out.append(cand);
            return true;
        }
        i = e + 1;
    }
    return false;
}

fn save_exec(state_dir: const u8[:], ex: const ExecRecord&) -> bool {
    var dir: u8[>..] = [];
    krun_posix::join_path(state_dir, "execs", dir);
    if !os::make_dir_all(dir[..]) { return false; }
    var fp: u8[>..] = [];
    krun_posix::join_path(dir[..], str(ex.id[..], ".json"), fp);
    var out: u8[>..] = [];
    out.push(123);
    krun_posix::json_kv_str(out, "id", ex.id[..], false);
    krun_posix::json_kv_str(out, "container_id", ex.container_id[..]);
    krun_posix::json_kv_bool(out, "done", ex.done);
    krun_posix::json_kv_int(out, "exit_code", ex.exit_code);
    json_put_nul_arr(out, "argv", ex.argv_nul[..]);
    json_put_nul_arr(out, "env", ex.env_nul[..]);
    out.append("}\n");
    let ok = os::write_file_atomic(fp[..], out[..]);
    if ok { prune_old_execs(state_dir, 128); }
    return ok;
}

fn prune_old_execs(state_dir: const u8[:], max_keep: i64) {
    var dir: u8[>..] = [];
    krun_posix::join_path(state_dir, "execs", dir);
    var ids: u8[>..] = [];
    list_json_ids(dir[..], ids);
    var count: i64 = 0;
    var p: i64 = 0;
    while p < ids.len {
        while p < ids.len && ids[p] != 0 { p += 1; }
        count += 1;
        p += 1;
    }
    if count <= max_keep { return; }
    var to_del = count - max_keep;
    p = 0;
    while p < ids.len && to_del > 0 {
        var e = p;
        while e < ids.len && ids[e] != 0 { e += 1; }
        let eid = ids[p..e];
        p = e + 1;
        if eid.len > 0 {
            var fp: u8[>..] = [];
            krun_posix::join_path(dir[..], str(eid, ".json"), fp);
            let _ = os::delete_file(fp[..]);
            to_del -= 1;
        }
    }
}

fn load_exec(state_dir: const u8[:], eid: const u8[:], ex: ExecRecord&) -> bool {
    clear_exec(ex);
    var fp: u8[>..] = [];
    krun_posix::join_path(state_dir, str("execs/", eid, ".json"), fp);
    var raw: u8[>..] = [];
    if !os::read_file(fp[..], raw) { return false; }
    var r = json::reader(raw[..]);
    var sc: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "id" { ex.id.append(json::read_string(r, sc)); }
        else if k == "container_id" { ex.container_id.append(json::read_string(r, sc)); }
        else if k == "done" { ex.done = json::read_bool(r); }
        else if k == "exit_code" { ex.exit_code = json::read_int(r) as i32; }
        else if k == "argv" { json::each_element(r) { ex.argv_nul.append(json::read_string(r, sc)); ex.argv_nul.push(0); } }
        else if k == "env" { json::each_element(r) { ex.env_nul.append(json::read_string(r, sc)); ex.env_nul.push(0); } }
        else { json::skip_value(r); }
    }
    return json::finish(r) && ex.id.len > 0;
}

fn wall_now_ns() -> i64 {
    return time::now_unix() * 1000000000;
}

// Refresh live status of a ContainerRecord (detects process exit & loads exit code from monitor).
fn refresh_container_status(state_dir: const u8[:], c: ContainerRecord&) -> bool {
    if c.state != .ContainerRunning { return false; }
    var code: i32 = 0;
    var oom = false;
    let has_exit = krun_linux_container::read_exit_code_and_oom(state_dir, c.id[..], code, oom);
    if !has_exit {
        if c.pid > 0 && krun_posix::pid_alive(c.pid) { return false; }
        // Wait for krun-conmon to finish draining logs and atomically publish exit_file
        if c.mon_pid > 0 && krun_posix::pid_alive(c.mon_pid) { return false; }
    }
    if has_exit {
        c.exit_code = code;
        c.oom_killed = oom;
    } else {
        // Fallback if monitor died before writing exit_file: inspect cgroup2 oom_kill counter
        var cu: i64 = 0; var mc: i64 = 0; var mp: i64 = 0; var ooms: i64 = 0;
        if krun_linux_container::read_cgroup_stats(c.id[..], cu, mc, mp, ooms) && ooms > 0 {
            c.oom_killed = true;
            c.exit_code = 137;
        }
    }
    c.state = .ContainerExited;
    if c.finished_at_ns == 0 { c.finished_at_ns = wall_now_ns(); }
    c.pid = 0;
    let _ = save_container(state_dir, c);
    return true;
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
