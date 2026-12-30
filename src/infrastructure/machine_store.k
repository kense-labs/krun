namespace krun_machine;

import std;
import os;
import json;
import time;
import src.domain.policy;
import src.domain.net_policy;
import src.domain.ssh_agent;
import src.domain.sci_env;
import src.infrastructure.posix;
import src.infrastructure.bundle_store;

let MAX_VOLUMES: i64 = 16;
let MAX_DOMAINS: i64 = 32;
let MAX_STR: i64 = 512;

struct FixedStr {
    buf: u8[MAX_STR] = [0; MAX_STR],
    len: i64 = 0,
}

fn fs_view(s: const FixedStr&) -> const u8[:] { return s.buf[..s.len]; }

fn fs_set(s: FixedStr&, v: const u8[:]) {
    let n = min(v.len, MAX_STR);
    for i in n { s.buf[i] = v[i]; }
    s.len = n;
}

struct VolumeSpec {
    host: FixedStr = FixedStr {},
    guest: FixedStr = FixedStr {},
    read_only: bool = false,
}

struct MachineRecord {
    name: FixedStr = FixedStr {},
    image: FixedStr = FixedStr {},
    state: FixedStr = FixedStr {},   // "created" | "running" | "stopped"
    backend: FixedStr = FixedStr {}, // "knix" | "kvmm"
    pid: i32 = 0,
    vcpus: i32 = 4,
    ram_mb: i32 = 2048,
    kernel: FixedStr = FixedStr {},
    initrd: FixedStr = FixedStr {},
    ctl_sock: FixedStr = FixedStr {},
    vsock_sock: FixedStr = FixedStr {},
    network: bool = false,
    block_private: bool = false,
    ssh_agent: FixedStr = FixedStr {},
    egress_proxy: FixedStr = FixedStr {},
    host_tools_endpoint: FixedStr = FixedStr {},
    has_host_tools_pin: bool = false,
    host_tools_dev: u64 = 0,
    host_tools_ino: u64 = 0,
    private_block_guest: FixedStr = FixedStr {},
    cache_block_guest: FixedStr = FixedStr {},
    ro_block_guest: FixedStr = FixedStr {},
    ro_block_src: FixedStr = FixedStr {},
    volumes: VolumeSpec[MAX_VOLUMES] = [VolumeSpec {}; MAX_VOLUMES],
    volume_count: i64 = 0,
    allow_domains: FixedStr[MAX_DOMAINS] = [FixedStr {}; MAX_DOMAINS],
    allow_count: i64 = 0,
    deny_domains: FixedStr[MAX_DOMAINS] = [FixedStr {}; MAX_DOMAINS],
    deny_count: i64 = 0,
}

fn machine_dir(name: const u8[:], out: u8[>..]&) {
    var sd: u8[>..] = [];
    krun_posix::state_dir(sd);
    var mroot: u8[>..] = [];
    krun_posix::join_path(sd[..], "machines", mroot);
    krun_posix::join_path(mroot[..], name, out);
}

fn machine_json_path(name: const u8[:], out: u8[>..]&) {
    var md: u8[>..] = [];
    machine_dir(name, md);
    krun_posix::join_path(md[..], "machine.json", out);
}

fn emit_audit(event: const u8[:], machine_name: const u8[:], outcome: const u8[:], detail: const u8[:]) {
    var audit_path: u8[>..] = [];
    if !env("KRUN_AUDIT_LOG", audit_path) || audit_path.len == 0 { return; }
    var pdir: u8[>..] = [];
    krun_posix::parent_dir(audit_path[..], pdir);
    let _ = os::make_dir_all(pdir[..]);
    var ts: u8[>..] = [];
    let _ = time::format_rfc3339(time::now_unix(), ts);
    var line: u8[>..] = [];
    line.push(123);
    krun_posix::json_kv_str(line, "schema", "krun.audit.v1", false);
    krun_posix::json_kv_str(line, "ts", ts[..]);
    krun_posix::json_kv_str(line, "event", event);
    krun_posix::json_kv_str(line, "machine", machine_name);
    krun_posix::json_kv_str(line, "outcome", outcome);
    krun_posix::json_kv_str(line, "backend", "knix");
    krun_posix::json_kv_str(line, "detail", detail);
    line.append("}\n");
    let _ = os::append_file(audit_path[..], line[..]);
}

fn serialize_machine(m: const MachineRecord&, out: u8[>..]&) {
    out.clear();
    out.push(123);
    krun_posix::json_kv_str(out, "name", fs_view(m.name), false);
    krun_posix::json_kv_str(out, "image", fs_view(m.image));
    krun_posix::json_kv_str(out, "state", fs_view(m.state));
    let eff_be = if m.backend.len > 0 { fs_view(m.backend) } else { "knix" };
    krun_posix::json_kv_str(out, "backend", eff_be);
    if eff_be == "kvmm" {
        krun_posix::json_kv_int(out, "vcpus", m.vcpus as i64);
        krun_posix::json_kv_int(out, "ram_mb", m.ram_mb as i64);
        if m.kernel.len > 0 { krun_posix::json_kv_str(out, "kernel", fs_view(m.kernel)); }
        if m.initrd.len > 0 { krun_posix::json_kv_str(out, "initrd", fs_view(m.initrd)); }
        if m.ctl_sock.len > 0 { krun_posix::json_kv_str(out, "ctl_sock", fs_view(m.ctl_sock)); }
        if m.vsock_sock.len > 0 { krun_posix::json_kv_str(out, "vsock_sock", fs_view(m.vsock_sock)); }
    }
    krun_posix::json_kv_bool(out, "network", m.network);
    krun_posix::json_kv_bool(out, "block_private", m.block_private);
    if m.ssh_agent.len > 0 { krun_posix::json_kv_str(out, "ssh_agent", fs_view(m.ssh_agent)); }
    if m.egress_proxy.len > 0 { krun_posix::json_kv_str(out, "egress_proxy_endpoint", fs_view(m.egress_proxy)); }
    if m.host_tools_endpoint.len > 0 { krun_posix::json_kv_str(out, "host_tools_endpoint", fs_view(m.host_tools_endpoint)); }
    if m.has_host_tools_pin {
        krun_posix::json_kv_int(out, "host_tools_dev", m.host_tools_dev as i64);
        krun_posix::json_kv_int(out, "host_tools_ino", m.host_tools_ino as i64);
    }
    if m.private_block_guest.len > 0 { krun_posix::json_kv_str(out, "private_block_guest", fs_view(m.private_block_guest)); }
    if m.cache_block_guest.len > 0 { krun_posix::json_kv_str(out, "cache_block_guest", fs_view(m.cache_block_guest)); }
    if m.ro_block_guest.len > 0 { krun_posix::json_kv_str(out, "ro_block_guest", fs_view(m.ro_block_guest)); }
    if m.ro_block_src.len > 0 { krun_posix::json_kv_str(out, "ro_block_src", fs_view(m.ro_block_src)); }
    out.append(",\"native\":{\"pid\":");
    json::format_int(out, m.pid);
    out.append(",\"backend\":");
    json::format_string(out, eff_be);
    out.append("}");
    out.append(",\"volumes\":[");
    for i in m.volume_count {
        if i > 0 { out.push(44); }
        out.push(123);
        krun_posix::json_kv_str(out, "host", fs_view(m.volumes[i].host), false);
        krun_posix::json_kv_str(out, "guest", fs_view(m.volumes[i].guest));
        krun_posix::json_kv_bool(out, "read_only", m.volumes[i].read_only);
        out.push(125);
    }
    out.append("],\"egress_allow_domains\":[");
    for i in m.allow_count {
        if i > 0 { out.push(44); }
        json::format_string(out, fs_view(m.allow_domains[i]));
    }
    out.append("],\"egress_deny_domains\":[");
    for i in m.deny_count {
        if i > 0 { out.push(44); }
        json::format_string(out, fs_view(m.deny_domains[i]));
    }
    out.append("]}\n");
}

// Directory creation is the ownership decision, including for temporary brokers.
fn create_machine(m: const MachineRecord&) -> bool {
    var md: u8[>..] = [];
    machine_dir(fs_view(m.name), md);
    if !krun_posix::reserve_dir(md[..]) { return false; }
    if save_machine(m) { return true; }
    let _ = os::remove_dir_all(md[..]);
    return false;
}

fn terminate_machine(pid: i32, sig: i32) -> bool {
    if pid <= 0 || !krun_posix::pid_alive(pid) { return true; }
    if krun_posix::c_kill(pid, sig) != 0 { return !krun_posix::pid_alive(pid); }
    for i in 200 {
        if !krun_posix::pid_alive(pid) { return true; }
        sleep_ms(10);
    }
    return false;
}

fn save_machine(m: const MachineRecord&) -> bool {
    var md: u8[>..] = [];
    machine_dir(fs_view(m.name), md);
    if !os::make_dir_all(md[..]) { return false; }
    var mp: u8[>..] = [];
    machine_json_path(fs_view(m.name), mp);
    var raw: u8[>..] = [];
    serialize_machine(m, raw);
    return os::write_file_atomic(mp[..], raw[..]);
}

fn load_machine(name: const u8[:], m: MachineRecord&) -> bool {
    m = MachineRecord {};
    var mp: u8[>..] = [];
    machine_json_path(name, mp);
    var raw: u8[>..] = [];
    if !os::read_file(mp[..], raw) { return false; }
    var r = json::reader(raw[..]);
    var scratch: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "name" { fs_set(m.name, json::read_string(r, scratch)); }
        else if k == "image" { fs_set(m.image, json::read_string(r, scratch)); }
        else if k == "state" { fs_set(m.state, json::read_string(r, scratch)); }
        else if k == "backend" { fs_set(m.backend, json::read_string(r, scratch)); }
        else if k == "vcpus" { m.vcpus = json::read_int(r) as i32; }
        else if k == "ram_mb" { m.ram_mb = json::read_int(r) as i32; }
        else if k == "kernel" { fs_set(m.kernel, json::read_string(r, scratch)); }
        else if k == "initrd" { fs_set(m.initrd, json::read_string(r, scratch)); }
        else if k == "ctl_sock" { fs_set(m.ctl_sock, json::read_string(r, scratch)); }
        else if k == "vsock_sock" { fs_set(m.vsock_sock, json::read_string(r, scratch)); }
        else if k == "network" { m.network = json::read_bool(r); }
        else if k == "block_private" { m.block_private = json::read_bool(r); }
        else if k == "ssh_agent" { fs_set(m.ssh_agent, json::read_string(r, scratch)); }
        else if k == "egress_proxy_endpoint" { fs_set(m.egress_proxy, json::read_string(r, scratch)); }
        else if k == "host_tools_endpoint" { fs_set(m.host_tools_endpoint, json::read_string(r, scratch)); }
        else if k == "host_tools_dev" { m.host_tools_dev = json::read_int(r) as u64; m.has_host_tools_pin = true; }
        else if k == "host_tools_ino" { m.host_tools_ino = json::read_int(r) as u64; m.has_host_tools_pin = true; }
        else if k == "private_block_guest" { fs_set(m.private_block_guest, json::read_string(r, scratch)); }
        else if k == "cache_block_guest" { fs_set(m.cache_block_guest, json::read_string(r, scratch)); }
        else if k == "ro_block_guest" { fs_set(m.ro_block_guest, json::read_string(r, scratch)); }
        else if k == "ro_block_src" { fs_set(m.ro_block_src, json::read_string(r, scratch)); }
        else if k == "native" {
            json::each_member(r) { nk =>
                if nk == "pid" { m.pid = json::read_int(r) as i32; }
                else { json::skip_value(r); }
            }
        } else if k == "volumes" {
            json::each_element(r) {
                if m.volume_count < MAX_VOLUMES {
                    var v = VolumeSpec {};
                    json::each_member(r) { vk =>
                        if vk == "host" { fs_set(v.host, json::read_string(r, scratch)); }
                        else if vk == "guest" { fs_set(v.guest, json::read_string(r, scratch)); }
                        else if vk == "read_only" { v.read_only = json::read_bool(r); }
                        else { json::skip_value(r); }
                    }
                    m.volumes[m.volume_count] = v;
                    m.volume_count += 1;
                } else { json::skip_value(r); }
            }
        } else if k == "egress_allow_domains" {
            json::each_element(r) {
                let s = json::read_string(r, scratch);
                if m.allow_count < MAX_DOMAINS && s.len > 0 {
                    fs_set(m.allow_domains[m.allow_count], s);
                    m.allow_count += 1;
                }
            }
        } else if k == "egress_deny_domains" {
            json::each_element(r) {
                let s = json::read_string(r, scratch);
                if m.deny_count < MAX_DOMAINS && s.len > 0 {
                    fs_set(m.deny_domains[m.deny_count], s);
                    m.deny_count += 1;
                }
            }
        } else {
            json::skip_value(r);
        }
    }
    return json::finish(r);
}

fn parse_u32_env(name: const u8[:], fallback: u32) -> u32 {
    var v: u8[>..] = [];
    if !env(name, v) || v.len == 0 { return fallback; }
    var acc: u64 = 0;
    for i in v.len {
        let c = v[i];
        if c < 48 || c > 57 { return fallback; }
        acc = acc * 10 + (c - 48);
        if acc > 0xffffffff { return 0xffffffff; } // saturate fail-closed (never wrap around policy cap!)
    }
    return acc as u32;
}

fn path_has_dotdot(p: const u8[:]) -> bool {
    var i: i64 = 0;
    while i + 2 <= p.len {
        if p[i] == 46 && p[i + 1] == 46 {
            let left_ok = i == 0 || p[i - 1] == 47 || p[i - 1] == 92;
            let right_ok = i + 2 == p.len || p[i + 2] == 47 || p[i + 2] == 92;
            if left_ok && right_ok { return true; }
        }
        i += 1;
    }
    return false;
}

fn host_path_matches_denied(hp: const u8[:], raw_pref: const u8[:]) -> bool {
    let ci = krun_posix::is_windows() || krun_posix::is_macos();
    var pp: u8[>..] = [];
    let has_pp = realpath(raw_pref, pp);
    var rp: u8[>..] = [];
    let has_rp = realpath(hp, rp);
    if !has_rp && path_has_dotdot(hp) { return true; }
    let cand: const u8[:] = if has_rp { rp[..] } else { hp };
    if krun_policy::path_matches_prefix_ci(cand, raw_pref, ci) { return true; }
    if has_pp && krun_policy::path_matches_prefix_ci(cand, pp[..], ci) { return true; }
    if has_rp && krun_policy::path_matches_prefix_ci(hp, raw_pref, ci) { return true; }
    if !has_rp {
        var par: u8[>..] = [];
        krun_posix::parent_dir(hp, par);
        var prp: u8[>..] = [];
        if par.len > 0 && realpath(par[..], prp) {
            if krun_policy::path_matches_prefix_ci(prp[..], raw_pref, ci) { return true; }
            if has_pp && krun_policy::path_matches_prefix_ci(prp[..], pp[..], ci) { return true; }
        }
    }
    return false;
}

fn enforce_enterprise_policy(m: const MachineRecord&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    var ppath: u8[>..] = [];
    if !env("KRUN_POLICY_FILE", ppath) || ppath.len == 0 { return true; }
    var raw: u8[>..] = [];
    if !os::read_file(ppath[..], raw) {
        err_out.append("fail-closed: cannot read KRUN_POLICY_FILE");
        emit_audit("policy_denied", fs_view(m.name), "denied", err_out[..]);
        return false;
    }
    var pf = krun_policy::PolicyFlags {};
    var req_domains: FixedStr[MAX_DOMAINS] = [FixedStr {}; MAX_DOMAINS];
    var req_domain_count: i64 = 0;
    var denied_prefixes: FixedStr[MAX_VOLUMES] = [FixedStr {}; MAX_VOLUMES];
    var denied_prefix_count: i64 = 0;
    var unknown_field = false;
    var r = json::reader(raw[..]);
    var scratch: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "max_cpus" {
            let v = json::read_int(r);
            if v < 0 || v > 4294967295 { unknown_field = true; }
            else { pf.has_max_cpus = true; pf.max_cpus = v as u32; }
        } else if k == "max_memory_mib" {
            let v = json::read_int(r);
            if v < 0 || v > 4294967295 { unknown_field = true; }
            else { pf.has_max_memory_mib = true; pf.max_memory_mib = v as u32; }
        }
        else if k == "allow_online_network" { pf.has_allow_online_network = true; pf.allow_online_network = json::read_bool(r); }
        else if k == "require_block_private" { pf.has_require_block_private = true; pf.require_block_private = json::read_bool(r); }
        else if k == "allow_ssh_agent" { pf.has_allow_ssh_agent = true; pf.allow_ssh_agent = json::read_bool(r); }
        else if k == "required_egress_allow_domains" {
            json::each_element(r) {
                let s = json::read_string(r, scratch);
                if req_domain_count < MAX_DOMAINS && s.len > 0 {
                    fs_set(req_domains[req_domain_count], s);
                    req_domain_count += 1;
                }
            }
            if req_domain_count > 0 { pf.require_egress_allow_domains = true; }
        } else if k == "denied_host_mount_prefixes" {
            json::each_element(r) {
                let s = json::read_string(r, scratch);
                if denied_prefix_count < MAX_VOLUMES && s.len > 0 {
                    fs_set(denied_prefixes[denied_prefix_count], s);
                    denied_prefix_count += 1;
                }
            }
        } else {
            unknown_field = true;
            json::skip_value(r);
        }
    }
    if unknown_field || !json::finish(r) {
        err_out.append("fail-closed: invalid KRUN_POLICY_FILE JSON");
        emit_audit("policy_denied", fs_view(m.name), "denied", err_out[..]);
        return false;
    }

    let req = krun_policy::MachineRequest {
        cpus: parse_u32_env("KRUN_VM_SMP", 2),
        memory_mib: parse_u32_env("KRUN_VM_MEMORY_MIB", 512),
        network_online: m.network,
        block_private: m.block_private,
        ssh_agent: m.ssh_agent.len > 0,
        egress_allow_count: m.allow_count,
    };
    let v = krun_policy::check_core_policy(pf, req);
    if v != .Allow {
        err_out.append("policy denied: ");
        err_out.append(krun_policy::verdict_reason(v));
        emit_audit("policy_denied", fs_view(m.name), "denied", err_out[..]);
        return false;
    }
    if req_domain_count > 0 && m.network {
        for i in m.allow_count {
            let dom = fs_view(m.allow_domains[i]);
            var matched = false;
            for j in req_domain_count {
                if krun_net_policy::domain_matches_rule(dom, fs_view(req_domains[j])) {
                    matched = true;
                    break;
                }
            }
            if !matched {
                err_out.append(krun_policy::verdict_reason(.DenyDomainOutsidePolicy));
                emit_audit("policy_denied", fs_view(m.name), "denied", err_out[..]);
                return false;
            }
        }
    }
    if denied_prefix_count > 0 {
        for i in m.volume_count {
            let hp = fs_view(m.volumes[i].host);
            for j in denied_prefix_count {
                if host_path_matches_denied(hp, fs_view(denied_prefixes[j])) {
                    err_out.append(krun_policy::verdict_reason(.DenyMountPrefix));
                    emit_audit("policy_denied", fs_view(m.name), "denied", err_out[..]);
                    return false;
                }
            }
        }
        if m.ro_block_src.len > 0 {
            let rhp = fs_view(m.ro_block_src);
            for j in denied_prefix_count {
                if host_path_matches_denied(rhp, fs_view(denied_prefixes[j])) {
                    err_out.append(krun_policy::verdict_reason(.DenyMountPrefix));
                    emit_audit("policy_denied", fs_view(m.name), "denied", err_out[..]);
                    return false;
                }
            }
        }
    }
    return true;
}

fn check_host_mount_policy(host_path: const u8[:], machine_name: const u8[:], err_out: u8[>..]&) -> bool {
    err_out.clear();
    if host_path.len == 0 || path_has_dotdot(host_path) {
        err_out.append("invalid hostPath");
        return false;
    }
    for i in host_path.len {
        if host_path[i] < 0x20 || host_path[i] == 0x7f {
            err_out.append("invalid hostPath");
            return false;
        }
    }
    var ppath: u8[>..] = [];
    if !env("KRUN_POLICY_FILE", ppath) || ppath.len == 0 { return true; }
    var raw: u8[>..] = [];
    if !os::read_file(ppath[..], raw) {
        err_out.append("fail-closed: cannot read KRUN_POLICY_FILE");
        emit_audit("policy_denied", machine_name, "denied", err_out[..]);
        return false;
    }
    var denied = false;
    var r = json::reader(raw[..]);
    var scratch: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "denied_host_mount_prefixes" {
            json::each_element(r) {
                let s = json::read_string(r, scratch);
                if s.len > 0 && host_path_matches_denied(host_path, s) { denied = true; }
            }
        } else {
            json::skip_value(r);
        }
    }
    if !json::finish(r) {
        err_out.append("fail-closed: invalid KRUN_POLICY_FILE JSON");
        emit_audit("policy_denied", machine_name, "denied", err_out[..]);
        return false;
    }
    if denied {
        err_out.append(krun_policy::verdict_reason(.DenyMountPrefix));
        emit_audit("policy_denied", machine_name, "denied", err_out[..]);
        return false;
    }
    return true;
}

fn parse_volume_arg(spec: const u8[:], out: VolumeSpec&) -> bool {
    out = VolumeSpec {};
    // Skip Windows drive-letter colon at index 1 (e.g. C:\ws:/mnt/ws:rw)
    let start_scan: i64 = if spec.len >= 3 && spec[1] == 58 && (spec[2] == 92 || spec[2] == 47) { 2 } else { 0 };
    var c1: i64 = -1;
    var c2: i64 = -1;
    for i in start_scan..spec.len {
        if spec[i] == 58 {
            if c1 < 0 { c1 = i; }
            else { c2 = i; }
        }
    }
    if c1 <= 0 { return false; }
    fs_set(out.host, spec[..c1]);
    if c2 > c1 {
        fs_set(out.guest, spec[(c1 + 1)..c2]);
        let mode = spec[(c2 + 1)..];
        if mode == "ro" { out.read_only = true; }
        else if mode == "rw" { out.read_only = false; }
        else { return false; }
    } else {
        fs_set(out.guest, spec[(c1 + 1)..]);
    }
    return out.guest.len > 0 && out.guest.buf[0] == 47;
}
