namespace krun_cri_gateway;

import std;
import os;
import json;
import domain.oci;
import domain.cri;
import domain.policy;
import infrastructure.posix;
import infrastructure.oci_store;
import infrastructure.linux_container;
import infrastructure.cri_net;
import infrastructure.cri_store;
import infrastructure.cri_stream;

// Unified DDD Application Service for Kubernetes CRI v1 (RuntimeService & ImageService)
// AND K3s/Kiri Docker Engine HTTP/1.1 compatibility over a single internal state machine.

let MAX_ACTIVE_PROXIES: i64 = 256;

struct ActiveProxy {
    used: bool = false,
    proto: i32 = 0,
    host_port: i32 = 0,
    handle: i64 = 0,
    sb_id: u8[64] = [0; 64],
    sb_id_len: i32 = 0,
}

root struct CriGateway {
    state_dir: u8[>..] = [],
    cidr: u8[>..] = [],
    cni_conf_dir: u8[>..] = [],
    cni_bin_dir: u8[>..] = [],
    stream_base_url: u8[>..] = [],
    max_log_bytes: i64 = 10485760,
    max_log_files: i32 = 5,
    use_userns: bool = false,
    net_u32: u32 = 0,
    prefix: i32 = 16,
    gw_ip: u8[>..] = [],
    seq: i64 = 1,
    ipam_used: u8[4096] = [0; 4096],
    proxies: ActiveProxy[MAX_ACTIVE_PROXIES] = [ActiveProxy {}; MAX_ACTIVE_PROXIES],
    policy: krun_policy::PolicyFlags = krun_policy::PolicyFlags {},
}

fn proxy_sb_eq(p: const ActiveProxy&, sb_id: const u8[:]) -> bool {
    if p.sb_id_len != sb_id.len { return false; }
    for i in sb_id.len { if p.sb_id[i] != sb_id[i] { return false; } }
    return true;
}

fn proxy_set_sb(p: ActiveProxy&, sb_id: const u8[:]) {
    let n = if sb_id.len > 64 { 64 } else { sb_id.len };
    p.sb_id_len = n as i32;
    for i in n { p.sb_id[i] = sb_id[i]; }
}

fn gw_port_in_use(gw: const CriGateway&, proto: i32, host_port: i32) -> bool {
    for i in MAX_ACTIVE_PROXIES {
        if gw.proxies[i].used && krun_cri::port_proto_conflict(gw.proxies[i].proto, gw.proxies[i].host_port, proto, host_port) {
            return true;
        }
    }
    return false;
}

fn gw_release_sandbox_ports(gw: CriGateway&, sb_id: const u8[:]) {
    for i in MAX_ACTIVE_PROXIES {
        if gw.proxies[i].used && proxy_sb_eq(gw.proxies[i], sb_id) {
            krun_cri_net::stop_port_forward_proto(gw.proxies[i].proto, gw.proxies[i].handle);
            gw.proxies[i] = ActiveProxy {};
        }
    }
}

fn parse_port_line(line: const u8[:], proto_out: i32&, hip_out: u8[>..]&, hport_out: i32&, cport_out: i32&) -> bool {
    proto_out = krun_cri::PORT_PROTO_TCP;
    hip_out.clear(); hport_out = 0; cport_out = 0;
    var t1: i64 = -1; var t2: i64 = -1; var t3: i64 = -1;
    for i in line.len {
        if line[i] == 9 {
            if t1 < 0 { t1 = i; }
            else if t2 < 0 { t2 = i; }
            else if t3 < 0 { t3 = i; break; }
        }
    }
    if t1 < 0 || t2 < 0 { return false; }
    if t3 >= 0 {
        // 4-field format: "proto\thost_ip\thost_port\tcontainer_port"
        let pr, pok = krun_linux_container::parse_dec_i32(line[..t1]);
        if !pok { return false; }
        proto_out = pr;
        hip_out.append(line[(t1 + 1)..t2]);
        let hp, hok = krun_linux_container::parse_dec_i32(line[(t2 + 1)..t3]);
        let cp, cok = krun_linux_container::parse_dec_i32(line[(t3 + 1)..]);
        if !hok || !cok { return false; }
        hport_out = hp; cport_out = cp;
        return true;
    }
    hip_out.append(line[..t1]);
    let hp, hok = krun_linux_container::parse_dec_i32(line[(t1 + 1)..t2]);
    let cp, cok = krun_linux_container::parse_dec_i32(line[(t2 + 1)..]);
    if !hok || !cok { return false; }
    hport_out = hp; cport_out = cp;
    return true;
}

fn gw_bind_sandbox_ports(gw: CriGateway&, sb: const krun_cri_store::SandboxRecord&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    var i: i64 = 0;
    while i < sb.ports_nul.len {
        var e = i;
        while e < sb.ports_nul.len && sb.ports_nul[e] != 0 { e += 1; }
        let entry = sb.ports_nul[i..e];
        i = e + 1;
        if entry.len == 0 { continue; }
        var proto: i32 = 0; var hip: u8[>..] = []; var hport: i32 = 0; var cport: i32 = 0;
        if !parse_port_line(entry, proto, hip, hport, cport) { continue; }
        if !krun_cri::validate_port_proto_mapping(proto, hport, cport) {
            gw_release_sandbox_ports(gw, sb.id[..]);
            err_out.append(str("invalid port mapping proto=", proto, " ", hport, " -> ", cport));
            return false;
        }
        if hport <= 0 { continue; }
        if gw_port_in_use(gw, proto, hport) {
            gw_release_sandbox_ports(gw, sb.id[..]);
            err_out.append(str("hostPort already allocated: ", hport));
            return false;
        }
        if krun_posix::is_linux() {
            let h = krun_cri_net::start_port_forward_proto(proto, hip[..], hport, sb.pod_ip[..], cport, err_out);
            if h <= 0 {
                gw_release_sandbox_ports(gw, sb.id[..]);
                return false;
            }
            var slot: i64 = -1;
            for k in MAX_ACTIVE_PROXIES { if !gw.proxies[k].used { slot = k; break; } }
            if slot < 0 {
                krun_cri_net::stop_port_forward_proto(proto, h);
                gw_release_sandbox_ports(gw, sb.id[..]);
                err_out.append("port proxy table exhausted");
                return false;
            }
            gw.proxies[slot].used = true;
            gw.proxies[slot].proto = proto;
            gw.proxies[slot].host_port = hport;
            gw.proxies[slot].handle = h;
            proxy_set_sb(gw.proxies[slot], sb.id[..]);
        }
    }
    return true;
}

// Initialize gateway, Linux bridge `krun0`, and reconcile persisted state after crash/restart.
fn gw_init(gw: CriGateway&, state_dir: const u8[:], cidr: const u8[:], err_out: u8[>..]&) -> bool {
    err_out.clear();
    gw.state_dir.clear(); gw.state_dir.append(state_dir);
    gw.cidr.clear(); gw.cidr.append(if cidr.len > 0 { cidr } else { "10.88.0.0/16" });
    gw.policy = krun_policy::PolicyFlags {};
    for i in 4096 { gw.ipam_used[i] = 0; }
    for i in MAX_ACTIVE_PROXIES { gw.proxies[i] = ActiveProxy {}; }
    let _ = os::make_dir_all(state_dir);

    if !krun_cri_net::ensure_pod_bridge(gw.cidr[..], gw.net_u32, gw.prefix, gw.gw_ip, err_out) {
        return false;
    }

    // Reconcile persisted sandboxes & containers (crash recovery + orphan cleanup)
    var sb_ids: u8[>..] = [];
    krun_cri_store::list_sandbox_ids(state_dir, sb_ids);
    var p: i64 = 0;
    while p < sb_ids.len {
        var e = p;
        while e < sb_ids.len && sb_ids[e] != 0 { e += 1; }
        let sid = sb_ids[p..e];
        p = e + 1;
        if sid.len == 0 { continue; }
        var sb = krun_cri_store::SandboxRecord {};
        if krun_cri_store::load_sandbox(state_dir, sid, sb) {
            if sb.state == .SandboxReady {
                if sb.ipam_slot >= 0 && sb.ipam_slot < 4096 { gw.ipam_used[sb.ipam_slot] = 1; }
                var perr: u8[>..] = [];
                let _ = gw_bind_sandbox_ports(gw, sb, perr);
            } else {
                // Ensure any leftover netns/veth from crashed teardown is cleaned up
                if sb.netns_path.len > 0 || sb.veth_name.len > 0 {
                    krun_cri_net::teardown_sandbox_network(sb.netns_path[..], sb.veth_name[..],
                        sb.pod_ip[..], gw.cidr[..], sb.net_mode[..] == "offline");
                    sb.netns_path.clear(); sb.veth_name.clear();
                    let _ = krun_cri_store::save_sandbox(state_dir, sb);
                }
            }
        }
    }

    var c_ids: u8[>..] = [];
    krun_cri_store::list_container_ids(state_dir, c_ids);
    p = 0;
    while p < c_ids.len {
        var e = p;
        while e < c_ids.len && c_ids[e] != 0 { e += 1; }
        let cid = c_ids[p..e];
        p = e + 1;
        if cid.len == 0 { continue; }
        var c = krun_cri_store::ContainerRecord {};
        if krun_cri_store::load_container(state_dir, cid, c) {
            let _ = krun_cri_store::refresh_container_status(state_dir, c);
            // Orphan cleanup: if container's sandbox no longer exists, stop & remove container
            var sb_chk = krun_cri_store::SandboxRecord {};
            if c.sandbox_id.len > 0 && !krun_cri_store::load_sandbox(state_dir, c.sandbox_id[..], sb_chk) {
                krun_linux_container::stop_container(c.id[..], c.pid, c.mon_pid, 2);
                krun_linux_container::cleanup_container_rootfs(state_dir, c.id[..], c.uses_overlay);
                krun_cri_store::delete_container_file(state_dir, c.id[..]);
            }
        }
    }
    return true;
}

fn count_sandbox_containers(state_dir: const u8[:], sb_id: const u8[:]) -> i32 {
    var c_ids: u8[>..] = [];
    krun_cri_store::list_container_ids(state_dir, c_ids);
    var cnt: i32 = 0;
    var p: i64 = 0;
    while p < c_ids.len {
        var e = p;
        while e < c_ids.len && c_ids[e] != 0 { e += 1; }
        let cid = c_ids[p..e];
        p = e + 1;
        var c = krun_cri_store::ContainerRecord {};
        if cid.len > 0 && krun_cri_store::load_container(state_dir, cid, c) {
            if c.sandbox_id[..] == sb_id && c.state != .ContainerRemoved {
                cnt += 1;
            }
        }
    }
    return cnt;
}

// ── Core Unified Lifecycle Operations (Called by BOTH CRI v1 gRPC AND Docker/Kiri HTTP/1.1) ──

fn gw_run_pod_sandbox(gw: CriGateway&, sb_in: krun_cri_store::SandboxRecord&,
                      sb_id_out: u8[>..]&, err_out: u8[>..]&) -> bool {
    err_out.clear(); sb_id_out.clear();
    gw.seq += 1;
    krun_cri_store::gen_hex_id(if sb_in.name.len > 0 { sb_in.name[..] } else { "pod" }, gw.seq, sb_in.id);
    sb_in.state = .SandboxReady;
    sb_in.created_at_ns = krun_cri_store::wall_now_ns();
    if sb_in.hostname.len == 0 {
        if sb_in.name.len > 0 { sb_in.hostname.append(sb_in.name[..]); }
        else { sb_in.hostname.append("krun-pod"); }
    }

    let cap = krun_cri::ipam_host_capacity(gw.prefix);
    let slot = krun_cri::ipam_alloc_slot(gw.ipam_used[..], cap);
    if slot < 0 {
        err_out.append("Pod CIDR IPAM pool exhausted");
        return false;
    }
    let ip_u32, ip_ok = krun_cri::ipam_slot_to_ipv4(gw.net_u32, gw.prefix, slot);
    if !ip_ok {
        let _ = krun_cri::ipam_release_slot(gw.ipam_used[..], slot);
        err_out.append("failed computing Pod IPv4 address");
        return false;
    }
    var cni_conf_check: u8[>..] = [];
    if gw.cni_conf_dir.len > 0 && krun_cri_net::find_cni_conf_file(gw.cni_conf_dir[..], cni_conf_check) {
        if !krun_cri_net::cni_setup_sandbox(gw.cni_conf_dir[..], gw.cni_bin_dir[..], sb_in.id[..],
                                            sb_in.netns_path, sb_in.pod_ip, err_out)
        {
            let _ = krun_cri::ipam_release_slot(gw.ipam_used[..], slot);
            return false;
        }
        sb_in.cni_used = true;
        let _ = krun_cri::ipam_release_slot(gw.ipam_used[..], slot);
        sb_in.ipam_slot = -1;
    } else {
        sb_in.ipam_slot = slot;
        krun_cri::format_ipv4(ip_u32, sb_in.pod_ip);
        if !krun_cri_net::setup_sandbox_network(
            sb_in.id[..], sb_in.pod_ip[..], gw.gw_ip[..], gw.cidr[..], gw.prefix,
            sb_in.net_mode[..], sb_in.netns_path, sb_in.veth_name, err_out)
        {
            let _ = krun_cri::ipam_release_slot(gw.ipam_used[..], slot);
            return false;
        }
    }

    if !gw_bind_sandbox_ports(gw, sb_in, err_out) {
        if sb_in.cni_used {
            krun_cri_net::cni_teardown_sandbox(gw.cni_conf_dir[..], gw.cni_bin_dir[..], sb_in.id[..], sb_in.netns_path[..]);
        } else {
            krun_cri_net::teardown_sandbox_network(sb_in.netns_path[..], sb_in.veth_name[..],
                sb_in.pod_ip[..], gw.cidr[..], sb_in.net_mode[..] == "offline");
            if sb_in.ipam_slot >= 0 { let _ = krun_cri::ipam_release_slot(gw.ipam_used[..], sb_in.ipam_slot); }
        }
        return false;
    }

    if !krun_cri_store::save_sandbox(gw.state_dir[..], sb_in) {
        gw_release_sandbox_ports(gw, sb_in.id[..]);
        if sb_in.cni_used {
            krun_cri_net::cni_teardown_sandbox(gw.cni_conf_dir[..], gw.cni_bin_dir[..], sb_in.id[..], sb_in.netns_path[..]);
        } else {
            krun_cri_net::teardown_sandbox_network(sb_in.netns_path[..], sb_in.veth_name[..],
                sb_in.pod_ip[..], gw.cidr[..], sb_in.net_mode[..] == "offline");
            if sb_in.ipam_slot >= 0 { let _ = krun_cri::ipam_release_slot(gw.ipam_used[..], sb_in.ipam_slot); }
        }
        err_out.append("failed persisting PodSandbox state");
        return false;
    }
    sb_id_out.append(sb_in.id[..]);
    krun_cri_store::append_audit_event(gw.state_dir[..], "RunPodSandbox", sb_in.id[..], sb_in.pod_ip[..]);
    return true;
}

fn gw_stop_pod_sandbox(gw: CriGateway&, sb_id_query: const u8[:], err_out: u8[>..]&) -> bool {
    err_out.clear();
    var all_ids: u8[>..] = [];
    krun_cri_store::list_sandbox_ids(gw.state_dir[..], all_ids);
    var sb_id: u8[>..] = [];
    if !krun_cri_store::resolve_id_prefix(all_ids[..], sb_id_query, sb_id) {
        return true; // CRI StopPodSandbox is idempotent if not found
    }
    var sb = krun_cri_store::SandboxRecord {};
    if !krun_cri_store::load_sandbox(gw.state_dir[..], sb_id[..], sb) { return true; }

    // Stop all running containers in this sandbox first
    var c_ids: u8[>..] = [];
    krun_cri_store::list_container_ids(gw.state_dir[..], c_ids);
    var p: i64 = 0;
    while p < c_ids.len {
        var e = p;
        while e < c_ids.len && c_ids[e] != 0 { e += 1; }
        let cid = c_ids[p..e];
        p = e + 1;
        var c = krun_cri_store::ContainerRecord {};
        if cid.len > 0 && krun_cri_store::load_container(gw.state_dir[..], cid, c) && c.sandbox_id[..] == sb.id[..] {
            if c.state == .ContainerRunning {
                krun_linux_container::stop_container(c.id[..], c.pid, c.mon_pid, 5);
                var code: i32 = 0;
                if krun_linux_container::read_exit_code(gw.state_dir[..], c.id[..], code) { c.exit_code = code; }
                c.state = .ContainerExited;
                c.finished_at_ns = krun_cri_store::wall_now_ns();
                c.pid = 0;
                let _ = krun_cri_store::save_container(gw.state_dir[..], c);
            }
        }
    }

    let next_st, ok = krun_cri::sandbox_transition(sb.state, 1, 0, false);
    if ok { sb.state = next_st; }
    gw_release_sandbox_ports(gw, sb.id[..]);
    if sb.cni_used {
        krun_cri_net::cni_teardown_sandbox(gw.cni_conf_dir[..], gw.cni_bin_dir[..], sb.id[..], sb.netns_path[..]);
    } else {
        krun_cri_net::teardown_sandbox_network(sb.netns_path[..], sb.veth_name[..],
            sb.pod_ip[..], gw.cidr[..], sb.net_mode[..] == "offline");
    }
    sb.netns_path.clear(); sb.veth_name.clear();
    if sb.ipam_slot >= 0 {
        let _ = krun_cri::ipam_release_slot(gw.ipam_used[..], sb.ipam_slot);
        sb.ipam_slot = -1;
    }
    let _ = krun_cri_store::save_sandbox(gw.state_dir[..], sb);
    krun_cri_store::append_audit_event(gw.state_dir[..], "StopPodSandbox", sb.id[..], "stopped");
    return true;
}

fn gw_remove_pod_sandbox(gw: CriGateway&, sb_id_query: const u8[:], err_out: u8[>..]&) -> bool {
    err_out.clear();
    var all_ids: u8[>..] = [];
    krun_cri_store::list_sandbox_ids(gw.state_dir[..], all_ids);
    var sb_id: u8[>..] = [];
    if !krun_cri_store::resolve_id_prefix(all_ids[..], sb_id_query, sb_id) {
        return true; // Idempotent per CRI spec
    }
    var sb = krun_cri_store::SandboxRecord {};
    if !krun_cri_store::load_sandbox(gw.state_dir[..], sb_id[..], sb) { return true; }

    // Per CRI spec, RemovePodSandbox stops & removes any remaining containers in the sandbox (explicit cascade)
    if sb.state == .SandboxReady {
        let _ = gw_stop_pod_sandbox(gw, sb.id[..], err_out);
        let _ = krun_cri_store::load_sandbox(gw.state_dir[..], sb.id[..], sb);
    }
    var c_ids: u8[>..] = [];
    krun_cri_store::list_container_ids(gw.state_dir[..], c_ids);
    var p: i64 = 0;
    while p < c_ids.len {
        var e = p;
        while e < c_ids.len && c_ids[e] != 0 { e += 1; }
        let cid = c_ids[p..e];
        p = e + 1;
        var c = krun_cri_store::ContainerRecord {};
        if cid.len > 0 && krun_cri_store::load_container(gw.state_dir[..], cid, c) && c.sandbox_id[..] == sb.id[..] {
            krun_linux_container::stop_container(c.id[..], c.pid, c.mon_pid, 2);
            krun_linux_container::cleanup_container_rootfs(gw.state_dir[..], c.id[..], c.uses_overlay);
            krun_cri_store::delete_container_file(gw.state_dir[..], c.id[..]);
        }
    }
    let live = count_sandbox_containers(gw.state_dir[..], sb.id[..]);
    let _, tok = krun_cri::sandbox_transition(sb.state, 2, live, true);
    if !tok {
        err_out.append("illegal PodSandbox removal transition");
        return false;
    }
    gw_release_sandbox_ports(gw, sb.id[..]);
    if sb.ipam_slot >= 0 { let _ = krun_cri::ipam_release_slot(gw.ipam_used[..], sb.ipam_slot); }
    krun_cri_store::delete_sandbox_file(gw.state_dir[..], sb.id[..]);
    krun_cri_store::append_audit_event(gw.state_dir[..], "RemovePodSandbox", sb.id[..], "removed");
    return true;
}

fn gw_create_container(gw: CriGateway&, sb_id_query: const u8[:],
                       image_ref: const u8[:], name: const u8[:], attempt: u32,
                       ov_ep_nul: const u8[:], ov_cmd_nul: const u8[:],
                       rt_env_nul: const u8[:], rt_workdir: const u8[:], rt_user: const u8[:],
                       binds_nul: const u8[:], extra_hosts_nul: const u8[:],
                       log_path_rel: const u8[:], labels_nul: const u8[:], annotations_nul: const u8[:],
                       no_new_privs: bool, pids_max: i64, mem_max: i64,
                       cid_out: u8[>..]&, err_out: u8[>..]&,
                       cpu_quota: i64 = 0, cpu_period: i64 = 100000, readonly_rootfs: bool = false) -> bool {
    err_out.clear(); cid_out.clear();
    var all_sbs: u8[>..] = [];
    krun_cri_store::list_sandbox_ids(gw.state_dir[..], all_sbs);
    var sb_id: u8[>..] = [];
    if !krun_cri_store::resolve_id_prefix(all_sbs[..], sb_id_query, sb_id) {
        err_out.append(str("PodSandbox not found: ", sb_id_query));
        return false;
    }
    var sb = krun_cri_store::SandboxRecord {};
    if !krun_cri_store::load_sandbox(gw.state_dir[..], sb_id[..], sb) {
        err_out.append("cannot load PodSandbox");
        return false;
    }
    if !krun_cri::can_create_container_in_sandbox(sb.state) {
        err_out.append("cannot create container in non-READY PodSandbox");
        return false;
    }

    // Lookup image in local store (CRI expects PullImage beforehand, or auto-pull if absent? Check store first)
    var img = krun_oci_store::OciImageRecord {};
    if !krun_oci_store::image_store_find(gw.state_dir[..], image_ref, img) {
        err_out.append(str("image not found: ", image_ref));
        return false;
    }

    // Validate all bind mounts fail-closed via domain guards
    var bp: i64 = 0;
    while bp < binds_nul.len {
        var be = bp;
        while be < binds_nul.len && binds_nul[be] != 0 { be += 1; }
        let bentry = binds_nul[bp..be];
        bp = be + 1;
        if bentry.len == 0 { continue; }
        var t1: i64 = -1; var t2: i64 = -1;
        for i in bentry.len {
            if bentry[i] == 9 { if t1 < 0 { t1 = i; } else if t2 < 0 { t2 = i; break; } }
        }
        if t1 <= 0 { err_out.append("malformed bind mount spec"); return false; }
        let hsrc = bentry[..t1];
        let cdst = if t2 > t1 { bentry[(t1 + 1)..t2] } else { bentry[(t1 + 1)..] };
        if !krun_cri::validate_host_bind_path(hsrc) || !krun_oci::validate_oci_mount_dest(cdst) {
            err_out.append(str("unsafe bind mount rejected fail-closed: ", hsrc, " -> ", cdst));
            return false;
        }
    }

    // Validate runtime env entries
    var ep: i64 = 0;
    while ep < rt_env_nul.len {
        var ee = ep;
        while ee < rt_env_nul.len && rt_env_nul[ee] != 0 { ee += 1; }
        if ee > ep && !krun_cri::validate_env_entry(rt_env_nul[ep..ee]) {
            err_out.append("invalid environment variable entry rejected");
            return false;
        }
        ep = ee + 1;
    }

    var c = krun_cri_store::ContainerRecord {};
    gw.seq += 1;
    krun_cri_store::gen_hex_id(if name.len > 0 { name } else { image_ref }, gw.seq, c.id);
    c.sandbox_id.append(sb.id[..]);
    c.name.append(if name.len > 0 { name } else { c.id[..12] });
    c.attempt = attempt;
    c.image_ref.append(image_ref);
    c.image_id.append(img.digest[..]);
    c.state = .ContainerCreated;
    c.created_at_ns = krun_cri_store::wall_now_ns();
    if !krun_cri::validate_cgroup_resources(mem_max, cpu_quota, cpu_period, pids_max) {
        err_out.append("invalid cgroup resource limits rejected");
        return false;
    }
    c.no_new_privs = no_new_privs;
    c.readonly_rootfs = readonly_rootfs;
    c.pids_max = if pids_max > 0 { pids_max } else { 512 };
    c.mem_max = mem_max;
    c.cpu_quota = cpu_quota;
    c.cpu_period = if cpu_period > 0 { cpu_period } else { 100000 };

    // Merge image Entrypoint/Cmd with runtime overrides using pure domain rules
    let argc = krun_oci::merge_oci_command_nul(img.entrypoint_nul[..], img.cmd_nul[..],
                                               ov_ep_nul, ov_cmd_nul, c.argv_nul);
    if argc == 0 {
        c.argv_nul.append("/bin/sh"); c.argv_nul.push(0);
    }

    // Merge image Env with runtime Env (ensure PATH exists)
    let _ = krun_oci::merge_oci_env_nul(img.env_nul[..], rt_env_nul, c.env_nul);
    // Check if PATH is present; if not, append default PATH
    var has_path = false;
    var ei: i64 = 0;
    while ei < c.env_nul.len {
        var eend = ei;
        while eend < c.env_nul.len && c.env_nul[eend] != 0 { eend += 1; }
        if eend - ei >= 5 && c.env_nul[ei..(ei + 5)] == "PATH=" { has_path = true; break; }
        ei = eend + 1;
    }
    if !has_path {
        c.env_nul.append("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
        c.env_nul.push(0);
    }

    if rt_workdir.len > 0 { c.workdir.append(rt_workdir); }
    else if img.working_dir.len > 0 { c.workdir.append(img.working_dir[..]); }
    else { c.workdir.append("/"); }

    if rt_user.len > 0 { c.user_spec.append(rt_user); }
    else if img.user.len > 0 { c.user_spec.append(img.user[..]); }

    c.binds_nul.append(binds_nul);
    c.extra_hosts_nul.append(extra_hosts_nul);
    c.labels_nul.append(labels_nul);
    c.annotations_nul.append(annotations_nul);

    // Resolve CRI log_path: <sb.log_directory>/<log_path_rel> or <state_dir>/logs/<cid>.log
    if sb.log_directory.len > 0 && log_path_rel.len > 0 {
        if log_path_rel[0] == 47 { c.log_path.append(log_path_rel); }
        else { krun_posix::join_path(sb.log_directory[..], log_path_rel, c.log_path); }
    } else if log_path_rel.len > 0 && log_path_rel[0] == 47 {
        c.log_path.append(log_path_rel);
    } else {
        krun_posix::join_path(gw.state_dir[..], str("logs/", c.id[..], ".log"), c.log_path);
    }

    // Prepare isolated per-container overlayfs rootfs on Linux
    if krun_posix::is_linux() {
        if !krun_linux_container::prepare_container_rootfs(
            gw.state_dir[..], c.id[..], img.rootfs_dir[..], c.rootfs_merged, c.uses_overlay, err_out)
        {
            return false;
        }
    }

    if !krun_cri_store::save_container(gw.state_dir[..], c) {
        if krun_posix::is_linux() {
            krun_linux_container::cleanup_container_rootfs(gw.state_dir[..], c.id[..], c.uses_overlay);
        }
        err_out.append("failed persisting ContainerRecord");
        return false;
    }
    cid_out.append(c.id[..]);
    krun_cri_store::append_audit_event(gw.state_dir[..], "CreateContainer", c.id[..], image_ref);
    return true;
}

fn gw_start_container(gw: CriGateway&, cid_query: const u8[:], err_out: u8[>..]&) -> bool {
    err_out.clear();
    var all_cs: u8[>..] = [];
    krun_cri_store::list_container_ids(gw.state_dir[..], all_cs);
    var cid: u8[>..] = [];
    if !krun_cri_store::resolve_id_prefix(all_cs[..], cid_query, cid) {
        err_out.append(str("container not found: ", cid_query));
        return false;
    }
    var c = krun_cri_store::ContainerRecord {};
    if !krun_cri_store::load_container(gw.state_dir[..], cid[..], c) {
        err_out.append("cannot load container state");
        return false;
    }
    let next_st, ok = krun_cri::container_transition(c.state, 1);
    if !ok {
        err_out.append("container is not in CREATED state");
        return false;
    }
    var sb = krun_cri_store::SandboxRecord {};
    if !krun_cri_store::load_sandbox(gw.state_dir[..], c.sandbox_id[..], sb) || sb.state != .SandboxReady {
        err_out.append("PodSandbox not READY");
        return false;
    }

    var spec = krun_linux_container::ContainerStartSpec {};
    spec.cid.append(c.id[..]);
    spec.rootfs_merged.append(c.rootfs_merged[..]);
    spec.netns_path.append(sb.netns_path[..]);
    spec.hostname.append(sb.hostname[..]);
    spec.pod_ip.append(sb.pod_ip[..]);
    spec.workdir.append(c.workdir[..]);
    spec.user_spec.append(c.user_spec[..]);
    spec.argv_nul.append(c.argv_nul[..]);
    spec.env_nul.append(c.env_nul[..]);
    spec.binds_nul.append(c.binds_nul[..]);
    spec.extra_hosts_nul.append(c.extra_hosts_nul[..]);
    spec.log_path.append(c.log_path[..]);
    spec.pids_max = c.pids_max;
    spec.mem_max = c.mem_max;
    spec.cpu_quota = c.cpu_quota;
    spec.cpu_period = c.cpu_period;
    spec.max_log_bytes = gw.max_log_bytes;
    spec.max_log_files = gw.max_log_files;
    spec.no_new_privs = c.no_new_privs;
    spec.readonly_rootfs = c.readonly_rootfs;
    spec.use_userns = gw.use_userns;

    var pid: i32 = 0;
    var mon_pid: i32 = 0;
    if !krun_linux_container::start_container(gw.state_dir[..], spec, pid, mon_pid, err_out) {
        return false;
    }
    c.state = next_st;
    c.pid = pid;
    c.mon_pid = mon_pid;
    c.started_at_ns = krun_cri_store::wall_now_ns();
    let _ = krun_cri_store::save_container(gw.state_dir[..], c);
    krun_cri_store::append_audit_event(gw.state_dir[..], "StartContainer", c.id[..], str("pid=", pid));
    return true;
}

fn gw_stop_container(gw: CriGateway&, cid_query: const u8[:], timeout_sec: i32, err_out: u8[>..]&) -> bool {
    err_out.clear();
    var all_cs: u8[>..] = [];
    krun_cri_store::list_container_ids(gw.state_dir[..], all_cs);
    var cid: u8[>..] = [];
    if !krun_cri_store::resolve_id_prefix(all_cs[..], cid_query, cid) { return true; }
    var c = krun_cri_store::ContainerRecord {};
    if !krun_cri_store::load_container(gw.state_dir[..], cid[..], c) { return true; }
    let _ = krun_cri_store::refresh_container_status(gw.state_dir[..], c);
    if c.state == .ContainerRunning {
        krun_linux_container::stop_container(c.id[..], c.pid, c.mon_pid, if timeout_sec >= 0 { timeout_sec } else { 10 });
        var code: i32 = 0;
        var oom = false;
        if krun_linux_container::read_exit_code_and_oom(gw.state_dir[..], c.id[..], code, oom) {
            c.exit_code = code;
            c.oom_killed = oom;
        }
        let next_st, _ = krun_cri::container_transition(c.state, 2);
        c.state = next_st;
        c.finished_at_ns = krun_cri_store::wall_now_ns();
        c.pid = 0;
        let _ = krun_cri_store::save_container(gw.state_dir[..], c);
    }
    krun_cri_store::append_audit_event(gw.state_dir[..], "StopContainer", c.id[..], str("exit=", c.exit_code));
    return true;
}

fn gw_remove_container(gw: CriGateway&, cid_query: const u8[:], force: bool, err_out: u8[>..]&) -> bool {
    err_out.clear();
    var all_cs: u8[>..] = [];
    krun_cri_store::list_container_ids(gw.state_dir[..], all_cs);
    var cid: u8[>..] = [];
    if !krun_cri_store::resolve_id_prefix(all_cs[..], cid_query, cid) { return true; }
    var c = krun_cri_store::ContainerRecord {};
    if !krun_cri_store::load_container(gw.state_dir[..], cid[..], c) { return true; }
    let _ = krun_cri_store::refresh_container_status(gw.state_dir[..], c);
    if c.state == .ContainerRunning {
        if !force {
            err_out.append("cannot remove running container without stopping first");
            return false;
        }
        let _ = gw_stop_container(gw, c.id[..], 3, err_out);
        let _ = krun_cri_store::load_container(gw.state_dir[..], c.id[..], c);
    }
    let _, ok = krun_cri::container_transition(c.state, 3);
    if !ok { err_out.append("illegal container removal transition"); return false; }
    krun_linux_container::cleanup_container_rootfs(gw.state_dir[..], c.id[..], c.uses_overlay);
    krun_cri_store::delete_container_file(gw.state_dir[..], c.id[..]);
    krun_cri_store::append_audit_event(gw.state_dir[..], "RemoveContainer", c.id[..], "removed");
    return true;
}

fn gw_exec_sync(gw: CriGateway&, cid_query: const u8[:], argv_nul: const u8[:], env_nul: const u8[:],
                timeout_sec: i64, stdout_out: u8[>..]&, stderr_out: u8[>..]&,
                exit_code_out: i32&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    var all_cs: u8[>..] = [];
    krun_cri_store::list_container_ids(gw.state_dir[..], all_cs);
    var cid: u8[>..] = [];
    if !krun_cri_store::resolve_id_prefix(all_cs[..], cid_query, cid) {
        err_out.append(str("container not found: ", cid_query));
        return false;
    }
    var c = krun_cri_store::ContainerRecord {};
    if !krun_cri_store::load_container(gw.state_dir[..], cid[..], c) {
        err_out.append("cannot load container");
        return false;
    }
    let _ = krun_cri_store::refresh_container_status(gw.state_dir[..], c);
    if c.state != .ContainerRunning || c.pid <= 0 {
        err_out.append("container is not running");
        return false;
    }
    return krun_linux_container::exec_in_container(
        c.pid, c.workdir[..], argv_nul, env_nul, timeout_sec,
        stdout_out, stderr_out, exit_code_out, err_out);
}

// ── Protobuf v3 CRI v1 Helpers & RPC Dispatcher ──

fn pb_read_kv_entry(buf: const u8[:], start: i64, end: i64, k_out: u8[>..]&, v_out: u8[>..]&) -> bool {
    k_out.clear(); v_out.clear();
    var pos = start;
    while pos < end {
        let f, wt, np, ok = krun_cri::pb_read_tag(buf, pos, end);
        if !ok { return false; }
        pos = np;
        if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
            let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(buf, pos, end);
            if !ok2 { return false; }
            k_out.append(buf[s..(s + l)]);
            pos = n2;
        } else if f == 2 && wt == krun_cri::PB_WIRE_BYTES {
            let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(buf, pos, end);
            if !ok2 { return false; }
            v_out.append(buf[s..(s + l)]);
            pos = n2;
        } else {
            let n2, ok2 = krun_cri::pb_skip_field(buf, pos, end, wt, 2);
            if !ok2 { return false; }
            pos = n2;
        }
    }
    return true;
}

fn pb_read_image_spec(buf: const u8[:], start: i64, end: i64, img_out: u8[>..]&) -> bool {
    img_out.clear();
    var pos = start;
    while pos < end {
        let f, wt, np, ok = krun_cri::pb_read_tag(buf, pos, end);
        if !ok { return false; }
        pos = np;
        if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
            let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(buf, pos, end);
            if !ok2 { return false; }
            img_out.append(buf[s..(s + l)]);
            pos = n2;
        } else {
            let n2, ok2 = krun_cri::pb_skip_field(buf, pos, end, wt, 2);
            if !ok2 { return false; }
            pos = n2;
        }
    }
    return true;
}

fn pb_write_nul_map(out: u8[>..]&, field_num: u32, kv_nul: const u8[:]) {
    var i: i64 = 0;
    while i < kv_nul.len {
        var e = i;
        while e < kv_nul.len && kv_nul[e] != 0 { e += 1; }
        let entry = kv_nul[i..e];
        i = e + 1;
        let kl = krun_oci::env_key_len(entry);
        if kl > 0 {
            krun_cri::pb_write_kv_entry(out, field_num, entry[..kl], entry[(kl + 1)..]);
        }
    }
}

fn pb_encode_image(img: const krun_oci_store::OciImageRecord&, out: u8[>..]&) {
    out.clear();
    krun_cri::pb_write_string_field(out, 1, img.digest[..]);
    var i: i64 = 0;
    while i < img.tags_nul.len {
        var e = i;
        while e < img.tags_nul.len && img.tags_nul[e] != 0 { e += 1; }
        if e > i { krun_cri::pb_write_string_field(out, 2, img.tags_nul[i..e]); }
        i = e + 1;
    }
    krun_cri::pb_write_string_field(out, 3, img.digest[..]);
    krun_cri::pb_write_varint_field(out, 4, img.size_bytes as u64);
}

fn pb_encode_sandbox_metadata(sb: const krun_cri_store::SandboxRecord&, out: u8[>..]&) {
    out.clear();
    krun_cri::pb_write_string_field(out, 1, sb.name[..]);
    krun_cri::pb_write_string_field(out, 2, sb.uid[..]);
    krun_cri::pb_write_string_field(out, 3, sb.ns[..]);
    krun_cri::pb_write_varint_field(out, 4, sb.attempt);
}

fn pb_encode_container_metadata(c: const krun_cri_store::ContainerRecord&, out: u8[>..]&) {
    out.clear();
    krun_cri::pb_write_string_field(out, 1, c.name[..]);
    krun_cri::pb_write_varint_field(out, 2, c.attempt);
}

fn label_filter_matches(have_nul: const u8[:], want_nul: const u8[:]) -> bool {
    if want_nul.len == 0 { return true; }
    var i: i64 = 0;
    while i < want_nul.len {
        var e = i;
        while e < want_nul.len && want_nul[e] != 0 { e += 1; }
        if e > i && !krun_oci_store::nul_contains_item(have_nul, want_nul[i..e]) {
            return false;
        }
        i = e + 1;
    }
    return true;
}

// Safe ImageGC: only deletes images with zero container references (checked via domain can_gc_image).
fn gw_gc_images(gw: const CriGateway&) -> i32 {
    var imgs: u8[>..] = [];
    krun_oci_store::image_store_list_hexes(gw.state_dir[..], imgs);
    var cids: u8[>..] = [];
    krun_cri_store::list_container_ids(gw.state_dir[..], cids);
    var removed: i32 = 0;
    var p: i64 = 0;
    while p < imgs.len {
        var e = p;
        while e < imgs.len && imgs[e] != 0 { e += 1; }
        let hex = imgs[p..e];
        p = e + 1;
        if hex.len == 0 { continue; }
        let dig = str("sha256:", hex);
        var refs: i32 = 0;
        var cp: i64 = 0;
        while cp < cids.len {
            var ce = cp;
            while ce < cids.len && cids[ce] != 0 { ce += 1; }
            var c = krun_cri_store::ContainerRecord {};
            if ce > cp && krun_cri_store::load_container(gw.state_dir[..], cids[cp..ce], c) {
                if c.image_id[..] == dig[..] || c.image_id[..] == hex { refs += 1; }
            }
            cp = ce + 1;
        }
        if krun_cri::can_gc_image(refs, false, false) {
            if krun_oci_store::image_store_remove(gw.state_dir[..], dig[..]) {
                removed += 1;
            }
        }
    }
    return removed;
}

// Dispatch a single CRI v1 gRPC request (`:path` + protobuf payload).
// Returns `(grpc_status, grpc_msg, resp_pb)`.
fn gw_handle_cri_rpc(gw: CriGateway&, stoks: krun_cri_stream::StreamTokenTable&,
                     path: const u8[:], req: const u8[:],
                     resp_out: u8[>..]&, err_msg_out: u8[>..]&) -> i32 {
    resp_out.clear();
    err_msg_out.clear();

    // 1. RuntimeService/Version
    if path == "/runtime.v1.RuntimeService/Version" {
        krun_cri::pb_write_string_field(resp_out, 1, "0.1.0");
        krun_cri::pb_write_string_field(resp_out, 2, "krun");
        krun_cri::pb_write_string_field(resp_out, 3, "2.0.0-k");
        krun_cri::pb_write_string_field(resp_out, 4, "v1");
        return 0;
    }

    // 2. RuntimeService/Status
    if path == "/runtime.v1.RuntimeService/Status" {
        var c1: u8[>..] = [];
        krun_cri::pb_write_string_field(c1, 1, "RuntimeReady");
        krun_cri::pb_write_bool_field(c1, 2, true);
        var c2: u8[>..] = [];
        krun_cri::pb_write_string_field(c2, 1, "NetworkReady");
        krun_cri::pb_write_bool_field(c2, 2, true);
        var st: u8[>..] = [];
        krun_cri::pb_write_submsg_always(st, 1, c1[..]);
        krun_cri::pb_write_submsg_always(st, 1, c2[..]);
        krun_cri::pb_write_submsg_always(resp_out, 1, st[..]);
        return 0;
    }

    // 3. ImageService/PullImage
    if path == "/runtime.v1.ImageService/PullImage" {
        var img_ref: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { err_msg_out.append("malformed PullImageRequest"); return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 || !pb_read_image_spec(req, s, s + l, img_ref) { err_msg_out.append("invalid ImageSpec"); return 3; }
                pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { err_msg_out.append("malformed PullImageRequest field"); return 3; }
                pos = n2;
            }
        }
        if img_ref.len == 0 { err_msg_out.append("empty image reference"); return 3; }
        var img = krun_oci_store::OciImageRecord {};
        // If local-only tag already imported (e.g. kspace-backend:dev), reuse without remote pull if pull fails
        if !krun_oci_store::image_store_pull(gw.state_dir[..], img_ref[..], false, img, err_msg_out) {
            if !krun_oci_store::image_store_find(gw.state_dir[..], img_ref[..], img) {
                return 2; // UNKNOWN
            }
            err_msg_out.clear();
        }
        krun_cri::pb_write_string_field(resp_out, 1, img.digest[..]);
        krun_cri_store::append_audit_event(gw.state_dir[..], "PullImage", img.digest[..], img_ref[..]);
        return 0;
    }

    // 4. ImageService/ListImages
    if path == "/runtime.v1.ImageService/ListImages" {
        var filter_img: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { err_msg_out.append("malformed ListImagesRequest"); return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                // ImageFilter.image (field 1)
                var fp = s;
                while fp < s + l {
                    let ff, fwt, fnp, fok = krun_cri::pb_read_tag(req, fp, s + l);
                    if !fok { break; }
                    fp = fnp;
                    if ff == 1 && fwt == krun_cri::PB_WIRE_BYTES {
                        let is0, il, in2, iok = krun_cri::pb_read_bytes_range(req, fp, s + l);
                        if iok { let _ = pb_read_image_spec(req, is0, is0 + il, filter_img); fp = in2; }
                        else { break; }
                    } else {
                        let fn2, _ = krun_cri::pb_skip_field(req, fp, s + l, fwt, 2);
                        fp = fn2;
                    }
                }
                pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        if filter_img.len > 0 {
            var img = krun_oci_store::OciImageRecord {};
            if krun_oci_store::image_store_find(gw.state_dir[..], filter_img[..], img) {
                var enc: u8[>..] = [];
                pb_encode_image(img, enc);
                krun_cri::pb_write_submsg_always(resp_out, 1, enc[..]);
            }
            return 0;
        }
        var hexes: u8[>..] = [];
        krun_oci_store::image_store_list_hexes(gw.state_dir[..], hexes);
        var p: i64 = 0;
        while p < hexes.len {
            var e = p;
            while e < hexes.len && hexes[e] != 0 { e += 1; }
            var img = krun_oci_store::OciImageRecord {};
            if e > p && krun_oci_store::load_image_meta_by_hex(gw.state_dir[..], hexes[p..e], img) {
                var enc: u8[>..] = [];
                pb_encode_image(img, enc);
                krun_cri::pb_write_submsg_always(resp_out, 1, enc[..]);
            }
            p = e + 1;
        }
        return 0;
    }

    // 5. ImageService/ImageStatus
    if path == "/runtime.v1.ImageService/ImageStatus" {
        var img_ref: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                let _ = pb_read_image_spec(req, s, s + l, img_ref);
                pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        var img = krun_oci_store::OciImageRecord {};
        if krun_oci_store::image_store_find(gw.state_dir[..], img_ref[..], img) {
            var enc: u8[>..] = [];
            pb_encode_image(img, enc);
            krun_cri::pb_write_submsg_always(resp_out, 1, enc[..]);
        }
        return 0;
    }

    // 6. ImageService/RemoveImage
    if path == "/runtime.v1.ImageService/RemoveImage" {
        var img_ref: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                let _ = pb_read_image_spec(req, s, s + l, img_ref);
                pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        let _ = krun_oci_store::image_store_remove(gw.state_dir[..], img_ref[..]);
        return 0;
    }

    // 7. ImageService/ImageFsInfo
    if path == "/runtime.v1.ImageService/ImageFsInfo" {
        var total_bytes: u64 = 0;
        var count: u64 = 0;
        var hexes: u8[>..] = [];
        krun_oci_store::image_store_list_hexes(gw.state_dir[..], hexes);
        var p: i64 = 0;
        while p < hexes.len {
            var e = p;
            while e < hexes.len && hexes[e] != 0 { e += 1; }
            var img = krun_oci_store::OciImageRecord {};
            if e > p && krun_oci_store::load_image_meta_by_hex(gw.state_dir[..], hexes[p..e], img) {
                total_bytes += img.size_bytes as u64;
                count += 1;
            }
            p = e + 1;
        }
        var fsid: u8[>..] = []; krun_cri::pb_write_string_field(fsid, 1, gw.state_dir[..]);
        var ub: u8[>..] = [];   krun_cri::pb_write_varint_always(ub, 1, total_bytes);
        var iu: u8[>..] = [];   krun_cri::pb_write_varint_always(iu, 1, count);
        var usage: u8[>..] = [];
        krun_cri::pb_write_int64_field(usage, 1, krun_cri_store::wall_now_ns());
        krun_cri::pb_write_submsg_always(usage, 2, fsid[..]);
        krun_cri::pb_write_submsg_always(usage, 3, ub[..]);
        krun_cri::pb_write_submsg_always(usage, 4, iu[..]);
        krun_cri::pb_write_submsg_always(resp_out, 1, usage[..]);
        return 0;
    }

    // 8. RuntimeService/RunPodSandbox
    if path == "/runtime.v1.RuntimeService/RunPodSandbox" {
        var sb = krun_cri_store::SandboxRecord {};
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { err_msg_out.append("malformed RunPodSandboxRequest"); return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                var cp = s; let cend = s + l;
                while cp < cend {
                    let cf, cwt, cnp, cok = krun_cri::pb_read_tag(req, cp, cend);
                    if !cok { return 3; }
                    cp = cnp;
                    if cf == 1 && cwt == krun_cri::PB_WIRE_BYTES {
                        let ms, ml, mn2, mok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !mok { return 3; }
                        var mp = ms; let mend = ms + ml;
                        while mp < mend {
                            let mf, mwt, mnp, m2 = krun_cri::pb_read_tag(req, mp, mend);
                            if !m2 { return 3; }
                            mp = mnp;
                            if mf == 1 && mwt == krun_cri::PB_WIRE_BYTES {
                                let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, mp, mend);
                                if !vok { return 3; }
                                sb.name.clear(); sb.name.append(req[vs..(vs + vl)]); mp = vn;
                            } else if mf == 2 && mwt == krun_cri::PB_WIRE_BYTES {
                                let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, mp, mend);
                                if !vok { return 3; }
                                sb.uid.clear(); sb.uid.append(req[vs..(vs + vl)]); mp = vn;
                            } else if mf == 3 && mwt == krun_cri::PB_WIRE_BYTES {
                                let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, mp, mend);
                                if !vok { return 3; }
                                sb.ns.clear(); sb.ns.append(req[vs..(vs + vl)]); mp = vn;
                            } else if mf == 4 && mwt == krun_cri::PB_WIRE_VARINT {
                                let v, vn, vok = krun_cri::pb_decode_varint(req, mp, mend);
                                if !vok { return 3; }
                                sb.attempt = v as u32; mp = vn;
                            } else {
                                let vn, vok = krun_cri::pb_skip_field(req, mp, mend, mwt, 3);
                                if !vok { return 3; }
                                mp = vn;
                            }
                        }
                        cp = mn2;
                    } else if cf == 2 && cwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !vok { return 3; }
                        sb.hostname.clear(); sb.hostname.append(req[vs..(vs + vl)]); cp = vn;
                    } else if cf == 3 && cwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !vok { return 3; }
                        sb.log_directory.clear(); sb.log_directory.append(req[vs..(vs + vl)]); cp = vn;
                    } else if cf == 5 && cwt == krun_cri::PB_WIRE_BYTES {
                        let ps, pl, pn, pok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !pok { return 3; }
                        var pp = ps; let pend = ps + pl;
                        var pproto: i32 = 0;
                        var hip: u8[>..] = []; var cport: i32 = 0; var hport: i32 = 0;
                        while pp < pend {
                            let pf, pwt, pnp, p2 = krun_cri::pb_read_tag(req, pp, pend);
                            if !p2 { return 3; }
                            pp = pnp;
                            if pf == 1 && pwt == krun_cri::PB_WIRE_VARINT {
                                let v, vn, vok = krun_cri::pb_decode_varint(req, pp, pend);
                                if !vok { return 3; }
                                pproto = v as i32; pp = vn;
                            } else if pf == 2 && pwt == krun_cri::PB_WIRE_VARINT {
                                let v, vn, vok = krun_cri::pb_decode_varint(req, pp, pend);
                                if !vok { return 3; }
                                cport = v as i32; pp = vn;
                            } else if pf == 3 && pwt == krun_cri::PB_WIRE_VARINT {
                                let v, vn, vok = krun_cri::pb_decode_varint(req, pp, pend);
                                if !vok { return 3; }
                                hport = v as i32; pp = vn;
                            } else if pf == 4 && pwt == krun_cri::PB_WIRE_BYTES {
                                let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, pp, pend);
                                if !vok { return 3; }
                                hip.clear(); hip.append(req[vs..(vs + vl)]); pp = vn;
                            } else {
                                let vn, vok = krun_cri::pb_skip_field(req, pp, pend, pwt, 3);
                                if !vok { return 3; }
                                pp = vn;
                            }
                        }
                        if cport > 0 {
                            sb.ports_nul.append(str(pproto));
                            sb.ports_nul.push(9);
                            sb.ports_nul.append(if hip.len > 0 { hip[..] } else { "0.0.0.0" });
                            sb.ports_nul.push(9);
                            sb.ports_nul.append(str(hport));
                            sb.ports_nul.push(9);
                            sb.ports_nul.append(str(cport));
                            sb.ports_nul.push(0);
                        }
                        cp = pn;
                    } else if cf == 6 && cwt == krun_cri::PB_WIRE_BYTES {
                        let ks, kl, kn, kok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !kok { return 3; }
                        var lk: u8[>..] = []; var lv: u8[>..] = [];
                        if pb_read_kv_entry(req, ks, ks + kl, lk, lv) && lk.len > 0 {
                            sb.labels_nul.append(lk[..]); sb.labels_nul.push(61); sb.labels_nul.append(lv[..]); sb.labels_nul.push(0);
                        }
                        cp = kn;
                    } else if cf == 7 && cwt == krun_cri::PB_WIRE_BYTES {
                        let ks, kl, kn, kok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !kok { return 3; }
                        var ak: u8[>..] = []; var av: u8[>..] = [];
                        if pb_read_kv_entry(req, ks, ks + kl, ak, av) && ak.len > 0 {
                            sb.annotations_nul.append(ak[..]); sb.annotations_nul.push(61); sb.annotations_nul.append(av[..]); sb.annotations_nul.push(0);
                            if ak[..] == "org.krun.network" { sb.net_mode.clear(); sb.net_mode.append(av[..]); }
                        }
                        cp = kn;
                    } else {
                        let vn, vok = krun_cri::pb_skip_field(req, cp, cend, cwt, 2);
                        if !vok { return 3; }
                        cp = vn;
                    }
                }
                pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        var sid: u8[>..] = [];
        if !gw_run_pod_sandbox(gw, sb, sid, err_msg_out) { return 13; }
        krun_cri::pb_write_string_field(resp_out, 1, sid[..]);
        return 0;
    }

    // 9. RuntimeService/StopPodSandbox
    if path == "/runtime.v1.RuntimeService/StopPodSandbox" {
        var sid: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                sid.append(req[s..(s + l)]); pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        if !gw_stop_pod_sandbox(gw, sid[..], err_msg_out) { return 13; }
        return 0;
    }

    // 10. RuntimeService/RemovePodSandbox
    if path == "/runtime.v1.RuntimeService/RemovePodSandbox" {
        var sid: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                sid.append(req[s..(s + l)]); pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        if !gw_remove_pod_sandbox(gw, sid[..], err_msg_out) { return 13; }
        return 0;
    }

    // 11. RuntimeService/PodSandboxStatus
    if path == "/runtime.v1.RuntimeService/PodSandboxStatus" {
        var sid_q: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                sid_q.append(req[s..(s + l)]); pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        var all_sbs: u8[>..] = []; krun_cri_store::list_sandbox_ids(gw.state_dir[..], all_sbs);
        var sid: u8[>..] = [];
        if !krun_cri_store::resolve_id_prefix(all_sbs[..], sid_q[..], sid) {
            err_msg_out.append("PodSandbox not found"); return 5; // NOT_FOUND
        }
        var sb = krun_cri_store::SandboxRecord {};
        if !krun_cri_store::load_sandbox(gw.state_dir[..], sid[..], sb) {
            err_msg_out.append("PodSandbox not found"); return 5;
        }
        var meta: u8[>..] = []; pb_encode_sandbox_metadata(sb, meta);
        var netst: u8[>..] = []; krun_cri::pb_write_string_field(netst, 1, sb.pod_ip[..]);
        var st: u8[>..] = [];
        krun_cri::pb_write_string_field(st, 1, sb.id[..]);
        krun_cri::pb_write_submsg_always(st, 2, meta[..]);
        krun_cri::pb_write_varint_field(st, 3, krun_cri::sandbox_state_i32(sb.state) as u64);
        krun_cri::pb_write_int64_field(st, 4, sb.created_at_ns);
        krun_cri::pb_write_submsg_always(st, 5, netst[..]);
        pb_write_nul_map(st, 7, sb.labels_nul[..]);
        pb_write_nul_map(st, 8, sb.annotations_nul[..]);
        krun_cri::pb_write_submsg_always(resp_out, 1, st[..]);
        return 0;
    }

    // 12. RuntimeService/ListPodSandbox
    if path == "/runtime.v1.RuntimeService/ListPodSandbox" {
        var f_id: u8[>..] = [];
        var f_has_state = false;
        var f_state: i32 = 0;
        var f_labels: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                var fp = s; let fend = s + l;
                while fp < fend {
                    let ff, fwt, fnp, fok = krun_cri::pb_read_tag(req, fp, fend);
                    if !fok { break; }
                    fp = fnp;
                    if ff == 1 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if vok { f_id.append(req[vs..(vs + vl)]); fp = vn; } else { break; }
                    } else if ff == 2 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if vok {
                            f_has_state = true;
                            var sp = vs;
                            while sp < vs + vl {
                                let sf, swt, snp, sok = krun_cri::pb_read_tag(req, sp, vs + vl);
                                if !sok { break; }
                                sp = snp;
                                if sf == 1 && swt == krun_cri::PB_WIRE_VARINT {
                                    let sv, sn2, _ = krun_cri::pb_decode_varint(req, sp, vs + vl);
                                    f_state = sv as i32; sp = sn2;
                                } else {
                                    let sn2, _ = krun_cri::pb_skip_field(req, sp, vs + vl, swt, 3);
                                    sp = sn2;
                                }
                            }
                            fp = vn;
                        } else { break; }
                    } else if ff == 3 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if vok {
                            var lk: u8[>..] = []; var lv: u8[>..] = [];
                            if pb_read_kv_entry(req, vs, vs + vl, lk, lv) && lk.len > 0 {
                                f_labels.append(lk[..]); f_labels.push(61); f_labels.append(lv[..]); f_labels.push(0);
                            }
                            fp = vn;
                        } else { break; }
                    } else {
                        let vn, _ = krun_cri::pb_skip_field(req, fp, fend, fwt, 2);
                        fp = vn;
                    }
                }
                pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        var sb_ids: u8[>..] = [];
        krun_cri_store::list_sandbox_ids(gw.state_dir[..], sb_ids);
        var p: i64 = 0;
        while p < sb_ids.len {
            var e = p;
            while e < sb_ids.len && sb_ids[e] != 0 { e += 1; }
            var sb = krun_cri_store::SandboxRecord {};
            if e > p && krun_cri_store::load_sandbox(gw.state_dir[..], sb_ids[p..e], sb) {
                var keep = true;
                if f_id.len > 0 && sb.id[..] != f_id[..] { keep = false; }
                if f_has_state && krun_cri::sandbox_state_i32(sb.state) != f_state { keep = false; }
                if !label_filter_matches(sb.labels_nul[..], f_labels[..]) { keep = false; }
                if keep {
                    var meta: u8[>..] = []; pb_encode_sandbox_metadata(sb, meta);
                    var item: u8[>..] = [];
                    krun_cri::pb_write_string_field(item, 1, sb.id[..]);
                    krun_cri::pb_write_submsg_always(item, 2, meta[..]);
                    krun_cri::pb_write_varint_field(item, 3, krun_cri::sandbox_state_i32(sb.state) as u64);
                    krun_cri::pb_write_int64_field(item, 4, sb.created_at_ns);
                    pb_write_nul_map(item, 5, sb.labels_nul[..]);
                    pb_write_nul_map(item, 6, sb.annotations_nul[..]);
                    krun_cri::pb_write_submsg_always(resp_out, 1, item[..]);
                }
            }
            p = e + 1;
        }
        return 0;
    }

    // 13. RuntimeService/CreateContainer
    if path == "/runtime.v1.RuntimeService/CreateContainer" {
        var sb_id: u8[>..] = [];
        var cname: u8[>..] = [];
        var cattempt: u32 = 0;
        var img_ref: u8[>..] = [];
        var ov_ep: u8[>..] = [];
        var ov_cmd: u8[>..] = [];
        var rt_env: u8[>..] = [];
        var rt_wd: u8[>..] = [];
        var rt_user: u8[>..] = [];
        var binds: u8[>..] = [];
        var labels: u8[>..] = [];
        var annos: u8[>..] = [];
        var log_p: u8[>..] = [];
        var no_new_privs = true;
        var readonly_rootfs = false;
        var mem_max: i64 = 0;
        var cpu_quota: i64 = 0;
        var cpu_period: i64 = 100000;
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { err_msg_out.append("malformed CreateContainerRequest"); return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                sb_id.append(req[s..(s + l)]); pos = n2;
            } else if f == 2 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                var cp = s; let cend = s + l;
                while cp < cend {
                    let cf, cwt, cnp, cok = krun_cri::pb_read_tag(req, cp, cend);
                    if !cok { return 3; }
                    cp = cnp;
                    if cf == 1 && cwt == krun_cri::PB_WIRE_BYTES {
                        let ms, ml, mn, mok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !mok { return 3; }
                        var mp = ms;
                        while mp < ms + ml {
                            let mf, mwt, mnp, m2 = krun_cri::pb_read_tag(req, mp, ms + ml);
                            if !m2 { return 3; }
                            mp = mnp;
                            if mf == 1 && mwt == krun_cri::PB_WIRE_BYTES {
                                let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, mp, ms + ml);
                                if !vok { return 3; }
                                cname.clear(); cname.append(req[vs..(vs + vl)]); mp = vn;
                            } else if mf == 2 && mwt == krun_cri::PB_WIRE_VARINT {
                                let v, vn, vok = krun_cri::pb_decode_varint(req, mp, ms + ml);
                                if !vok { return 3; }
                                cattempt = v as u32; mp = vn;
                            } else {
                                let vn, vok = krun_cri::pb_skip_field(req, mp, ms + ml, mwt, 3);
                                if !vok { return 3; }
                                mp = vn;
                            }
                        }
                        cp = mn;
                    } else if cf == 2 && cwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !vok { return 3; }
                        let _ = pb_read_image_spec(req, vs, vs + vl, img_ref); cp = vn;
                    } else if cf == 3 && cwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !vok { return 3; }
                        ov_ep.append(req[vs..(vs + vl)]); ov_ep.push(0); cp = vn;
                    } else if cf == 4 && cwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !vok { return 3; }
                        ov_cmd.append(req[vs..(vs + vl)]); ov_cmd.push(0); cp = vn;
                    } else if cf == 5 && cwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !vok { return 3; }
                        rt_wd.clear(); rt_wd.append(req[vs..(vs + vl)]); cp = vn;
                    } else if cf == 6 && cwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !vok { return 3; }
                        var ek: u8[>..] = []; var ev: u8[>..] = [];
                        if pb_read_kv_entry(req, vs, vs + vl, ek, ev) && ek.len > 0 {
                            rt_env.append(ek[..]); rt_env.push(61); rt_env.append(ev[..]); rt_env.push(0);
                        }
                        cp = vn;
                    } else if cf == 7 && cwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !vok { return 3; }
                        var m_cpath: u8[>..] = []; var m_hpath: u8[>..] = []; var m_ro = false;
                        var mp = vs;
                        while mp < vs + vl {
                            let mf, mwt, mnp, m2 = krun_cri::pb_read_tag(req, mp, vs + vl);
                            if !m2 { return 3; }
                            mp = mnp;
                            if mf == 1 && mwt == krun_cri::PB_WIRE_BYTES {
                                let ms, ml, mn, mok = krun_cri::pb_read_bytes_range(req, mp, vs + vl);
                                if !mok { return 3; }
                                m_cpath.append(req[ms..(ms + ml)]); mp = mn;
                            } else if mf == 2 && mwt == krun_cri::PB_WIRE_BYTES {
                                let ms, ml, mn, mok = krun_cri::pb_read_bytes_range(req, mp, vs + vl);
                                if !mok { return 3; }
                                m_hpath.append(req[ms..(ms + ml)]); mp = mn;
                            } else if mf == 3 && mwt == krun_cri::PB_WIRE_VARINT {
                                let mv, mn, mok = krun_cri::pb_decode_varint(req, mp, vs + vl);
                                if !mok { return 3; }
                                m_ro = mv != 0; mp = mn;
                            } else {
                                let mn, mok = krun_cri::pb_skip_field(req, mp, vs + vl, mwt, 3);
                                if !mok { return 3; }
                                mp = mn;
                            }
                        }
                        if m_hpath.len > 0 && m_cpath.len > 0 {
                            binds.append(m_hpath[..]); binds.push(9); binds.append(m_cpath[..]);
                            binds.push(9); binds.push(if m_ro { 49 } else { 48 }); binds.push(0);
                        }
                        cp = vn;
                    } else if cf == 9 && cwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !vok { return 3; }
                        var lk: u8[>..] = []; var lv: u8[>..] = [];
                        if pb_read_kv_entry(req, vs, vs + vl, lk, lv) && lk.len > 0 {
                            labels.append(lk[..]); labels.push(61); labels.append(lv[..]); labels.push(0);
                        }
                        cp = vn;
                    } else if cf == 10 && cwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !vok { return 3; }
                        var ak: u8[>..] = []; var av: u8[>..] = [];
                        if pb_read_kv_entry(req, vs, vs + vl, ak, av) && ak.len > 0 {
                            annos.append(ak[..]); annos.push(61); annos.append(av[..]); annos.push(0);
                        }
                        cp = vn;
                    } else if cf == 11 && cwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !vok { return 3; }
                        log_p.clear(); log_p.append(req[vs..(vs + vl)]); cp = vn;
                    } else if cf == 14 && cwt == krun_cri::PB_WIRE_BYTES {
                        // ContainerConfig.linux (LinuxContainerConfig: 1=resources, 2=security_context)
                        let ls, ll, ln, lok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !lok { return 3; }
                        var lp = ls; let lend = ls + ll;
                        while lp < lend {
                            let lf, lwt, lnp, l2 = krun_cri::pb_read_tag(req, lp, lend);
                            if !l2 { return 3; }
                            lp = lnp;
                            if lf == 1 && lwt == krun_cri::PB_WIRE_BYTES {
                                let rs, rl, rn, rok = krun_cri::pb_read_bytes_range(req, lp, lend);
                                if !rok { return 3; }
                                var rp = rs; let rend = rs + rl;
                                while rp < rend {
                                    let rf, rwt, rnp, r2 = krun_cri::pb_read_tag(req, rp, rend);
                                    if !r2 { return 3; }
                                    rp = rnp;
                                    if rf == 1 && rwt == krun_cri::PB_WIRE_VARINT {
                                        let v, vn2, vok2 = krun_cri::pb_decode_varint(req, rp, rend);
                                        if !vok2 { return 3; }
                                        cpu_period = v as i64; rp = vn2;
                                    } else if rf == 2 && rwt == krun_cri::PB_WIRE_VARINT {
                                        let v, vn2, vok2 = krun_cri::pb_decode_varint(req, rp, rend);
                                        if !vok2 { return 3; }
                                        cpu_quota = v as i64; rp = vn2;
                                    } else if rf == 4 && rwt == krun_cri::PB_WIRE_VARINT {
                                        let v, vn2, vok2 = krun_cri::pb_decode_varint(req, rp, rend);
                                        if !vok2 { return 3; }
                                        mem_max = v as i64; rp = vn2;
                                    } else {
                                        let vn2, vok2 = krun_cri::pb_skip_field(req, rp, rend, rwt, 4);
                                        if !vok2 { return 3; }
                                        rp = vn2;
                                    }
                                }
                                lp = rn;
                            } else if lf == 2 && lwt == krun_cri::PB_WIRE_BYTES {
                                let ss, sl, sn, sok = krun_cri::pb_read_bytes_range(req, lp, lend);
                                if !sok { return 3; }
                                var sp2 = ss; let send = ss + sl;
                                while sp2 < send {
                                    let sf, swt, snp, s2 = krun_cri::pb_read_tag(req, sp2, send);
                                    if !s2 { return 3; }
                                    sp2 = snp;
                                    if sf == 6 && swt == krun_cri::PB_WIRE_VARINT {
                                        let v, vn2, vok2 = krun_cri::pb_decode_varint(req, sp2, send);
                                        if !vok2 { return 3; }
                                        readonly_rootfs = v != 0; sp2 = vn2;
                                    } else if sf == 12 && swt == krun_cri::PB_WIRE_VARINT {
                                        let v, vn2, vok2 = krun_cri::pb_decode_varint(req, sp2, send);
                                        if !vok2 { return 3; }
                                        no_new_privs = v != 0; sp2 = vn2;
                                    } else if sf == 11 && swt == krun_cri::PB_WIRE_BYTES {
                                        let us, ul, un, uok = krun_cri::pb_read_bytes_range(req, sp2, send);
                                        if !uok { return 3; }
                                        rt_user.clear(); rt_user.append(req[us..(us + ul)]); sp2 = un;
                                    } else {
                                        let vn2, vok2 = krun_cri::pb_skip_field(req, sp2, send, swt, 4);
                                        if !vok2 { return 3; }
                                        sp2 = vn2;
                                    }
                                }
                                lp = sn;
                            } else {
                                let vn2, vok2 = krun_cri::pb_skip_field(req, lp, lend, lwt, 3);
                                if !vok2 { return 3; }
                                lp = vn2;
                            }
                        }
                        cp = ln;
                    } else {
                        let vn, vok = krun_cri::pb_skip_field(req, cp, cend, cwt, 2);
                        if !vok { return 3; }
                        cp = vn;
                    }
                }
                pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        var cid: u8[>..] = [];
        if !gw_create_container(gw, sb_id[..], img_ref[..], cname[..], cattempt,
                                ov_ep[..], ov_cmd[..], rt_env[..], rt_wd[..], rt_user[..],
                                binds[..], "", log_p[..], labels[..], annos[..],
                                no_new_privs, 512, mem_max, cid, err_msg_out,
                                cpu_quota, cpu_period, readonly_rootfs)
        {
            return 13;
        }
        krun_cri::pb_write_string_field(resp_out, 1, cid[..]);
        return 0;
    }

    // 14. RuntimeService/StartContainer
    if path == "/runtime.v1.RuntimeService/StartContainer" {
        var cid: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                cid.append(req[s..(s + l)]); pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        if !gw_start_container(gw, cid[..], err_msg_out) { return 13; }
        return 0;
    }

    // 15. RuntimeService/StopContainer
    if path == "/runtime.v1.RuntimeService/StopContainer" {
        var cid: u8[>..] = [];
        var timeout_s: i32 = 0;
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                cid.append(req[s..(s + l)]); pos = n2;
            } else if f == 2 && wt == krun_cri::PB_WIRE_VARINT {
                let v, n2, ok2 = krun_cri::pb_decode_varint(req, pos, req.len);
                if !ok2 { return 3; }
                timeout_s = v as i32; pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        if !gw_stop_container(gw, cid[..], timeout_s, err_msg_out) { return 13; }
        return 0;
    }

    // 16. RuntimeService/RemoveContainer
    if path == "/runtime.v1.RuntimeService/RemoveContainer" {
        var cid: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                cid.append(req[s..(s + l)]); pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        if !gw_remove_container(gw, cid[..], false, err_msg_out) { return 9; } // FAILED_PRECONDITION
        return 0;
    }

    // 17. RuntimeService/ContainerStatus
    if path == "/runtime.v1.RuntimeService/ContainerStatus" {
        var cid_q: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                cid_q.append(req[s..(s + l)]); pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        var all_cs: u8[>..] = []; krun_cri_store::list_container_ids(gw.state_dir[..], all_cs);
        var cid: u8[>..] = [];
        if !krun_cri_store::resolve_id_prefix(all_cs[..], cid_q[..], cid) {
            err_msg_out.append("container not found"); return 5;
        }
        var c = krun_cri_store::ContainerRecord {};
        if !krun_cri_store::load_container(gw.state_dir[..], cid[..], c) {
            err_msg_out.append("container not found"); return 5;
        }
        let _ = krun_cri_store::refresh_container_status(gw.state_dir[..], c);
        var meta: u8[>..] = []; pb_encode_container_metadata(c, meta);
        var ispec: u8[>..] = []; krun_cri::pb_write_string_field(ispec, 1, c.image_ref[..]);
        var st: u8[>..] = [];
        krun_cri::pb_write_string_field(st, 1, c.id[..]);
        krun_cri::pb_write_submsg_always(st, 2, meta[..]);
        krun_cri::pb_write_varint_field(st, 3, krun_cri::container_state_i32(c.state) as u64);
        krun_cri::pb_write_int64_field(st, 4, c.created_at_ns);
        krun_cri::pb_write_int64_field(st, 5, c.started_at_ns);
        krun_cri::pb_write_int64_field(st, 6, c.finished_at_ns);
        krun_cri::pb_write_int64_field(st, 7, c.exit_code);
        krun_cri::pb_write_submsg_always(st, 8, ispec[..]);
        krun_cri::pb_write_string_field(st, 9, c.image_id[..]);
        if c.state == .ContainerExited {
            if c.oom_killed { krun_cri::pb_write_string_field(st, 10, "OOMKilled"); }
            else if c.exit_code == 0 { krun_cri::pb_write_string_field(st, 10, "Completed"); }
            else { krun_cri::pb_write_string_field(st, 10, "Error"); }
        }
        pb_write_nul_map(st, 12, c.labels_nul[..]);
        pb_write_nul_map(st, 13, c.annotations_nul[..]);
        krun_cri::pb_write_string_field(st, 15, c.log_path[..]);
        krun_cri::pb_write_submsg_always(resp_out, 1, st[..]);
        return 0;
    }

    // 18. RuntimeService/ListContainers
    if path == "/runtime.v1.RuntimeService/ListContainers" {
        var f_id: u8[>..] = [];
        var f_sbid: u8[>..] = [];
        var f_has_state = false;
        var f_state: i32 = 0;
        var f_labels: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                var fp = s; let fend = s + l;
                while fp < fend {
                    let ff, fwt, fnp, fok = krun_cri::pb_read_tag(req, fp, fend);
                    if !fok { break; }
                    fp = fnp;
                    if ff == 1 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if vok { f_id.append(req[vs..(vs + vl)]); fp = vn; } else { break; }
                    } else if ff == 2 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if vok {
                            f_has_state = true;
                            var sp = vs;
                            while sp < vs + vl {
                                let sf, swt, snp, sok = krun_cri::pb_read_tag(req, sp, vs + vl);
                                if !sok { break; }
                                sp = snp;
                                if sf == 1 && swt == krun_cri::PB_WIRE_VARINT {
                                    let sv, sn2, _ = krun_cri::pb_decode_varint(req, sp, vs + vl);
                                    f_state = sv as i32; sp = sn2;
                                } else {
                                    let sn2, _ = krun_cri::pb_skip_field(req, sp, vs + vl, swt, 3);
                                    sp = sn2;
                                }
                            }
                            fp = vn;
                        } else { break; }
                    } else if ff == 3 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if vok { f_sbid.append(req[vs..(vs + vl)]); fp = vn; } else { break; }
                    } else if ff == 4 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if vok {
                            var lk: u8[>..] = []; var lv: u8[>..] = [];
                            if pb_read_kv_entry(req, vs, vs + vl, lk, lv) && lk.len > 0 {
                                f_labels.append(lk[..]); f_labels.push(61); f_labels.append(lv[..]); f_labels.push(0);
                            }
                            fp = vn;
                        } else { break; }
                    } else {
                        let vn, _ = krun_cri::pb_skip_field(req, fp, fend, fwt, 2);
                        fp = vn;
                    }
                }
                pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        var c_ids: u8[>..] = [];
        krun_cri_store::list_container_ids(gw.state_dir[..], c_ids);
        var p: i64 = 0;
        while p < c_ids.len {
            var e = p;
            while e < c_ids.len && c_ids[e] != 0 { e += 1; }
            var c = krun_cri_store::ContainerRecord {};
            if e > p && krun_cri_store::load_container(gw.state_dir[..], c_ids[p..e], c) {
                let _ = krun_cri_store::refresh_container_status(gw.state_dir[..], c);
                var keep = true;
                if f_id.len > 0 && c.id[..] != f_id[..] { keep = false; }
                if f_sbid.len > 0 && c.sandbox_id[..] != f_sbid[..] { keep = false; }
                if f_has_state && krun_cri::container_state_i32(c.state) != f_state { keep = false; }
                if !label_filter_matches(c.labels_nul[..], f_labels[..]) { keep = false; }
                if keep {
                    var meta: u8[>..] = []; pb_encode_container_metadata(c, meta);
                    var ispec: u8[>..] = []; krun_cri::pb_write_string_field(ispec, 1, c.image_ref[..]);
                    var item: u8[>..] = [];
                    krun_cri::pb_write_string_field(item, 1, c.id[..]);
                    krun_cri::pb_write_string_field(item, 2, c.sandbox_id[..]);
                    krun_cri::pb_write_submsg_always(item, 3, meta[..]);
                    krun_cri::pb_write_submsg_always(item, 4, ispec[..]);
                    krun_cri::pb_write_string_field(item, 5, c.image_id[..]);
                    krun_cri::pb_write_varint_field(item, 6, krun_cri::container_state_i32(c.state) as u64);
                    krun_cri::pb_write_int64_field(item, 7, c.created_at_ns);
                    pb_write_nul_map(item, 8, c.labels_nul[..]);
                    pb_write_nul_map(item, 9, c.annotations_nul[..]);
                    krun_cri::pb_write_submsg_always(resp_out, 1, item[..]);
                }
            }
            p = e + 1;
        }
        return 0;
    }

    // 19. RuntimeService/ExecSync
    if path == "/runtime.v1.RuntimeService/ExecSync" {
        var cid: u8[>..] = [];
        var argv_nul: u8[>..] = [];
        var timeout_s: i64 = 30;
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                cid.append(req[s..(s + l)]); pos = n2;
            } else if f == 2 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                argv_nul.append(req[s..(s + l)]); argv_nul.push(0); pos = n2;
            } else if f == 3 && wt == krun_cri::PB_WIRE_VARINT {
                let v, n2, ok2 = krun_cri::pb_decode_varint(req, pos, req.len);
                if !ok2 { return 3; }
                timeout_s = v as i64; pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        var so: u8[>..] = []; var se: u8[>..] = []; var ec: i32 = 0;
        if !gw_exec_sync(gw, cid[..], argv_nul[..], "", timeout_s, so, se, ec, err_msg_out) {
            return 13;
        }
        krun_cri::pb_write_bytes_field(resp_out, 1, so[..]);
        krun_cri::pb_write_bytes_field(resp_out, 2, se[..]);
        krun_cri::pb_write_int64_field(resp_out, 3, ec);
        return 0;
    }

    // 20. RuntimeService/ReopenContainerLog
    if path == "/runtime.v1.RuntimeService/ReopenContainerLog" {
        var cid_q: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                cid_q.append(req[s..(s + l)]); pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        var all_cs: u8[>..] = []; krun_cri_store::list_container_ids(gw.state_dir[..], all_cs);
        var cid: u8[>..] = [];
        if krun_cri_store::resolve_id_prefix(all_cs[..], cid_q[..], cid) {
            var c = krun_cri_store::ContainerRecord {};
            if krun_cri_store::load_container(gw.state_dir[..], cid[..], c) {
                let _ = krun_linux_container::reopen_log(c.mon_pid);
            }
        }
        return 0;
    }

    // 21. RuntimeService/Exec (CRI Streaming URL with single-use CSPRNG token)
    if path == "/runtime.v1.RuntimeService/Exec" {
        var cid_q: u8[>..] = [];
        var argv_nul: u8[>..] = [];
        var tty = false;
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                cid_q.append(req[s..(s + l)]); pos = n2;
            } else if f == 2 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                argv_nul.append(req[s..(s + l)]); argv_nul.push(0); pos = n2;
            } else if f == 3 && wt == krun_cri::PB_WIRE_VARINT {
                let v, n2, ok2 = krun_cri::pb_decode_varint(req, pos, req.len);
                if !ok2 { return 3; }
                tty = v != 0; pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        if gw.stream_base_url.len == 0 { err_msg_out.append("streaming server disabled"); return 12; }
        var all_cs: u8[>..] = []; krun_cri_store::list_container_ids(gw.state_dir[..], all_cs);
        var cid: u8[>..] = [];
        if !krun_cri_store::resolve_id_prefix(all_cs[..], cid_q[..], cid) { err_msg_out.append("container not found"); return 5; }
        var c = krun_cri_store::ContainerRecord {};
        if !krun_cri_store::load_container(gw.state_dir[..], cid[..], c) || c.pid <= 0 { err_msg_out.append("container not running"); return 9; }
        var tok: u8[>..] = [];
        if !krun_cri_stream::issue_token(stoks, krun_cri_stream::STREAM_OP_EXEC, c.id[..], c.pid, "", c.workdir[..], c.log_path[..], argv_nul[..], tty, 0, tok) {
            err_msg_out.append("failed issuing stream token"); return 13;
        }
        var url: u8[>..] = [];
        url.append(gw.stream_base_url[..]); url.append("/exec/"); url.append(tok[..]);
        krun_cri::pb_write_string_field(resp_out, 1, url[..]);
        return 0;
    }

    // 22. RuntimeService/Attach
    if path == "/runtime.v1.RuntimeService/Attach" {
        var cid_q: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                cid_q.append(req[s..(s + l)]); pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        if gw.stream_base_url.len == 0 { err_msg_out.append("streaming server disabled"); return 12; }
        var all_cs: u8[>..] = []; krun_cri_store::list_container_ids(gw.state_dir[..], all_cs);
        var cid: u8[>..] = [];
        if !krun_cri_store::resolve_id_prefix(all_cs[..], cid_q[..], cid) { err_msg_out.append("container not found"); return 5; }
        var c = krun_cri_store::ContainerRecord {};
        if !krun_cri_store::load_container(gw.state_dir[..], cid[..], c) { err_msg_out.append("container not found"); return 5; }
        var tok: u8[>..] = [];
        if !krun_cri_stream::issue_token(stoks, krun_cri_stream::STREAM_OP_ATTACH, c.id[..], c.pid, "", c.workdir[..], c.log_path[..], "", false, 0, tok) {
            err_msg_out.append("failed issuing stream token"); return 13;
        }
        var url: u8[>..] = [];
        url.append(gw.stream_base_url[..]); url.append("/attach/"); url.append(tok[..]);
        krun_cri::pb_write_string_field(resp_out, 1, url[..]);
        return 0;
    }

    // 23. RuntimeService/PortForward
    if path == "/runtime.v1.RuntimeService/PortForward" {
        var sid_q: u8[>..] = [];
        var port: i32 = 0;
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                sid_q.append(req[s..(s + l)]); pos = n2;
            } else if f == 2 && wt == krun_cri::PB_WIRE_VARINT {
                let v, n2, ok2 = krun_cri::pb_decode_varint(req, pos, req.len);
                if !ok2 { return 3; }
                if port == 0 { port = v as i32; }
                pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        if gw.stream_base_url.len == 0 { err_msg_out.append("streaming server disabled"); return 12; }
        var all_sbs: u8[>..] = []; krun_cri_store::list_sandbox_ids(gw.state_dir[..], all_sbs);
        var sid: u8[>..] = [];
        if !krun_cri_store::resolve_id_prefix(all_sbs[..], sid_q[..], sid) { err_msg_out.append("sandbox not found"); return 5; }
        var sb = krun_cri_store::SandboxRecord {};
        if !krun_cri_store::load_sandbox(gw.state_dir[..], sid[..], sb) || sb.pod_ip.len == 0 { err_msg_out.append("sandbox has no IP"); return 9; }
        var tok: u8[>..] = [];
        if !krun_cri_stream::issue_token(stoks, krun_cri_stream::STREAM_OP_PORTFWD, sb.id[..], 0, sb.pod_ip[..], "", "", "", false, port, tok) {
            err_msg_out.append("failed issuing stream token"); return 13;
        }
        var url: u8[>..] = [];
        url.append(gw.stream_base_url[..]); url.append("/portforward/"); url.append(tok[..]);
        krun_cri::pb_write_string_field(resp_out, 1, url[..]);
        return 0;
    }

    // 24. RuntimeService/ContainerStats & ListContainerStats (real cgroup v2 telemetry)
    if path == "/runtime.v1.RuntimeService/ContainerStats" || path == "/runtime.v1.RuntimeService/ListContainerStats" {
        let is_single = path == "/runtime.v1.RuntimeService/ContainerStats";
        var cid_q: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if is_single && f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                cid_q.append(req[s..(s + l)]); pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        let now_ns = krun_cri_store::wall_now_ns();
        var all_cs: u8[>..] = []; krun_cri_store::list_container_ids(gw.state_dir[..], all_cs);
        var p: i64 = 0;
        var found_single = false;
        while p < all_cs.len {
            var e = p;
            while e < all_cs.len && all_cs[e] != 0 { e += 1; }
            let cid = all_cs[p..e];
            p = e + 1;
            if cid.len == 0 { continue; }
            if is_single && cid != cid_q[..] && !(cid_q.len >= 4 && cid.len >= cid_q.len && cid[..cid_q.len] == cid_q[..]) { continue; }
            var c = krun_cri_store::ContainerRecord {};
            if !krun_cri_store::load_container(gw.state_dir[..], cid, c) { continue; }
            var cpu_us: i64 = 0; var mem_cur: i64 = 0; var mem_pk: i64 = 0; var ooms: i64 = 0;
            let _ = krun_linux_container::read_cgroup_stats(c.id[..], cpu_us, mem_cur, mem_pk, ooms);
            var attr: u8[>..] = [];
            var meta: u8[>..] = []; pb_encode_container_metadata(c, meta);
            krun_cri::pb_write_string_field(attr, 1, c.id[..]);
            krun_cri::pb_write_submsg_always(attr, 2, meta[..]);
            var u_cpu: u8[>..] = []; krun_cri::pb_write_varint_always(u_cpu, 1, (cpu_us * 1000) as u64);
            var cpu_m: u8[>..] = [];
            krun_cri::pb_write_int64_field(cpu_m, 1, now_ns);
            krun_cri::pb_write_submsg_always(cpu_m, 2, u_cpu[..]);
            var u_mem: u8[>..] = []; krun_cri::pb_write_varint_always(u_mem, 1, mem_cur as u64);
            var mem_m: u8[>..] = [];
            krun_cri::pb_write_int64_field(mem_m, 1, now_ns);
            krun_cri::pb_write_submsg_always(mem_m, 2, u_mem[..]);
            var cs_msg: u8[>..] = [];
            krun_cri::pb_write_submsg_always(cs_msg, 1, attr[..]);
            krun_cri::pb_write_submsg_always(cs_msg, 2, cpu_m[..]);
            krun_cri::pb_write_submsg_always(cs_msg, 3, mem_m[..]);
            krun_cri::pb_write_submsg_always(resp_out, 1, cs_msg[..]);
            found_single = true;
            if is_single { break; }
        }
        if is_single && !found_single { err_msg_out.append("container not found"); return 5; }
        return 0;
    }

    // 25. RuntimeService/PodSandboxStats & ListPodSandboxStats
    if path == "/runtime.v1.RuntimeService/PodSandboxStats" || path == "/runtime.v1.RuntimeService/ListPodSandboxStats" {
        let is_single = path == "/runtime.v1.RuntimeService/PodSandboxStats";
        var sid_q: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if is_single && f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                sid_q.append(req[s..(s + l)]); pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        let now_ns = krun_cri_store::wall_now_ns();
        var all_sbs: u8[>..] = []; krun_cri_store::list_sandbox_ids(gw.state_dir[..], all_sbs);
        var all_cs: u8[>..] = []; krun_cri_store::list_container_ids(gw.state_dir[..], all_cs);
        var p: i64 = 0;
        var found_single = false;
        while p < all_sbs.len {
            var e = p;
            while e < all_sbs.len && all_sbs[e] != 0 { e += 1; }
            let sid = all_sbs[p..e];
            p = e + 1;
            if sid.len == 0 { continue; }
            if is_single && sid != sid_q[..] && !(sid_q.len >= 4 && sid.len >= sid_q.len && sid[..sid_q.len] == sid_q[..]) { continue; }
            var sb = krun_cri_store::SandboxRecord {};
            if !krun_cri_store::load_sandbox(gw.state_dir[..], sid, sb) { continue; }
            var sum_cpu_us: i64 = 0; var sum_mem: i64 = 0;
            var cp: i64 = 0;
            while cp < all_cs.len {
                var ce = cp;
                while ce < all_cs.len && all_cs[ce] != 0 { ce += 1; }
                var c = krun_cri_store::ContainerRecord {};
                if ce > cp && krun_cri_store::load_container(gw.state_dir[..], all_cs[cp..ce], c) && c.sandbox_id[..] == sb.id[..] {
                    var cu: i64 = 0; var mc: i64 = 0; var mp: i64 = 0; var om: i64 = 0;
                    if krun_linux_container::read_cgroup_stats(c.id[..], cu, mc, mp, om) {
                        sum_cpu_us += cu; sum_mem += mc;
                    }
                }
                cp = ce + 1;
            }
            var attr: u8[>..] = [];
            var meta: u8[>..] = []; pb_encode_sandbox_metadata(sb, meta);
            krun_cri::pb_write_string_field(attr, 1, sb.id[..]);
            krun_cri::pb_write_submsg_always(attr, 2, meta[..]);
            var u_cpu: u8[>..] = []; krun_cri::pb_write_varint_always(u_cpu, 1, (sum_cpu_us * 1000) as u64);
            var cpu_m: u8[>..] = []; krun_cri::pb_write_int64_field(cpu_m, 1, now_ns); krun_cri::pb_write_submsg_always(cpu_m, 2, u_cpu[..]);
            var u_mem: u8[>..] = []; krun_cri::pb_write_varint_always(u_mem, 1, sum_mem as u64);
            var mem_m: u8[>..] = []; krun_cri::pb_write_int64_field(mem_m, 1, now_ns); krun_cri::pb_write_submsg_always(mem_m, 2, u_mem[..]);
            var lnx: u8[>..] = [];
            krun_cri::pb_write_submsg_always(lnx, 1, cpu_m[..]);
            krun_cri::pb_write_submsg_always(lnx, 2, mem_m[..]);
            var ps_msg: u8[>..] = [];
            krun_cri::pb_write_submsg_always(ps_msg, 1, attr[..]);
            krun_cri::pb_write_submsg_always(ps_msg, 2, lnx[..]);
            krun_cri::pb_write_submsg_always(resp_out, 1, ps_msg[..]);
            found_single = true;
            if is_single { break; }
        }
        if is_single && !found_single { err_msg_out.append("sandbox not found"); return 5; }
        return 0;
    }

    err_msg_out.append(str("unimplemented CRI RPC: ", path));
    return 12; // UNIMPLEMENTED
}

// ── K3s / Kiri / Docker Engine HTTP/1.1 Compatibility Surface (Same Unified State Machine!) ──

fn hex_val(b: u8) -> i32 {
    if b >= 48 && b <= 57 { return (b - 48) as i32; }
    if b >= 97 && b <= 102 { return (b - 87) as i32; }
    if b >= 65 && b <= 70 { return (b - 55) as i32; }
    return -1;
}

fn url_decode(s: const u8[:], out: u8[>..]&) {
    out.clear();
    var i: i64 = 0;
    while i < s.len {
        if s[i] == 37 && i + 2 < s.len {
            let hi = hex_val(s[i + 1]);
            let lo = hex_val(s[i + 2]);
            if hi >= 0 && lo >= 0 {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        } else if s[i] == 43 {
            out.push(32);
            i += 1;
            continue;
        }
        out.push(s[i]);
        i += 1;
    }
}

fn query_param(query: const u8[:], key: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var i: i64 = 0;
    while i < query.len {
        var e = i;
        while e < query.len && query[e] != 38 { e += 1; }
        let part = query[i..e];
        i = e + 1;
        let kl = krun_oci::env_key_len(part);
        if kl == key.len && part[..kl] == key {
            url_decode(part[(kl + 1)..], out);
            return true;
        }
    }
    return false;
}

fn docker_append_mux_frame(out: u8[>..]&, stream_type: u8, payload: const u8[:]) {
    if payload.len == 0 { return; }
    let n = payload.len as u32;
    out.push(stream_type); out.push(0); out.push(0); out.push(0);
    out.push(((n >> 24) & 0xff) as u8);
    out.push(((n >> 16) & 0xff) as u8);
    out.push(((n >> 8) & 0xff) as u8);
    out.push((n & 0xff) as u8);
    out.append(payload);
}

fn find_container_by_id_or_name(state_dir: const u8[:], key: const u8[:], c_out: krun_cri_store::ContainerRecord&) -> bool {
    var all_cs: u8[>..] = [];
    krun_cri_store::list_container_ids(state_dir, all_cs);
    var cid: u8[>..] = [];
    if krun_cri_store::resolve_id_prefix(all_cs[..], key, cid) {
        return krun_cri_store::load_container(state_dir, cid[..], c_out);
    }
    var p: i64 = 0;
    while p < all_cs.len {
        var e = p;
        while e < all_cs.len && all_cs[e] != 0 { e += 1; }
        if e > p && krun_cri_store::load_container(state_dir, all_cs[p..e], c_out) {
            if c_out.name[..] == key { return true; }
        }
        p = e + 1;
    }
    return false;
}

fn format_nul_labels_json(labels_nul: const u8[:], out: u8[>..]&) {
    out.push(123);
    var first = true;
    var i: i64 = 0;
    while i < labels_nul.len {
        var e = i;
        while e < labels_nul.len && labels_nul[e] != 0 { e += 1; }
        let entry = labels_nul[i..e];
        i = e + 1;
        let kl = krun_oci::env_key_len(entry);
        if kl > 0 {
            if !first { out.push(44); }
            json::format_key(out, entry[..kl]);
            json::format_string(out, entry[(kl + 1)..]);
            first = false;
        }
    }
    out.push(125);
}

// Handle a Docker/Kiri HTTP/1.1 request and return `(http_status, content_type, body_out)`.
fn gw_handle_docker_http(gw: CriGateway&, method: const u8[:], raw_target: const u8[:],
                         body: const u8[:], ctype_out: u8[>..]&, resp_out: u8[>..]&) -> i32 {
    ctype_out.clear(); ctype_out.append("application/json");
    resp_out.clear();

    // Split path & query string
    var qpos: i64 = -1;
    for i in raw_target.len { if raw_target[i] == 63 { qpos = i; break; } }
    var path: const u8[:] = if qpos >= 0 { raw_target[..qpos] } else { raw_target };
    let query: const u8[:] = if qpos >= 0 { raw_target[(qpos + 1)..] } else { "" };

    // Strip optional Docker API version prefix "/v1.44"
    if path.len > 3 && path[0] == 47 && path[1] == 118 && path[2] >= 48 && path[2] <= 57 {
        var sl: i64 = -1;
        for i in 2..path.len { if path[i] == 47 { sl = i; break; } }
        if sl > 0 { path = path[sl..]; }
    }

    if path == "/_ping" || path == "/kiri/wake" {
        ctype_out.clear(); ctype_out.append("text/plain");
        resp_out.append("OK");
        return 200;
    }
    if path == "/version" {
        resp_out.append("{\"Version\":\"2.0.0-k\",\"ApiVersion\":\"1.44\",\"Platform\":{\"Name\":\"krun-cri\"}}\n");
        return 200;
    }

    // POST /images/create?fromImage=...
    if method == "POST" && path == "/images/create" {
        var img_ref: u8[>..] = [];
        var tag: u8[>..] = [];
        let _ = query_param(query, "fromImage", img_ref);
        if query_param(query, "tag", tag) && tag.len > 0 {
            var has_colon = false;
            for c in img_ref[..] { if c == 58 { has_colon = true; } }
            if !has_colon { img_ref.push(58); img_ref.append(tag[..]); }
        }
        if img_ref.len == 0 {
            resp_out.append("{\"message\":\"missing fromImage\"}\n");
            return 400;
        }
        var img = krun_oci_store::OciImageRecord {};
        if krun_oci_store::image_store_find(gw.state_dir[..], img_ref[..], img) {
            resp_out.append("{\"status\":\"Image is up to date\"}\n");
            return 200;
        }
        var err: u8[>..] = [];
        if !krun_oci_store::image_store_pull(gw.state_dir[..], img_ref[..], false, img, err) {
            resp_out.append("{\"message\":");
            json::format_string(resp_out, err[..]);
            resp_out.append("}\n");
            return 500;
        }
        resp_out.append("{\"status\":\"Downloaded newer image\"}\n");
        return 200;
    }

    // GET /containers/json
    if method == "GET" && path == "/containers/json" {
        var all_cs: u8[>..] = [];
        krun_cri_store::list_container_ids(gw.state_dir[..], all_cs);
        resp_out.push(91);
        var first = true;
        var p: i64 = 0;
        while p < all_cs.len {
            var e = p;
            while e < all_cs.len && all_cs[e] != 0 { e += 1; }
            var c = krun_cri_store::ContainerRecord {};
            if e > p && krun_cri_store::load_container(gw.state_dir[..], all_cs[p..e], c) {
                let _ = krun_cri_store::refresh_container_status(gw.state_dir[..], c);
                if !first { resp_out.push(44); }
                first = false;
                resp_out.push(123);
                krun_posix::json_kv_str(resp_out, "Id", c.id[..], false);
                resp_out.append(",\"Names\":[");
                var sl_name: u8[>..] = []; sl_name.push(47); sl_name.append(c.name[..]);
                json::format_string(resp_out, sl_name[..]);
                resp_out.push(93);
                krun_posix::json_kv_str(resp_out, "Image", c.image_ref[..]);
                let st_s: const u8[:] = if c.state == .ContainerRunning { "running" }
                    else if c.state == .ContainerCreated { "created" } else { "exited" };
                krun_posix::json_kv_str(resp_out, "State", st_s);
                resp_out.append(",\"Labels\":");
                format_nul_labels_json(c.labels_nul[..], resp_out);
                resp_out.push(125);
            }
            p = e + 1;
        }
        resp_out.push(93);
        return 200;
    }

    // POST /containers/create?name=...
    if method == "POST" && path == "/containers/create" {
        var cname: u8[>..] = [];
        let _ = query_param(query, "name", cname);
        var image_ref: u8[>..] = [];
        var hostname: u8[>..] = [];
        var workdir: u8[>..] = [];
        var user_s: u8[>..] = [];
        var ov_ep: u8[>..] = [];
        var ov_cmd: u8[>..] = [];
        var rt_env: u8[>..] = [];
        var labels: u8[>..] = [];
        var binds: u8[>..] = [];
        var extra_hosts: u8[>..] = [];
        var ports_nul: u8[>..] = [];
        var no_new_privs = true;

        var r = json::reader(body);
        var sc: u8[>..] = [];
        json::each_member(r) { k =>
            if k == "Image" { image_ref.append(json::read_string(r, sc)); }
            else if k == "Hostname" { hostname.append(json::read_string(r, sc)); }
            else if k == "WorkingDir" { workdir.append(json::read_string(r, sc)); }
            else if k == "User" { user_s.append(json::read_string(r, sc)); }
            else if k == "Entrypoint" {
                json::each_element(r) { ov_ep.append(json::read_string(r, sc)); ov_ep.push(0); }
            } else if k == "Cmd" {
                json::each_element(r) { ov_cmd.append(json::read_string(r, sc)); ov_cmd.push(0); }
            } else if k == "Env" {
                json::each_element(r) { rt_env.append(json::read_string(r, sc)); rt_env.push(0); }
            } else if k == "Labels" {
                json::each_member(r) { lk =>
                    let lv = json::read_string(r, sc);
                    labels.append(lk); labels.push(61); labels.append(lv); labels.push(0);
                }
            } else if k == "HostConfig" {
                json::each_member(r) { hk =>
                    if hk == "Binds" {
                        json::each_element(r) {
                            let b = json::read_string(r, sc);
                            // Parse "host_path:container_path[:ro]"
                            var c1: i64 = -1; var c2: i64 = -1;
                            for i in b.len {
                                if b[i] == 58 { if c1 < 0 { c1 = i; } else if c2 < 0 { c2 = i; break; } }
                            }
                            if c1 > 0 {
                                let hsrc = b[..c1];
                                let cdst = if c2 > c1 { b[(c1 + 1)..c2] } else { b[(c1 + 1)..] };
                                let ro = c2 > c1 && b[(c2 + 1)..] == "ro";
                                binds.append(hsrc); binds.push(9); binds.append(cdst);
                                binds.push(9); binds.push(if ro { 49 } else { 48 }); binds.push(0);
                            }
                        }
                    } else if hk == "ExtraHosts" {
                        json::each_element(r) {
                            let eh = json::read_string(r, sc);
                            // Format "host:ip" -> "/etc/hosts" line "ip host"
                            var cpos: i64 = -1;
                            for i in eh.len { if eh[i] == 58 { cpos = i; break; } }
                            if cpos > 0 && cpos + 1 < eh.len {
                                extra_hosts.append(eh[(cpos + 1)..]);
                                extra_hosts.push(32);
                                extra_hosts.append(eh[..cpos]);
                                extra_hosts.push(0);
                            }
                        }
                    } else if hk == "PortBindings" {
                        json::each_member(r) { pk =>
                            // pk = "5432/tcp"
                            var sl: i64 = pk.len;
                            for i in pk.len { if pk[i] == 47 { sl = i; break; } }
                            let cport, cok = krun_linux_container::parse_dec_i32(pk[..sl]);
                            json::each_element(r) {
                                var hip: u8[>..] = []; var hps: u8[>..] = [];
                                json::each_member(r) { bk =>
                                    if bk == "HostIp" { hip.append(json::read_string(r, sc)); }
                                    else if bk == "HostPort" { hps.append(json::read_string(r, sc)); }
                                    else { json::skip_value(r); }
                                }
                                let hport, hok = krun_linux_container::parse_dec_i32(hps[..]);
                                if cok && hok && cport > 0 && hport > 0 {
                                    ports_nul.append(if hip.len > 0 { hip[..] } else { "0.0.0.0" });
                                    ports_nul.push(9);
                                    ports_nul.append(str(hport));
                                    ports_nul.push(9);
                                    ports_nul.append(str(cport));
                                    ports_nul.push(0);
                                }
                            }
                        }
                    } else { json::skip_value(r); }
                }
            } else { json::skip_value(r); }
        }
        let _ = json::finish(r);

        // If image not present locally, return 404 so k3s automatically pulls via POST /images/create
        var img_chk = krun_oci_store::OciImageRecord {};
        if !krun_oci_store::image_store_find(gw.state_dir[..], image_ref[..], img_chk) {
            resp_out.append("{\"message\":\"No such image\"}\n");
            return 404;
        }

        // Auto-create a PodSandbox for this Docker/Kiri container (unified state machine!)
        var sb = krun_cri_store::SandboxRecord {};
        sb.name.append(if cname.len > 0 { cname[..] } else { "docker-pod" });
        sb.hostname.append(if hostname.len > 0 { hostname[..] } else { sb.name[..] });
        sb.ports_nul.append(ports_nul[..]);
        sb.labels_nul.append(labels[..]);
        sb.annotations_nul.append("org.krun.docker_auto_sandbox=true"); sb.annotations_nul.push(0);
        var sb_id: u8[>..] = [];
        var err: u8[>..] = [];
        if !gw_run_pod_sandbox(gw, sb, sb_id, err) {
            resp_out.append("{\"message\":"); json::format_string(resp_out, err[..]); resp_out.append("}\n");
            return 500;
        }

        var cid: u8[>..] = [];
        if !gw_create_container(gw, sb_id[..], image_ref[..], cname[..], 0,
                                ov_ep[..], ov_cmd[..], rt_env[..], workdir[..], user_s[..],
                                binds[..], extra_hosts[..], "", labels[..], "",
                                no_new_privs, 512, 0, cid, err)
        {
            var ign: u8[>..] = [];
            let _ = gw_remove_pod_sandbox(gw, sb_id[..], ign);
            resp_out.append("{\"message\":"); json::format_string(resp_out, err[..]); resp_out.append("}\n");
            return 500;
        }
        resp_out.append("{\"Id\":"); json::format_string(resp_out, cid[..]); resp_out.append("}\n");
        return 201;
    }

    // /containers/{id}/... and DELETE /containers/{id}
    if path.len > 12 && path[..12] == "/containers/" {
        let rest = path[12..];
        var sl: i64 = -1;
        for i in rest.len { if rest[i] == 47 { sl = i; break; } }
        let cid_q = if sl >= 0 { rest[..sl] } else { rest };
        let action: const u8[:] = if sl >= 0 { rest[(sl + 1)..] } else { "" };

        var c = krun_cri_store::ContainerRecord {};
        if !find_container_by_id_or_name(gw.state_dir[..], cid_q, c) {
            resp_out.append("{\"message\":\"No such container\"}\n");
            return 404;
        }

        if method == "POST" && action == "start" {
            var err: u8[>..] = [];
            if !gw_start_container(gw, c.id[..], err) {
                resp_out.append("{\"message\":"); json::format_string(resp_out, err[..]); resp_out.append("}\n");
                return 500;
            }
            return 204;
        }
        if method == "GET" && action == "json" {
            let _ = krun_cri_store::refresh_container_status(gw.state_dir[..], c);
            var sb = krun_cri_store::SandboxRecord {};
            let _ = krun_cri_store::load_sandbox(gw.state_dir[..], c.sandbox_id[..], sb);
            let running = c.state == .ContainerRunning;
            let st_s: const u8[:] = if running { "running" }
                else if c.state == .ContainerCreated { "created" } else { "exited" };
            var sl_name: u8[>..] = []; sl_name.push(47); sl_name.append(c.name[..]);
            resp_out.push(123);
            krun_posix::json_kv_str(resp_out, "Id", c.id[..], false);
            krun_posix::json_kv_str(resp_out, "Name", sl_name[..]);
            resp_out.append(",\"State\":{");
            krun_posix::json_kv_str(resp_out, "Status", st_s, false);
            krun_posix::json_kv_bool(resp_out, "Running", running);
            krun_posix::json_kv_int(resp_out, "ExitCode", c.exit_code);
            krun_posix::json_kv_int(resp_out, "Pid", c.pid);
            resp_out.append("},\"Config\":{\"Labels\":");
            format_nul_labels_json(c.labels_nul[..], resp_out);
            resp_out.append("},\"NetworkSettings\":{\"IPAddress\":");
            json::format_string(resp_out, sb.pod_ip[..]);
            resp_out.append(",\"Networks\":{\"krun\":{\"IPAddress\":");
            json::format_string(resp_out, sb.pod_ip[..]);
            resp_out.append("}}}}\n");
            return 200;
        }
        if method == "GET" && action == "logs" {
            ctype_out.clear(); ctype_out.append("application/vnd.docker.raw-stream");
            var raw: u8[>..] = [];
            if os::read_file(c.log_path[..], raw) && raw.len > 0 {
                // Convert CRI log lines "<ts> stdout|stderr F <line>\n" into Docker 8-byte multiplexed frames
                var pos: i64 = 0;
                while pos < raw.len {
                    var nl = pos;
                    while nl < raw.len && raw[nl] != 10 { nl += 1; }
                    let line = raw[pos..nl];
                    pos = nl + 1;
                    // Find 3 spaces: "<ts> <stream> <tag> <msg>"
                    var s1: i64 = -1; var s2: i64 = -1; var s3: i64 = -1;
                    for i in line.len {
                        if line[i] == 32 {
                            if s1 < 0 { s1 = i; }
                            else if s2 < 0 { s2 = i; }
                            else if s3 < 0 { s3 = i; break; }
                        }
                    }
                    if s1 > 0 && s2 > s1 && s3 > s2 {
                        let stream_b: u8 = if line[(s1 + 1)..s2] == "stderr" { 2 } else { 1 };
                        var msg: u8[>..] = [];
                        msg.append(line[(s3 + 1)..]);
                        msg.push(10);
                        docker_append_mux_frame(resp_out, stream_b, msg[..]);
                    } else if line.len > 0 {
                        var msg: u8[>..] = [];
                        msg.append(line); msg.push(10);
                        docker_append_mux_frame(resp_out, 1, msg[..]);
                    }
                }
            }
            return 200;
        }
        if method == "POST" && action == "exec" {
            var ex = krun_cri_store::ExecRecord {};
            gw.seq += 1;
            krun_cri_store::gen_hex_id(c.id[..], gw.seq, ex.id);
            ex.container_id.append(c.id[..]);
            var r = json::reader(body);
            var sc: u8[>..] = [];
            json::each_member(r) { k =>
                if k == "Cmd" {
                    json::each_element(r) { ex.argv_nul.append(json::read_string(r, sc)); ex.argv_nul.push(0); }
                } else if k == "Env" {
                    json::each_element(r) { ex.env_nul.append(json::read_string(r, sc)); ex.env_nul.push(0); }
                } else { json::skip_value(r); }
            }
            let _ = json::finish(r);
            let _ = krun_cri_store::save_exec(gw.state_dir[..], ex);
            resp_out.append("{\"Id\":"); json::format_string(resp_out, ex.id[..]); resp_out.append("}\n");
            return 201;
        }
        if method == "POST" && action == "stop" {
            var ts: u8[>..] = [];
            var tsec: i32 = 5;
            if query_param(query, "t", ts) {
                let v, ok = krun_linux_container::parse_dec_i32(ts[..]);
                if ok { tsec = v; }
            }
            var err: u8[>..] = [];
            let _ = gw_stop_container(gw, c.id[..], tsec, err);
            return 204;
        }
        if method == "DELETE" && action.len == 0 {
            var sb = krun_cri_store::SandboxRecord {};
            let has_sb = krun_cri_store::load_sandbox(gw.state_dir[..], c.sandbox_id[..], sb);
            var err: u8[>..] = [];
            let _ = gw_remove_container(gw, c.id[..], true, err);
            if has_sb && krun_oci_store::nul_contains_item(sb.annotations_nul[..], "org.krun.docker_auto_sandbox=true") {
                let _ = gw_remove_pod_sandbox(gw, sb.id[..], err);
            }
            return 204;
        }
    }

    // /exec/{eid}/start and /exec/{eid}/json
    if path.len > 6 && path[..6] == "/exec/" {
        let rest = path[6..];
        var sl: i64 = -1;
        for i in rest.len { if rest[i] == 47 { sl = i; break; } }
        if sl > 0 {
            let eid = rest[..sl];
            let action = rest[(sl + 1)..];
            var ex = krun_cri_store::ExecRecord {};
            if !krun_cri_store::load_exec(gw.state_dir[..], eid, ex) {
                resp_out.append("{\"message\":\"No such exec instance\"}\n");
                return 404;
            }
            if method == "POST" && action == "start" {
                ctype_out.clear(); ctype_out.append("application/vnd.docker.raw-stream");
                var so: u8[>..] = []; var se: u8[>..] = []; var ec: i32 = 1; var err: u8[>..] = [];
                let ok = gw_exec_sync(gw, ex.container_id[..], ex.argv_nul[..], ex.env_nul[..], 30, so, se, ec, err);
                ex.done = true;
                ex.exit_code = if ok { ec } else { 126 };
                let _ = krun_cri_store::save_exec(gw.state_dir[..], ex);
                if so.len > 0 { docker_append_mux_frame(resp_out, 1, so[..]); }
                if se.len > 0 { docker_append_mux_frame(resp_out, 2, se[..]); }
                else if !ok && err.len > 0 { docker_append_mux_frame(resp_out, 2, err[..]); }
                return 200;
            }
            if method == "GET" && action == "json" {
                resp_out.push(123);
                krun_posix::json_kv_str(resp_out, "ID", ex.id[..], false);
                krun_posix::json_kv_bool(resp_out, "Running", !ex.done);
                krun_posix::json_kv_int(resp_out, "ExitCode", ex.exit_code);
                resp_out.append("}\n");
                return 200;
            }
        }
    }

    resp_out.append("{\"message\":\"page not found\"}\n");
    return 404;
}
