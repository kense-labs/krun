namespace krun_cri_gateway;

import std;
import channel;
import sdks.k.krun_client;
import sdks.k.wire;
import os;
import json;
import src.domain.oci;
import src.domain.cri;
import src.domain.policy;
import src.domain.snapshot;
import src.infrastructure.posix;
import src.infrastructure.image_tree;
import src.infrastructure.oci_store;
import src.infrastructure.knix_session;
import src.infrastructure.cri_net;
import src.infrastructure.cri_store;
import src.infrastructure.cri_stream;

// Unified DDD Application Service for Kubernetes CRI v1 (RuntimeService & ImageService)

let MAX_ACTIVE_PROXIES: i64 = 256;

struct ActiveProxy {
    used: bool = false,
    proto: i32 = 0,
    host_port: i32 = 0,
    host_ip: u8[..47] = "",
    handle: i64 = 0,
    sb_id: u8[64] = [0; 64],
    sb_id_len: i32 = 0,
}

root struct CriGateway {
    jobs: krun_knix::SupSlot[>..] = [],
    state_dir: u8[>..] = [],
    cidr: u8[>..] = [],
    stream_base_url: u8[>..] = [],
    max_log_bytes: i64 = 10485760,
    max_log_files: i32 = 5,
    net_u32: u32 = 0,
    network: u8[..24] = "",
    recovery_epoch: u8[..32] = "",
    prefix: i32 = 16,
    seq: i64 = 1,
    probed_dev: u64 = 0,
    probed_inode: u64 = 0,
    network_probe_until: i64 = 0,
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

fn host_ip_conflicts(a: const u8[:], b: const u8[:]) -> bool {
    if a.len == 0 || a == "0.0.0.0" || a == "::" { return true; }
    if b.len == 0 || b == "0.0.0.0" || b == "::" { return true; }
    return a == b;
}

fn gw_port_in_use(gw: const CriGateway&, proto: i32, host_ip: const u8[:], host_port: i32) -> bool {
    for i in MAX_ACTIVE_PROXIES {
        if gw.proxies[i].used &&
           krun_cri::port_proto_conflict(gw.proxies[i].proto, gw.proxies[i].host_port, proto, host_port) &&
           host_ip_conflicts(gw.proxies[i].host_ip[..], host_ip) {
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
        let pr, pok = krun_knix::parse_dec_i32(line[..t1]);
        if !pok { return false; }
        proto_out = pr;
        hip_out.append(line[(t1 + 1)..t2]);
        let hp, hok = krun_knix::parse_dec_i32(line[(t2 + 1)..t3]);
        let cp, cok = krun_knix::parse_dec_i32(line[(t3 + 1)..]);
        if !hok || !cok { return false; }
        hport_out = hp; cport_out = cp;
        return true;
    }
    hip_out.append(line[..t1]);
    let hp, hok = krun_knix::parse_dec_i32(line[(t1 + 1)..t2]);
    let cp, cok = krun_knix::parse_dec_i32(line[(t2 + 1)..]);
    if !hok || !cok { return false; }
    hport_out = hp; cport_out = cp;
    return true;
}

fn deferred_ports(sb: const krun_cri_store::SandboxRecord&) -> bool {
    var mode: u8[>..] = [];
    return krun_snapshot::find_annotation_value(sb.annotations_nul[..],"krun.io/host-port-mode",mode) &&
           mode[..] == "after-commit";
}

// Private extension. The authenticated kubelet sends SID, CID and UID in
// that order after its status transaction commits. Never resolve prefixes.
fn publish_host_ports(gw: const CriGateway&, req: const u8[:]) -> i32 {
    var pos: i64 = 0; var tag: u32 = 0; var number: u64 = 0;
    var sid: u8[>..] = []; var cid: u8[>..] = []; var uid: u8[>..] = [];
    if !krun_client::field(req,pos,tag,number,sid) || tag != 1 || !krun_cri_store::is_hex32(sid[..]) ||
       !krun_client::field(req,pos,tag,number,cid) || tag != 2 || !krun_cri_store::is_hex32(cid[..]) ||
       !krun_client::field(req,pos,tag,number,uid) || tag != 3 || uid.len == 0 || pos != req.len { return 3; }
    var sb = krun_cri_store::SandboxRecord {};
    var c = krun_cri_store::ContainerRecord {};
    if !krun_cri_store::load_sandbox(gw.state_dir[..],sid[..],sb) ||
       !krun_cri_store::load_container(gw.state_dir[..],cid[..],c) { return 5; }
    let owner = sb.id[..] == sid[..] && sb.uid[..] == uid[..] && c.id[..] == cid[..] &&
                c.sandbox_id[..] == sid[..] && sb.route.len == 64 && sb.route[32..] == sid[..];
    if !owner { return 9; }
    let _ = krun_cri_store::refresh_container_status(gw.state_dir[..],c);
    if !krun_cri::host_ports_publishable(deferred_ports(sb) && sb.ports_nul.len > 0,
        sb.state == .SandboxReady,owner,c.state == .ContainerRunning) { return 9; }
    if !krun_cri_net::publish_host_ports(sb.route[..]) { return 13; }
    return 0;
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
        if gw_port_in_use(gw, proto, hip[..], hport) {
            gw_release_sandbox_ports(gw, sb.id[..]);
            err_out.append(str("hostPort already allocated: ", hport));
            return false;
        }
        {
            let dest = if deferred_ports(sb) { krun_cri_net::host_port_alias(sb.route[..]) }
                       else { krun_cri_net::directory(sb.route[..]) };
            let h = krun_cri_net::start_port_forward_proto(proto, hip[..], hport, dest[..], cport, err_out);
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
            gw.proxies[slot].host_ip.clear();
            let hip_n = if hip.len > 47 { 47 } else { hip.len };
            gw.proxies[slot].host_ip.append(hip[..hip_n]);
            gw.proxies[slot].handle = h;
            proxy_set_sb(gw.proxies[slot], sb.id[..]);
        }
    }
    // Optional per-Pod IP service proxy for Kubernetes Service / agent-sandbox-router ingress
    // (annotation `krun.io/expose-pod-port: "8888"` binds `<pod_ip>:8888 -> pod_dir:8888`).
    var exp_port_s: u8[>..] = [];
    if sb.pod_ip.len > 0 && krun_snapshot::find_annotation_value(sb.annotations_nul[..], "krun.io/expose-pod-port", exp_port_s) {
        let ep_n, ep_ok = krun_knix::parse_dec_i32(exp_port_s[..]);
        if !ep_ok || !krun_cri::validate_port_proto_mapping(krun_cri::PORT_PROTO_TCP, ep_n, ep_n) {
            gw_release_sandbox_ports(gw, sb.id[..]);
            err_out.append("invalid krun.io/expose-pod-port annotation");
            return false;
        }
        let h = krun_cri_net::start_port_forward_proto(krun_cri::PORT_PROTO_TCP, sb.pod_ip[..], ep_n,
                                                       krun_cri_net::directory(sb.route[..]), ep_n, err_out);
        if h <= 0 {
            gw_release_sandbox_ports(gw, sb.id[..]);
            return false;
        }
        var slot: i64 = -1;
        for k in MAX_ACTIVE_PROXIES { if !gw.proxies[k].used { slot = k; break; } }
        if slot < 0 {
            krun_cri_net::stop_port_forward_proto(krun_cri::PORT_PROTO_TCP, h);
            gw_release_sandbox_ports(gw, sb.id[..]);
            err_out.append("port proxy table exhausted");
            return false;
        }
        gw.proxies[slot].used = true;
        gw.proxies[slot].proto = krun_cri::PORT_PROTO_TCP;
        gw.proxies[slot].host_port = -ep_n; // per-Pod IP binding does not collide across distinct Pod IPs
        gw.proxies[slot].handle = h;
        proxy_set_sb(gw.proxies[slot], sb.id[..]);
    }
    return true;
}

fn gw_init(gw: CriGateway&, state_dir: const u8[:], cidr: const u8[:], err_out: u8[>..]&) -> bool {
    err_out.clear();
    gw.state_dir.clear(); gw.state_dir.append(state_dir);
    gw.network = "";
    gw.recovery_epoch = "";
    gw.cidr.clear(); gw.cidr.append(if cidr.len > 0 { cidr } else { "10.88.0.0/16" });
    gw.policy = krun_policy::PolicyFlags {};
    for i in 4096 { gw.ipam_used[i] = 0; }
    for i in MAX_ACTIVE_PROXIES { gw.proxies[i] = ActiveProxy {}; }
    if !os::make_dir_all(state_dir) || !krun_cri::parse_ipv4_cidr(gw.cidr[..], gw.net_u32, gw.prefix) {
        err_out.append("invalid state directory or Pod CIDR"); return false;
    }

    if !os::make_dir_all(str(state_dir,"/sandboxes")) || !os::make_dir_all(str(state_dir,"/containers_meta")) {
        err_out.append("cannot initialize CRI inventory"); return false;
    }
    var sb_ids: u8[>..] = [];
    if !krun_cri_store::list_sandbox_ids(state_dir, sb_ids) { err_out.append("CRI inventory unavailable"); return false; }
    var p: i64 = 0;
    while p < sb_ids.len {
        var e = p;
        while e < sb_ids.len && sb_ids[e] != 0 { e += 1; }
        let sid = sb_ids[p..e];
        p = e + 1;
        if sid.len == 0 { continue; }
        var sb = krun_cri_store::SandboxRecord {};
        if !krun_cri_store::load_sandbox(state_dir, sid, sb) {
            err_out.append("cannot load persisted sandbox"); return false;
        }
        if sb.state == .SandboxReady {
            let ip, valid = krun_cri::ipam_slot_to_ipv4(gw.net_u32,gw.prefix,sb.ipam_slot);
            if !valid || sb.ipam_slot >= 4096 || gw.ipam_used[sb.ipam_slot] != 0 {
                err_out.append("invalid or duplicate sandbox IP lease"); return false;
            }
            if sb.route.len != 64 { err_out.append("missing sandbox route"); return false; }
            var iso_v: u8[>..] = [];
            let is_iso = krun_snapshot::find_annotation_value(sb.annotations_nul[..], "krun.io/isolate-pod-net", iso_v) &&
                         (iso_v[..] == "true" || iso_v[..] == "1");
            if !is_iso && gw.network.len == 0 { gw.network = sb.route[..24]; }
            var expected: u8[>..] = [];
            krun_cri::format_ipv4(ip,expected);
            let net_pfx: const u8[:] = if is_iso { sb.route[..24] } else { gw.network[..] };
            let key = krun_cri_net::route(net_pfx,ip,sb.id[..]);
            if sb.pod_ip[..] != expected[..] || key[..] != sb.route[..] {
                err_out.append("sandbox route does not match IP lease"); return false;
            }
            gw.ipam_used[sb.ipam_slot] = 1;
            if !krun_cri_net::manage_directory(sb.route[..],0) {
                err_out.append("invalid sandbox network directory"); return false;
            }
            if !gw_bind_sandbox_ports(gw, sb, err_out) { return false; }
        } else if !krun_cri_net::manage_directory(sb.route[..],2) {
            err_out.append("cannot reclaim stopped sandbox route"); return false;
        }
    }

    var c_ids: u8[>..] = [];
    if !krun_cri_store::list_container_ids(state_dir, c_ids) { err_out.append("CRI inventory unavailable"); return false; }
    p = 0;
    while p < c_ids.len {
        var e = p;
        while e < c_ids.len && c_ids[e] != 0 { e += 1; }
        let cid = c_ids[p..e];
        p = e + 1;
        if cid.len == 0 { continue; }
        var c = krun_cri_store::ContainerRecord {};
        if !krun_cri_store::load_container(state_dir,cid,c) {
            err_out.append("cannot load persisted container"); return false;
        }
        let _ = krun_cri_store::refresh_container_status(state_dir,c);
        var parent = krun_cri_store::SandboxRecord {};
        if !krun_cri_store::load_sandbox(state_dir,c.sandbox_id[..],parent) {
            err_out.append(str("cannot establish container ownership for ", cid));
            if krun_cri::is_valid_cri_hex_id(c.sandbox_id[..]) {
                err_out.append(str(" (PodSandbox ", c.sandbox_id[..], ")"));
            }
            return false;
        }
        if c.state != .ContainerRemoved && !recover_resources(state_dir, c) {
            err_out.append("cannot recover interrupted resource update"); return false;
        }
        // Only the replacement gateway under the state lock can reclaim an
        // unclaimed intent. Never infer non-execution from missing PID files.
        if !krun_posix::is_windows() && c.state == .ContainerUnknown && c.launch_prepared &&
           c.launch_id.len == 32 && c.started_at_ns == 0 && c.finished_at_ns == 0 && parent.state == .SandboxReady {
            let dir = str(state_dir,"/containers/",cid);
            if os::file_exists(str(dir[..],"/stop")) || os::file_exists(str(dir[..],"/exit")) { continue; }
            c.state = .ContainerCreated;
            c.launch_prepared = false;
            c.launch_id.clear();
            if !krun_cri_store::save_container(state_dir,c) { err_out.append("cannot reclaim launch intent"); return false; }
        }
    }
    // Pre-warm RuntimeReady + NetworkReady probe once at gateway startup so Status() stays < 1ms P99
    var pbin: u8[>..] = [];
    var pdev: u64 = 0; var pino: u64 = 0;
    if krun_posix::find_knix_bin(pbin) && krun_posix::file_dev_ino(pbin[..], pdev, pino) {
        if krun_knix::network_probe(state_dir, pbin[..]) {
            gw.probed_dev = pdev;
            gw.probed_inode = pino;
            gw.network_probe_until = clock_ns() + 10000000000;
        } else if krun_knix::probe(state_dir, pbin[..]) {
            gw.probed_dev = pdev;
            gw.probed_inode = pino;
            gw.network_probe_until = 0;
        }
    }
    let _ = ensure_network(gw);
    return true;
}

fn count_sandbox_containers(state_dir: const u8[:], sb_id: const u8[:]) -> i32 {
    var c_ids: u8[>..] = [];
    if !krun_cri_store::list_container_ids(state_dir, c_ids) { return -1; }
    var cnt: i32 = 0;
    var p: i64 = 0;
    while p < c_ids.len {
        var e = p;
        while e < c_ids.len && c_ids[e] != 0 { e += 1; }
        let cid = c_ids[p..e];
        p = e + 1;
        var c = krun_cri_store::ContainerRecord {};
        if !krun_cri_store::load_container(state_dir,cid,c) { return -1; } else {
            if c.sandbox_id[..] == sb_id && c.state != .ContainerRemoved {
                cnt += 1;
            }
        }
    }
    return cnt;
}


fn ensure_network(gw: CriGateway&) -> bool {
    if gw.network.len == 0 {
        var nonce: u8[>..] = [];
        if !krun_posix::random_hex(24,nonce) { return false; }
        gw.network = nonce[..];
    }
    if gw.state_dir.len > 0 && gw.network.len == 24 {
        let nid_path = str(gw.state_dir[..], "/network_id");
        let _ = os::write_file_atomic(nid_path[..], gw.network[..]);
    }
    return true;
}

// CRI DNSConfig is structured data. Never accept a complete resolver directive as a token.
fn decode_dns(buf: const u8[:], out: u8[>..]&) -> bool {
    var search: u8[>..] = []; var options: u8[>..] = [];
    var pos: i64 = 0;
    out.clear();
    while pos < buf.len {
        let f, wt, np, ok = krun_cri::pb_read_tag(buf,pos,buf.len);
        if !ok || wt != krun_cri::PB_WIRE_BYTES { return false; }
        let start, size, next, valid = krun_cri::pb_read_bytes_range(buf,np,buf.len);
        if !valid || size == 0 || size > 253 { return false; }
        let token = buf[start..start+size];
        for c in token {
            if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
                 c == '.' || c == '-' || c == '_' || (f == 3 && c == ':')) { return false; }
        }
        if f == 1 {
            var ip: u32 = 0;
            if !krun_cri::parse_ipv4_u32(token,ip) { return false; }
            out.append("nameserver "); out.append(token); out.push(10);
        } else if f == 2 { search.push(32); search.append(token); }
        else if f == 3 { options.push(32); options.append(token); }
        else { return false; }
        pos = next;
    }
    if search.len > 0 { out.append("search"); out.append(search[..]); out.push(10); }
    if options.len > 0 { out.append("options"); out.append(options[..]); out.push(10); }
    return out.len <= 4096;
}

fn install_dns(root: const u8[:], config: const u8[:]) -> bool {
    if config.len == 0 { return true; }
    let etc = str(root,"/etc");
    if stat_kind(etc[..],false) == 0 && !os::make_dir_all(etc[..]) { return false; }
    if stat_kind(etc[..],false) != 2 { return false; }
    return os::write_file_atomic(str(etc[..],"/resolv.conf"),config);
}

// Both files share /etc. Keep their writes ordered and overlap only the
// separate cgroup tree. The parent must join before cleanup or publication.
thread_fn install_network_files(done: channel::Channel<i64>, root: u8[], resolver: u8[],
                                ip: u8[], hostname: u8[], extra: u8[], host_net: bool) {
    var status: i64 = -1;
    if install_dns(root[..],resolver[..]) {
        status = if krun_knix::install_hosts(root[..],ip[..],hostname[..],extra[..],host_net) { 1 } else { -2 };
    }
    let _ = channel::try_send<i64>(done,status);
}

fn gateway_host_path(path: const u8[:]) -> bool {
    if !krun_posix::is_windows() { return krun_cri::validate_host_bind_path(path); }
    if path.len < 4 || path.len > 512 || path[1] != 58 ||
        !((path[0] >= 65 && path[0] <= 90) || (path[0] >= 97 && path[0] <= 122)) { return false; }
    var normal: u8[>..] = [];
    for i in 2..path.len {
        let ch = path[i];
        if ch == 58 || ch == 42 || ch == 63 || ch == 34 || ch == 60 || ch == 62 || ch == 124 { return false; }
        if (ch == 46 || ch == 32) && (i+1 == path.len || path[i+1] == 47 || path[i+1] == 92) { return false; }
        normal.push(if ch == 92 { 47 } else { ch });
    }
    return krun_cri::validate_host_bind_path(normal[..]);
}

fn gw_run_pod_sandbox(gw: CriGateway&, sb_in: krun_cri_store::SandboxRecord&,
                      sb_id_out: u8[>..]&, err_out: u8[>..]&) -> bool {
    err_out.clear(); sb_id_out.clear();
    if sb_in.log_directory.len > 0 && !gateway_host_path(sb_in.log_directory[..]) {
        err_out.append("invalid sandbox log_directory");
        return false;
    }
    gw.seq += 1;
    krun_cri_store::gen_hex_id(if sb_in.name.len > 0 { sb_in.name[..] } else { "pod" }, gw.seq, sb_in.id);
    sb_in.state = .SandboxReady;
    sb_in.created_at_ns = krun_cri_store::wall_now_ns();
    if sb_in.hostname.len == 0 {
        if sb_in.name.len > 0 {
            let hlen = if sb_in.name.len > 63 { 63 } else { sb_in.name.len };
            sb_in.hostname.append(sb_in.name[..hlen]);
        } else {
            sb_in.hostname.append("krun-pod");
        }
    }

    let cap = krun_cri::ipam_host_capacity(gw.prefix);
    let slot = krun_cri::ipam_alloc_slot(gw.ipam_used[..], cap);
    if slot < 0 {
        err_out.append("Pod CIDR IPAM pool exhausted");
        return false;
    }
    let ip, ip_ok = krun_cri::ipam_slot_to_ipv4(gw.net_u32, gw.prefix, slot);
    if !ip_ok {
        let _ = krun_cri::ipam_release_slot(gw.ipam_used[..], slot);
        err_out.append("failed computing Pod IPv4 address");
        return false;
    }
    if !ensure_network(gw) {
        let _ = krun_cri::ipam_release_slot(gw.ipam_used[..],slot);
        err_out.append("cannot initialize Pod network"); return false;
    }
    krun_cri::format_ipv4(ip,sb_in.pod_ip);
    var iso_v: u8[>..] = [];
    if krun_snapshot::find_annotation_value(sb_in.annotations_nul[..], "krun.io/isolate-pod-net", iso_v) &&
       (iso_v[..] == "true" || iso_v[..] == "1") {
        var iso_net: u8[>..] = [];
        if !krun_posix::random_hex(24, iso_net) {
            let _ = krun_cri::ipam_release_slot(gw.ipam_used[..], slot);
            err_out.append("cannot allocate isolated pod network"); return false;
        }
        sb_in.route = krun_cri_net::route(iso_net[..], ip, sb_in.id[..]);
    } else {
        sb_in.route = krun_cri_net::route(gw.network[..], ip, sb_in.id[..]);
    }
    sb_in.ipam_slot = slot;
    if !krun_cri_net::manage_directory(sb_in.route[..],1) {
        let _ = krun_cri::ipam_release_slot(gw.ipam_used[..],slot);
        err_out.append("cannot create sandbox network directory"); return false;
    }
    if !gw_bind_sandbox_ports(gw, sb_in, err_out) || !krun_cri_store::save_sandbox(gw.state_dir[..], sb_in) {
        gw_release_sandbox_ports(gw, sb_in.id[..]);
        let _ = krun_cri_net::manage_directory(sb_in.route[..],2);
        let _ = krun_cri::ipam_release_slot(gw.ipam_used[..], slot);
        if err_out.len == 0 { err_out.append("cannot persist sandbox"); }
        return false;
    }
    sb_id_out.append(sb_in.id[..]);
    krun_cri_store::append_audit_event(gw.state_dir[..], "RunPodSandbox", sb_in.id[..], sb_in.pod_ip[..]);
    return true;
}

// Unix CreateContainer workers prepare snapshots independently. Serialize
// only publication with Pod teardown, using the resolved ID (never an alias).
// A bounded set of stable lock files survives sandbox JSON replacement and
// deletion. Never unlink one while another process could open the old inode.
fn sandbox_lock(state_dir: const u8[:], sid: const u8[:]) -> i32 {
    if !krun_cri::is_valid_cri_hex_id(sid) { return -1; }
    return inventory_lock(str(state_dir, "/sandboxes"), str(".commit-", sid[..2], ".lock"));
}

// The caller closes fd on every path, after the last child write.
fn admit_child(state_dir: const u8[:], sid: const u8[:], fd: i32&, err_out: u8[>..]&) -> bool {
    if !krun_posix::is_windows() {
        fd = sandbox_lock(state_dir, sid);
        if fd < 0 { err_out.append("cannot acquire sandbox lock"); return false; }
    }
    var current = krun_cri_store::SandboxRecord {};
    if !krun_cri_store::load_sandbox(state_dir, sid, current) ||
       !krun_cri::can_create_container_in_sandbox(current.state) {
        err_out.append("PodSandbox no longer READY"); return false;
    }
    return true;
}

fn stop_sandbox_locked(gw: CriGateway&, sb: krun_cri_store::SandboxRecord&, err_out: u8[>..]&) -> bool {
    if sb.state == .SandboxReady && deferred_ports(sb) && !krun_cri_net::retire_host_ports(sb.route[..]) {
        err_out.append("cannot retire host port route"); return false;
    }

    // Stop all running containers in this sandbox first
    var c_ids: u8[>..] = [];
    if !krun_cri_store::list_container_ids(gw.state_dir[..], c_ids) { err_out.append("CRI inventory unavailable"); return false; }
    var p: i64 = 0;
    while p < c_ids.len {
        var e = p;
        while e < c_ids.len && c_ids[e] != 0 { e += 1; }
        let cid = c_ids[p..e];
        p = e + 1;
        var c = krun_cri_store::ContainerRecord {};
        if !krun_cri_store::load_container(gw.state_dir[..], cid, c) {
            err_out.append("cannot read container during sandbox cleanup"); return false;
        }
        if c.sandbox_id[..] == sb.id[..] {
            if !gw_stop_container(gw, c.id[..], 0, err_out) { return false; }
        }
    }

    if !krun_cri_net::manage_directory(sb.route[..], 2) {
        err_out.append("sandbox socket cleanup failed");
        return false;
    }
    let next_st, ok = krun_cri::sandbox_transition(sb.state, 1, 0, false);
    if ok { sb.state = next_st; }
    let slot = sb.ipam_slot;
    sb.ipam_slot = -1;
    sb.pod_ip.clear();
    if !krun_cri_store::save_sandbox(gw.state_dir[..], sb) { err_out.append("cannot save sandbox"); return false; }
    gw_release_sandbox_ports(gw, sb.id[..]);
    if slot >= 0 { let _ = krun_cri::ipam_release_slot(gw.ipam_used[..], slot); }
    krun_cri_store::append_audit_event(gw.state_dir[..], "StopPodSandbox", sb.id[..], "stopped");
    return true;
}

fn retire_sandbox(gw: CriGateway&, sb_id_query: const u8[:], remove: bool, err_out: u8[>..]&) -> bool {
    err_out.clear();
    var sb_id: u8[>..] = [];
    var io_ok = true;
    if !krun_cri_store::resolve_sandbox_id(gw.state_dir[..], sb_id_query, sb_id, io_ok) {
        if !io_ok { err_out.append("CRI inventory unavailable"); return false; }
        return true; // Stop and Remove are idempotent for a missing Pod
    }
    // Acquire the parent before any child lifecycle lock. Stop and Remove
    // share one critical section: closing a nested POSIX lock would release both.
    var fd: i32 = -1;
    if !krun_posix::is_windows() {
        fd = sandbox_lock(gw.state_dir[..], sb_id[..]);
        if fd < 0 { err_out.append("cannot acquire sandbox lock"); return false; }
    }
    defer { if fd >= 0 { let _ = krun_posix::c_close(fd); } }
    var sb = krun_cri_store::SandboxRecord {};
    if !krun_cri_store::load_sandbox(gw.state_dir[..], sb_id[..], sb) { err_out.append("cannot read sandbox"); return false; }

    if !remove { return stop_sandbox_locked(gw, sb, err_out); }
    if sb.state == .SandboxReady && !stop_sandbox_locked(gw, sb, err_out) { return false; }
    var c_ids: u8[>..] = [];
    if !krun_cri_store::list_container_ids(gw.state_dir[..], c_ids) { err_out.append("CRI inventory unavailable"); return false; }
    var p: i64 = 0;
    while p < c_ids.len {
        var e = p;
        while e < c_ids.len && c_ids[e] != 0 { e += 1; }
        let cid = c_ids[p..e];
        p = e + 1;
        var c = krun_cri_store::ContainerRecord {};
        if !krun_cri_store::load_container(gw.state_dir[..], cid, c) {
            err_out.append("cannot read container during sandbox cleanup"); return false;
        }
        if c.sandbox_id[..] == sb.id[..] {
            if !gw_remove_container(gw, c.id[..], true, err_out) { return false; }
        }
    }
    let live = count_sandbox_containers(gw.state_dir[..], sb.id[..]);
    if live < 0 { err_out.append("cannot verify sandbox is empty"); return false; }
    let _, tok = krun_cri::sandbox_transition(sb.state, 2, live, false);
    if !tok {
        err_out.append("illegal PodSandbox removal transition");
        return false;
    }
    gw_release_sandbox_ports(gw, sb.id[..]);
    if sb.ipam_slot >= 0 { let _ = krun_cri::ipam_release_slot(gw.ipam_used[..], sb.ipam_slot); }
    if !krun_cri_net::manage_directory(sb.route[..],2) { err_out.append("sandbox socket cleanup failed"); return false; }
    if !krun_cri_store::delete_sandbox_file(gw.state_dir[..], sb.id[..]) { err_out.append("sandbox removal failed"); return false; }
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
                       cpu_quota: i64 = 0, cpu_period: i64 = 100000, readonly_rootfs: bool = false, cpu_shares: i64 = 0) -> bool {
    err_out.clear(); cid_out.clear();
    var sb_id: u8[>..] = [];
    var io_ok = true;
    if !krun_cri_store::resolve_sandbox_id(gw.state_dir[..], sb_id_query, sb_id, io_ok) {
        if !io_ok { err_out.append("CRI inventory unavailable"); } else { err_out.append("PodSandbox not found"); }
        return false;
    }
    var sb = krun_cri_store::SandboxRecord {};
    if !krun_cri_store::load_sandbox(gw.state_dir[..], sb_id[..], sb) {
        err_out.append("cannot load PodSandbox");
        return false;
    }
    if !krun_cri::can_create_container_in_sandbox(sb.state) {
        err_out.append("PodSandbox no longer READY");
        return false;
    }

    // Lookup image in local store (CRI expects PullImage beforehand, or auto-pull if absent? Check store first)
    var img = krun_oci_store::OciImageRecord {};
    if !krun_oci_store::image_store_find(gw.state_dir[..], image_ref, img) {
        err_out.append(str("image not found: ", image_ref));
        return false;
    }

    var volume_ids: u8[>..] = [];
    // Validate all bind mounts fail-closed via domain guards (resolving read-only OCI image:// volumes)
    var resolved_binds: u8[>..] = [];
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
        if hsrc.len > 8 && hsrc[..8] == "image://" {
            let vref = hsrc[8..];
            if !krun_oci::validate_oci_image_ref(vref) || !krun_oci::validate_oci_mount_dest(cdst) {
                err_out.append(str("unsafe image volume rejected fail-closed: ", hsrc, " -> ", cdst));
                return false;
            }
            var vimg = krun_oci_store::OciImageRecord {};
            if !krun_oci_store::image_store_find(gw.state_dir[..], vref, vimg) ||
               vimg.rootfs_dir.len == 0 || !os::is_dir(vimg.rootfs_dir[..]) {
                err_out.append(str("image volume not found: ", vref));
                return false;
            }
            volume_ids.append(vimg.id_hex[..]); volume_ids.push(0);
            resolved_binds.append(vimg.rootfs_dir[..]);
            resolved_binds.push(9);
            resolved_binds.append(cdst);
            resolved_binds.push(9);
            resolved_binds.push(49);
            resolved_binds.push(0);
        } else {
            if !gateway_host_path(hsrc) || !krun_oci::validate_oci_mount_dest(cdst) {
                err_out.append(str("unsafe bind mount rejected fail-closed: ", hsrc, " -> ", cdst));
                return false;
            }
            resolved_binds.append(bentry);
            resolved_binds.push(0);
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
    c.route.append(sb.route[..]);
    c.hostname.append(sb.hostname[..]);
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
    c.cpu_shares = if cpu_shares > 0 { cpu_shares } else { 1024 };

    // Merge image Entrypoint/Cmd with runtime overrides using pure domain rules
    let argc = krun_oci::merge_oci_command_nul(img.entrypoint_nul[..], img.cmd_nul[..],
                                               ov_ep_nul, ov_cmd_nul, c.argv_nul);
    if argc == 0 {
        c.argv_nul.append("/bin/sh"); c.argv_nul.push(0);
    }

    // Merge image Env with runtime Env (ensure PATH exists)
    let _ = krun_oci::merge_oci_env_nul(img.env_nul[..], rt_env_nul, c.env_nul);
    var has_hostname = false;
    var has_path = false;
    var ei: i64 = 0;
    while ei < c.env_nul.len {
        var eend = ei;
        while eend < c.env_nul.len && c.env_nul[eend] != 0 { eend += 1; }
        if eend - ei >= 5 && c.env_nul[ei..(ei + 5)] == "PATH=" { has_path = true; }
        if eend - ei >= 9 && c.env_nul[ei..ei+9] == "HOSTNAME=" { has_hostname = true; }
        ei = eend + 1;
    }
    if !has_hostname {
        c.env_nul.append("HOSTNAME="); c.env_nul.append(sb.hostname[..]); c.env_nul.push(0);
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

    c.volume_ids.append(volume_ids[..]);
    c.binds_nul.append(resolved_binds[..]);
    c.extra_hosts_nul.append(extra_hosts_nul);
    c.labels_nul.append(labels_nul);
    c.annotations_nul.append(annotations_nul);
    // Inherit Pod-level krun.io/* policy & snapshot annotations from PodSandbox unless overridden on container.
    var sp_a: i64 = 0;
    while sp_a < sb.annotations_nul.len {
        var se_a = sp_a;
        while se_a < sb.annotations_nul.len && sb.annotations_nul[se_a] != 0 { se_a += 1; }
        let aentry = sb.annotations_nul[sp_a..se_a];
        if aentry.len > 8 && aentry[..8] == "krun.io/" {
            var eq_i: i64 = -1;
            for j in aentry.len { if aentry[j] == 61 { eq_i = j; break; } }
            if eq_i > 8 {
                var tmp_v: u8[>..] = [];
                if !krun_snapshot::find_annotation_value(c.annotations_nul[..], aentry[..eq_i], tmp_v) {
                    c.annotations_nul.append(aentry);
                    c.annotations_nul.push(0);
                }
            }
        }
        sp_a = se_a + 1;
    }

    // Resolve CRI log_path: <sb.log_directory>/<log_path_rel> or <state_dir>/logs/<cid>.log
    var custom_log = false;
    if sb.log_directory.len > 0 && log_path_rel.len > 0 {
        custom_log = true;
        if log_path_rel[0] == 47 { c.log_path.append(log_path_rel); }
        else { krun_posix::join_path(sb.log_directory[..], log_path_rel, c.log_path); }
    } else if log_path_rel.len > 0 {
        if log_path_rel[0] == 47 {
            custom_log = true;
            c.log_path.append(log_path_rel);
        } else {
            // Validate relative log_path_rel even without sb.log_directory so traversal fails closed
            var chk: u8[>..] = [];
            krun_posix::join_path("/tmp", log_path_rel, chk);
            if !krun_cri::validate_host_bind_path(chk[..]) {
                err_out.append("invalid container log_path");
                return false;
            }
            krun_posix::join_path(gw.state_dir[..], str("logs/", c.id[..], ".log"), c.log_path);
        }
    } else {
        krun_posix::join_path(gw.state_dir[..], str("logs/", c.id[..], ".log"), c.log_path);
    }
    if custom_log && !gateway_host_path(c.log_path[..]) {
        err_out.append("invalid container log_path");
        return false;
    }

    var dir: u8[>..] = [];
    krun_knix::container_base_dir(gw.state_dir[..], c.id[..], dir);
    krun_posix::join_path(dir[..], "rootfs", c.rootfs_merged);
    if os::is_dir(dir[..]) { err_out.append("container ID collision"); return false; }
    // Verify digest-pinned image identity once against the immutable per-image ro-view, then use
    // zero-copy thin snapshot (hardlinked /etc + shared ro-view) for O(1) container creation & teardown.
    let pinned = krun_oci::validate_oci_digest(image_ref);
    if pinned && img.digest[..] != image_ref {
        err_out.append("image tree mismatch"); return false;
    }
    let img_hx: const u8[:] = if img.digest.len > 7 && img.digest[..7] == "sha256:" { img.digest[7..] } else { img.digest[..] };
    var rv_dir: u8[>..] = [];
    krun_posix::join_path(gw.state_dir[..], str("images/ro-view/", img_hx), rv_dir);
    let exp_tree: const u8[:] = if pinned { img.tree_sha256[..] } else { "" };
    if !krun_knix::snapshot_thin(img.rootfs_dir[..], rv_dir[..], c.rootfs_merged[..], c.readonly_rootfs, exp_tree) {
        let _ = krun_knix::cleanup_snapshot(gw.state_dir[..], c.id[..]);
        err_out.append(if pinned { "image tree mismatch" } else { "snapshot creation failed" }); return false;
    }
    var hn_val: u8[>..] = [];
    let is_host_net = krun_snapshot::find_annotation_value(c.annotations_nul[..], "krun.io/host-network", hn_val) && hn_val[..] == "true";
    // Typed messages include a length prefix in addition to the i64 payload.
    let done = channel::open<i64>(1,64);
    if done.id == 0 {
        let _ = krun_knix::cleanup_snapshot(gw.state_dir[..], c.id[..]);
        err_out.append("cannot allocate network projection channel"); return false;
    }
    let writer = thread_spawn(install_network_files, done, c.rootfs_merged[..], sb.resolver[..],
                              sb.pod_ip[..], sb.hostname[..], c.extra_hosts_nul[..], is_host_net);
    let projected = writer >= 0 && krun_knix::install_cgroup(dir[..], c.mem_max, c.cpu_quota, c.cpu_period, c.cpu_shares);
    let joined = writer >= 0 && thread_wait(writer);
    let network, received = channel::try_recv<i64>(done);
    channel::close(done);
    channel::release(done);
    if !krun_cri::sandbox_files_ready(joined,received,network,projected) {
        let _ = krun_knix::cleanup_snapshot(gw.state_dir[..], c.id[..]);
        if !joined || received != 1 { err_out.append("network projection worker failed"); }
        else if network == -1 { err_out.append("cannot install sandbox DNS config"); }
        else if network != 1 { err_out.append("cannot install sandbox /etc/hosts"); }
        else { err_out.append("cannot install cgroup projection"); }
        return false;
    }
    var tm_val: u8[>..] = [];
    let _ = krun_snapshot::find_annotation_value(c.annotations_nul[..], "krun.io/termination-message-path", tm_val);
    krun_knix::prepare_termination_log(dir[..], c.rootfs_merged[..], tm_val[..]);
    if pinned && !krun_image_tree::fingerprint(c.rootfs_merged[..],false,c.snapshot_sha256) {
        let _ = krun_knix::cleanup_snapshot(gw.state_dir[..],c.id[..]);
        err_out.append("image tree mismatch"); return false;
    }
    // Preparation can span a concurrent StopPodSandbox or RemovePodSandbox.
    // Re-read the parent under the same lock used for the entire drain.
    var parent_fd: i32 = -1;
    defer { if parent_fd >= 0 { let _ = krun_posix::c_close(parent_fd); } }
    if !admit_child(gw.state_dir[..], sb.id[..], parent_fd, err_out) {
        if !krun_knix::cleanup_snapshot(gw.state_dir[..], c.id[..]) {
            err_out.clear();
            err_out.append("cannot clean up unpublished container");
        }
        return false;
    }
    let refs_fd = image_refs_lock(gw.state_dir[..]);
    defer { if refs_fd >= 0 { let _ = krun_posix::c_close(refs_fd); } }
    if refs_fd < 0 || !images_available(gw.state_dir[..], c) {
        let _ = krun_knix::cleanup_snapshot(gw.state_dir[..], c.id[..]);
        err_out.append("container images unavailable"); return false;
    }
    if !krun_cri_store::save_container(gw.state_dir[..], c) {
        let _ = krun_knix::cleanup_snapshot(gw.state_dir[..], c.id[..]);
        err_out.append("failed persisting ContainerRecord");
        return false;
    }
    cid_out.append(c.id[..]);
    krun_cri_store::append_audit_event(gw.state_dir[..], "CreateContainer", c.id[..], image_ref);
    return true;
}

// On Unix the transport forks independent workers for lifecycle RPCs.
// Resolve aliases first, then serialize state reads through the final write.
// The inventory outlives both snapshot cleanup and metadata replacement.
fn lifecycle_lock(gw: const CriGateway&, cid: const u8[:]) -> i32 {
    if !krun_cri::is_valid_cri_hex_id(cid) { return -1; }
    return inventory_lock(str(gw.state_dir[..], "/containers_meta"), str(".lifecycle-", cid[..2], ".lock"));
}

fn inventory_lock(dir: const u8[:], filename: const u8[:]) -> i32 {
    var path: u8[>..] = [];
    krun_posix::make_cstr(str(dir, "/", filename), path);
    // Briefly contending workers should observe the committed state. A
    // missing snapshot or an unresponsive holder must still fail closed.
    var delay: i64 = 1;
    let deadline = clock_ns() + 1000000000;
    while true {
        let fd = krun_posix::c_cri_lock(path[0]);
        if fd >= 0 { return fd; }
        if clock_ns() >= deadline || !os::is_dir(dir) { return -1; }
        sleep_ms(delay);
        if delay < 16 { delay *= 2; }
    }
    return -1;
}

fn gw_start_container(gw: CriGateway&, cid_query: const u8[:], err_out: u8[>..]&) -> bool {
    err_out.clear();
    var cid: u8[>..] = [];
    var io_ok = true;
    if !krun_cri_store::resolve_container_id(gw.state_dir[..], cid_query, cid, io_ok) {
        if !io_ok { err_out.append("CRI inventory unavailable"); } else { err_out.append(str("container not found: ", cid_query)); }
        return false;
    }
    // Windows dispatches these operations synchronously.
    var lifecycle_fd: i32 = -1;
    if !krun_posix::is_windows() {
        lifecycle_fd = lifecycle_lock(gw, cid[..]);
        if lifecycle_fd < 0 { err_out.append("cannot acquire container lifecycle lock"); return false; }
    }
    defer { if lifecycle_fd >= 0 { let _ = krun_posix::c_close(lifecycle_fd); } }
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

    if (c.snapshot_sha256.len != 0 || krun_oci::validate_oci_digest(c.image_ref[..])) &&
       (c.image_ref[..] != c.image_id[..] ||
        !krun_image_tree::matches(c.rootfs_merged[..],false,c.snapshot_sha256[..])) {
        err_out.append("image tree mismatch"); return false;
    }
    // Persist intent before launch. Unknown prevents replay after an interrupted start.
    if !krun_posix::random_hex(32,c.launch_id) { err_out.append("cannot identify launch"); return false; }
    c.state = .ContainerUnknown;
    c.launch_prepared = true;
    if !krun_cri_store::save_container(gw.state_dir[..], c) {
        err_out.append("cannot persist start intent"); return false;
    }
    var dispatched = false;
    if !krun_knix::start_tracked(gw.jobs, gw.state_dir[..], c, gw.max_log_bytes, gw.max_log_files, err_out, dispatched) {
        // After fork an ACK failure says nothing about Guest execution.
        if dispatched { return false; }
        c.state = .ContainerCreated;
        c.launch_prepared = false;
        c.launch_id.clear();
        if !krun_cri_store::save_container(gw.state_dir[..], c) { err_out.append(" (rollback failed)"); }
        return false;
    }
    // A scheduled Windows launch is still Unknown. The transport retains
    // the reply stream until the process exists and Running was persisted.
    if krun_posix::is_windows() { return true; }
    c.state = next_st;
    c.started_at_ns = krun_cri_store::wall_now_ns();
    if !krun_cri_store::save_container(gw.state_dir[..], c) {
        err_out.append("cannot persist running state");
        let _ = krun_knix::stop_tracked(gw.jobs, gw.state_dir[..], cid[..], 0, err_out);
        return false;
    }
    krun_cri_store::append_audit_event(gw.state_dir[..], "StartContainer", c.id[..], "knix");
    return true;
}

fn finish_windows_start(state: const u8[:], slot: krun_knix::SupSlot&, launched: bool) -> bool {
    slot.launching = false;
    let dir = slot.dir[..slot.dir_len];
    let id = slot.cid[..];
    var c = krun_cri_store::ContainerRecord {};
    let valid = krun_cri_store::load_container(state,id,c) &&
        c.launch_id[..] == slot.launch[..slot.launch_len] && c.state == .ContainerUnknown;
    if !launched {
        slot.jid = -1;
        if valid {
            c.state = .ContainerCreated;
            c.launch_prepared = false;
            c.launch_id.clear();
            let _ = krun_cri_store::save_container(state,c);
        }
        return false;
    }
    let child = krun_posix::c_proc_pid(slot.jid);
    c.state = .ContainerRunning;
    c.started_at_ns = krun_cri_store::wall_now_ns();
    slot.started = c.started_at_ns;
    if !valid || child <= 1 || !os::write_file_atomic(str(dir,"/sup.pid"),str(getpid())) ||
       !os::write_file_atomic(str(dir,"/child.pid"),str(child)) ||
       !krun_cri_store::save_container(state,c) {
        let _ = krun_posix::c_proc_signal(slot.jid,9); return false;
    }
    krun_cri_store::append_audit_event(state,"StartContainer",id,"knix");
    return true;
}

fn gw_stop_container(gw: CriGateway&, cid_query: const u8[:], timeout_sec: i32, err_out: u8[>..]&) -> bool {
    err_out.clear();
    var cid: u8[>..] = [];
    var io_ok = true;
    if !krun_cri_store::resolve_container_id(gw.state_dir[..], cid_query, cid, io_ok) {
        if !io_ok { err_out.append("CRI inventory unavailable"); return false; }
        return true;
    }
    // Windows dispatches these operations synchronously.
    var lifecycle_fd: i32 = -1;
    if !krun_posix::is_windows() {
        lifecycle_fd = lifecycle_lock(gw, cid[..]);
        if lifecycle_fd < 0 { err_out.append("cannot acquire container lifecycle lock"); return false; }
    }
    defer { if lifecycle_fd >= 0 { let _ = krun_posix::c_close(lifecycle_fd); } }
    return stop_locked(gw, cid[..], timeout_sec, err_out);
}

fn stop_locked(gw: CriGateway&, cid: const u8[:], timeout_sec: i32, err_out: u8[>..]&) -> bool {
    var c = krun_cri_store::ContainerRecord {};
    if !krun_cri_store::load_container(gw.state_dir[..], cid[..], c) { err_out.append("cannot read container"); return false; }
    let _ = krun_cri_store::refresh_container_status(gw.state_dir[..], c);
    if c.state == .ContainerRunning || c.state == .ContainerUnknown {
        let clamped_to: i32 = if timeout_sec < 0 { 0 } else if timeout_sec > 3600 { 3600 } else { timeout_sec };
        if !krun_knix::stop_tracked(gw.jobs, gw.state_dir[..], cid[..], clamped_to, err_out) { return false; }
        if !krun_cri_store::refresh_container_status(gw.state_dir[..], c) {
            err_out.append("cannot confirm exit"); return false;
        }
    }
    krun_cri_store::append_audit_event(gw.state_dir[..], "StopContainer", c.id[..], str("exit=", c.exit_code));
    return true;
}

fn gw_remove_container(gw: CriGateway&, cid_query: const u8[:], force: bool, err_out: u8[>..]&) -> bool {
    err_out.clear();
    var cid: u8[>..] = [];
    var io_ok = true;
    if !krun_cri_store::resolve_container_id(gw.state_dir[..], cid_query, cid, io_ok) {
        if !io_ok { err_out.append("CRI inventory unavailable"); return false; }
        return true;
    }
    // Windows dispatches these operations synchronously.
    var lifecycle_fd: i32 = -1;
    if !krun_posix::is_windows() {
        lifecycle_fd = lifecycle_lock(gw, cid[..]);
        if lifecycle_fd < 0 { err_out.append("cannot acquire container lifecycle lock"); return false; }
    }
    defer { if lifecycle_fd >= 0 { let _ = krun_posix::c_close(lifecycle_fd); } }
    var c = krun_cri_store::ContainerRecord {};
    if !krun_cri_store::load_container(gw.state_dir[..], cid[..], c) { err_out.append("cannot read container"); return false; }
    let _ = krun_cri_store::refresh_container_status(gw.state_dir[..], c);
    if c.state == .ContainerRunning || c.state == .ContainerUnknown {
        if !force {
            err_out.append("cannot remove running container without stopping first");
            return false;
        }
        if !stop_locked(gw, cid[..], 3, err_out) ||
           !krun_cri_store::load_container(gw.state_dir[..], cid[..], c) { return false; }
    }
    if c.state != .ContainerRemoved {
        let next, ok = krun_cri::container_transition(c.state, 3);
        if !ok { err_out.append("illegal container removal transition"); return false; }
        // Keep the intent until both cleanup steps finish, including on retry.
        c.state = next;
        if !krun_cri_store::save_container(gw.state_dir[..], c) {
            err_out.append("cannot persist removal intent"); return false;
        }
    }
    if !krun_knix::cleanup_snapshot(gw.state_dir[..], cid[..]) ||
       !krun_cri_store::delete_container_file(gw.state_dir[..], cid[..]) {
        err_out.append("container removal incomplete"); return false;
    }
    krun_cri_store::append_audit_event(gw.state_dir[..], "RemoveContainer", c.id[..], "removed");
    return true;
}

fn gw_exec_sync(gw: CriGateway&, cid_query: const u8[:], argv_nul: const u8[:], env_nul: const u8[:],
                timeout_sec: i64, stdout_out: u8[>..]&, stderr_out: u8[>..]&,
                exit_code_out: i32&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    var cid: u8[>..] = [];
    var io_ok = true;
    if !krun_cri_store::resolve_container_id(gw.state_dir[..], cid_query, cid, io_ok) {
        if !io_ok { err_out.append("CRI inventory unavailable"); } else { err_out.append(str("container not found: ", cid_query)); }
        return false;
    }
    var c = krun_cri_store::ContainerRecord {};
    if !krun_cri_store::load_container(gw.state_dir[..], cid[..], c) {
        err_out.append("cannot load container");
        return false;
    }
    let _ = krun_cri_store::refresh_container_status(gw.state_dir[..], c);
    if c.state != .ContainerRunning {
        err_out.append("container is not running");
        return false;
    }
    var flat: u8[>..] = [];
    if !krun_knix::command(c, argv_nul, env_nul, false, flat, err_out) { return false; }
    var args: const u8[:][>..] = [];
    var p: i64 = 0;
    for i in flat.len {
        if flat[i] == 0 { args.push(flat[p..i]); p = i+1; }
    }
    var timed_out = false;
    if timeout_sec < 0 { err_out.append("negative exec timeout"); return false; }
    let limit = if timeout_sec == 0 { 30000 }
                else if timeout_sec > 86400 { 86400000 }
                else { timeout_sec * 1000 };
    exit_code_out = krun_posix::run_capture(args[..], "", "", false, "", limit, stdout_out, stderr_out, timed_out);
    if timed_out { err_out.append("exec timed out"); return false; }
    return exit_code_out >= 0;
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
    if img.user.len > 0 {
        var u_num: i32 = -1; var g_num: i32 = -1;
        if krun_oci::parse_numeric_user(img.user[..], u_num, g_num) && u_num >= 0 {
            var ubox: u8[>..] = [];
            krun_cri::pb_write_int64_field(ubox, 1, u_num);
            krun_cri::pb_write_submsg_always(out, 5, ubox[..]);
        } else {
            krun_cri::pb_write_string_field(out, 6, img.user[..]);
        }
    }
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

// A pending directory marks an interrupted update. The atomic ContainerRecord
// is authoritative during recovery. The supervisor reads only the final limits.
fn recover_resources(state: const u8[:], c: const krun_cri_store::ContainerRecord&) -> bool {
    let dir = str(state, "/containers/", c.id[..]);
    let txn = str(dir, "/.resources");
    if !os::is_dir(txn) { return true; }
    if !krun_knix::install_cgroup(dir, c.mem_max, c.cpu_quota, c.cpu_period, c.cpu_shares) ||
       !os::write_file_atomic(str(dir, "/limits"), str(c.mem_max, " ", c.pids_max, "\n")) { return false; }
    return os::remove_dir_all(txn);
}

fn commit_resources(state: const u8[:], c: const krun_cri_store::ContainerRecord&) -> bool {
    let dir = str(state, "/containers/", c.id[..]);
    let cg = str(dir, "/cgroup");
    let txn = str(dir, "/.resources");
    let old = str(txn, "/previous");
    let limits = str(dir, "/limits");
    var previous = krun_cri_store::ContainerRecord {};
    if !krun_cri_store::load_container(state, c.id[..], previous) ||
       !recover_resources(state, previous) || !os::is_dir(cg) || os::is_dir(limits) { return false; }
    // Never hide an invalid live projection behind a fresh directory.
    for file in ["cgroup.controllers","cpu.max","cpu.weight","memory.max","cpu/cpu.cfs_quota_us",
                 "cpu/cpu.cfs_period_us","cpu/cpu.shares","memory/memory.limit_in_bytes"] {
        let kind = stat_kind(str(cg, "/", file), false);
        if kind != 0 && kind != 1 { return false; }
    }
    if !krun_posix::reserve_dir(txn) { return false; }
    let next = str(txn, "/cgroup");
    let staged = str(txn, "/limits");
    if !krun_knix::install_cgroup(txn, c.mem_max, c.cpu_quota, c.cpu_period, c.cpu_shares) ||
       !os::write_file_atomic(staged, str(c.mem_max, " ", c.pids_max, "\n")) ||
       !krun_posix::rename_path(cg, old) {
        let _ = os::remove_dir_all(txn); return false;
    }
    let installed = krun_posix::rename_path(next, cg);
    let saved = installed && krun_cri_store::save_container(state, c);
    if saved && krun_posix::rename_path(staged, limits) {
        let _ = os::remove_dir_all(txn);
        return true;
    }
    if saved && !krun_cri_store::save_container(state, previous) { return false; }
    if installed && !krun_posix::rename_path(cg, next) { return false; }
    if krun_posix::rename_path(old, cg) { let _ = os::remove_dir_all(txn); }
    return false;
}

// A new child must still have all its images at publication. GC holds
// this lock from the reference scan through deletion by immutable digest.
fn image_refs_lock(state: const u8[:]) -> i32 {
    return inventory_lock(state, ".image-refs.lock");
}

fn images_available(state: const u8[:], c: const krun_cri_store::ContainerRecord&) -> bool {
    var img = krun_oci_store::OciImageRecord {};
    if !krun_oci_store::image_store_find(state, c.image_id[..], img) || !os::is_dir(img.rootfs_dir[..]) { return false; }
    var p: i64 = 0;
    while p < c.volume_ids.len {
        var e = p;
        while e < c.volume_ids.len && c.volume_ids[e] != 0 { e += 1; }
        if !krun_oci_store::image_store_find(state, c.volume_ids[p..e], img) || !os::is_dir(img.rootfs_dir[..]) { return false; }
        p = e + 1;
    }
    return true;
}

fn image_references(state: const u8[:], hex: const u8[:]) -> i32 {
    var ids: u8[>..] = [];
    if !krun_cri_store::list_container_ids(state, ids) { return -1; }
    let digest = str("sha256:", hex);
    let root = str(state, "/images/rootfs/", hex);
    var refs: i32 = 0;
    var p: i64 = 0;
    while p < ids.len {
        var e = p;
        while e < ids.len && ids[e] != 0 { e += 1; }
        var c = krun_cri_store::ContainerRecord {};
        if !krun_cri_store::load_container(state, ids[p..e], c) || c.image_id.len == 0 { return -1; }
        p = e + 1;
        if c.image_id[..] == digest[..] || c.image_id[..] == hex { refs += 1; continue; }
        var b: i64 = 0;
        while b < c.volume_ids.len {
            var end = b;
            while end < c.volume_ids.len && c.volume_ids[end] != 0 { end += 1; }
            if c.volume_ids[b..end] == hex { refs += 1; break; }
            b = end + 1;
        }
        // Older records stored only the resolved rootfs path in each bind.
        b = 0;
        while b < c.binds_nul.len {
            var end = b;
            while end < c.binds_nul.len && c.binds_nul[end] != 9 && c.binds_nul[end] != 0 { end += 1; }
            if c.binds_nul[b..end] == root[..] { refs += 1; break; }
            while end < c.binds_nul.len && c.binds_nul[end] != 0 { end += 1; }
            b = end + 1;
        }
    }
    return refs;
}

fn gw_gc_images(gw: const CriGateway&) -> i32 {
    let fd = image_refs_lock(gw.state_dir[..]);
    if fd < 0 { return -1; }
    defer { let _ = krun_posix::c_close(fd); }
    var imgs: u8[>..] = [];
    krun_oci_store::image_store_list_hexes(gw.state_dir[..], imgs);
    var removed: i32 = 0;
    var p: i64 = 0;
    while p < imgs.len {
        var e = p;
        while e < imgs.len && imgs[e] != 0 { e += 1; }
        let hex = imgs[p..e];
        p = e + 1;
        if hex.len == 0 { continue; }
        let refs = image_references(gw.state_dir[..], hex);
        if refs < 0 { return -1; }
        if krun_cri::can_gc_image(refs, false, false) {
            if !krun_oci_store::image_store_remove(gw.state_dir[..], hex) { return -1; }
            removed += 1;
        }
    }
    return removed;
}

// CRI Int64Value distinguishes a missing identity from an explicit zero.
// knix accepts signed 32-bit IDs. Never truncate an out-of-range credential.
fn read_linux_id(req: const u8[:], start: i64, end: i64, id: i64&) -> bool {
    if id >= 0 { return false; }
    id = 0;
    var pos = start;
    var seen = false;
    while pos < end {
        let field, wire, next, ok = krun_cri::pb_read_tag(req,pos,end);
        if !ok { return false; }
        if field == 1 {
            if seen || wire != krun_cri::PB_WIRE_VARINT { return false; }
            let v, n, valid = krun_cri::pb_decode_varint(req,next,end);
            if !valid || v > 2147483647 { return false; }
            id = v as i64;
            seen = true;
            pos = n;
        } else {
            let n, valid = krun_cri::pb_skip_field(req,next,end,wire,5);
            if !valid { return false; }
            pos = n;
        }
    }
    return true;
}

// Never block the gateway waiting for a supervisor. A later inventory/status
// pass can consume its reply. Old gateways and earlier launches cannot match.
fn observe_container(gw: CriGateway&, c: krun_cri_store::ContainerRecord&) {
    let _ = krun_cri_store::refresh_container_status(gw.state_dir[..],c);
    if c.state != .ContainerUnknown || c.launch_id.len != 32 { return; }
    if gw.recovery_epoch.len == 0 {
        var nonce: u8[>..] = [];
        if !krun_posix::random_hex(32,nonce) { return; }
        gw.recovery_epoch = nonce[..];
    }
    let dir = str(gw.state_dir[..],"/containers/",c.id[..]);
    let probe = str(dir[..],"/probe");
    var current: u8[>..] = [];
    if !os::read_file(probe[..],current) || current[..] != gw.recovery_epoch[..] {
        let _ = os::write_file_atomic(probe[..],gw.recovery_epoch[..]);
        return;
    }
    var reply: u8[>..] = [];
    if !os::read_file(str(dir[..],"/live"),reply) || reply.len <= 64 || reply.len > 90 { return; }
    if reply[..32] != gw.recovery_epoch[..] || reply[32..64] != c.launch_id[..] { return; }
    var i: i64 = 64;
    while i < reply.len && reply[i] != 58 { i += 1; }
    if i == 64 || i > 79 || i+1 >= reply.len || reply.len-i-1 > 10 { return; }
    let stamp = krun_oci_store::parse_dec_i64(reply[64..i]);
    let started = krun_oci_store::parse_dec_i64(reply[i+1..]);
    if reply[64..] != str(stamp,":",started)[..] || started <= 0 || started > 9223372036 { return; }
    let age = clock_ns()/1000000 - stamp;
    if age < 0 || age > 1500 || os::file_exists(str(dir[..],"/stop")) || os::file_exists(str(dir[..],"/exit")) { return; }
    c.state = .ContainerRunning;
    c.started_at_ns = started * 1000000000;
    if !krun_cri_store::save_container(gw.state_dir[..],c) {
        c.state = .ContainerUnknown;
        c.started_at_ns = 0;
        return;
    }
    let _ = os::delete_file(probe[..]);
}

// Dispatch a single CRI v1 gRPC request (`:path` + protobuf payload).
// Returns `(grpc_status, grpc_msg, resp_pb)`.
fn gw_handle_cri_rpc(gw: CriGateway&, stoks: krun_cri_stream::StreamTokenTable&,
                     path: const u8[:], req: const u8[:],
                     resp_out: u8[>..]&, err_msg_out: u8[>..]&) -> i32 {
    resp_out.clear();
    err_msg_out.clear();

    if path == "/krun.v1.PortService/Publish" {
        return publish_host_ports(gw,req);
    }

    // 1. RuntimeService/Version
    if path == "/runtime.v1.RuntimeService/Version" {
        krun_cri::pb_write_string_field(resp_out, 1, "0.1.0");
        krun_cri::pb_write_string_field(resp_out, 2, "krun");
        krun_cri::pb_write_string_field(resp_out, 3, "2.3.0-k");
        krun_cri::pb_write_string_field(resp_out, 4, "v1");
        return 0;
    }

    // 2. RuntimeService/Status
    if path == "/runtime.v1.RuntimeService/Status" {
        var c1: u8[>..] = [];
        krun_cri::pb_write_string_field(c1, 1, "RuntimeReady");
        var bin: u8[>..] = [];
        var dev: u64 = 0; var inode: u64 = 0;
        var runtime_ok = krun_posix::find_knix_bin(bin) && os::is_dir(gw.state_dir[..]) &&
                         krun_posix::file_dev_ino(bin[..],dev,inode);
        let now = clock_ns();
        let bin_changed = inode == 0 || gw.probed_dev != dev || gw.probed_inode != inode;
        if runtime_ok && (bin_changed || now >= gw.network_probe_until) {
            // network_probe executes a real ELF inside knix and verifies Pod TCP/UDP delivery in one run.
            if krun_knix::network_probe(gw.state_dir[..], bin[..]) {
                gw.probed_dev = dev;
                gw.probed_inode = inode;
                gw.network_probe_until = now + 10000000000;
            } else {
                gw.network_probe_until = 0;
                if bin_changed {
                    runtime_ok = krun_knix::probe(gw.state_dir[..], bin[..]);
                    if runtime_ok { gw.probed_dev = dev; gw.probed_inode = inode; }
                }
            }
        }
        krun_cri::pb_write_bool_field(c1, 2, runtime_ok);
        if !runtime_ok { krun_cri::pb_write_string_field(c1, 3, "KnixUnavailable"); }
        var c2: u8[>..] = [];
        krun_cri::pb_write_string_field(c2, 1, "NetworkReady");
        let network_ok = runtime_ok && now < gw.network_probe_until;
        krun_cri::pb_write_bool_field(c2,2,network_ok);
        if !network_ok {
            krun_cri::pb_write_string_field(c2,3,"PodNetworkUnavailable");
            krun_cri::pb_write_string_field(c2,4,"knix Pod TCP/UDP delivery probe failed");
        }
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
                    if !fok { err_msg_out.append("malformed ImageFilter"); return 3; }
                    fp = fnp;
                    if ff == 1 && fwt == krun_cri::PB_WIRE_BYTES {
                        let is0, il, in2, iok = krun_cri::pb_read_bytes_range(req, fp, s + l);
                        if !iok || !pb_read_image_spec(req, is0, is0 + il, filter_img) {
                            err_msg_out.append("malformed ImageFilter.image"); return 3;
                        }
                        fp = in2;
                    } else {
                        let fn2, fnok = krun_cri::pb_skip_field(req, fp, s + l, fwt, 2);
                        if !fnok { err_msg_out.append("malformed ImageFilter field"); return 3; }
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

    // 6. ImageService/RemoveImage (fail-closed against removing in-use image rootfs)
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
        let fd = image_refs_lock(gw.state_dir[..]);
        if fd < 0 { err_msg_out.append("image inventory busy"); return 13; }
        defer { let _ = krun_posix::c_close(fd); }
        var img = krun_oci_store::OciImageRecord {};
        if krun_oci_store::image_store_find(gw.state_dir[..], img_ref[..], img) {
            let refs = image_references(gw.state_dir[..], img.id_hex[..]);
            if refs < 0 { err_msg_out.append("CRI inventory unavailable"); return 13; }
            if !krun_cri::can_gc_image(refs, false, false) {
                err_msg_out.append("image is in use by existing container");
                return 9; // FAILED_PRECONDITION
            }
            if !krun_oci_store::image_store_remove(gw.state_dir[..], img.id_hex[..]) {
                err_msg_out.append("image removal incomplete"); return 13;
            }
        }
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
                    } else if cf == 4 && cwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !vok || vl > 8192 || !decode_dns(req[vs..vs+vl],sb.resolver) {
                            err_msg_out.append("invalid sandbox DNS config"); return 3;
                        }
                        cp = vn;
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
                                if !vok || v > 2 { err_msg_out.append("invalid port protocol"); return 3; }
                                pproto = v as i32; pp = vn;
                            } else if pf == 2 && pwt == krun_cri::PB_WIRE_VARINT {
                                let v, vn, vok = krun_cri::pb_decode_varint(req, pp, pend);
                                if !vok || v > 65535 { err_msg_out.append("invalid container_port"); return 3; }
                                cport = v as i32; pp = vn;
                            } else if pf == 3 && pwt == krun_cri::PB_WIRE_VARINT {
                                let v, vn, vok = krun_cri::pb_decode_varint(req, pp, pend);
                                if !vok || v > 65535 { err_msg_out.append("invalid host_port"); return 3; }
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
                        }
                        cp = kn;
                    } else if cf == 8 && cwt == krun_cri::PB_WIRE_BYTES {
                        // PodSandboxConfig.linux -> field 2 security_context -> field 6 privileged
                        let ls, ll, ln, lok = krun_cri::pb_read_bytes_range(req, cp, cend);
                        if !lok { return 3; }
                        var lp = ls; let lend = ls + ll;
                        while lp < lend {
                            let lf, lwt, lnp, l2 = krun_cri::pb_read_tag(req, lp, lend);
                            if !l2 { return 3; }
                            lp = lnp;
                            if lf == 2 && lwt == krun_cri::PB_WIRE_BYTES {
                                let ss, sl, sn, sok = krun_cri::pb_read_bytes_range(req, lp, lend);
                                if !sok { return 3; }
                                var sp2 = ss; let send = ss + sl;
                                while sp2 < send {
                                    let sf, swt, snp, s2 = krun_cri::pb_read_tag(req, sp2, send);
                                    if !s2 { return 3; }
                                    sp2 = snp;
                                    if sf == 6 && swt == krun_cri::PB_WIRE_VARINT {
                                        let pv, pvn, pvok = krun_cri::pb_decode_varint(req, sp2, send);
                                        if !pvok || pv > 1 { return 3; }
                                        if pv != 0 {
                                            err_msg_out.append("privileged PodSandbox rejected fail-closed in zero-HV runtime");
                                            return 3;
                                        }
                                        sp2 = pvn;
                                    } else {
                                        let sn2, snok = krun_cri::pb_skip_field(req, sp2, send, swt, 4);
                                        if !snok { return 3; }
                                        sp2 = sn2;
                                    }
                                }
                                lp = sn;
                            } else {
                                let ln2, lnok = krun_cri::pb_skip_field(req, lp, lend, lwt, 3);
                                if !lnok { return 3; }
                                lp = ln2;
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
            } else if f == 2 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 || l > 64 { err_msg_out.append("invalid runtime_handler"); return 3; }
                sb.runtime_handler.clear();
                sb.runtime_handler.append(req[s..(s + l)]);
                pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        var sid: u8[>..] = [];
        if sb.hostname.len > 64 || contains(sb.hostname[..], 0) || contains(sb.name[..], 0) {
            err_msg_out.append("invalid sandbox hostname"); return 3;
        }
        if sb.log_directory.len > 0 && !gateway_host_path(sb.log_directory[..]) {
            err_msg_out.append("invalid sandbox log_directory"); return 3;
        }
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
        if !retire_sandbox(gw, sid[..], false, err_msg_out) { return 13; }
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
        if !retire_sandbox(gw, sid[..], true, err_msg_out) { return 13; }
        return 0;
    }

    // 11. RuntimeService/PodSandboxStatus
    if path == "/runtime.v1.RuntimeService/PodSandboxStatus" {
        var sid_q: u8[>..] = [];
        var verbose = false;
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
                let v,vn,vok = krun_cri::pb_decode_varint(req,pos,req.len);
                if !vok { return 3; }
                verbose = v != 0; pos = vn;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        var sid: u8[>..] = [];
        var io_ok = true;
        if !krun_cri_store::resolve_sandbox_id(gw.state_dir[..], sid_q[..], sid, io_ok) {
            if !io_ok { err_msg_out.append("CRI inventory unavailable"); return 13; }
            err_msg_out.append("PodSandbox not found"); return 5; // NOT_FOUND
        }
        var sb = krun_cri_store::SandboxRecord {};
        if !krun_cri_store::load_sandbox(gw.state_dir[..], sid[..], sb) {
            err_msg_out.append("unreadable sandbox"); return 13;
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
        if verbose && sb.state == .SandboxReady && sb.route.len == 64 {
            var info: u8[>..] = [];
            json::format_string(info,krun_cri_net::directory(sb.route[..]));
            krun_cri::pb_write_kv_entry(resp_out,2,"krun.podSocketDir",info[..]);
        }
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
                    if !fok { err_msg_out.append("malformed PodSandboxFilter"); return 3; }
                    fp = fnp;
                    if ff == 1 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if !vok { err_msg_out.append("malformed PodSandboxFilter.id"); return 3; }
                        f_id.append(req[vs..(vs + vl)]); fp = vn;
                    } else if ff == 2 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if !vok { err_msg_out.append("malformed PodSandboxFilter.state"); return 3; }
                        f_has_state = true;
                        var sp = vs;
                        while sp < vs + vl {
                            let sf, swt, snp, sok = krun_cri::pb_read_tag(req, sp, vs + vl);
                            if !sok { err_msg_out.append("malformed PodSandboxStateValue"); return 3; }
                            sp = snp;
                            if sf == 1 && swt == krun_cri::PB_WIRE_VARINT {
                                let sv, sn2, svok = krun_cri::pb_decode_varint(req, sp, vs + vl);
                                if !svok || sv > 2 { err_msg_out.append("invalid PodSandboxStateValue"); return 3; }
                                f_state = sv as i32; sp = sn2;
                            } else {
                                let sn2, snok = krun_cri::pb_skip_field(req, sp, vs + vl, swt, 3);
                                if !snok { return 3; }
                                sp = sn2;
                            }
                        }
                        fp = vn;
                    } else if ff == 3 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if !vok { err_msg_out.append("malformed PodSandboxFilter.label_selector"); return 3; }
                        var lk: u8[>..] = []; var lv: u8[>..] = [];
                        if !pb_read_kv_entry(req, vs, vs + vl, lk, lv) { err_msg_out.append("malformed label_selector entry"); return 3; }
                        if lk.len > 0 {
                            f_labels.append(lk[..]); f_labels.push(61); f_labels.append(lv[..]); f_labels.push(0);
                        }
                        fp = vn;
                    } else {
                        let vn, vnok = krun_cri::pb_skip_field(req, fp, fend, fwt, 2);
                        if !vnok { return 3; }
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
        if !krun_cri_store::list_sandbox_ids(gw.state_dir[..], sb_ids) { err_msg_out.append("CRI inventory unavailable"); return 13; }
        var p: i64 = 0;
        while p < sb_ids.len {
            var e = p;
            while e < sb_ids.len && sb_ids[e] != 0 { e += 1; }
            var sb = krun_cri_store::SandboxRecord {};
            if !krun_cri_store::load_sandbox(gw.state_dir[..], sb_ids[p..e], sb) {
                err_msg_out.append("unreadable sandbox"); return 13;
            } else {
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
        var run_uid: i64 = -1;
        var run_gid: i64 = -1;
        var binds: u8[>..] = [];
        var labels: u8[>..] = [];
        var annos: u8[>..] = [];
        var log_p: u8[>..] = [];
        var no_new_privs = true;
        var readonly_rootfs = false;
        var run_as_non_root = false;
        var mem_max: i64 = 0;
        var pids_max: i64 = 512;
        var cpu_quota: i64 = 0;
        var cpu_period: i64 = 100000;
        var cpu_shares: i64 = 0;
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
                    } else if cf == 14 && cwt != krun_cri::PB_WIRE_VARINT {
                        return 3;
                    } else if cf == 15 {
                        if cwt != krun_cri::PB_WIRE_BYTES { return 3; }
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
                                    } else if rf == 3 && rwt == krun_cri::PB_WIRE_VARINT {
                                        let v, vn2, vok2 = krun_cri::pb_decode_varint(req, rp, rend);
                                        if !vok2 { return 3; }
                                        cpu_shares = v as i64; rp = vn2;
                                    } else if rf == 4 && rwt == krun_cri::PB_WIRE_VARINT {
                                        let v, vn2, vok2 = krun_cri::pb_decode_varint(req, rp, rend);
                                        if !vok2 { return 3; }
                                        mem_max = v as i64; rp = vn2;
                                    } else if rf == 8 && rwt == krun_cri::PB_WIRE_BYTES {
                                        let us, ul, un, uok = krun_cri::pb_read_bytes_range(req, rp, rend);
                                        if !uok { return 3; }
                                        var uk: u8[>..] = []; var uv: u8[>..] = [];
                                        if pb_read_kv_entry(req, us, us + ul, uk, uv) && uk[..] == "pids.max" && uv.len > 0 && uv[..] != "max" {
                                            let pv, pok = krun_knix::parse_dec_i32(uv[..]);
                                            if !pok || pv <= 0 { err_msg_out.append("invalid pids.max"); return 3; }
                                            pids_max = pv;
                                        }
                                        rp = un;
                                    } else {
                                        let vn2, vok2 = krun_cri::pb_skip_field(req, rp, rend, rwt, 4);
                                        if !vok2 { return 3; }
                                        rp = vn2;
                                    }
                                }
                                lp = rn;
                            } else if lf == 2 {
                                if lwt != krun_cri::PB_WIRE_BYTES { return 3; }
                                let ss, sl, sn, sok = krun_cri::pb_read_bytes_range(req, lp, lend);
                                if !sok { return 3; }
                                var sp2 = ss; let send = ss + sl;
                                while sp2 < send {
                                    let sf, swt, snp, s2 = krun_cri::pb_read_tag(req, sp2, send);
                                    if !s2 { return 3; }
                                    sp2 = snp;
                                    if sf == 2 || sf == 4 || sf == 7 || sf == 11 {
                                        if swt != krun_cri::PB_WIRE_VARINT { return 3; }
                                        let v, vn2, vok2 = krun_cri::pb_decode_varint(req, sp2, send);
                                        if !vok2 || v > 1 || (sf == 2 && v != 0) { return 3; }
                                        if sf == 4 { run_as_non_root = v != 0; }
                                        if sf == 7 { readonly_rootfs = v != 0; }
                                        if sf == 11 { no_new_privs = v != 0; }
                                        sp2 = vn2;
                                    } else if sf == 5 || sf == 12 || sf == 6 {
                                        if swt != krun_cri::PB_WIRE_BYTES { return 3; }
                                        let us, ul, un, uok = krun_cri::pb_read_bytes_range(req, sp2, send);
                                        if !uok { return 3; }
                                        if sf == 6 {
                                            let name = req[us..(us + ul)];
                                            if rt_user.len > 0 || contains(name,0) || contains(name,':') { return 3; }
                                            rt_user.append(name);
                                        } else if sf == 5 {
                                            if !read_linux_id(req,us,us + ul,run_uid) { return 3; }
                                        } else if !read_linux_id(req,us,us + ul,run_gid) { return 3; }
                                        sp2 = un;
                                    } else {
                                        let vn2, vok2 = krun_cri::pb_skip_field(req, sp2, send, swt, 4);
                                        if !vok2 { return 3; }
                                        sp2 = vn2;
                                    }
                                }
                                let is_root_nm = rt_user[..] == "root" || rt_user[..] == "0";
                                let uid_clamped = if run_uid < -1 { -1 } else if run_uid > 2147483647 { 2147483647 } else { run_uid };
                                if !krun_policy::non_root_allowed(run_as_non_root, run_uid >= 0, uid_clamped, is_root_nm) {
                                    err_msg_out.append("container has runAsNonRoot and will run as root");
                                    return 3;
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
        if run_uid >= 0 {
            if rt_user.len > 0 { return 3; }
            rt_user.append(str(run_uid));
            if run_gid >= 0 { rt_user.append(str(":",run_gid)); }
        } else if run_gid >= 0 { return 3; }
        var extra_hosts: u8[>..] = [];
        var ap: i64 = 0;
        while ap < annos.len {
            var ae = ap;
            while ae < annos.len && annos[ae] != 0 { ae += 1; }
            let aent = annos[ap..ae];
            ap = ae + 1;
            if aent.len > 20 && aent[..20] == "krun.io/extra-hosts=" {
                let raw_eh = aent[20..];
                var ep: i64 = 0;
                while ep < raw_eh.len {
                    var ee = ep;
                    while ee < raw_eh.len && raw_eh[ee] != 10 && raw_eh[ee] != 59 { ee += 1; }
                    if ee > ep {
                        extra_hosts.append(raw_eh[ep..ee]);
                        extra_hosts.push(0);
                    }
                    ep = ee + 1;
                }
            }
        }
        if !gw_create_container(gw, sb_id[..], img_ref[..], cname[..], cattempt,
                                ov_ep[..], ov_cmd[..], rt_env[..], rt_wd[..], rt_user[..],
                                binds[..], extra_hosts[..], log_p[..], labels[..], annos[..],
                                no_new_privs, pids_max, mem_max, cid, err_msg_out,
                                cpu_quota, cpu_period, readonly_rootfs, cpu_shares)
        {
            if err_msg_out[..] == "PodSandbox not found" { return 5; }
            if err_msg_out[..] == "PodSandbox no longer READY" { return 9; }
            if err_msg_out[..] == "image tree mismatch" { return 15; }
            if err_msg_out[..] == "invalid container log_path" { return 3; }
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
        if !gw_start_container(gw, cid[..], err_msg_out) {
            return if err_msg_out[..] == "image tree mismatch" { 15 } else { 13 };
        }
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
                if !ok2 || (v as! i64) < 0 { return 3; }
                timeout_s = if v > 3600 { 3600 } else { v as i32 };
                pos = n2;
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
        if !gw_remove_container(gw, cid[..], true, err_msg_out) { return 13; }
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
        var cid: u8[>..] = [];
        var io_ok = true;
        if !krun_cri_store::resolve_container_id(gw.state_dir[..], cid_q[..], cid, io_ok) {
            if !io_ok { err_msg_out.append("CRI inventory unavailable"); return 13; }
            err_msg_out.append("container not found"); return 5;
        }
        var c = krun_cri_store::ContainerRecord {};
        if !krun_cri_store::load_container(gw.state_dir[..], cid[..], c) {
            err_msg_out.append("unreadable container"); return 13;
        }
        observe_container(gw,c);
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
                    if !fok { err_msg_out.append("malformed ContainerFilter"); return 3; }
                    fp = fnp;
                    if ff == 1 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if !vok { err_msg_out.append("malformed ContainerFilter.id"); return 3; }
                        f_id.append(req[vs..(vs + vl)]); fp = vn;
                    } else if ff == 2 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if !vok { err_msg_out.append("malformed ContainerFilter.state"); return 3; }
                        f_has_state = true;
                        var sp = vs;
                        while sp < vs + vl {
                            let sf, swt, snp, sok = krun_cri::pb_read_tag(req, sp, vs + vl);
                            if !sok { err_msg_out.append("malformed ContainerStateValue"); return 3; }
                            sp = snp;
                            if sf == 1 && swt == krun_cri::PB_WIRE_VARINT {
                                let sv, sn2, svok = krun_cri::pb_decode_varint(req, sp, vs + vl);
                                if !svok || sv > 3 { err_msg_out.append("invalid ContainerStateValue"); return 3; }
                                f_state = sv as i32; sp = sn2;
                            } else {
                                let sn2, snok = krun_cri::pb_skip_field(req, sp, vs + vl, swt, 3);
                                if !snok { return 3; }
                                sp = sn2;
                            }
                        }
                        fp = vn;
                    } else if ff == 3 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if !vok { err_msg_out.append("malformed ContainerFilter.pod_sandbox_id"); return 3; }
                        f_sbid.append(req[vs..(vs + vl)]); fp = vn;
                    } else if ff == 4 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if !vok { err_msg_out.append("malformed ContainerFilter.label_selector"); return 3; }
                        var lk: u8[>..] = []; var lv: u8[>..] = [];
                        if !pb_read_kv_entry(req, vs, vs + vl, lk, lv) { err_msg_out.append("malformed label_selector entry"); return 3; }
                        if lk.len > 0 {
                            f_labels.append(lk[..]); f_labels.push(61); f_labels.append(lv[..]); f_labels.push(0);
                        }
                        fp = vn;
                    } else {
                        let vn, vnok = krun_cri::pb_skip_field(req, fp, fend, fwt, 2);
                        if !vnok { return 3; }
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
        if !krun_cri_store::list_container_ids(gw.state_dir[..], c_ids) { err_msg_out.append("CRI inventory unavailable"); return 13; }
        var p: i64 = 0;
        while p < c_ids.len {
            var e = p;
            while e < c_ids.len && c_ids[e] != 0 { e += 1; }
            var c = krun_cri_store::ContainerRecord {};
            if !krun_cri_store::load_container(gw.state_dir[..], c_ids[p..e], c) {
                err_msg_out.append("unreadable container"); return 13;
            } else {
                observe_container(gw,c);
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
                if !ok2 || (v as! i64) < 0 { return 3; }
                timeout_s = v as! i64; pos = n2;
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
        var cid: u8[>..] = [];
        var io_ok = true;
        if !krun_cri_store::resolve_container_id(gw.state_dir[..], cid_q[..], cid, io_ok) {
            if !io_ok { err_msg_out.append("CRI inventory unavailable"); return 13; }
            return 5;
        }
        var ctr = krun_cri_store::ContainerRecord {};
        if !krun_cri_store::load_container(gw.state_dir[..],cid[..],ctr) ||
           !os::append_file(ctr.log_path[..],"") { err_msg_out.append("cannot reopen log"); return 13; }
        return 0;
    }

    // 21. RuntimeService/Exec (CRI Streaming URL with single-use CSPRNG token)
    if path == "/runtime.v1.RuntimeService/Exec" {
        var cid_q: u8[>..] = [];
        var argv_nul: u8[>..] = [];
        var tty = false;
        var want_stdin = false;
        var want_stdout = false;
        var want_stderr = false;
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
            } else if (f == 3 || f == 4 || f == 5 || f == 6) && wt == krun_cri::PB_WIRE_VARINT {
                let v, n2, ok2 = krun_cri::pb_decode_varint(req, pos, req.len);
                if !ok2 || v > 1 { return 3; }
                if f == 3 { tty = v != 0; }
                else if f == 4 { want_stdin = v != 0; }
                else if f == 5 { want_stdout = v != 0; }
                else if f == 6 { want_stderr = v != 0; }
                pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        if !krun_cri::validate_exec_stream_flags(tty, want_stdin, want_stdout, want_stderr) {
            err_msg_out.append("invalid Exec stream flags (tty+stderr forbidden; need >=1 stream)");
            return 3;
        }
        if gw.stream_base_url.len == 0 { err_msg_out.append("streaming server disabled"); return 12; }
        var cid: u8[>..] = [];
        var io_ok = true;
        if !krun_cri_store::resolve_container_id(gw.state_dir[..], cid_q[..], cid, io_ok) {
            if !io_ok { err_msg_out.append("CRI inventory unavailable"); return 13; }
            err_msg_out.append("container not found"); return 5;
        }
        var c = krun_cri_store::ContainerRecord {};
        if !krun_cri_store::load_container(gw.state_dir[..], cid[..], c) { err_msg_out.append("container not found"); return 5; }
        let _ = krun_cri_store::refresh_container_status(gw.state_dir[..], c);
        if c.state != .ContainerRunning { err_msg_out.append("container not running"); return 9; }
        var tok: u8[>..] = [];
        let exp_s: i32 = 1 + (if want_stdin { 1 } else { 0 }) + (if want_stdout { 1 } else { 0 }) +
                         (if want_stderr && !tty { 1 } else { 0 }) + (if tty { 1 } else { 0 });
        if !krun_cri_stream::issue_token(stoks, krun_cri_stream::STREAM_OP_EXEC, c.id[..], c.log_path[..], argv_nul[..], tty, 0, tok, exp_s, want_stdin) {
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
        var tty = false;
        var want_stdin = false;
        var want_stdout = false;
        var want_stderr = false;
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                cid_q.append(req[s..(s + l)]); pos = n2;
            } else if (f == 2 || f == 3 || f == 4 || f == 5) && wt == krun_cri::PB_WIRE_VARINT {
                let v, n2, ok2 = krun_cri::pb_decode_varint(req, pos, req.len);
                if !ok2 || v > 1 { return 3; }
                // CRI v1 AttachRequest: f2=stdin, f3=tty, f4=stdout, f5=stderr
                if f == 2 { want_stdin = v != 0; }
                else if f == 3 { tty = v != 0; }
                else if f == 4 { want_stdout = v != 0; }
                else if f == 5 { want_stderr = v != 0; }
                pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        if !krun_cri::validate_exec_stream_flags(tty, want_stdin, want_stdout, want_stderr) {
            err_msg_out.append("invalid Attach stream flags");
            return 3;
        }
        if gw.stream_base_url.len == 0 { err_msg_out.append("streaming server disabled"); return 12; }
        var cid: u8[>..] = [];
        var io_ok = true;
        if !krun_cri_store::resolve_container_id(gw.state_dir[..], cid_q[..], cid, io_ok) {
            if !io_ok { err_msg_out.append("CRI inventory unavailable"); return 13; }
            err_msg_out.append("container not found"); return 5;
        }
        var c = krun_cri_store::ContainerRecord {};
        if !krun_cri_store::load_container(gw.state_dir[..], cid[..], c) { err_msg_out.append("container not found"); return 5; }
        var tok: u8[>..] = [];
        let exp_s: i32 = 1 + (if want_stdin { 1 } else { 0 }) + (if want_stdout { 1 } else { 0 }) +
                         (if want_stderr && !tty { 1 } else { 0 }) + (if tty { 1 } else { 0 });
        if !krun_cri_stream::issue_token(stoks, krun_cri_stream::STREAM_OP_ATTACH, c.id[..], c.log_path[..], "", false, 0, tok, exp_s) {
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
                if !ok2 || v < 1 || v > 65535 { return 3; }
                if port == 0 { port = v as i32; }
                pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        if gw.stream_base_url.len == 0 { err_msg_out.append("streaming server disabled"); return 12; }
        var sid: u8[>..] = [];
        var io_ok = true;
        if !krun_cri_store::resolve_sandbox_id(gw.state_dir[..], sid_q[..], sid, io_ok) {
            if !io_ok { err_msg_out.append("CRI inventory unavailable"); return 13; }
            err_msg_out.append("sandbox not found"); return 5;
        }
        var sb = krun_cri_store::SandboxRecord {};
        if !krun_cri_store::load_sandbox(gw.state_dir[..], sid[..], sb) || sb.state != .SandboxReady { err_msg_out.append("sandbox unavailable"); return 9; }
        if port < 0 || port > 65535 { return 3; }
        var tok: u8[>..] = [];
        if !krun_cri_stream::issue_token(stoks, krun_cri_stream::STREAM_OP_PORTFWD, sb.id[..], "", "", false, port, tok) {
            err_msg_out.append("failed issuing stream token"); return 13;
        }
        var url: u8[>..] = [];
        url.append(gw.stream_base_url[..]); url.append("/portforward/"); url.append(tok[..]);
        krun_cri::pb_write_string_field(resp_out, 1, url[..]);
        return 0;
    }

    // 24. RuntimeService/ContainerStats & ListContainerStats
    if path == "/runtime.v1.RuntimeService/ContainerStats" || path == "/runtime.v1.RuntimeService/ListContainerStats" {
        let is_single = path == "/runtime.v1.RuntimeService/ContainerStats";
        var cid_q: u8[>..] = [];
        var f_id: u8[>..] = [];
        var f_sbid: u8[>..] = [];
        var f_labels: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if is_single && f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                cid_q.append(req[s..(s + l)]); pos = n2;
            } else if !is_single && f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                var fp = s; let fend = s + l;
                while fp < fend {
                    let ff, fwt, fnp, fok = krun_cri::pb_read_tag(req, fp, fend);
                    if !fok { return 3; }
                    fp = fnp;
                    if ff == 1 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if !vok { return 3; }
                        f_id.append(req[vs..(vs + vl)]); fp = vn;
                    } else if ff == 2 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if !vok { return 3; }
                        f_sbid.append(req[vs..(vs + vl)]); fp = vn;
                    } else if ff == 3 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if !vok { return 3; }
                        var lk: u8[>..] = []; var lv: u8[>..] = [];
                        if !pb_read_kv_entry(req, vs, vs + vl, lk, lv) { return 3; }
                        if lk.len > 0 { f_labels.append(lk[..]); f_labels.push(61); f_labels.append(lv[..]); f_labels.push(0); }
                        fp = vn;
                    } else {
                        let vn, vnok = krun_cri::pb_skip_field(req, fp, fend, fwt, 2);
                        if !vnok { return 3; }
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
        let now_ns = krun_cri_store::wall_now_ns();
        var all_cs: u8[>..] = []; if !krun_cri_store::list_container_ids(gw.state_dir[..], all_cs) { err_msg_out.append("CRI inventory unavailable"); return 13; }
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
            if !is_single {
                if f_id.len > 0 && c.id[..] != f_id[..] { continue; }
                if f_sbid.len > 0 && c.sandbox_id[..] != f_sbid[..] { continue; }
                if !label_filter_matches(c.labels_nul[..], f_labels[..]) { continue; }
            }
            var cpu_us: i64 = 0; var mem_cur: i64 = 0;
            let _ = krun_knix::read_stats(gw.state_dir[..], c.id[..], cpu_us, mem_cur);
            var attr: u8[>..] = [];
            var meta: u8[>..] = []; pb_encode_container_metadata(c, meta);
            krun_cri::pb_write_string_field(attr, 1, c.id[..]);
            krun_cri::pb_write_submsg_always(attr, 2, meta[..]);
            pb_write_nul_map(attr, 3, c.labels_nul[..]);
            pb_write_nul_map(attr, 4, c.annotations_nul[..]);
            var u_cpu: u8[>..] = []; krun_cri::pb_write_varint_always(u_cpu, 1, (cpu_us * 1000) as u64);
            var cpu_m: u8[>..] = [];
            krun_cri::pb_write_int64_field(cpu_m, 1, now_ns);
            krun_cri::pb_write_submsg_always(cpu_m, 2, u_cpu[..]);
            var u_mem: u8[>..] = []; krun_cri::pb_write_varint_always(u_mem, 1, mem_cur as u64);
            var mem_m: u8[>..] = [];
            krun_cri::pb_write_int64_field(mem_m, 1, now_ns);
            krun_cri::pb_write_submsg_always(mem_m, 2, u_mem[..]);
            krun_cri::pb_write_submsg_always(mem_m, 4, u_mem[..]);
            krun_cri::pb_write_submsg_always(mem_m, 5, u_mem[..]);
            var fs_id: u8[>..] = []; krun_cri::pb_write_string_field(fs_id, 1, gw.state_dir[..]);
            var fs_ub: u8[>..] = []; krun_cri::pb_write_varint_always(fs_ub, 1, 0);
            var fs_m: u8[>..] = [];
            krun_cri::pb_write_int64_field(fs_m, 1, now_ns);
            krun_cri::pb_write_submsg_always(fs_m, 2, fs_id[..]);
            krun_cri::pb_write_submsg_always(fs_m, 3, fs_ub[..]);
            var cs_msg: u8[>..] = [];
            krun_cri::pb_write_submsg_always(cs_msg, 1, attr[..]);
            krun_cri::pb_write_submsg_always(cs_msg, 2, cpu_m[..]);
            krun_cri::pb_write_submsg_always(cs_msg, 3, mem_m[..]);
            krun_cri::pb_write_submsg_always(cs_msg, 4, fs_m[..]);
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
        var f_id: u8[>..] = [];
        var f_labels: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if is_single && f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                sid_q.append(req[s..(s + l)]); pos = n2;
            } else if !is_single && f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                var fp = s; let fend = s + l;
                while fp < fend {
                    let ff, fwt, fnp, fok = krun_cri::pb_read_tag(req, fp, fend);
                    if !fok { return 3; }
                    fp = fnp;
                    if ff == 1 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if !vok { return 3; }
                        f_id.append(req[vs..(vs + vl)]); fp = vn;
                    } else if ff == 2 && fwt == krun_cri::PB_WIRE_BYTES {
                        let vs, vl, vn, vok = krun_cri::pb_read_bytes_range(req, fp, fend);
                        if !vok { return 3; }
                        var lk: u8[>..] = []; var lv: u8[>..] = [];
                        if !pb_read_kv_entry(req, vs, vs + vl, lk, lv) { return 3; }
                        if lk.len > 0 { f_labels.append(lk[..]); f_labels.push(61); f_labels.append(lv[..]); f_labels.push(0); }
                        fp = vn;
                    } else {
                        let vn, vnok = krun_cri::pb_skip_field(req, fp, fend, fwt, 2);
                        if !vnok { return 3; }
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
        let now_ns = krun_cri_store::wall_now_ns();
        var all_sbs: u8[>..] = []; if !krun_cri_store::list_sandbox_ids(gw.state_dir[..], all_sbs) { err_msg_out.append("CRI inventory unavailable"); return 13; }
        var all_cs: u8[>..] = []; if !krun_cri_store::list_container_ids(gw.state_dir[..], all_cs) { err_msg_out.append("CRI inventory unavailable"); return 13; }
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
            if !is_single {
                if f_id.len > 0 && sb.id[..] != f_id[..] { continue; }
                if !label_filter_matches(sb.labels_nul[..], f_labels[..]) { continue; }
            }
            var sum_cpu_us: i64 = 0; var sum_mem: i64 = 0;
            var cp: i64 = 0;
            while cp < all_cs.len {
                var ce = cp;
                while ce < all_cs.len && all_cs[ce] != 0 { ce += 1; }
                var c = krun_cri_store::ContainerRecord {};
                if ce > cp && krun_cri_store::load_container(gw.state_dir[..], all_cs[cp..ce], c) && c.sandbox_id[..] == sb.id[..] {
                    var cu: i64 = 0; var mc: i64 = 0;
                    if krun_knix::read_stats(gw.state_dir[..], c.id[..], cu, mc) {
                        sum_cpu_us += cu; sum_mem += mc;
                    }
                }
                cp = ce + 1;
            }
            var attr: u8[>..] = [];
            var meta: u8[>..] = []; pb_encode_sandbox_metadata(sb, meta);
            krun_cri::pb_write_string_field(attr, 1, sb.id[..]);
            krun_cri::pb_write_submsg_always(attr, 2, meta[..]);
            pb_write_nul_map(attr, 3, sb.labels_nul[..]);
            pb_write_nul_map(attr, 4, sb.annotations_nul[..]);
            var u_cpu: u8[>..] = []; krun_cri::pb_write_varint_always(u_cpu, 1, (sum_cpu_us * 1000) as u64);
            var cpu_m: u8[>..] = []; krun_cri::pb_write_int64_field(cpu_m, 1, now_ns); krun_cri::pb_write_submsg_always(cpu_m, 2, u_cpu[..]);
            var u_mem: u8[>..] = []; krun_cri::pb_write_varint_always(u_mem, 1, sum_mem as u64);
            var mem_m: u8[>..] = [];
            krun_cri::pb_write_int64_field(mem_m, 1, now_ns);
            krun_cri::pb_write_submsg_always(mem_m, 2, u_mem[..]);
            krun_cri::pb_write_submsg_always(mem_m, 4, u_mem[..]);
            krun_cri::pb_write_submsg_always(mem_m, 5, u_mem[..]);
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

    // 26. RuntimeService/RuntimeConfig (required by k3s/kubelet >=1.29 & critest)
    if path == "/runtime.v1.RuntimeService/RuntimeConfig" {
        var lcfg: u8[>..] = [];
        // LinuxRuntimeConfig.cgroup_driver = CGROUPFS (1)
        krun_cri::pb_write_varint_field(lcfg, 1, 1);
        krun_cri::pb_write_submsg_always(resp_out, 1, lcfg[..]);
        return 0;
    }

    // 27. RuntimeService/UpdateRuntimeConfig
    if path == "/runtime.v1.RuntimeService/UpdateRuntimeConfig" {
        var pod_cidr: u8[>..] = [];
        var pos: i64 = 0;
        while pos < req.len {
            let f, wt, np, ok = krun_cri::pb_read_tag(req, pos, req.len);
            if !ok { return 3; }
            pos = np;
            if f == 1 && wt == krun_cri::PB_WIRE_BYTES {
                let s, l, n2, ok2 = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !ok2 { return 3; }
                var rp = s; let rend = s + l;
                while rp < rend {
                    let rf, rwt, rnp, r2 = krun_cri::pb_read_tag(req, rp, rend);
                    if !r2 { return 3; }
                    rp = rnp;
                    if rf == 1 && rwt == krun_cri::PB_WIRE_BYTES {
                        let ns, nl, nn, nok = krun_cri::pb_read_bytes_range(req, rp, rend);
                        if !nok { return 3; }
                        var np2 = ns; let nend = ns + nl;
                        while np2 < nend {
                            let nf, nwt, nnp, n22 = krun_cri::pb_read_tag(req, np2, nend);
                            if !n22 { return 3; }
                            np2 = nnp;
                            if nf == 1 && nwt == krun_cri::PB_WIRE_BYTES {
                                let cs, cl, cn, cok = krun_cri::pb_read_bytes_range(req, np2, nend);
                                if !cok { return 3; }
                                pod_cidr.clear(); pod_cidr.append(req[cs..(cs + cl)]); np2 = cn;
                            } else {
                                let cn, cok = krun_cri::pb_skip_field(req, np2, nend, nwt, 3);
                                if !cok { return 3; }
                                np2 = cn;
                            }
                        }
                        rp = nn;
                    } else {
                        let nn, nok = krun_cri::pb_skip_field(req, rp, rend, rwt, 2);
                        if !nok { return 3; }
                        rp = nn;
                    }
                }
                pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        if pod_cidr.len > 0 {
            var nu: u32 = 0; var pfx: i32 = 0;
            if !krun_cri::parse_ipv4_cidr(pod_cidr[..], nu, pfx) {
                err_msg_out.append("invalid Pod CIDR in UpdateRuntimeConfig");
                return 3;
            }
        }
        return 0;
    }

    // 28. RuntimeService/UpdateContainerResources (live mem/CPU/PID enforcement, fail-closed INVALID_ARGUMENT)
    if path == "/runtime.v1.RuntimeService/UpdateContainerResources" {
        var cid_q: u8[>..] = [];
        var has_mem = false; var new_mem: i64 = 0;
        var has_quota = false; var new_quota: i64 = 0;
        var has_period = false; var new_period: i64 = 0;
        var has_shares = false; var new_shares: i64 = 0;
        var has_pids = false; var new_pids: i64 = 0;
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
                let rs, rl, rn, rok = krun_cri::pb_read_bytes_range(req, pos, req.len);
                if !rok { return 3; }
                var rp = rs; let rend = rs + rl;
                while rp < rend {
                    let rf, rwt, rnp, r2 = krun_cri::pb_read_tag(req, rp, rend);
                    if !r2 { return 3; }
                    rp = rnp;
                    if rf == 1 && rwt == krun_cri::PB_WIRE_VARINT {
                        let v, vn, vok = krun_cri::pb_decode_varint(req, rp, rend);
                        if !vok { return 3; }
                        has_period = true; new_period = v as! i64; rp = vn;
                    } else if rf == 2 && rwt == krun_cri::PB_WIRE_VARINT {
                        let v, vn, vok = krun_cri::pb_decode_varint(req, rp, rend);
                        if !vok { return 3; }
                        has_quota = true; new_quota = v as! i64; rp = vn;
                    } else if rf == 3 && rwt == krun_cri::PB_WIRE_VARINT {
                        let v, vn, vok = krun_cri::pb_decode_varint(req, rp, rend);
                        if !vok { return 3; }
                        has_shares = true; new_shares = v as! i64; rp = vn;
                    } else if rf == 4 && rwt == krun_cri::PB_WIRE_VARINT {
                        let v, vn, vok = krun_cri::pb_decode_varint(req, rp, rend);
                        if !vok { return 3; }
                        has_mem = true; new_mem = v as! i64; rp = vn;
                    } else if rf == 8 && rwt == krun_cri::PB_WIRE_BYTES {
                        let us, ul, un, uok = krun_cri::pb_read_bytes_range(req, rp, rend);
                        if !uok { return 3; }
                        var uk: u8[>..] = []; var uv: u8[>..] = [];
                        if pb_read_kv_entry(req, us, us + ul, uk, uv) && uk[..] == "pids.max" && uv.len > 0 && uv[..] != "max" {
                            let pv, pok = krun_knix::parse_dec_i32(uv[..]);
                            if !pok || pv <= 0 { err_msg_out.append("invalid pids.max in UpdateContainerResources"); return 3; }
                            has_pids = true; new_pids = pv;
                        }
                        rp = un;
                    } else {
                        let vn, vok = krun_cri::pb_skip_field(req, rp, rend, rwt, 3);
                        if !vok { return 3; }
                        rp = vn;
                    }
                }
                pos = rn;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        var cid: u8[>..] = [];
        var io_ok = true;
        if !krun_cri_store::resolve_container_id(gw.state_dir[..], cid_q[..], cid, io_ok) {
            if !io_ok { err_msg_out.append("CRI inventory unavailable"); return 13; }
            err_msg_out.append("container not found"); return 5;
        }
        var update_fd: i32 = -1;
        if !krun_posix::is_windows() {
            update_fd = lifecycle_lock(gw, cid[..]);
            if update_fd < 0 { err_msg_out.append("cannot lock container resources"); return 13; }
        }
        defer { if update_fd >= 0 { let _ = krun_posix::c_close(update_fd); } }
        var c = krun_cri_store::ContainerRecord {};
        if !krun_cri_store::load_container(gw.state_dir[..], cid[..], c) {
            err_msg_out.append("unreadable container"); return 13;
        }
        observe_container(gw, c);
        if c.state == .ContainerExited || c.state == .ContainerRemoved {
            err_msg_out.append("cannot update resources of exited container"); return 9;
        }
        let eff_mem = if has_mem { new_mem } else { c.mem_max };
        let eff_quota = if has_quota { new_quota } else { c.cpu_quota };
        let eff_period = if has_period { new_period } else { c.cpu_period };
        let eff_pids = if has_pids { new_pids } else { c.pids_max };
        if !krun_cri::validate_resource_update(eff_mem, eff_quota, eff_period, eff_pids) {
            err_msg_out.append("invalid container resource limits rejected fail-closed");
            return 3; // INVALID_ARGUMENT
        }
        c.mem_max = eff_mem;
        c.cpu_quota = eff_quota;
        c.cpu_period = if eff_period > 0 { eff_period } else { 100000 };
        if has_shares && new_shares > 0 { c.cpu_shares = new_shares; }
        c.pids_max = eff_pids;
        if !commit_resources(gw.state_dir[..], c) {
            err_msg_out.append("failed committing updated container resources"); return 13;
        }
        krun_cri_store::append_audit_event(gw.state_dir[..], "UpdateContainerResources", c.id[..], str("mem=", c.mem_max, ",pids=", c.pids_max));
        return 0;
    }

    // 29. RuntimeService/CheckpointContainer (CRI v1 native Checkpoint/Restore)
    if path == "/runtime.v1.RuntimeService/CheckpointContainer" {
        var cid_q: u8[>..] = [];
        var location: u8[>..] = [];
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
                location.append(req[s..(s + l)]); pos = n2;
            } else {
                let n2, ok2 = krun_cri::pb_skip_field(req, pos, req.len, wt, 1);
                if !ok2 { return 3; }
                pos = n2;
            }
        }
        if !krun_snapshot::is_valid_snapshot_path(location[..]) {
            err_msg_out.append("invalid checkpoint location");
            return 3; // INVALID_ARGUMENT
        }
        var cid: u8[>..] = [];
        var io_ok = true;
        if !krun_cri_store::resolve_container_id(gw.state_dir[..], cid_q[..], cid, io_ok) {
            if !io_ok { err_msg_out.append("CRI inventory unavailable"); return 13; }
            err_msg_out.append("container not found");
            return 5;
        }
        var c = krun_cri_store::ContainerRecord {};
        if !krun_cri_store::load_container(gw.state_dir[..], cid[..], c) {
            err_msg_out.append("unreadable container");
            return 13;
        }
        observe_container(gw, c);
        var has_ext_sock = false;
        for pi in MAX_ACTIVE_PROXIES {
            if gw.proxies[pi].used && proxy_sb_eq(gw.proxies[pi], c.sandbox_id[..]) {
                has_ext_sock = true;
                break;
            }
        }
        if !krun_snapshot::can_checkpoint_container(krun_cri::container_state_i32(c.state), has_ext_sock) {
            err_msg_out.append(if has_ext_sock { "cannot checkpoint container with active external proxy socket" } else { "cannot checkpoint non-running container" });
            return 9; // FAILED_PRECONDITION
        }
        if !krun_knix::checkpoint_live(gw.state_dir[..], c.id[..], location[..], false, err_msg_out) {
            krun_cri_store::append_audit_event(gw.state_dir[..], "CheckpointContainerRejected", c.id[..], err_msg_out[..]);
            return 9;
        }
        krun_cri_store::append_audit_event(gw.state_dir[..], "CheckpointContainer", c.id[..], location[..]);
        return 0;
    }

    err_msg_out.append(str("unimplemented CRI RPC: ", path));
    return 12; // UNIMPLEMENTED
}

// Application-layer Snapshot orchestration for CLI `krun snapshot create|pause|resume|fork`.
fn gw_snapshot_create(state_dir: const u8[:], cid_q: const u8[:], out_path: const u8[:],
                      golden: bool, pause_after: bool, err_out: u8[>..]&) -> bool {
    var all_cs: u8[>..] = [];
    if !krun_cri_store::list_container_ids(state_dir, all_cs) { err_out.append("CRI inventory unavailable"); return false; }
    var cid: u8[>..] = [];
    if !krun_cri_store::resolve_id_prefix(all_cs[..], cid_q, cid) { err_out.append("container not found"); return false; }
    let fd = inventory_lock(str(state_dir, "/containers_meta"), str(".lifecycle-", cid[..2], ".lock"));
    if fd < 0 { err_out.append("container busy"); return false; }
    defer { let _ = krun_posix::c_close(fd); }
    var c = krun_cri_store::ContainerRecord {};
    if !krun_cri_store::load_container(state_dir, cid[..], c) { err_out.append("unreadable container"); return false; }
    if c.state != .ContainerRunning { err_out.append("container is not running"); return false; }
    if !krun_knix::checkpoint_live(state_dir, c.id[..], out_path, pause_after, err_out) { return false; }
    if golden {
        if !krun_posix::chmod_path(out_path, 0x124) ||
           !os::write_file_atomic(str(out_path, ".golden"), "sealed\n") {
            err_out.append("cannot seal golden snapshot"); return false;
        }
    }
    if pause_after {
        if !krun_cri_store::refresh_container_status(state_dir, c) || c.exit_code != 0 {
            err_out.append("checkpoint saved but cannot commit pause state"); return false;
        }
    }
    krun_cri_store::append_audit_event(state_dir, if pause_after { "SnapshotPause" } else if golden { "GoldenSnapshotSeal" } else { "SnapshotCreate" }, c.id[..], out_path);
    return true;
}

fn gw_snapshot_resume(state_dir: const u8[:], cid_q: const u8[:], snap_path: const u8[:], err_out: u8[>..]&) -> bool {
    var all_cs: u8[>..] = [];
    if !krun_cri_store::list_container_ids(state_dir, all_cs) { err_out.append("CRI inventory unavailable"); return false; }
    var cid: u8[>..] = [];
    if !krun_cri_store::resolve_id_prefix(all_cs[..], cid_q, cid) { err_out.append("container not found"); return false; }
    let fd = inventory_lock(str(state_dir, "/containers_meta"), str(".lifecycle-", cid[..2], ".lock"));
    if fd < 0 { err_out.append("container busy"); return false; }
    defer { let _ = krun_posix::c_close(fd); }
    var c = krun_cri_store::ContainerRecord {};
    if !krun_cri_store::load_container(state_dir, cid[..], c) { err_out.append("unreadable container"); return false; }
    if c.state != .ContainerExited { err_out.append("resume requires a confirmed exit"); return false; }
    var eff_snap: u8[>..] = [];
    if snap_path.len > 0 {
        eff_snap.append(snap_path);
    } else {
        var cdir: u8[>..] = [];
        krun_knix::container_base_dir(state_dir, c.id[..], cdir);
        let _ = os::read_file(str(cdir[..], "/suspended"), eff_snap);
    }
    if !krun_snapshot::is_valid_snapshot_path(eff_snap[..]) || !os::file_exists(eff_snap[..]) {
        err_out.append("missing or invalid resume snapshot");
        return false;
    }
    var previous = krun_cri_store::ContainerRecord {};
    if !krun_cri_store::load_container(state_dir, cid[..], previous) {
        err_out.append("cannot preserve paused state"); return false;
    }
    var disp = false;
    if !krun_knix::start(state_dir, c, 10485760, 5, err_out, disp, eff_snap[..]) {
        if !disp && !krun_cri_store::save_container(state_dir, previous) {
            err_out.append(" (cannot restore paused state)");
        }
        return false;
    }
    c.state = .ContainerRunning;
    c.started_at_ns = krun_cri_store::wall_now_ns();
    if !krun_cri_store::save_container(state_dir, c) { err_out.append("failed persisting resumed container"); return false; }
    let _ = os::delete_file(str(state_dir, "/containers/", cid[..], "/suspended"));
    krun_cri_store::append_audit_event(state_dir, "SnapshotResume", c.id[..], eff_snap[..]);
    return true;
}

fn gw_snapshot_fork(state_dir: const u8[:], src_cid_q: const u8[:], snap_path: const u8[:],
                    fork_name: const u8[:], new_cid_out: u8[>..]&, err_out: u8[>..]&) -> bool {
    if !krun_snapshot::is_valid_snapshot_name(fork_name) { err_out.append("invalid fork name"); return false; }
    if !krun_snapshot::is_valid_snapshot_path(snap_path) || !os::file_exists(snap_path) {
        err_out.append("missing or invalid golden snapshot");
        return false;
    }
    var all_cs: u8[>..] = [];
    if !krun_cri_store::list_container_ids(state_dir, all_cs) { err_out.append("CRI inventory unavailable"); return false; }
    var src_cid: u8[>..] = [];
    if !krun_cri_store::resolve_id_prefix(all_cs[..], src_cid_q, src_cid) { err_out.append("source container not found"); return false; }
    var src = krun_cri_store::ContainerRecord {};
    if !krun_cri_store::load_container(state_dir, src_cid[..], src) { err_out.append("unreadable source container"); return false; }
    var forked = krun_cri_store::ContainerRecord {};
    krun_cri_store::gen_hex_id(fork_name, clock_ns(), forked.id);
    forked.sandbox_id.append(src.sandbox_id[..]);
    forked.route.append(src.route[..]);
    forked.hostname.append(fork_name);
    forked.name.append(fork_name);
    forked.image_ref.append(src.image_ref[..]);
    forked.image_id.append(src.image_id[..]);
    forked.argv_nul.append(src.argv_nul[..]);
    forked.env_nul.append(src.env_nul[..]);
    forked.workdir.append(src.workdir[..]);
    forked.user_spec.append(src.user_spec[..]);
    forked.volume_ids.append(src.volume_ids[..]);
    forked.binds_nul.append(src.binds_nul[..]);
    forked.labels_nul.append(src.labels_nul[..]);
    forked.annotations_nul.append(src.annotations_nul[..]);
    forked.readonly_rootfs = src.readonly_rootfs;
    forked.no_new_privs = src.no_new_privs;
    forked.pids_max = src.pids_max;
    forked.mem_max = src.mem_max;
    forked.cpu_quota = src.cpu_quota;
    forked.cpu_period = src.cpu_period;
    forked.created_at_ns = krun_cri_store::wall_now_ns();
    forked.log_path.append(str(state_dir, "/logs/", forked.id[..], ".log"));
    var cdir: u8[>..] = [];
    krun_knix::container_base_dir(state_dir, forked.id[..], cdir);
    forked.rootfs_merged.append(str(cdir[..], "/rootfs"));
    if !krun_knix::snapshot(src.rootfs_merged[..], forked.rootfs_merged[..]) {
        err_out.append("failed cloning CoW rootfs for fork");
        return false;
    }
    var parent_fd: i32 = -1;
    defer { if parent_fd >= 0 { let _ = krun_posix::c_close(parent_fd); } }
    if !admit_child(state_dir, forked.sandbox_id[..], parent_fd, err_out) {
        let _ = krun_knix::cleanup_snapshot(state_dir, forked.id[..]);
        return false;
    }
    let refs_fd = image_refs_lock(state_dir);
    defer { if refs_fd >= 0 { let _ = krun_posix::c_close(refs_fd); } }
    if refs_fd < 0 || !images_available(state_dir, forked) {
        let _ = krun_knix::cleanup_snapshot(state_dir, forked.id[..]);
        err_out.append("container images unavailable"); return false;
    }
    var disp = false;
    if !krun_knix::start(state_dir, forked, 10485760, 5, err_out, disp, snap_path) {
        // An unconfirmed launch may still own this snapshot.
        if !disp && krun_knix::cleanup_snapshot(state_dir, forked.id[..]) {
            let _ = krun_cri_store::delete_container_file(state_dir, forked.id[..]);
        }
        return false;
    }
    forked.state = .ContainerRunning;
    forked.started_at_ns = krun_cri_store::wall_now_ns();
    if !krun_cri_store::save_container(state_dir, forked) { err_out.append("failed persisting forked container"); return false; }
    new_cid_out.append(forked.id[..]);
    krun_cri_store::append_audit_event(state_dir, "SnapshotFork", forked.id[..], snap_path);
    return true;
}
