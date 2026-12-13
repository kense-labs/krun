namespace krun_cri_net;

import std;
import os;
import domain.cri;
import domain.net_policy;
import infrastructure.posix;

// Linux PodSandbox Networking Adapter:
// - Manages Linux bridge `krun0` (default 10.88.0.0/16, gateway 10.88.0.1)
// - Creates per-PodSandbox persistent netns under `/var/run/netns/krun-<id12>`
// - Wires `veth` pair (`kv<id10>` <-> `eth0`) onto `krun0` for cross-Pod IP routing
//   and shared `127.0.0.1` loopback for multi-container Pods
// - Enforces `krun_net_policy` egress blocks when requested
// - Manages `hostPort -> podIP:containerPort` TCP forwarders with immediate leak-free release

let BRIDGE_NAME: const u8[:] = "krun0";

fn run_sh(cmd: const u8[:], err_out: u8[>..]&) -> bool {
    let argv: const u8[:][3] = ["/bin/sh", "-c", cmd];
    var ob: u8[>..] = [];
    var eb: u8[>..] = [];
    var to = false;
    let rc = krun_posix::run_capture(argv[..], "", "", true, "", 15000, ob, eb, to);
    if rc != 0 {
        err_out.append(eb[..]);
        return false;
    }
    return true;
}

fn ensure_pod_bridge(cidr: const u8[:], net_u32_out: u32&, prefix_out: i32&,
                     gw_ip_out: u8[>..]&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    gw_ip_out.clear();
    if !krun_cri::parse_ipv4_cidr(cidr, net_u32_out, prefix_out) {
        err_out.append(str("invalid Pod CIDR: ", cidr));
        return false;
    }
    let gw_u32 = net_u32_out + 1;
    krun_cri::format_ipv4(gw_u32, gw_ip_out);

    if !krun_posix::is_linux() { return true; }

    var cmd: u8[>..] = [];
    cmd.append("export PATH=/usr/sbin:/sbin:/usr/bin:/bin; ");
    cmd.append("mkdir -p /var/run/netns; ");
    cmd.append("if ! ip link show krun0 >/dev/null 2>&1; then ");
    cmd.append("ip link add name krun0 type bridge && ");
    cmd.append("ip addr add "); cmd.append(gw_ip_out[..]); cmd.append("/");
    cmd.append(str(prefix_out)); cmd.append(" dev krun0 && ");
    cmd.append("ip link set krun0 up; ");
    cmd.append("else ip link set krun0 up; ");
    cmd.append("ip addr replace "); cmd.append(gw_ip_out[..]); cmd.append("/");
    cmd.append(str(prefix_out)); cmd.append(" dev krun0; fi; ");
    cmd.append("echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || true; ");
    cmd.append("if command -v iptables >/dev/null 2>&1; then ");
    cmd.append("iptables -C FORWARD -i krun0 -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i krun0 -j ACCEPT; ");
    cmd.append("iptables -C FORWARD -o krun0 -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -o krun0 -j ACCEPT; ");
    cmd.append("iptables -t nat -C POSTROUTING -s "); cmd.append(cidr); cmd.append(" ! -o krun0 -j MASQUERADE 2>/dev/null || ");
    cmd.append("iptables -t nat -A POSTROUTING -s "); cmd.append(cidr); cmd.append(" ! -o krun0 -j MASQUERADE; ");
    cmd.append("fi");
    if !run_sh(cmd[..], err_out) {
        if err_out.len == 0 { err_out.append("failed initializing Linux bridge krun0"); }
        return false;
    }
    return true;
}

fn sandbox_netns_name(sb_id: const u8[:], out: u8[>..]&) {
    out.clear();
    let short_id: const u8[:] = if sb_id.len > 12 { sb_id[..12] } else { sb_id };
    out.append("krun-");
    out.append(short_id);
}

fn sandbox_netns_path(sb_id: const u8[:], out: u8[>..]&) {
    var ns_name: u8[>..] = [];
    sandbox_netns_name(sb_id, ns_name);
    out.clear();
    out.append("/var/run/netns/");
    out.append(ns_name[..]);
}

fn sandbox_veth_name(sb_id: const u8[:], out: u8[>..]&) {
    out.clear();
    let short_id: const u8[:] = if sb_id.len > 10 { sb_id[..10] } else { sb_id };
    out.append("kv");
    out.append(short_id);
}

fn setup_sandbox_network(sb_id: const u8[:], pod_ip: const u8[:], gw_ip: const u8[:],
                         cidr: const u8[:], prefix: i32, net_mode: const u8[:],
                         netns_path_out: u8[>..]&, veth_out: u8[>..]&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    netns_path_out.clear();
    veth_out.clear();
    if !krun_posix::is_linux() {
        // Non-Linux control plane records logical Pod IP without invoking Linux netns syscalls.
        return true;
    }

    var ns_name: u8[>..] = [];
    sandbox_netns_name(sb_id, ns_name);
    sandbox_netns_path(sb_id, netns_path_out);
    sandbox_veth_name(sb_id, veth_out);

    let _ = os::make_dir_all("/var/run/netns");
    let crc = krun_posix::linux_netns_create(netns_path_out[..]);
    if crc != 0 {
        err_out.append(str("failed creating Pod netns ", netns_path_out[..], " (rc=", crc, ")"));
        return false;
    }

    var cmd: u8[>..] = [];
    cmd.append("export PATH=/usr/sbin:/sbin:/usr/bin:/bin; ");
    cmd.append("ip link del "); cmd.append(veth_out[..]); cmd.append(" 2>/dev/null || true; ");
    cmd.append("ip link add "); cmd.append(veth_out[..]); cmd.append(" type veth peer name eth0 netns "); cmd.append(ns_name[..]); cmd.append(" && ");
    cmd.append("ip link set "); cmd.append(veth_out[..]); cmd.append(" master krun0 up && ");
    cmd.append("ip -n "); cmd.append(ns_name[..]); cmd.append(" link set lo up && ");
    cmd.append("ip -n "); cmd.append(ns_name[..]); cmd.append(" addr add "); cmd.append(pod_ip); cmd.append("/");
    cmd.append(str(prefix)); cmd.append(" dev eth0 && ");
    cmd.append("ip -n "); cmd.append(ns_name[..]); cmd.append(" link set eth0 up && ");
    cmd.append("ip -n "); cmd.append(ns_name[..]); cmd.append(" route add default via "); cmd.append(gw_ip);
    // Flush stale host ARP entry when a Pod IP is recycled within Linux's neighbor gc_stale_time
    cmd.append("; ip neigh del "); cmd.append(pod_ip); cmd.append(" dev krun0 2>/dev/null || true");

    // Apply domain net_policy egress restriction when sandbox specifies offline mode
    if net_mode == "offline" {
        cmd.append("; if command -v iptables >/dev/null 2>&1; then ");
        cmd.append("iptables -I FORWARD 1 -s "); cmd.append(pod_ip); cmd.append(" ! -d "); cmd.append(cidr); cmd.append(" -j DROP; fi");
    }

    if !run_sh(cmd[..], err_out) {
        let _ = krun_posix::linux_netns_remove(netns_path_out[..]);
        if err_out.len == 0 { err_out.append("failed wiring Pod veth/netns"); }
        return false;
    }
    return true;
}

fn teardown_sandbox_network(netns_path: const u8[:], veth_name: const u8[:],
                            pod_ip: const u8[:], cidr: const u8[:], offline_rule: bool) {
    if !krun_posix::is_linux() { return; }
    var cmd: u8[>..] = [];
    cmd.append("export PATH=/usr/sbin:/sbin:/usr/bin:/bin; ");
    if veth_name.len > 0 {
        cmd.append("ip link del "); cmd.append(veth_name); cmd.append(" 2>/dev/null || true; ");
    }
    if pod_ip.len > 0 {
        cmd.append("ip neigh del "); cmd.append(pod_ip); cmd.append(" dev krun0 2>/dev/null || true; ");
    }
    if offline_rule && pod_ip.len > 0 && cidr.len > 0 {
        cmd.append("iptables -D FORWARD -s "); cmd.append(pod_ip); cmd.append(" ! -d "); cmd.append(cidr); cmd.append(" -j DROP 2>/dev/null || true; ");
    }
    var ign: u8[>..] = [];
    let _ = run_sh(cmd[..], ign);
    if netns_path.len > 0 {
        let _ = krun_posix::linux_netns_remove(netns_path);
    }
}

fn start_port_forward_proto(proto: i32, host_ip: const u8[:], host_port: i32,
                            pod_ip: const u8[:], container_port: i32, err_out: u8[>..]&) -> i64 {
    err_out.clear();
    if !krun_cri::validate_port_proto_mapping(proto, host_port, container_port) || host_port <= 0 {
        err_out.append(str("invalid port mapping proto=", proto, " ", host_port, " -> ", container_port));
        return -1;
    }
    let hip: const u8[:] = if host_ip.len > 0 { host_ip } else { "0.0.0.0" };
    let h = if proto == krun_cri::PORT_PROTO_UDP {
        krun_posix::udp_proxy_start(hip, host_port, pod_ip, container_port)
    } else {
        krun_posix::tcp_proxy_start(hip, host_port, pod_ip, container_port)
    };
    if h <= 0 {
        err_out.append(str("hostPort bind/forward failed proto=", proto, " ", hip, ":", host_port, " -> ", pod_ip, ":", container_port, " (rc=", h, ")"));
        return h;
    }
    return h;
}

fn stop_port_forward_proto(proto: i32, handle: i64) {
    if handle > 0 {
        if proto == krun_cri::PORT_PROTO_UDP {
            let _ = krun_posix::udp_proxy_stop(handle);
        } else {
            let _ = krun_posix::tcp_proxy_stop(handle);
        }
    }
}

// ── Standard CNI v1.0.0 Plugin Executor (Zero Third-Party Dependencies) ──

fn lex_lt(a: const u8[:], b: const u8[:]) -> bool {
    let n = if a.len < b.len { a.len } else { b.len };
    for i in n {
        if a[i] != b[i] { return a[i] < b[i]; }
    }
    return a.len < b.len;
}

fn find_cni_conf_file(cni_conf_dir: const u8[:], path_out: u8[>..]&) -> bool {
    path_out.clear();
    if cni_conf_dir.len == 0 || !os::is_dir(cni_conf_dir) { return false; }
    var names: u8[>..] = [];
    if !os::list_dir(cni_conf_dir, names) { return false; }
    var best: u8[>..] = [];
    var p: i64 = 0;
    while p < names.len {
        var e = p;
        while e < names.len && names[e] != 10 { e += 1; }
        let nm = names[p..e];
        p = e + 1;
        let is_conf = (nm.len > 5 && nm[(nm.len - 5)..] == ".conf") ||
                      (nm.len > 9 && nm[(nm.len - 9)..] == ".conflist");
        if is_conf {
            if best.len == 0 || lex_lt(nm, best[..]) {
                best.clear(); best.append(nm);
            }
        }
    }
    if best.len == 0 { return false; }
    krun_posix::join_path(cni_conf_dir, best[..], path_out);
    return true;
}

fn extract_cni_plugin_type(conf_raw: const u8[:], ptype_out: u8[>..]&) -> bool {
    ptype_out.clear();
    var p: i64 = 0;
    while p + 7 < conf_raw.len {
        if conf_raw[p..(p + 6)] == "\"type\"" {
            var q = p + 6;
            while q < conf_raw.len && (conf_raw[q] == 32 || conf_raw[q] == 58) { q += 1; }
            if q < conf_raw.len && conf_raw[q] == 34 {
                q += 1; var s = q;
                while s < conf_raw.len && conf_raw[s] != 34 { s += 1; }
                if s > q { ptype_out.clear(); ptype_out.append(conf_raw[q..s]); return true; }
            }
        }
        p += 1;
    }
    return false;
}

fn parse_cni_result_ip(raw_json: const u8[:], ip_out: u8[>..]&) -> bool {
    ip_out.clear();
    var p: i64 = 0;
    while p + 10 < raw_json.len {
        if raw_json[p..(p + 9)] == "\"address\"" {
            var q = p + 9;
            while q < raw_json.len && (raw_json[q] == 32 || raw_json[q] == 58 || raw_json[q] == 9) { q += 1; }
            if q < raw_json.len && raw_json[q] == 34 {
                q += 1;
                var s = q;
                while s < raw_json.len && raw_json[s] != 34 && raw_json[s] != 47 { s += 1; }
                if s > q {
                    var ip_u: u32 = 0;
                    if krun_cri::parse_ipv4_u32(raw_json[q..s], ip_u) {
                        ip_out.append(raw_json[q..s]);
                        return true;
                    }
                }
            }
        }
        p += 1;
    }
    return false;
}

fn cni_exec_plugin(cni_bin_dir: const u8[:], plugin_type: const u8[:], cmd_name: const u8[:],
                   sb_id: const u8[:], netns_path: const u8[:], stdin_json: const u8[:],
                   stdout_out: u8[>..]&, err_out: u8[>..]&) -> bool {
    stdout_out.clear();
    err_out.clear();
    if !krun_cri::validate_cni_plugin_name(plugin_type) {
        err_out.append(str("unsafe CNI plugin name rejected: ", plugin_type));
        return false;
    }
    var bin_path: u8[>..] = [];
    krun_posix::join_path(cni_bin_dir, plugin_type, bin_path);
    if !os::file_exists(bin_path[..]) && cni_bin_dir == "/opt/cni/bin" {
        var alt_path: u8[>..] = [];
        krun_posix::join_path("/usr/lib/cni", plugin_type, alt_path);
        if os::file_exists(alt_path[..]) {
            bin_path.clear();
            bin_path.append(alt_path[..]);
        }
    }
    if !os::file_exists(bin_path[..]) {
        err_out.append(str("CNI plugin binary not found: ", bin_path[..]));
        return false;
    }
    var env_nul: u8[>..] = [];
    env_nul.append("CNI_COMMAND="); env_nul.append(cmd_name); env_nul.push(0);
    env_nul.append("CNI_CONTAINERID="); env_nul.append(sb_id); env_nul.push(0);
    env_nul.append("CNI_NETNS="); env_nul.append(netns_path); env_nul.push(0);
    env_nul.append("CNI_IFNAME=eth0"); env_nul.push(0);
    env_nul.append("CNI_PATH="); env_nul.append(cni_bin_dir); env_nul.push(0);
    let argv: const u8[:][1] = [bin_path[..]];
    var to = false;
    let rc = krun_posix::run_capture(argv[..], "", env_nul[..], true, stdin_json, 30000, stdout_out, err_out, to);
    if rc != 0 || to {
        if err_out.len == 0 { err_out.append(str("CNI plugin ", plugin_type, " failed rc=", rc)); }
        return false;
    }
    return true;
}

fn cni_setup_sandbox(cni_conf_dir: const u8[:], cni_bin_dir: const u8[:], sb_id: const u8[:],
                     netns_path_out: u8[>..]&, pod_ip_out: u8[>..]&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    netns_path_out.clear();
    pod_ip_out.clear();
    if !krun_posix::is_linux() { return false; }
    var conf_path: u8[>..] = [];
    if !find_cni_conf_file(cni_conf_dir, conf_path) { return false; }
    var conf_raw: u8[>..] = [];
    if !os::read_file(conf_path[..], conf_raw) || conf_raw.len == 0 {
        err_out.append("failed reading CNI config");
        return false;
    }
    var ptype: u8[>..] = [];
    if !extract_cni_plugin_type(conf_raw[..], ptype) {
        err_out.append("CNI config missing plugin type");
        return false;
    }
    sandbox_netns_path(sb_id, netns_path_out);
    let _ = os::make_dir_all("/var/run/netns");
    let crc = krun_posix::linux_netns_create(netns_path_out[..]);
    if crc != 0 {
        err_out.append(str("failed creating Pod netns for CNI rc=", crc));
        return false;
    }
    var cni_out: u8[>..] = [];
    if !cni_exec_plugin(cni_bin_dir, ptype[..], "ADD", sb_id, netns_path_out[..], conf_raw[..], cni_out, err_out) {
        let _ = krun_posix::linux_netns_remove(netns_path_out[..]);
        return false;
    }
    if !parse_cni_result_ip(cni_out[..], pod_ip_out) {
        err_out.append("CNI ADD succeeded without valid IPv4 address");
        var ign_o: u8[>..] = []; var ign_e: u8[>..] = [];
        let _ = cni_exec_plugin(cni_bin_dir, ptype[..], "DEL", sb_id, netns_path_out[..], conf_raw[..], ign_o, ign_e);
        let _ = krun_posix::linux_netns_remove(netns_path_out[..]);
        return false;
    }
    return true;
}

fn cni_teardown_sandbox(cni_conf_dir: const u8[:], cni_bin_dir: const u8[:],
                        sb_id: const u8[:], netns_path: const u8[:]) {
    if !krun_posix::is_linux() { return; }
    var conf_path: u8[>..] = [];
    if find_cni_conf_file(cni_conf_dir, conf_path) {
        var conf_raw: u8[>..] = [];
        if os::read_file(conf_path[..], conf_raw) && conf_raw.len > 0 {
            var ptype: u8[>..] = [];
            if extract_cni_plugin_type(conf_raw[..], ptype) {
                var o: u8[>..] = []; var e: u8[>..] = [];
                let _ = cni_exec_plugin(cni_bin_dir, ptype[..], "DEL", sb_id, netns_path, conf_raw[..], o, e);
            }
        }
    }
    if netns_path.len > 0 { let _ = krun_posix::linux_netns_remove(netns_path); }
}
