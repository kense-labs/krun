namespace krun_cri_net;

import std;
import src.domain.cri;
import src.infrastructure.posix;

fn directory(id: const u8[:]) -> u8[>..] {
    if id.len != 64 { return []; }
    return str("/tmp/knix-pod-",id[..24],"/",id[24..]);
}

fn route(network: const u8[:], ip: u32, id: const u8[:]) -> u8[>..] {
    var key: u8[>..] = [];
    key.append(network);
    let digits = "0123456789abcdef";
    for i in 8 { key.push(digits[(ip >> ((7-i)*4)) & 15]); }
    key.append(id);
    return key;
}

fn manage_directory(id: const u8[:], action: i32) -> bool {
    var path = directory(id);
    if path.len == 0 { return false; }
    path.push(0);
    return krun_posix::c_pod_dir(path[0],action) == 0;
}

fn start_port_forward_proto(proto: i32, host_ip: const u8[:], host_port: i32,
                            pod_dir: const u8[:], container_port: i32, err_out: u8[>..]&) -> i64 {
    err_out.clear();
    if !krun_cri::validate_port_proto_mapping(proto, host_port, container_port) || host_port <= 0 {
        err_out.append(str("invalid port mapping proto=", proto, " ", host_port, " -> ", container_port));
        return -1;
    }
    let hip: const u8[:] = if host_ip.len > 0 { host_ip } else { "0.0.0.0" };
    let h = if proto == krun_cri::PORT_PROTO_UDP {
        krun_posix::udp_proxy_start(hip, host_port, pod_dir, container_port)
    } else {
        krun_posix::tcp_proxy_start(hip, host_port, pod_dir, container_port)
    };
    if h <= 0 {
        err_out.append(str("hostPort bind/forward failed proto=", proto, " ", hip, ":", host_port, " -> ", pod_dir, ":", container_port, " (rc=", h, ")"));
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

// A sibling in the private network directory, keyed by immutable sandbox id.
// This never changes the guest route or the public IP link used by hooks.
fn host_port_alias(id: const u8[:]) -> u8[>..] {
    let path = directory(id);
    if path.len != 79 { return []; }
    // knix UDP peer decoding requires the eight IP digits and a 40-byte
    // component. Encode the first SID nibble outside hex without losing it.
    var alias = str(path[..47]);
    let digits = "0123456789abcdef";
    for i in 16 {
        if digits[i] == id[32] {
            alias.push((103+i) as u8);
            alias.append(id[33..]);
            return alias;
        }
    }
    return [];
}

fn publish_host_ports(id: const u8[:]) -> bool {
    if !manage_directory(id,0) { return false; }
    let alias = host_port_alias(id);
    if alias.len != 79 { return false; }
    var target: u8[>..] = [];
    if readlink(alias[..],target) { return target[..] == id[24..]; }
    return symlink(id[24..],alias[..]);
}

fn retire_host_ports(id: const u8[:]) -> bool {
    if !manage_directory(id,0) { return false; }
    var alias = host_port_alias(id);
    if alias.len != 79 { return false; }
    var target: u8[>..] = [];
    if !readlink(alias[..],target) { return true; }
    if target[..] != id[24..] { return false; }
    alias.push(0);
    return krun_posix::c_unlink(alias[0]) == 0;
}
