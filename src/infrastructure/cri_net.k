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
