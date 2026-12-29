namespace krun_cri_net;

import std;
import net;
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
    if krun_posix::read_link_target(alias[..],target) { return target[..] == id[24..]; }
    return krun_posix::symlink_path(id[24..],alias[..]);
}

fn retire_host_ports(id: const u8[:]) -> bool {
    if !manage_directory(id,0) { return false; }
    var alias = host_port_alias(id);
    if alias.len != 79 { return false; }
    var target: u8[>..] = [];
    if !krun_posix::read_link_target(alias[..],target) { return true; }
    if target[..] != id[24..] { return false; }
    alias.push(0);
    return krun_posix::c_unlink(alias[0]) == 0;
}

// Linux guests can connect a UDP socket to select their source address
// without sending a packet. Never proxy datagrams to a TCP-only backend.
// Disable reception before publishing the private endpoint. No reader,
// forwarding thread, outbound host socket or response is created.
fn open_source_peer(key: const u8[:], port: i32) -> i32 {
    if !krun_posix::is_linux() || port < 1 || port > 65535 || !manage_directory(key,0) { return -1; }
    let path = str(directory(key),"/u",port);
    var sun: u8[110] = [0;110];
    let n, ok = krun_posix::build_sockaddr_un(path[..],sun);
    if !ok { return -1; }
    let fd = krun_posix::c_socket(1,2,0);
    if fd < 0 { return -1; }
    net::raw_shutdown_read(fd as u64);
    if krun_posix::c_bind(fd,sun[0],n) != 0 {
        let _ = krun_posix::c_close(fd);
        return -1;
    }
    return fd;
}

fn close_source_peer(key: const u8[:], port: i32, fd: i32) {
    if fd < 0 { return; }
    if manage_directory(key,0) {
        var path = str(directory(key),"/u",port);
        path.push(0);
        let _ = krun_posix::c_unlink(path[0]);
    }
    let _ = krun_posix::c_close(fd);
}

// Linux reports shutdown(SHUT_RD) as POLLRDHUP even while datagrams
// remain queued. During upstream waits do not subscribe to guest POLLIN.
const UDP_RDHUP: i16 = 8192;
const UDP_RECV_FLAGS: i32 = 96; // MSG_DONTWAIT | MSG_TRUNC

fn hex_nib(c: u8) -> i32 {
    if c >= '0' && c <= '9' { return (c - '0') as i32; }
    if c >= 'a' && c <= 'f' { return 10 + ((c - 'a') as i32); }
    return -1;
}

fn parse_peer_pod_ip(peer: const u8[:], plen: u32, out: u8[>..]&) {
    out.clear();
    // sockaddr_un: 2-byte sun_family + "/tmp/knix-pod-<24hex>/<8hex>..."
    let slen = if (plen as i64) > 2 { (plen as i64) - 2 } else { 0 };
    if slen < 47 { out.append("127.0.0.1"); return; }
    let p = peer[2..2 + slen];
    if !starts_with(p, "/tmp/knix-pod-") || p[38] != '/' { out.append("127.0.0.1"); return; }
    var b: u8[4] = [0; 4];
    for i in 4 {
        let hi = hex_nib(p[39 + i * 2]);
        let lo = hex_nib(p[39 + i * 2 + 1]);
        if hi < 0 || lo < 0 { out.append("127.0.0.1"); return; }
        b[i] = ((hi << 4) | lo) as! u8;
    }
    format(out, b[0], ".", b[1], ".", b[2], ".", b[3]);
}

fn udp_exchange(guest: i32, upstream: u8[16]&, send_src: bool = false) -> bool {
    var buf: u8[4096] = [0;4096];
    var peer: u8[110] = [0;110];
    var len: u32 = 110;
    let size = c_recvfrom(guest,buf[0],4096,UDP_RECV_FLAGS,peer[0],len);
    if len > 110 { return true; }
    var stop = krun_posix::PollFd { fd: guest, events: UDP_RDHUP };
    let revoked = krun_posix::c_poll(stop,1,0) != 0;
    if !krun_cri::udp_transfer_allowed(revoked,true,size) { return !revoked; }
    // A connected per-request socket filters replies from other endpoints.
    let fd = krun_posix::c_socket(2,526338,0); // SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC
    if fd < 0 { return true; }
    defer krun_posix::c_close(fd);
    if krun_posix::c_connect(fd,upstream[0],16) != 0 || len <= 2 { return true; }
    if send_src {
        var src_ip: u8[>..] = [];
        parse_peer_pod_ip(peer[..], len, src_ip);
        var pkt: u8[>..] = [];
        format(pkt, "SRC ", src_ip[..], "\n");
        pkt.append(buf[..size]);
        if krun_posix::c_write(fd,pkt[0],pkt.len as u64) != pkt.len { return true; }
    } else {
        if krun_posix::c_write(fd,buf[0],size as u64) != size { return true; }
    }
    var polls: krun_posix::PollFd[2] = [krun_posix::PollFd {};2];
    polls[0] = stop;
    polls[1] = krun_posix::PollFd { fd: fd, events: 1 };
    if krun_posix::c_poll(polls[0],2,2000) <= 0 { return true; }
    if polls[0].revents != 0 { return false; }
    var sender: u8[16] = [0;16];
    var sender_len: u32 = 16;
    let n = c_recvfrom(fd,buf[0],4096,UDP_RECV_FLAGS,sender[0],sender_len);
    if krun_cri::udp_transfer_allowed(krun_posix::c_poll(stop,1,0) != 0,(polls[1].revents & 1) != 0,n) {
        let _ = c_sendto(guest,buf[0],n as u64,64,peer[0],len);
    }
    return true;
}

thread_fn udp_relay(guest: i32, ip: u32, port: i32, send_src: bool) {
    var upstream: u8[16] = [0;16];
    upstream[0] = 2;
    upstream[2] = (port >> 8) as u8;
    upstream[3] = (port & 255) as u8;
    for i in 4 { upstream[4+i] = ((ip >> ((3-i)*8)) & 255) as u8; }
    while true {
        var request = krun_posix::PollFd { fd: guest, events: 8193 };
        if krun_posix::c_poll(request,1,-1) < 0 { continue; }
        if request.revents != 1 || !udp_exchange(guest,upstream,send_src) { return; }
    }
}

fn start_udp_relay(key: const u8[:], port: i32, host: const u8[:], target: i32, guest: i32&, send_src: bool = false) -> i64 {
    var ip: u32 = 0;
    if !krun_cri::parse_ipv4_u32(host,ip) || !manage_directory(key,0) { return -1; }
    var canonical: u8[>..] = [];
    krun_cri::format_ipv4(ip,canonical);
    if canonical[..] != host { return -1; }
    var path = str(directory(key),"/u",port);
    var sun: u8[110] = [0;110];
    let n, ok = krun_posix::build_sockaddr_un(path[..],sun);
    if !ok { return -1; }
    let fd = krun_posix::c_socket(1,526338,0);
    if fd < 0 { return -1; }
    path.push(0);
    let _ = krun_posix::c_unlink(path[0]);
    if krun_posix::c_bind(fd,sun[0],n) != 0 {
        let _ = krun_posix::c_close(fd);
        return -1;
    }
    let tid = thread_spawn(udp_relay,fd,ip,target,send_src);
    if tid < 0 {
        close_source_peer(key,port,fd);
        return -1;
    }
    guest = fd;
    return tid + 1;
}

fn stop_udp_relay(key: const u8[:], port: i32, guest: i32, handle: i64) {
    net::raw_shutdown_read(guest as u64);
    thread_wait(handle-1);
    close_source_peer(key,port,guest);
}
// POSIX datagrams. The Linux relay passes MSG_DONTWAIT | MSG_TRUNC
// and checks both returned lengths before using either buffer.
extern "libc.so.6" {
    fn c_recvfrom(fd: i32, buf: u8&, size: u64, flags: i32, addr: u8&, len: u32&) -> i64 = "recvfrom";
    fn c_sendto(fd: i32, buf: const u8&, size: u64, flags: i32, addr: const u8&, len: u32) -> i64 = "sendto";
}
