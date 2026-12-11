//! Pure-Rust userspace NAT for Windows `libkrun` `virtio-net` (`krun_add_net_unixstream`).
//!
//! Speaks libkrun's 4-byte big-endian length-prefixed Ethernet frame protocol over a private
//! Windows `AF_UNIX` socket (`LocalStream`), providing the Linux guest with a real `eth0` NIC
//! (`10.0.2.15/24`, gateway `10.0.2.2`, virtual DNS `10.0.2.3`) while keeping:
//! - Guest loopback (`127.0.0.1`) 100% inside the Linux kernel (zero TSI hijack)
//! - `unshare(CLONE_NEWNET)` offline jobs 100% isolated (`eth0` disappears in child netns)
//! - Host-enforced SSRF blocking (`block_private`: RFC1918, loopback, cloud metadata, CGNAT)
//! - Zero external proxy binaries, zero TAP drivers, zero Windows Firewall popups.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{FIXED_INFO_W2KSP1, GetNetworkParams};
use windows_sys::Win32::Networking::WinSock::{
    FD_CLOSE, FD_READ, FD_WRITE, SOCKET, WSACloseEvent, WSACreateEvent, WSAEnumNetworkEvents,
    WSAEventSelect, WSAGetLastError, WSANETWORKEVENTS, WSAEWOULDBLOCK, recv, send,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects,
};

use super::socket::{LocalListener, LocalStream};

pub(crate) const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const GATEWAY_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x02];
#[cfg(test)]
const GUEST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
const GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
const DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);

const ETH_MTU: usize = 1514;
const MAX_FRAME_LEN: usize = 65_536;
const TCP_BUF_SIZE: usize = 256 * 1024;
const MAX_TCP_FLOWS: usize = 256;
const MAX_UDP_FLOWS: usize = 256;
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const TCP_CLOSING_TIMEOUT: Duration = Duration::from_secs(15);
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

const FALLBACK_DNS: &[Ipv4Addr] = &[
    Ipv4Addr::new(223, 5, 5, 5),
    Ipv4Addr::new(119, 29, 29, 29),
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(8, 8, 8, 8),
];

/// Returns `true` if an outbound IPv4 destination must be denied under `--block-private`.
pub(crate) fn is_blocked_egress_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // Benchmark 198.18.0.0/15
        || o[0] >= 240 // Reserved 240.0.0.0/4
}


/// L3/DNS egress governance policy for the `virtio-net` userspace NAT.
#[derive(Debug, Clone, Default)]
pub(crate) struct EgressPolicy {
    pub block_private: bool,
    pub allow_domains: Vec<String>,
    pub deny_domains: Vec<String>,
    pub audit_path: Option<PathBuf>,
}

impl EgressPolicy {
    pub(crate) fn is_domain_allowed(&self, domain: &str) -> bool {
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return false;
        }
        if self.deny_domains.iter().any(|p| domain_matches_pattern(&norm, p)) {
            return false;
        }
        if self.allow_domains.is_empty() {
            return true;
        }
        self.allow_domains.iter().any(|p| domain_matches_pattern(&norm, p))
    }

    pub(crate) fn has_allowlist(&self) -> bool {
        !self.allow_domains.is_empty()
    }
}

fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Wildcard-aware domain pattern match:
/// - `example.com` matches only `example.com`
/// - `*.example.com` matches `example.com`, `api.example.com`, `a.b.example.com`,
///   and NEVER `evilexample.com`.
pub(crate) fn domain_matches_pattern(domain: &str, pattern: &str) -> bool {
    let d = normalize_domain(domain);
    let p = normalize_domain(pattern);
    if d.is_empty() || p.is_empty() {
        return false;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        d == suffix || (d.len() > suffix.len() && d.ends_with(suffix) && d.as_bytes()[d.len() - suffix.len() - 1] == b'.')
    } else {
        d == p
    }
}

/// Extract the first question QNAME from an RFC 1035 DNS query/response packet.
pub(crate) fn parse_dns_qname(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 13 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut off = 12usize;
    let mut labels = Vec::new();
    while off < pkt.len() {
        let len = pkt[off] as usize;
        off += 1;
        if len == 0 {
            return if labels.is_empty() { None } else { Some(labels.join(".")) };
        }
        if (len & 0xc0) != 0 || off + len > pkt.len() || labels.len() > 64 {
            return None;
        }
        let label = std::str::from_utf8(&pkt[off..off + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        off += len;
    }
    None
}

/// Build a valid RFC 1035 DNS `REFUSED` (RCODE=5) reply mirroring the client's query header & question.
pub(crate) fn build_dns_refused_reply(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut off = 12usize;
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    for _ in 0..qdcount {
        while off < query.len() {
            let len = query[off] as usize;
            if len == 0 {
                off += 1;
                break;
            }
            if (len & 0xc0) == 0xc0 {
                off += 2;
                break;
            }
            off = off.checked_add(1 + len)?;
        }
        off = off.checked_add(4)?;
        if off > query.len() {
            return None;
        }
    }
    let mut out = Vec::with_capacity(off);
    out.extend_from_slice(&query[..off]);
    let rd = query[2] & 0x01;
    out[2] = 0x80 | rd;
    out[3] = 0x85;
    out[6..12].fill(0);
    Some(out)
}

fn skip_dns_name(pkt: &[u8], mut off: usize) -> Option<usize> {
    let mut hops = 0usize;
    while off < pkt.len() {
        let len = pkt[off] as usize;
        if len == 0 {
            return Some(off + 1);
        }
        if (len & 0xc0) == 0xc0 {
            return if off + 2 <= pkt.len() { Some(off + 2) } else { None };
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        off = off.checked_add(1 + len)?;
        hops += 1;
        if hops > 128 {
            return None;
        }
    }
    None
}

/// Extract all IPv4 `A` answer records from an RFC 1035 DNS response packet.
pub(crate) fn extract_dns_response_a_records(pkt: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if pkt.len() < 12 {
        return out;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut off = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, off) else { return out };
        off = next.saturating_add(4);
        if off > pkt.len() {
            return out;
        }
    }
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(pkt, off) else { break };
        off = next;
        if off + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rclass = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
        let rdlen = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
        off += 10;
        if off + rdlen > pkt.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]));
        }
        off += rdlen;
    }
    out
}

#[derive(Default)]
struct NetAuditCounters {
    dns_allowed: u64,
    dns_blocked_domain: u64,
    dns_blocked_rebind: u64,
    tcp_allowed: u64,
    tcp_blocked_private: u64,
    tcp_blocked_allowlist: u64,
    recent_blocked: VecDeque<String>,
    dirty: bool,
    last_flush: Option<Instant>,
}

impl NetAuditCounters {
    fn note_blocked(&mut self, entry: String) {
        if self.recent_blocked.len() >= 64 {
            self.recent_blocked.pop_front();
        }
        self.recent_blocked.push_back(entry);
        self.dirty = true;
    }

    fn flush_if_needed(&mut self, path: Option<&PathBuf>, now: Instant) {
        let Some(p) = path else { return };
        if !self.dirty {
            return;
        }
        if let Some(last) = self.last_flush
            && now.duration_since(last) < Duration::from_millis(250)
        {
            return;
        }
        self.dirty = false;
        self.last_flush = Some(now);
        let recent: Vec<&str> = self.recent_blocked.iter().map(String::as_str).collect();
        let payload = serde_json::json!({
            "dnsAllowed": self.dns_allowed,
            "dnsBlockedDomain": self.dns_blocked_domain,
            "dnsBlockedRebind": self.dns_blocked_rebind,
            "tcpAllowed": self.tcp_allowed,
            "tcpBlockedPrivate": self.tcp_blocked_private,
            "tcpBlockedAllowlist": self.tcp_blocked_allowlist,
            "recentBlocked": recent,
        });
        if let Ok(bytes) = serde_json::to_vec(&payload) {
            let _ = std::fs::write(p, bytes);
        }
    }
}

/// Discover active Windows host IPv4 DNS servers via `GetNetworkParams`, with public fallbacks.
fn discover_host_dns_servers() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let mut len: u32 = 0;
    let _ = unsafe { GetNetworkParams(std::ptr::null_mut(), &raw mut len) };
    if len >= std::mem::size_of::<FIXED_INFO_W2KSP1>() as u32 && len <= 1024 * 1024 {
        let mut buf = vec![0u8; len as usize];
        let info = buf.as_mut_ptr().cast::<FIXED_INFO_W2KSP1>();
        if unsafe { GetNetworkParams(info, &raw mut len) } == 0 {
            let mut cur = unsafe { &raw const (*info).DnsServerList };
            let mut guard = 0usize;
            while !cur.is_null() && guard < 16 {
                guard += 1;
                let ip_bytes = unsafe { &(*cur).IpAddress.String };
                let raw: Vec<u8> = ip_bytes.iter().take_while(|&&b| b != 0).map(|&b| b as u8).collect();
                if let Ok(s) = std::str::from_utf8(&raw)
                    && let Ok(ip) = s.trim().parse::<Ipv4Addr>()
                    && !ip.is_unspecified()
                    && !out.contains(&ip)
                {
                    out.push(ip);
                }
                cur = unsafe { (*cur).Next };
            }
        }
    }
    for &fb in FALLBACK_DNS {
        if !out.contains(&fb) {
            out.push(fb);
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    guest_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
}

enum ConnectOutcome {
    Connected(FlowKey, TcpStream),
    Failed(FlowKey),
}

struct PendingTcp {
    syn_frame: Vec<u8>,
    started: Instant,
}

struct ActiveTcp {
    handle: SocketHandle,
    stream: TcpStream,
    to_host: VecDeque<u8>,
    host_eof: bool,
    host_shut_wr: bool,
    closing_since: Option<Instant>,
    last_activity: Instant,
}

struct UdpFlow {
    socket: UdpSocket,
    guest_ip: Ipv4Addr,
    guest_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
    last_activity: Instant,
}

struct VirtioDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct VirtioRxToken(Vec<u8>);
impl RxToken for VirtioRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VirtioTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for VirtioTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for VirtioDevice {
    type RxToken<'a> = VirtioRxToken where Self: 'a;
    type TxToken<'a> = VirtioTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.rx.pop_front()?;
        Some((VirtioRxToken(frame), VirtioTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtioTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = ETH_MTU;
        caps.max_burst_size = Some(64);
        caps
    }
}

struct OwnedWsaEv(isize);
impl Drop for OwnedWsaEv {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { WSACloseEvent(self.0) };
        }
    }
}

struct OwnedWinEv(HANDLE);
unsafe impl Send for OwnedWinEv {}
unsafe impl Sync for OwnedWinEv {}
impl Drop for OwnedWinEv {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Accept the `virtio-net` `AF_UNIX` connection from `libkrun` and run the userspace NAT loop.
pub(crate) fn serve(listener: LocalListener, policy: EgressPolicy) {
    let dbg = std::env::var_os("KRUN_NET_DEBUG").is_some();
    if dbg { eprintln!("[net_nat] waiting for virtio-net accept..."); }
    let mut client = match listener.accept(60_000) {
        Ok(c) => c,
        Err(e) => { if dbg { eprintln!("[net_nat] accept failed: {e}"); } return; }
    };
    if dbg { eprintln!("[net_nat] accepted virtio-net client"); }
    if let Err(e) = client.enable_full_duplex() {
        if dbg { eprintln!("[net_nat] enable_full_duplex failed: {e}"); }
        return;
    }
    if let Err(e) = run_nat_loop(&mut client, &policy, dbg) {
        if dbg { eprintln!("[net_nat] loop err: {e}"); }
    }
}

fn run_nat_loop(client: &mut LocalStream, policy: &EgressPolicy, dbg: bool) -> std::io::Result<()> {
    let net_ev = OwnedWsaEv(unsafe { WSACreateEvent() });
    let host_ev = OwnedWsaEv(unsafe { WSACreateEvent() });
    let wake_ev = Arc::new(OwnedWinEv(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) }));
    if net_ev.0 == 0 || host_ev.0 == 0 || wake_ev.0.is_null() {
        return Ok(());
    }
    let fd = client.raw_socket();
    let mask = (FD_READ | FD_WRITE | FD_CLOSE) as i32;
    if unsafe { WSAEventSelect(fd, net_ev.0, mask) } != 0 {
        return Ok(());
    }

    let start = Instant::now();
    let smol_now = |now: Instant| -> SmolInstant {
        SmolInstant::from_millis(now.saturating_duration_since(start).as_millis() as i64)
    };

    let mut device = VirtioDevice {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let mut cfg = Config::new(HardwareAddress::Ethernet(EthernetAddress(GATEWAY_MAC)));
    cfg.random_seed = 0x4b52_554e_564e_4554;
    let mut iface = Interface::new(cfg, &mut device, smol_now(Instant::now()));
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(GATEWAY_IP), 24));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(GATEWAY_IP);

    let mut sockets = SocketSet::new(Vec::new());
    let mut pending_tcp: HashMap<FlowKey, PendingTcp> = HashMap::new();
    let mut active_tcp: HashMap<FlowKey, ActiveTcp> = HashMap::new();
    let mut udp_flows: HashMap<FlowKey, UdpFlow> = HashMap::new();
    let mut allowed_ips: HashMap<Ipv4Addr, Instant> = HashMap::new();
    let mut audit = NetAuditCounters::default();
    let (conn_tx, conn_rx): (Sender<ConnectOutcome>, Receiver<ConnectOutcome>) = mpsc::channel();
    let dns_servers = discover_host_dns_servers();
    let mut dns_rr: usize = 0;

    let mut rx_raw: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut rx_off: usize = 0;
    let mut tx_raw: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut tx_off: usize = 0;
    let mut tmp = [0u8; 64 * 1024];
    let mut tcp_buf = [0u8; 64 * 1024];
    let mut udp_buf = [0u8; 4096];
    let mut guest_mac = GUEST_MAC;

    loop {
        let mut ne: WSANETWORKEVENTS = unsafe { std::mem::zeroed() };
        unsafe {
            WSAEnumNetworkEvents(fd, net_ev.0, &raw mut ne);
            ResetEvent(host_ev.0 as HANDLE);
            ResetEvent(wake_ev.0);
        }

        // 1. Drain incoming [len_be32][eth_frame] bytes from virtio-net unixstream.
        let mut peer_closed = false;
        loop {
            let rc = unsafe { recv(fd, tmp.as_mut_ptr(), tmp.len() as i32, 0) };
            if rc > 0 {
                rx_raw.extend_from_slice(&tmp[..rc as usize]);
                if rx_raw.len().saturating_sub(rx_off) > 2 * 1024 * 1024 {
                    break;
                }
            } else if rc == 0 {
                peer_closed = true;
                break;
            } else {
                let err = unsafe { WSAGetLastError() };
                if err == WSAEWOULDBLOCK {
                    break;
                }
                peer_closed = true;
                break;
            }
        }

        // 2. Parse complete guest Ethernet frames.
        let now = Instant::now();
        while rx_raw.len() - rx_off >= 4 {
            let len = u32::from_be_bytes([
                rx_raw[rx_off],
                rx_raw[rx_off + 1],
                rx_raw[rx_off + 2],
                rx_raw[rx_off + 3],
            ]) as usize;
            if len == 0 || len > MAX_FRAME_LEN {
                peer_closed = true;
                break;
            }
            if rx_raw.len() - rx_off < 4 + len {
                break;
            }
            let frame = rx_raw[rx_off + 4..rx_off + 4 + len].to_vec();
            rx_off += 4 + len;
            if frame.len() >= 14 {
                guest_mac.copy_from_slice(&frame[6..12]);
                if dbg {
                    let et = u16::from_be_bytes([frame[12], frame[13]]);
                    let proto = if et == 0x0800 && frame.len() > 23 { frame[23] } else { 0 };
                    eprintln!("[net_nat] RX frame len={} et=0x{:04x} proto={} head={:02x?}", frame.len(), et, proto, &frame[..frame.len().min(42)]);
                }
            }
            handle_guest_frame(
                frame,
                now,
                policy,
                &dns_servers,
                &mut dns_rr,
                &mut device,
                &mut pending_tcp,
                &active_tcp,
                &mut udp_flows,
                &allowed_ips,
                &mut audit,
                &conn_tx,
                &wake_ev,
                host_ev.0,
            );
        }
        if rx_off > 0 {
            if rx_off == rx_raw.len() {
                rx_raw.clear();
            } else if rx_off >= 64 * 1024 {
                rx_raw.drain(..rx_off);
            } else {
                // Keep offset until next drain to avoid memmove on every packet.
            }
            if rx_raw.is_empty() {
                rx_off = 0;
            } else if rx_off >= 64 * 1024 {
                rx_off = 0;
            }
        }

        // 3. Process completed async host TCP connects (feed held SYN atomically per flow).
        while let Ok(outcome) = conn_rx.try_recv() {
            match outcome {
                ConnectOutcome::Connected(key, stream) => {
                    if dbg { eprintln!("[net_nat] TCP connected {:?}", key); }
                    if let Some(pending) = pending_tcp.remove(&key) {
                        if active_tcp.len() >= MAX_TCP_FLOWS {
                            if let Some(rst) = build_tcp_rst_for_syn(&pending.syn_frame, guest_mac) {
                                device.tx.push_back(rst);
                            }
                            continue;
                        }
                        let mut sock = TcpSocket::new(
                            TcpSocketBuffer::new(vec![0u8; TCP_BUF_SIZE]),
                            TcpSocketBuffer::new(vec![0u8; TCP_BUF_SIZE]),
                        );
                        sock.set_nagle_enabled(false);
                        sock.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
                        let listen_ep = IpListenEndpoint {
                            addr: Some(IpAddress::Ipv4(key.remote_ip)),
                            port: key.remote_port,
                        };
                        if sock.listen(listen_ep).is_ok() {
                            unsafe { WSAEventSelect(stream.as_raw_socket() as SOCKET, host_ev.0, mask); }
                            let handle = sockets.add(sock);
                            // Atomically deliver ONLY this flow's SYN so smoltcp binds this socket
                            // to the exact 4-tuple before any concurrent flow to the same remote_ip:port.
                            let mut saved_rx = std::mem::take(&mut device.rx);
                            device.rx.push_back(pending.syn_frame);
                            iface.poll(smol_now(Instant::now()), &mut device, &mut sockets);
                            device.rx.append(&mut saved_rx);
                            active_tcp.insert(
                                key,
                                ActiveTcp {
                                    handle,
                                    stream,
                                    to_host: VecDeque::new(),
                                    host_eof: false,
                                    host_shut_wr: false,
                                    closing_since: None,
                                    last_activity: Instant::now(),
                                },
                            );
                        } else if let Some(rst) = build_tcp_rst_for_syn(&pending.syn_frame, guest_mac) {
                            device.tx.push_back(rst);
                        }
                    }
                }
                ConnectOutcome::Failed(key) => {
                    if dbg { eprintln!("[net_nat] TCP connect failed {:?}", key); }
                    if let Some(pending) = pending_tcp.remove(&key)
                        && let Some(rst) = build_tcp_rst_for_syn(&pending.syn_frame, guest_mac)
                    {
                        device.tx.push_back(rst);
                    }
                }
            }
        }

        // 4. Poll smoltcp + shuttle active TCP/UDP bytes (burst loop for high throughput).
        for _ in 0..16 {
            let tick_now = Instant::now();
            iface.poll(smol_now(tick_now), &mut device, &mut sockets);
            let mut moved = false;

            // 4a. Pump active TCP flows bidirectionally.
            let mut dead_tcp = Vec::new();
            for (&key, flow) in &mut active_tcp {
                let sock = sockets.get_mut::<TcpSocket>(flow.handle);

                // Guest -> Host
                if sock.can_recv() && flow.to_host.len() < TCP_BUF_SIZE {
                    let cap = TCP_BUF_SIZE - flow.to_host.len();
                    let _ = sock.recv(|data| {
                        let take = data.len().min(cap);
                        flow.to_host.extend(&data[..take]);
                        if take > 0 {
                            moved = true;
                            flow.last_activity = tick_now;
                        }
                        (take, ())
                    });
                }
                while !flow.to_host.is_empty() {
                    let (front, _) = flow.to_host.as_slices();
                    match std::io::Write::write(&mut flow.stream, front) {
                        Ok(0) => {
                            sock.abort();
                            flow.to_host.clear();
                            break;
                        }
                        Ok(n) => {
                            flow.to_host.drain(..n);
                            moved = true;
                            flow.last_activity = tick_now;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            sock.abort();
                            flow.to_host.clear();
                            break;
                        }
                    }
                }
                if flow.to_host.is_empty() && matches!(sock.state(), TcpState::CloseWait | TcpState::LastAck | TcpState::Closing | TcpState::TimeWait | TcpState::Closed) && !flow.host_shut_wr {
                    let _ = flow.stream.shutdown(std::net::Shutdown::Write);
                    flow.host_shut_wr = true;
                }

                // Host -> Guest
                if !flow.host_eof && sock.can_send() {
                    let avail = sock.send_capacity().saturating_sub(sock.send_queue());
                    if avail > 0 {
                        let to_read = avail.min(tcp_buf.len());
                        match std::io::Read::read(&mut flow.stream, &mut tcp_buf[..to_read]) {
                            Ok(0) => {
                                flow.host_eof = true;
                                sock.close();
                                moved = true;
                            }
                            Ok(n) => {
                                let _ = sock.send_slice(&tcp_buf[..n]);
                                moved = true;
                                flow.last_activity = tick_now;
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                            Err(_) => {
                                flow.host_eof = true;
                                sock.abort();
                                moved = true;
                            }
                        }
                    }
                }

                let st = sock.state();
                if st == TcpState::Closed {
                    dead_tcp.push(key);
                } else if matches!(st, TcpState::TimeWait | TcpState::Closing | TcpState::LastAck) {
                    let since = *flow.closing_since.get_or_insert(tick_now);
                    if tick_now.duration_since(since) > TCP_CLOSING_TIMEOUT {
                        sock.abort();
                        dead_tcp.push(key);
                    }
                } else if tick_now.duration_since(flow.last_activity) > TCP_IDLE_TIMEOUT {
                    sock.abort();
                    dead_tcp.push(key);
                }
            }
            for key in dead_tcp {
                if let Some(flow) = active_tcp.remove(&key) {
                    sockets.remove(flow.handle);
                }
            }

            // 4b. Poll active UDP flows (DNS replies + general UDP).
            let mut dead_udp = Vec::new();
            for (&key, uflow) in &mut udp_flows {
                loop {
                    match uflow.socket.recv_from(&mut udp_buf) {
                        Ok((n, _src)) => {
                            uflow.last_activity = tick_now;
                            moved = true;
                            let mut payload_slice: &[u8] = &udp_buf[..n];
                            let refused_buf: Option<Vec<u8>>;
                            if uflow.remote_ip == DNS_IP && uflow.remote_port == 53 {
                                let ips = extract_dns_response_a_records(payload_slice);
                                if policy.block_private && ips.iter().any(|ip| is_blocked_egress_ip(*ip)) {
                                    audit.dns_blocked_rebind += 1;
                                    let qname = parse_dns_qname(payload_slice).unwrap_or_default();
                                    audit.note_blocked(format!("dns_rebind:{qname}"));
                                    if let Some(refused) = build_dns_refused_reply(payload_slice) {
                                        refused_buf = Some(refused);
                                        payload_slice = refused_buf.as_deref().unwrap_or(payload_slice);
                                    }
                                } else if policy.has_allowlist() {
                                    let exp = tick_now + Duration::from_secs(300);
                                    for ip in ips {
                                        allowed_ips.insert(ip, exp);
                                    }
                                }
                            }
                            let reply = build_udp_reply_frame(
                                guest_mac,
                                uflow.remote_ip,
                                uflow.remote_port,
                                uflow.guest_ip,
                                uflow.guest_port,
                                payload_slice,
                            );
                            device.tx.push_back(reply);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            dead_udp.push(key);
                            break;
                        }
                    }
                }
                if tick_now.duration_since(uflow.last_activity) > UDP_IDLE_TIMEOUT {
                    dead_udp.push(key);
                }
            }
            for key in dead_udp {
                udp_flows.remove(&key);
            }

            if moved {
                iface.poll(smol_now(Instant::now()), &mut device, &mut sockets);
            } else {
                break;
            }
        }

        // Expire stale pending connects (> 20s) and cached allowlist IPs.
        pending_tcp.retain(|_, p| now.duration_since(p.started) < Duration::from_secs(20));
        allowed_ips.retain(|_, exp| *exp > now);
        audit.flush_if_needed(policy.audit_path.as_ref(), now);

        // 5. Enqueue all outgoing Ethernet frames into tx_raw and flush to virtio-net unixstream.
        while let Some(frame) = device.tx.pop_front() {
            if dbg {
                let et = if frame.len() >= 14 { u16::from_be_bytes([frame[12], frame[13]]) } else { 0 };
                eprintln!("[net_nat] TX frame len={} et=0x{:04x}", frame.len(), et);
            }
            tx_raw.extend_from_slice(&(frame.len() as u32).to_be_bytes());
            tx_raw.extend_from_slice(&frame);
        }
        while tx_off < tx_raw.len() {
            let chunk = &tx_raw[tx_off..];
            let rc = unsafe { send(fd, chunk.as_ptr(), chunk.len().min(i32::MAX as usize) as i32, 0) };
            if rc > 0 {
                tx_off += rc as usize;
            } else if rc == 0 {
                peer_closed = true;
                break;
            } else {
                let err = unsafe { WSAGetLastError() };
                if err == WSAEWOULDBLOCK {
                    break;
                }
                peer_closed = true;
                break;
            }
        }
        if tx_off == tx_raw.len() {
            tx_raw.clear();
            tx_off = 0;
        } else if tx_off >= 64 * 1024 {
            tx_raw.drain(..tx_off);
            tx_off = 0;
        }

        if peer_closed {
            return Ok(());
        }

        // 6. Wait: 0.00% CPU when completely idle; 1ms tick while flows or TX backlog exist.
        let timeout_ms = if tx_off < tx_raw.len() {
            1
        } else if !active_tcp.is_empty() || !udp_flows.is_empty() || !pending_tcp.is_empty() {
            15
        } else {
            30_000
        };
        let handles = [net_ev.0 as HANDLE, host_ev.0 as HANDLE, wake_ev.0];
        unsafe {
            WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, timeout_ms);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_guest_frame(
    frame: Vec<u8>,
    now: Instant,
    policy: &EgressPolicy,
    dns_servers: &[Ipv4Addr],
    dns_rr: &mut usize,
    device: &mut VirtioDevice,
    pending_tcp: &mut HashMap<FlowKey, PendingTcp>,
    active_tcp: &HashMap<FlowKey, ActiveTcp>,
    udp_flows: &mut HashMap<FlowKey, UdpFlow>,
    allowed_ips: &HashMap<Ipv4Addr, Instant>,
    audit: &mut NetAuditCounters,
    conn_tx: &Sender<ConnectOutcome>,
    wake_ev: &Arc<OwnedWinEv>,
    host_ev_raw: isize,
) {
    if frame.len() < 14 {
        return;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != 0x0800 {
        // ARP (0x0806) or non-IPv4: pass to smoltcp.
        device.rx.push_back(frame);
        return;
    }
    if frame.len() < 34 {
        return;
    }
    let ihl = ((frame[14] & 0x0f) as usize) * 4;
    if ihl < 20 || frame.len() < 14 + ihl {
        return;
    }
    let proto = frame[23];
    let src_ip = Ipv4Addr::new(frame[26], frame[27], frame[28], frame[29]);
    let dst_ip = Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]);
    let l4_off = 14 + ihl;

    match proto {
        17 => {
            // UDP
            if frame.len() < l4_off + 8 {
                return;
            }
            let src_port = u16::from_be_bytes([frame[l4_off], frame[l4_off + 1]]);
            let dst_port = u16::from_be_bytes([frame[l4_off + 2], frame[l4_off + 3]]);
            let udp_len = u16::from_be_bytes([frame[l4_off + 4], frame[l4_off + 5]]) as usize;
            if udp_len < 8 || frame.len() < l4_off + udp_len {
                return;
            }
            let payload = &frame[l4_off + 8..l4_off + udp_len];

            let target_ip = if dst_ip == DNS_IP && dst_port == 53 {
                let Some(qname) = parse_dns_qname(payload) else {
                    audit.dns_blocked_domain += 1;
                    audit.note_blocked("dns_malformed".to_owned());
                    if let Some(refused) = build_dns_refused_reply(payload) {
                        let mut gmac = GUEST_MAC;
                        gmac.copy_from_slice(&frame[6..12]);
                        let reply = build_udp_reply_frame(gmac, dst_ip, dst_port, src_ip, src_port, &refused);
                        device.tx.push_back(reply);
                    }
                    return;
                };
                if !policy.is_domain_allowed(&qname) {
                    audit.dns_blocked_domain += 1;
                    audit.note_blocked(format!("dns_domain:{qname}"));
                    if let Some(refused) = build_dns_refused_reply(payload) {
                        let mut gmac = GUEST_MAC;
                        gmac.copy_from_slice(&frame[6..12]);
                        let reply = build_udp_reply_frame(gmac, dst_ip, dst_port, src_ip, src_port, &refused);
                        device.tx.push_back(reply);
                    }
                    return;
                }
                audit.dns_allowed += 1;
                audit.dirty = true;
                let server = dns_servers[*dns_rr % dns_servers.len()];
                *dns_rr = dns_rr.wrapping_add(1);
                server
            } else if policy.block_private && is_blocked_egress_ip(dst_ip) {
                return;
            } else if policy.has_allowlist() && !allowed_ips.contains_key(&dst_ip) {
                return;
            } else {
                dst_ip
            };

            let key = FlowKey {
                guest_port: src_port,
                remote_ip: dst_ip,
                remote_port: dst_port,
            };
            if !udp_flows.contains_key(&key) {
                if udp_flows.len() >= MAX_UDP_FLOWS
                    && let Some((&oldest_key, _)) = udp_flows.iter().min_by_key(|(_, f)| f.last_activity)
                {
                    udp_flows.remove(&oldest_key);
                }
                let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)) else {
                    return;
                };
                if sock.set_nonblocking(true).is_err() {
                    return;
                }
                unsafe { WSAEventSelect(sock.as_raw_socket() as SOCKET, host_ev_raw, (FD_READ | FD_CLOSE) as i32); }
                udp_flows.insert(
                    key,
                    UdpFlow {
                        socket: sock,
                        guest_ip: src_ip,
                        guest_port: src_port,
                        remote_ip: dst_ip,
                        remote_port: dst_port,
                        last_activity: now,
                    },
                );
            }
            if let Some(uflow) = udp_flows.get_mut(&key) {
                uflow.last_activity = now;
                let _ = uflow.socket.send_to(payload, SocketAddr::new(IpAddr::V4(target_ip), dst_port));
            }
        }
        6 => {
            // TCP
            if frame.len() < l4_off + 20 {
                return;
            }
            let src_port = u16::from_be_bytes([frame[l4_off], frame[l4_off + 1]]);
            let dst_port = u16::from_be_bytes([frame[l4_off + 2], frame[l4_off + 3]]);
            let flags = frame[l4_off + 13];
            let is_syn_only = (flags & 0x12) == 0x02;
            if is_syn_only {
                let key = FlowKey {
                    guest_port: src_port,
                    remote_ip: dst_ip,
                    remote_port: dst_port,
                };
                if active_tcp.contains_key(&key) {
                    device.rx.push_back(frame);
                    return;
                }
                if let Some(existing) = pending_tcp.get_mut(&key) {
                    // Guest SYN retransmit while host connect is still in flight.
                    existing.syn_frame = frame;
                    return;
                }
                let target_ip = if dst_ip == DNS_IP && dst_port == 53 {
                    // Reject TCP DNS so uninspected TCP-53 streams cannot bypass the UDP DNS firewall/scrubber.
                    audit.dns_blocked_domain += 1;
                    audit.note_blocked("dns_tcp53".to_owned());
                    let mut gmac = GUEST_MAC;
                    gmac.copy_from_slice(&frame[6..12]);
                    if let Some(rst) = build_tcp_rst_for_syn(&frame, gmac) {
                        device.tx.push_back(rst);
                    }
                    return;
                } else if policy.block_private && is_blocked_egress_ip(dst_ip) {
                    audit.tcp_blocked_private += 1;
                    audit.note_blocked(format!("tcp_private:{dst_ip}:{dst_port}"));
                    let mut gmac = GUEST_MAC;
                    gmac.copy_from_slice(&frame[6..12]);
                    if let Some(rst) = build_tcp_rst_for_syn(&frame, gmac) {
                        device.tx.push_back(rst);
                    }
                    return;
                } else if policy.has_allowlist() && !allowed_ips.contains_key(&dst_ip) {
                    audit.tcp_blocked_allowlist += 1;
                    audit.note_blocked(format!("tcp_allowlist:{dst_ip}:{dst_port}"));
                    let mut gmac = GUEST_MAC;
                    gmac.copy_from_slice(&frame[6..12]);
                    if let Some(rst) = build_tcp_rst_for_syn(&frame, gmac) {
                        device.tx.push_back(rst);
                    }
                    return;
                } else {
                    audit.tcp_allowed += 1;
                    audit.dirty = true;
                    dst_ip
                };

                if pending_tcp.len() + active_tcp.len() >= MAX_TCP_FLOWS {
                    let mut gmac = GUEST_MAC;
                    gmac.copy_from_slice(&frame[6..12]);
                    if let Some(rst) = build_tcp_rst_for_syn(&frame, gmac) {
                        device.tx.push_back(rst);
                    }
                    return;
                }

                pending_tcp.insert(key, PendingTcp { syn_frame: frame, started: now });
                let tx = conn_tx.clone();
                let wake = Arc::clone(wake_ev);
                let target = SocketAddr::new(IpAddr::V4(target_ip), dst_port);
                let _ = thread::Builder::new().stack_size(128 * 1024).spawn(move || {
                    let outcome = match TcpStream::connect_timeout(&target, TCP_CONNECT_TIMEOUT) {
                        Ok(stream) => {
                            let _ = stream.set_nodelay(true);
                            if stream.set_nonblocking(true).is_ok() {
                                ConnectOutcome::Connected(key, stream)
                            } else {
                                ConnectOutcome::Failed(key)
                            }
                        }
                        Err(_) => ConnectOutcome::Failed(key),
                    };
                    let _ = tx.send(outcome);
                    unsafe { SetEvent(wake.0) };
                });
                return;
            }
            device.rx.push_back(frame);
        }
        _ => {
            // ICMP / other IPv4 packets -> smoltcp.
            device.rx.push_back(frame);
        }
    }
}

fn internet_checksum(mut sum: u32, data: &[u8]) -> u16 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_header_sum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, len: u16) -> u32 {
    let s = src.octets();
    let d = dst.octets();
    u32::from(u16::from_be_bytes([s[0], s[1]]))
        + u32::from(u16::from_be_bytes([s[2], s[3]]))
        + u32::from(u16::from_be_bytes([d[0], d[1]]))
        + u32::from(u16::from_be_bytes([d[2], d[3]]))
        + u32::from(proto)
        + u32::from(len)
}

fn build_udp_reply_frame(
    guest_mac: [u8; 6],
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let ip_len = 20u16 + udp_len;
    let mut out = vec![0u8; 14 + ip_len as usize];
    // Ethernet
    out[0..6].copy_from_slice(&guest_mac);
    out[6..12].copy_from_slice(&GATEWAY_MAC);
    out[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    // IPv4
    out[14] = 0x45;
    out[16..18].copy_from_slice(&ip_len.to_be_bytes());
    out[22] = 64; // TTL
    out[23] = 17; // UDP
    out[26..30].copy_from_slice(&src_ip.octets());
    out[30..34].copy_from_slice(&dst_ip.octets());
    let ip_cksum = internet_checksum(0, &out[14..34]);
    out[24..26].copy_from_slice(&ip_cksum.to_be_bytes());
    // UDP
    out[34..36].copy_from_slice(&src_port.to_be_bytes());
    out[36..38].copy_from_slice(&dst_port.to_be_bytes());
    out[38..40].copy_from_slice(&udp_len.to_be_bytes());
    out[42..].copy_from_slice(payload);
    let mut udp_cksum = internet_checksum(pseudo_header_sum(src_ip, dst_ip, 17, udp_len), &out[34..]);
    if udp_cksum == 0 {
        udp_cksum = 0xffff;
    }
    out[40..42].copy_from_slice(&udp_cksum.to_be_bytes());
    out
}

fn build_tcp_rst_for_syn(syn_frame: &[u8], guest_mac: [u8; 6]) -> Option<Vec<u8>> {
    if syn_frame.len() < 54 {
        return None;
    }
    let ihl = ((syn_frame[14] & 0x0f) as usize) * 4;
    if ihl < 20 || syn_frame.len() < 14 + ihl + 20 {
        return None;
    }
    let l4 = 14 + ihl;
    let guest_ip = Ipv4Addr::new(syn_frame[26], syn_frame[27], syn_frame[28], syn_frame[29]);
    let remote_ip = Ipv4Addr::new(syn_frame[30], syn_frame[31], syn_frame[32], syn_frame[33]);
    let guest_port = u16::from_be_bytes([syn_frame[l4], syn_frame[l4 + 1]]);
    let remote_port = u16::from_be_bytes([syn_frame[l4 + 2], syn_frame[l4 + 3]]);
    let guest_seq = u32::from_be_bytes([
        syn_frame[l4 + 4],
        syn_frame[l4 + 5],
        syn_frame[l4 + 6],
        syn_frame[l4 + 7],
    ]);

    let mut out = vec![0u8; 54]; // 14 eth + 20 ip + 20 tcp
    out[0..6].copy_from_slice(&guest_mac);
    out[6..12].copy_from_slice(&GATEWAY_MAC);
    out[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    // IPv4
    out[14] = 0x45;
    out[16..18].copy_from_slice(&40u16.to_be_bytes());
    out[22] = 64;
    out[23] = 6; // TCP
    out[26..30].copy_from_slice(&remote_ip.octets());
    out[30..34].copy_from_slice(&guest_ip.octets());
    let ip_cksum = internet_checksum(0, &out[14..34]);
    out[24..26].copy_from_slice(&ip_cksum.to_be_bytes());
    // TCP RST+ACK
    out[34..36].copy_from_slice(&remote_port.to_be_bytes());
    out[36..38].copy_from_slice(&guest_port.to_be_bytes());
    out[38..42].copy_from_slice(&0u32.to_be_bytes());
    out[42..46].copy_from_slice(&guest_seq.wrapping_add(1).to_be_bytes());
    out[46] = 0x50; // data offset = 5 (20 bytes)
    out[47] = 0x14; // RST | ACK
    let tcp_cksum = internet_checksum(pseudo_header_sum(remote_ip, guest_ip, 6, 20), &out[34..54]);
    out[50..52].copy_from_slice(&tcp_cksum.to_be_bytes());
    Some(out)
}


// ── Automatic zero-firewall guest -> Windows host loopback port forwarder ──

use std::net::{Ipv6Addr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Zero-copy O(1)-skip snooper over the broker's 4-byte BE length-prefixed JSON stream.
/// Extracts `{"type":"guest_ports","ports":[...]}` notifications without buffering large payloads.
pub(crate) struct BrokerPortSnooper {
    hdr: [u8; 4],
    hdr_len: usize,
    payload: Vec<u8>,
    expected: usize,
    skip_remaining: usize,
}

impl BrokerPortSnooper {
    pub(crate) fn new() -> Self {
        Self {
            hdr: [0; 4],
            hdr_len: 0,
            payload: Vec::new(),
            expected: 0,
            skip_remaining: 0,
        }
    }

    pub(crate) fn feed(&mut self, mut chunk: &[u8]) -> Vec<Vec<u16>> {
        const MAX_SNOOP_FRAME: usize = 4096;
        let mut updates = Vec::new();
        while !chunk.is_empty() {
            if self.skip_remaining > 0 {
                let take = chunk.len().min(self.skip_remaining);
                self.skip_remaining -= take;
                chunk = &chunk[take..];
                continue;
            }
            if self.expected > 0 {
                let need = self.expected - self.payload.len();
                let take = chunk.len().min(need);
                self.payload.extend_from_slice(&chunk[..take]);
                chunk = &chunk[take..];
                if self.payload.len() == self.expected {
                    if self.payload.windows(11).any(|w| w == b"guest_ports")
                        && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&self.payload)
                        && v.get("type").and_then(serde_json::Value::as_str) == Some("guest_ports")
                        && let Some(arr) = v.get("ports").and_then(serde_json::Value::as_array)
                    {
                        let mut ports: Vec<u16> = arr
                            .iter()
                            .filter_map(|x| x.as_u64().and_then(|n| u16::try_from(n).ok()))
                            .filter(|&p| p > 0)
                            .collect();
                        ports.sort_unstable();
                        ports.dedup();
                        updates.push(ports);
                    }
                    self.payload.clear();
                    self.expected = 0;
                }
                continue;
            }
            let need = 4 - self.hdr_len;
            let take = chunk.len().min(need);
            self.hdr[self.hdr_len..self.hdr_len + take].copy_from_slice(&chunk[..take]);
            self.hdr_len += take;
            chunk = &chunk[take..];
            if self.hdr_len == 4 {
                let len = u32::from_be_bytes(self.hdr) as usize;
                self.hdr_len = 0;
                if len == 0 {
                    continue;
                }
                if len > MAX_SNOOP_FRAME {
                    self.skip_remaining = len;
                } else {
                    self.payload.clear();
                    self.expected = len;
                }
            }
        }
        updates
    }
}

/// Manages Windows loopback-only (`127.0.0.1:<port>` + best-effort `[::1]:<port>`) listeners
/// forwarding incoming host browser/HTTP connections directly over `command.sock`
/// `OpenReverseTunnel { guest_port }` with zero subprocesses and zero Windows Firewall prompts.
const MAX_FORWARDED_PORTS: usize = 32;
const MAX_ACTIVE_PORT_CONNS: usize = 128;
const BLOCKED_FORWARD_PORTS: &[u16] = &[
    2375, 2376, 3389, 4050, 4055, 4056, 5432, 5900, 6379, 9222, 9229, 11434, 27017,
];

pub(crate) fn is_forwardable_guest_port(port: u16) -> bool {
    port >= 1024 && !BLOCKED_FORWARD_PORTS.contains(&port)
}

pub(crate) struct BrokerPortForwarder {
    cmd_sock: PathBuf,
    snooper: BrokerPortSnooper,
    active: HashMap<u16, (Arc<AtomicBool>, Option<thread::JoinHandle<()>>)>,
    active_conns: Arc<std::sync::atomic::AtomicUsize>,
}

impl BrokerPortForwarder {
    pub(crate) fn new(cmd_sock: PathBuf) -> Self {
        Self {
            cmd_sock,
            snooper: BrokerPortSnooper::new(),
            active: HashMap::new(),
            active_conns: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    pub(crate) fn feed(&mut self, chunk: &[u8]) {
        for ports in self.snooper.feed(chunk) {
            self.sync_ports(&ports);
        }
    }

    fn sync_ports(&mut self, desired: &[u16]) {
        let filtered: Vec<u16> = desired
            .iter()
            .copied()
            .filter(|&p| is_forwardable_guest_port(p))
            .take(MAX_FORWARDED_PORTS)
            .collect();

        // Stop and join listeners for ports that are no longer open in the guest
        // so rapid same-port service restarts never hit EADDRINUSE.
        let stale: Vec<u16> = self
            .active
            .keys()
            .copied()
            .filter(|p| !filtered.contains(p))
            .collect();
        for p in stale {
            if let Some((stop, handle)) = self.active.remove(&p) {
                stop.store(true, Ordering::Release);
                if let Some(h) = handle {
                    let _ = h.join();
                }
            }
        }

        // Bind loopback-only listeners for newly opened guest ports.
        for &port in &filtered {
            if self.active.contains_key(&port) || self.active.len() >= MAX_FORWARDED_PORTS {
                continue;
            }
            let Ok(v4) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)) else {
                // Already bound on host (e.g. another app); skip gracefully without disrupting host.
                continue;
            };
            if v4.set_nonblocking(true).is_err() {
                continue;
            }
            let v6 = TcpListener::bind((Ipv6Addr::LOCALHOST, port))
                .ok()
                .filter(|l| l.set_nonblocking(true).is_ok());

            let stop = Arc::new(AtomicBool::new(false));
            let stop_c = stop.clone();
            let cmd_sock = self.cmd_sock.clone();
            let conns = Arc::clone(&self.active_conns);
            let handle = thread::Builder::new()
                .stack_size(128 * 1024)
                .spawn(move || {
                    let listeners: Vec<TcpListener> = std::iter::once(v4).chain(v6).collect();
                    while !stop_c.load(Ordering::Acquire) {
                        let mut accepted_any = false;
                        for listener in &listeners {
                            loop {
                                match listener.accept() {
                                    Ok((tcp, _)) => {
                                        accepted_any = true;
                                        if conns.fetch_add(1, Ordering::AcqRel) >= MAX_ACTIVE_PORT_CONNS {
                                            conns.fetch_sub(1, Ordering::AcqRel);
                                            drop(tcp);
                                            continue;
                                        }
                                        let _ = tcp.set_nodelay(true);
                                        let sock_path = cmd_sock.clone();
                                        let conns_t = Arc::clone(&conns);
                                        let spawn_res = thread::Builder::new()
                                            .stack_size(128 * 1024)
                                            .spawn(move || {
                                                struct ConnGuard(Arc<std::sync::atomic::AtomicUsize>);
                                                impl Drop for ConnGuard {
                                                    fn drop(&mut self) {
                                                        self.0.fetch_sub(1, Ordering::AcqRel);
                                                    }
                                                }
                                                let _guard = ConnGuard(conns_t);
                                                let Ok(mut vsock) = LocalStream::connect(&sock_path, Some(5000)) else {
                                                    return;
                                                };
                                                if super::send_request(
                                                    &mut vsock,
                                                    &crate::protocol::Request::OpenReverseTunnel { guest_port: port },
                                                )
                                                .is_err()
                                                {
                                                    return;
                                                }
                                                let Ok((kind, ack)) = crate::protocol::read_frame(&mut vsock) else {
                                                    return;
                                                };
                                                if kind == crate::protocol::EXIT && ack == [0; 4] {
                                                    super::bridge_unix_and_tcp(vsock, tcp);
                                                }
                                            });
                                        if spawn_res.is_err() {
                                            conns.fetch_sub(1, Ordering::AcqRel);
                                        }
                                    }
                                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                                    Err(_) => break,
                                }
                            }
                        }
                        if !accepted_any {
                            thread::sleep(Duration::from_millis(5));
                        }
                    }
                })
                .ok();
            self.active.insert(port, (stop, handle));
        }
    }
}

impl Drop for BrokerPortForwarder {
    fn drop(&mut self) {
        let entries: Vec<_> = self.active.drain().collect();
        for (_, (stop, _)) in &entries {
            stop.store(true, Ordering::Release);
        }
        for (_, (_, handle)) in entries {
            if let Some(h) = handle {
                let _ = h.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_blocks_private_loopback_metadata_and_allows_public() {
        for blocked in [
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(224, 0, 0, 1),
        ] {
            assert!(is_blocked_egress_ip(blocked), "expected {blocked} to be blocked");
        }
        for allowed in [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(140, 207, 247, 168),
            Ipv4Addr::new(223, 5, 5, 5),
        ] {
            assert!(!is_blocked_egress_ip(allowed), "expected {allowed} to be allowed");
        }
    }

    #[test]
    fn udp_reply_and_tcp_rst_frames_have_valid_ipv4_checksums() {
        let udp = build_udp_reply_frame(
            GUEST_MAC,
            DNS_IP,
            53,
            GUEST_IP,
            54321,
            b"dns-reply-bytes",
        );
        assert_eq!(internet_checksum(0, &udp[14..34]), 0);
        assert_eq!(
            internet_checksum(pseudo_header_sum(DNS_IP, GUEST_IP, 17, (8 + 15) as u16), &udp[34..]),
            0
        );

        // Craft a minimal IPv4 TCP SYN frame and verify the generated RST+ACK checksums.
        let mut syn = vec![0u8; 54];
        syn[6..12].copy_from_slice(&GUEST_MAC);
        syn[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        syn[14] = 0x45;
        syn[23] = 6;
        syn[26..30].copy_from_slice(&GUEST_IP.octets());
        syn[30..34].copy_from_slice(&[169, 254, 169, 254]);
        syn[34..36].copy_from_slice(&50000u16.to_be_bytes());
        syn[36..38].copy_from_slice(&80u16.to_be_bytes());
        syn[38..42].copy_from_slice(&1000u32.to_be_bytes());
        syn[47] = 0x02;
        let rst = build_tcp_rst_for_syn(&syn, GUEST_MAC).expect("rst frame");
        assert_eq!(internet_checksum(0, &rst[14..34]), 0);
        assert_eq!(
            internet_checksum(
                pseudo_header_sum(Ipv4Addr::new(169, 254, 169, 254), GUEST_IP, 6, 20),
                &rst[34..54]
            ),
            0
        );
        assert_eq!(rst[47], 0x14); // RST | ACK
        assert_eq!(u32::from_be_bytes([rst[42], rst[43], rst[44], rst[45]]), 1001);
    }

    #[test]
    fn host_dns_discovery_always_returns_servers() {
        let servers = discover_host_dns_servers();
        assert!(!servers.is_empty());
    }

    #[test]
    fn broker_port_snooper_extracts_ports_and_skips_oversized_frames() {
        let mut snooper = BrokerPortSnooper::new();
        let mut wire = Vec::new();
        // 1. Oversized 10 KiB stdout frame -> must be skipped without buffering
        let big = vec![b'x'; 10_000];
        wire.extend_from_slice(&(big.len() as u32).to_be_bytes());
        wire.extend_from_slice(&big);
        // 2. Small guest_ports frame split across awkward chunk boundaries
        let msg = br#"{"type":"guest_ports","ports":[5173,3000,3000]}"#;
        wire.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        wire.extend_from_slice(msg);
        let mut found = Vec::new();
        for chunk in wire.chunks(7) {
            found.extend(snooper.feed(chunk));
        }
        assert_eq!(found, vec![vec![3000, 5173]]);
    }

    #[test]
    fn domain_policy_enforces_wildcards_denylist_and_anti_suffix_confusion() {
        assert!(domain_matches_pattern("api.github.com", "*.github.com"));
        assert!(domain_matches_pattern("github.com", "*.github.com"));
        assert!(domain_matches_pattern("API.GitHub.COM.", "*.github.com"));
        assert!(!domain_matches_pattern("evilgithub.com", "*.github.com"));
        assert!(!domain_matches_pattern("api.github.com", "github.com"));

        let policy = EgressPolicy {
            block_private: true,
            allow_domains: vec!["*.npmjs.org".into(), "pypi.org".into()],
            deny_domains: vec!["blocked.npmjs.org".into()],
            audit_path: None,
        };
        assert!(policy.is_domain_allowed("registry.npmjs.org"));
        assert!(policy.is_domain_allowed("pypi.org"));
        assert!(!policy.is_domain_allowed("blocked.npmjs.org"));
        assert!(!policy.is_domain_allowed("evil.example.com"));
    }

    #[test]
    fn forwardable_port_filter_blocks_privileged_and_sensitive_host_ports() {
        assert!(!is_forwardable_guest_port(80));
        assert!(!is_forwardable_guest_port(443));
        assert!(!is_forwardable_guest_port(9222));
        assert!(!is_forwardable_guest_port(5432));
        assert!(!is_forwardable_guest_port(6379));
        assert!(!is_forwardable_guest_port(4056));
        assert!(is_forwardable_guest_port(3000));
        assert!(is_forwardable_guest_port(5173));
        assert!(is_forwardable_guest_port(8080));
        assert!(is_forwardable_guest_port(18455));
    }

    #[test]
    fn dns_qname_refused_reply_and_a_record_extraction_detect_rebinding() {
        let mut q = vec![
            0x12, 0x34, 0x01, 0x00,
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for lbl in [b"rebind".as_slice(), b"nip", b"io"] {
            q.push(lbl.len() as u8);
            q.extend_from_slice(lbl);
        }
        q.push(0);
        q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        assert_eq!(parse_dns_qname(&q).as_deref(), Some("rebind.nip.io"));
        let refused = build_dns_refused_reply(&q).expect("refused");
        assert_eq!(&refused[0..2], &[0x12, 0x34]);
        assert_eq!(refused[2] & 0x80, 0x80);
        assert_eq!(refused[3] & 0x0f, 5);

        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1;
        resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 127, 0, 0, 1]);
        let ips = extract_dns_response_a_records(&resp);
        assert_eq!(ips, vec![Ipv4Addr::new(127, 0, 0, 1)]);
        assert!(ips.iter().any(|ip| is_blocked_egress_ip(*ip)));
    }
}
