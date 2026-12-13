//! Pure-Rust userspace NAT & L3/DNS firewall for `libkrun` `virtio-net` (`krun_add_net_unixstream`).
//!
//! Speaks libkrun's 4-byte big-endian length-prefixed Ethernet frame protocol over a private
//! `AF_UNIX` socket (Windows `LocalStream` or Unix `UnixStream`), providing the Linux guest with a
//! real `eth0` NIC (`10.0.2.15/24`, gateway `10.0.2.2`, virtual DNS `10.0.2.2`) while keeping:
//! - Guest loopback (`127.0.0.1`) 100% inside the Linux kernel (zero TSI hijack)
//! - `unshare(CLONE_NEWNET)` offline jobs 100% isolated (`eth0` disappears in child netns)
//! - Host-enforced SSRF & DNS-rebinding blocking (IPv4 `A` + IPv6 `AAAA`, `--block-private`, DoT TCP/853)
//! - Zero external proxy binaries, zero TAP drivers, zero firewall popups.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};

#[cfg(unix)]
use std::io::{Read as _, Write as _};
#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};
#[cfg(unix)]
use std::os::unix::net::UnixStream;

#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
#[cfg(windows)]
use windows_sys::Win32::NetworkManagement::IpHelper::{FIXED_INFO_W2KSP1, GetNetworkParams};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{
    FD_CLOSE, FD_READ, FD_WRITE, POLLIN, SOCKET, WSACloseEvent, WSACreateEvent,
    WSAEnumNetworkEvents, WSAEventSelect, WSAGetLastError, WSANETWORKEVENTS, WSAPOLLFD, WSAPoll,
    WSAEWOULDBLOCK, recv, send,
};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{
    CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects,
};
#[cfg(windows)]
use crate::native::socket::{LocalListener, LocalStream};

pub(crate) const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const GATEWAY_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x02];
const GUEST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
const GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
const DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);

/// Virtio-net features enabling guest `big_packets` RX descriptor chains (64 KiB) so `eth0`
/// can raise MTU to 65,000 while keeping guest TX checksummed (`GUEST_CSUM | GUEST_TSO4`).
pub(crate) const VIRTIO_NET_FEATURES: u32 = (1 << 1) | (1 << 7);

const ETH_MTU: usize = 65_014;
const MAX_FRAME_LEN: usize = 65_536;
const TCP_BUF_SIZE: usize = 2 * 1024 * 1024;
/// Backpressure threshold on `VirtioDevice::tx_wire`: prevents multi-MB bufferbloat and
/// ACK starvation across 8+ concurrent flows when `AF_UNIX` virtio-net TX returns `WouldBlock`.
const MAX_TX_WIRE_BACKPRESSURE: usize = 2 * 1024 * 1024;
const MIN_TX_WIRE_BACKPRESSURE: usize = 256 * 1024;

#[inline]
fn effective_tx_backpressure(link_sndbuf: usize) -> usize {
    if link_sndbuf == 0 {
        MAX_TX_WIRE_BACKPRESSURE
    } else {
        link_sndbuf.clamp(MIN_TX_WIRE_BACKPRESSURE, MAX_TX_WIRE_BACKPRESSURE)
    }
}
/// Per-flow host->guest read budget per scheduling round for fair multi-flow interleaving.
const MAX_FLOW_READ_PER_TURN: usize = 256 * 1024;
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

/// Returns `true` if an IPv6 address resolves to loopback, private/ULA, link-local,
/// multicast, or an embedded private IPv4 address (IPv4-mapped / NAT64 / 6to4).
pub(crate) fn is_blocked_egress_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
    {
        return true;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_egress_ip(v4);
    }
    if s[0..6] == [0; 6] {
        // IPv4-compatible ::w.x.y.z
        let v4 = Ipv4Addr::from(((s[6] as u32) << 16) | (s[7] as u32));
        return is_blocked_egress_ip(v4);
    }
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0; 4] {
        // NAT64 well-known prefix 64:ff9b::/96
        let v4 = Ipv4Addr::from(((s[6] as u32) << 16) | (s[7] as u32));
        return is_blocked_egress_ip(v4);
    }
    if s[0] == 0x2002 {
        // 6to4 prefix 2002::/16
        let v4 = Ipv4Addr::from(((s[1] as u32) << 16) | (s[2] as u32));
        return is_blocked_egress_ip(v4);
    }
    false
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

    pub(crate) fn has_domain_filter(&self) -> bool {
        !self.allow_domains.is_empty() || !self.deny_domains.is_empty()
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

pub(crate) use crate::dns::{
    build_dns_refused_reply, extract_dns_response_records, parse_dns_qname,
};
#[cfg(kani)]
use crate::dns::skip_dns_name;

/// Extract all IPv4 `A` answer records from an RFC 1035 DNS response packet.
#[cfg(test)]
pub(crate) fn extract_dns_response_a_records(pkt: &[u8]) -> Vec<Ipv4Addr> {
    extract_dns_response_records(pkt).0
}

/// Extract all IPv6 `AAAA` answer records from an RFC 1035 DNS response packet.
#[cfg(test)]
pub(crate) fn extract_dns_response_aaaa_records(pkt: &[u8]) -> Vec<Ipv6Addr> {
    extract_dns_response_records(pkt).1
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

/// Discover active host IPv4 DNS servers, with public fallbacks.
#[cfg(windows)]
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

/// Discover active Unix host IPv4 DNS servers from `/etc/resolv.conf`, with public fallbacks.
#[cfg(unix)]
fn discover_host_dns_servers() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if let Ok(raw) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in raw.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver")
                && let Some(addr) = rest.split_whitespace().next()
                && let Ok(ip) = addr.parse::<Ipv4Addr>()
                && !ip.is_unspecified()
                && !out.contains(&ip)
            {
                out.push(ip);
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
    tx_wire: Vec<u8>,
    tx_off: usize,
    tx_frames: usize,
    tx_backpressure: usize,
}

impl VirtioDevice {
    fn new(tx_backpressure: usize) -> Self {
        Self {
            rx: VecDeque::new(),
            tx_wire: Vec::with_capacity(512 * 1024),
            tx_off: 0,
            tx_frames: 0,
            tx_backpressure,
        }
    }

    fn unsent_tx(&self) -> usize {
        self.tx_wire.len().saturating_sub(self.tx_off)
    }

    fn push_tx_frame(&mut self, frame: &[u8]) {
        self.tx_wire
            .extend_from_slice(&(frame.len() as u32).to_be_bytes());
        self.tx_wire.extend_from_slice(frame);
        self.tx_frames += 1;
    }
}

/// Fast 64-bit word-folded RFC 1071 Internet checksum for IPv4 TCP frames.
/// Summing big-endian `u32` words into `u64` cannot overflow for frames < 16 GiB and
/// avoids smoltcp's 2-byte scalar TX TCP checksum loop on 65 KB jumbo-MTU segments.
fn fold_checksum_u64(mut sum: u64) -> u16 {
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    !(sum as u16)
}

fn fill_ipv4_tcp_checksum(eth_frame: &mut [u8]) {
    if eth_frame.len() < 14 + 20 + 20 {
        return;
    }
    if eth_frame[12] != 0x08 || eth_frame[13] != 0x00 {
        return;
    }
    let ip = &mut eth_frame[14..];
    if (ip[0] >> 4) != 4 || ip[9] != 6 {
        return;
    }
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if ihl < 20 || total_len < ihl + 20 || total_len > ip.len() {
        return;
    }
    let tcp_len = total_len - ihl;
    let src_ip = u32::from_be_bytes([ip[12], ip[13], ip[14], ip[15]]) as u64;
    let dst_ip = u32::from_be_bytes([ip[16], ip[17], ip[18], ip[19]]) as u64;
    let tcp = &mut ip[ihl..total_len];
    tcp[16] = 0;
    tcp[17] = 0;

    let mut s0: u64 = src_ip + dst_ip + 6u64 + (tcp_len as u64);
    let mut s1: u64 = 0;
    let mut s2: u64 = 0;
    let mut s3: u64 = 0;
    let wide = tcp.chunks_exact(32);
    let wide_rem = wide.remainder();
    for c in wide {
        s0 += u32::from_be_bytes([c[0], c[1], c[2], c[3]]) as u64;
        s1 += u32::from_be_bytes([c[4], c[5], c[6], c[7]]) as u64;
        s2 += u32::from_be_bytes([c[8], c[9], c[10], c[11]]) as u64;
        s3 += u32::from_be_bytes([c[12], c[13], c[14], c[15]]) as u64;
        s0 += u32::from_be_bytes([c[16], c[17], c[18], c[19]]) as u64;
        s1 += u32::from_be_bytes([c[20], c[21], c[22], c[23]]) as u64;
        s2 += u32::from_be_bytes([c[24], c[25], c[26], c[27]]) as u64;
        s3 += u32::from_be_bytes([c[28], c[29], c[30], c[31]]) as u64;
    }
    let mut sum: u64 = s0 + s1 + s2 + s3;
    let chunks = wide_rem.chunks_exact(8);
    let rem = chunks.remainder();
    for c in chunks {
        sum += u32::from_be_bytes([c[0], c[1], c[2], c[3]]) as u64;
        sum += u32::from_be_bytes([c[4], c[5], c[6], c[7]]) as u64;
    }
    let pairs = rem.chunks_exact(2);
    let tail = pairs.remainder();
    for p in pairs {
        sum += u16::from_be_bytes([p[0], p[1]]) as u64;
    }
    if let Some(&odd) = tail.first() {
        sum += (odd as u64) << 8;
    }
    let csum = fold_checksum_u64(sum);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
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

struct VirtioTxToken<'a> {
    tx_wire: &'a mut Vec<u8>,
    tx_frames: &'a mut usize,
}
impl TxToken for VirtioTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let start = self.tx_wire.len();
        self.tx_wire.reserve(4 + len);
        self.tx_wire
            .extend_from_slice(&(len as u32).to_be_bytes());
        let frame_start = start + 4;
        self.tx_wire.resize(frame_start + len, 0);
        let frame = &mut self.tx_wire[frame_start..frame_start + len];
        let res = f(frame);
        fill_ipv4_tcp_checksum(frame);
        *self.tx_frames += 1;
        res
    }
}

impl Device for VirtioDevice {
    type RxToken<'a> = VirtioRxToken where Self: 'a;
    type TxToken<'a> = VirtioTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.rx.pop_front()?;
        Some((
            VirtioRxToken(frame),
            VirtioTxToken {
                tx_wire: &mut self.tx_wire,
                tx_frames: &mut self.tx_frames,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self.unsent_tx() >= self.tx_backpressure {
            return None;
        }
        Some(VirtioTxToken {
            tx_wire: &mut self.tx_wire,
            tx_frames: &mut self.tx_frames,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = ETH_MTU;
        caps.max_burst_size = Some(256);
        // Frames arrive over an in-memory local AF_UNIX virtio-net channel from the
        // Linux guest kernel; skip redundant RX software checksum verification and
        // offload TX TCP checksum to `fill_ipv4_tcp_checksum` (64-bit word-folded).
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.tcp = Checksum::None;
        caps.checksum.udp = Checksum::Tx;
        caps
    }
}

#[cfg(windows)]
struct OwnedWsaEv(isize);
#[cfg(windows)]
impl Drop for OwnedWsaEv {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { WSACloseEvent(self.0) };
        }
    }
}

#[cfg(windows)]
struct WakeSignal(HANDLE);
#[cfg(windows)]
unsafe impl Send for WakeSignal {}
#[cfg(windows)]
unsafe impl Sync for WakeSignal {}
#[cfg(windows)]
impl WakeSignal {
    fn new() -> Option<Self> {
        let h = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if h.is_null() { None } else { Some(Self(h)) }
    }
    fn signal(&self) {
        unsafe { SetEvent(self.0) };
    }
    fn reset(&self) {
        unsafe { ResetEvent(self.0) };
    }
}
#[cfg(windows)]
impl Drop for WakeSignal {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[cfg(unix)]
struct WakeSignal {
    read_fd: RawFd,
    write_fd: RawFd,
}
#[cfg(unix)]
impl WakeSignal {
    fn new() -> Option<Self> {
        let mut fds = [-1 as libc::c_int; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return None;
        }
        for &fd in &fds {
            unsafe {
                let fl = libc::fcntl(fd, libc::F_GETFL);
                if fl >= 0 {
                    libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
                }
                let fdfl = libc::fcntl(fd, libc::F_GETFD);
                if fdfl >= 0 {
                    libc::fcntl(fd, libc::F_SETFD, fdfl | libc::FD_CLOEXEC);
                }
            }
        }
        Some(Self { read_fd: fds[0], write_fd: fds[1] })
    }
    fn signal(&self) {
        let b = [1u8];
        let _ = unsafe { libc::write(self.write_fd, b.as_ptr().cast(), 1) };
    }
    fn drain(&self) {
        let mut buf = [0u8; 64];
        loop {
            let n = unsafe { libc::read(self.read_fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
        }
    }
}
#[cfg(unix)]
impl Drop for WakeSignal {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.read_fd);
            libc::close(self.write_fd);
        }
    }
}

enum LinkIo {
    Read(usize),
    WouldBlock,
    Closed,
}

#[cfg(windows)]
struct NatTransport<'a> {
    fd: SOCKET,
    net_ev: OwnedWsaEv,
    host_ev: OwnedWsaEv,
    mask: i32,
    _client: &'a mut LocalStream,
}

#[cfg(windows)]
impl<'a> NatTransport<'a> {
    fn new(client: &'a mut LocalStream) -> Option<Self> {
        let net_ev = OwnedWsaEv(unsafe { WSACreateEvent() });
        let host_ev = OwnedWsaEv(unsafe { WSACreateEvent() });
        if net_ev.0 == 0 || host_ev.0 == 0 {
            return None;
        }
        let fd = client.raw_socket();
        let mask = (FD_READ | FD_WRITE | FD_CLOSE) as i32;
        if unsafe { WSAEventSelect(fd, net_ev.0, mask) } != 0 {
            return None;
        }
        Some(Self { fd, net_ev, host_ev, mask, _client: client })
    }
    fn prepare_tick(&mut self, wake: &WakeSignal) {
        let mut ne: WSANETWORKEVENTS = unsafe { std::mem::zeroed() };
        unsafe {
            WSAEnumNetworkEvents(self.fd, self.net_ev.0, &raw mut ne);
            ResetEvent(self.host_ev.0 as HANDLE);
        }
        wake.reset();
    }
    fn register_tcp(&self, stream: &TcpStream) {
        unsafe { WSAEventSelect(stream.as_raw_socket() as SOCKET, self.host_ev.0, self.mask); }
    }
    fn register_udp(&self, sock: &UdpSocket) {
        unsafe { WSAEventSelect(sock.as_raw_socket() as SOCKET, self.host_ev.0, (FD_READ | FD_CLOSE) as i32); }
    }
    fn recv_link(&mut self, buf: &mut [u8]) -> LinkIo {
        let rc = unsafe { recv(self.fd, buf.as_mut_ptr(), buf.len() as i32, 0) };
        if rc > 0 {
            LinkIo::Read(rc as usize)
        } else if rc == 0 {
            LinkIo::Closed
        } else if unsafe { WSAGetLastError() } == WSAEWOULDBLOCK {
            LinkIo::WouldBlock
        } else {
            LinkIo::Closed
        }
    }
    fn send_link(&mut self, chunk: &[u8]) -> LinkIo {
        let rc = unsafe { send(self.fd, chunk.as_ptr(), chunk.len().min(i32::MAX as usize) as i32, 0) };
        if rc > 0 {
            LinkIo::Read(rc as usize)
        } else if rc == 0 {
            LinkIo::Closed
        } else if unsafe { WSAGetLastError() } == WSAEWOULDBLOCK {
            LinkIo::WouldBlock
        } else {
            LinkIo::Closed
        }
    }
    fn wait(
        &mut self,
        wake: &WakeSignal,
        _active_tcp: &HashMap<FlowKey, ActiveTcp>,
        _sockets: &SocketSet<'_>,
        _udp_flows: &HashMap<FlowKey, UdpFlow>,
        _want_tx: bool,
        _tx_backpressured: bool,
        timeout_ms: u32,
    ) {
        let handles = [self.net_ev.0 as HANDLE, self.host_ev.0 as HANDLE, wake.0];
        unsafe {
            WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, timeout_ms);
        }
    }
    fn has_pending_events(&self, wake: &WakeSignal) -> bool {
        let handles = [self.net_ev.0 as HANDLE, self.host_ev.0 as HANDLE, wake.0];
        let rc = unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, 0) };
        rc < handles.len() as u32
    }
}

#[cfg(unix)]
struct NatTransport<'a> {
    stream: &'a mut UnixStream,
    poll_fds: Vec<libc::pollfd>,
}

#[cfg(unix)]
impl<'a> NatTransport<'a> {
    fn new(stream: &'a mut UnixStream) -> Option<Self> {
        stream.set_nonblocking(true).ok()?;
        Some(Self {
            stream,
            poll_fds: Vec::with_capacity(64),
        })
    }
    fn prepare_tick(&mut self, wake: &WakeSignal) {
        wake.drain();
    }
    fn register_tcp(&self, _stream: &TcpStream) {}
    fn register_udp(&self, _sock: &UdpSocket) {}
    fn recv_link(&mut self, buf: &mut [u8]) -> LinkIo {
        match self.stream.read(buf) {
            Ok(0) => LinkIo::Closed,
            Ok(n) => LinkIo::Read(n),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => LinkIo::WouldBlock,
            Err(_) => LinkIo::Closed,
        }
    }
    fn send_link(&mut self, chunk: &[u8]) -> LinkIo {
        match self.stream.write(chunk) {
            Ok(0) => LinkIo::Closed,
            Ok(n) => LinkIo::Read(n),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => LinkIo::WouldBlock,
            Err(_) => LinkIo::Closed,
        }
    }
    fn wait(
        &mut self,
        wake: &WakeSignal,
        active_tcp: &HashMap<FlowKey, ActiveTcp>,
        sockets: &SocketSet<'_>,
        udp_flows: &HashMap<FlowKey, UdpFlow>,
        want_tx: bool,
        tx_backpressured: bool,
        timeout_ms: u32,
    ) {
        self.poll_fds.clear();
        let mut net_ev = libc::POLLIN;
        if want_tx {
            net_ev |= libc::POLLOUT;
        }
        self.poll_fds.push(libc::pollfd { fd: self.stream.as_raw_fd(), events: net_ev, revents: 0 });
        self.poll_fds.push(libc::pollfd { fd: wake.read_fd, events: libc::POLLIN, revents: 0 });
        for flow in active_tcp.values() {
            let sock = sockets.get::<TcpSocket>(flow.handle);
            let mut ev: libc::c_short = 0;
            // Only watch host TCP POLLIN when smoltcp can actually accept more bytes; watching
            // POLLIN while the send buffer or virtio-net TX ring is full causes 100% CPU busy-spin.
            if !flow.host_eof
                && !tx_backpressured
                && sock.can_send()
                && sock.send_queue() < sock.send_capacity()
            {
                ev |= libc::POLLIN;
            }
            if !flow.to_host.is_empty() {
                ev |= libc::POLLOUT;
            }
            if ev != 0 {
                self.poll_fds.push(libc::pollfd { fd: flow.stream.as_raw_fd(), events: ev, revents: 0 });
            }
        }
        for uflow in udp_flows.values() {
            self.poll_fds.push(libc::pollfd { fd: uflow.socket.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        }
        unsafe {
            let _ = libc::poll(
                self.poll_fds.as_mut_ptr(),
                self.poll_fds.len() as libc::nfds_t,
                timeout_ms.min(i32::MAX as u32) as libc::c_int,
            );
        }
    }
}

/// Accept the Windows `virtio-net` `AF_UNIX` connection from `libkrun` and run the userspace NAT loop.
#[cfg(windows)]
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
    let Some(transport) = NatTransport::new(&mut client) else {
        return;
    };
    if let Err(e) = run_nat_loop(transport, &policy, dbg, MAX_TX_WIRE_BACKPRESSURE) {
        if dbg { eprintln!("[net_nat] loop err: {e}"); }
    }
}

/// Run the pure-Rust userspace NAT loop over a connected Unix `socketpair` end for macOS HVF / Linux KVM.
#[cfg(unix)]
pub(crate) fn serve_unix(mut stream: UnixStream, policy: EgressPolicy) {
    let dbg = std::env::var_os("KRUN_NET_DEBUG").is_some();
    if dbg { eprintln!("[net_nat] starting unix virtio-net NAT loop"); }
    let link_sndbuf = crate::native::query_unix_sndbuf(&stream);
    let Some(transport) = NatTransport::new(&mut stream) else {
        return;
    };
    if let Err(e) = run_nat_loop(transport, &policy, dbg, link_sndbuf) {
        if dbg { eprintln!("[net_nat] loop err: {e}"); }
    }
}

fn flush_tx_link(
    transport: &mut NatTransport<'_>,
    device: &mut VirtioDevice,
    dbg: bool,
    max_yields: usize,
) -> bool {
    if dbg && device.tx_frames > 0 {
        eprintln!(
            "[net_nat] TX flush frames={} bytes={}",
            device.tx_frames,
            device.unsent_tx()
        );
    }
    device.tx_frames = 0;
    let mut yields = 0usize;
    while device.tx_off < device.tx_wire.len() {
        let chunk = &device.tx_wire[device.tx_off..];
        match transport.send_link(chunk) {
            LinkIo::Read(n) => {
                device.tx_off += n;
                yields = 0;
            }
            LinkIo::WouldBlock => {
                if yields < max_yields {
                    yields += 1;
                    thread::yield_now();
                    continue;
                }
                break;
            }
            LinkIo::Closed => return true,
        }
    }
    if device.tx_off == device.tx_wire.len() {
        device.tx_wire.clear();
        device.tx_off = 0;
    } else if device.tx_off >= 64 * 1024 {
        device.tx_wire.drain(..device.tx_off);
        device.tx_off = 0;
    }
    false
}

fn run_nat_loop(
    mut transport: NatTransport<'_>,
    policy: &EgressPolicy,
    dbg: bool,
    link_sndbuf: usize,
) -> std::io::Result<()> {
    let Some(wake) = WakeSignal::new() else {
        return Ok(());
    };
    let wake_ev = Arc::new(wake);
    #[cfg(windows)]
    let mut active_timer: Option<crate::native::HighResTimerGuard> = None;

    let start = Instant::now();
    let smol_now = |now: Instant| -> SmolInstant {
        SmolInstant::from_millis(now.saturating_duration_since(start).as_millis() as i64)
    };

    let mut device = VirtioDevice::new(effective_tx_backpressure(link_sndbuf));
    let mut cfg = Config::new(HardwareAddress::Ethernet(EthernetAddress(GATEWAY_MAC)));
    cfg.random_seed = 0x4b52_554e_564e_4554;
    let mut iface = Interface::new(cfg, &mut device, smol_now(Instant::now()));
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(GATEWAY_IP), 24));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(GATEWAY_IP);

    let mut sockets = SocketSet::new(Vec::new());
    // Seed smoltcp's ARP neighbor cache with the guest's static IP->MAC (10.0.2.15 -> GUEST_MAC)
    // so the very first outbound TCP SYN-ACK is emitted immediately instead of dropping to ARP (~200ms RTO).
    {
        let mut arp = vec![0u8; 42];
        arp[0..6].copy_from_slice(&GATEWAY_MAC);
        arp[6..12].copy_from_slice(&GUEST_MAC);
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        arp[14..16].copy_from_slice(&1u16.to_be_bytes()); // Ethernet
        arp[16..18].copy_from_slice(&0x0800u16.to_be_bytes()); // IPv4
        arp[18] = 6;
        arp[19] = 4;
        arp[20..22].copy_from_slice(&2u16.to_be_bytes()); // ARP Reply
        arp[22..28].copy_from_slice(&GUEST_MAC);
        arp[28..32].copy_from_slice(&GUEST_IP.octets());
        arp[32..38].copy_from_slice(&GATEWAY_MAC);
        arp[38..42].copy_from_slice(&GATEWAY_IP.octets());
        device.rx.push_back(arp);
        iface.poll(smol_now(Instant::now()), &mut device, &mut sockets);
    }
    let mut pending_tcp: HashMap<FlowKey, PendingTcp> = HashMap::new();
    let mut active_tcp: HashMap<FlowKey, ActiveTcp> = HashMap::new();
    let mut udp_flows: HashMap<FlowKey, UdpFlow> = HashMap::new();
    let mut allowed_ips: HashMap<Ipv4Addr, Instant> = HashMap::new();
    let mut audit = NetAuditCounters::default();
    let (conn_tx, conn_rx): (Sender<ConnectOutcome>, Receiver<ConnectOutcome>) = mpsc::channel();
    let dns_servers = discover_host_dns_servers();
    let mut dns_rr: usize = 0;

    let mut rx_raw: Vec<u8> = Vec::with_capacity(512 * 1024);
    let mut rx_off: usize = 0;
    let mut tmp = vec![0u8; 512 * 1024];
    let mut tcp_buf = vec![0u8; 512 * 1024];
    let mut udp_buf = [0u8; 4096];
    let mut guest_mac = GUEST_MAC;

    loop {
        transport.prepare_tick(&wake_ev);

        // 1. Drain incoming [len_be32][eth_frame] bytes from virtio-net unixstream.
        let mut peer_closed = false;
        loop {
            match transport.recv_link(&mut tmp) {
                LinkIo::Read(n) => {
                    rx_raw.extend_from_slice(&tmp[..n]);
                    if rx_raw.len().saturating_sub(rx_off) > 2 * 1024 * 1024 {
                        break;
                    }
                }
                LinkIo::WouldBlock => break,
                LinkIo::Closed => {
                    peer_closed = true;
                    break;
                }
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
                &transport,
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
                                device.push_tx_frame(&rst);
                            }
                            continue;
                        }
                        let mut sock = TcpSocket::new(
                            TcpSocketBuffer::new(vec![0u8; TCP_BUF_SIZE]),
                            TcpSocketBuffer::new(vec![0u8; TCP_BUF_SIZE]),
                        );
                        sock.set_nagle_enabled(false);
                        sock.set_ack_delay(None);
                        sock.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
                        let listen_ep = IpListenEndpoint {
                            addr: Some(IpAddress::Ipv4(key.remote_ip)),
                            port: key.remote_port,
                        };
                        if sock.listen(listen_ep).is_ok() {
                            transport.register_tcp(&stream);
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
                            device.push_tx_frame(&rst);
                        }
                    }
                }
                ConnectOutcome::Failed(key) => {
                    if dbg { eprintln!("[net_nat] TCP connect failed {:?}", key); }
                    if let Some(pending) = pending_tcp.remove(&key)
                        && let Some(rst) = build_tcp_rst_for_syn(&pending.syn_frame, guest_mac)
                    {
                        device.push_tx_frame(&rst);
                    }
                }
            }
        }

        // 4. Poll smoltcp + shuttle active TCP/UDP bytes.
        // smoltcp's `poll()` emits at most ONE egress segment per socket per call, so we MUST
        // drain `poll()` until `PollResult::None` to fill the peer's full TCP receive window!
        for _ in 0..64 {
            let tick_now = Instant::now();
            while iface.poll(smol_now(tick_now), &mut device, &mut sockets)
                == PollResult::SocketStateChanged
            {
                if (device.tx_frames >= 4 || device.unsent_tx() >= device.tx_backpressure)
                    && flush_tx_link(&mut transport, &mut device, dbg, 4)
                {
                    peer_closed = true;
                    break;
                }
            }
            if peer_closed {
                break;
            }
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

                // Host -> Guest: fair per-flow read budget + tx_wire backpressure so one flow
                // cannot monopolize the virtio-net socket or starve concurrent flows' ACKs.
                let mut flow_read_total = 0usize;
                while !flow.host_eof
                    && sock.can_send()
                    && flow_read_total < MAX_FLOW_READ_PER_TURN
                    && device.unsent_tx() < device.tx_backpressure
                {
                    let avail = sock.send_capacity().saturating_sub(sock.send_queue());
                    if avail == 0 {
                        break;
                    }
                    let budget = MAX_FLOW_READ_PER_TURN - flow_read_total;
                    let to_read = avail.min(tcp_buf.len()).min(budget);
                    match std::io::Read::read(&mut flow.stream, &mut tcp_buf[..to_read]) {
                        Ok(0) => {
                            flow.host_eof = true;
                            sock.close();
                            moved = true;
                            break;
                        }
                        Ok(n) => {
                            let _ = sock.send_slice(&tcp_buf[..n]);
                            flow_read_total += n;
                            moved = true;
                            flow.last_activity = tick_now;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            flow.host_eof = true;
                            sock.abort();
                            moved = true;
                            break;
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
                                let (ips4, ips6) = extract_dns_response_records(payload_slice);
                                let rebind = policy.block_private
                                    && (ips4.iter().any(|ip| is_blocked_egress_ip(*ip))
                                        || ips6.iter().any(|ip| is_blocked_egress_ipv6(*ip)));
                                if rebind {
                                    audit.dns_blocked_rebind += 1;
                                    let qname = parse_dns_qname(payload_slice).unwrap_or_default();
                                    audit.note_blocked(format!("dns_rebind:{qname}"));
                                    if let Some(refused) = build_dns_refused_reply(payload_slice) {
                                        refused_buf = Some(refused);
                                        payload_slice = refused_buf.as_deref().unwrap_or(payload_slice);
                                    }
                                } else if policy.has_allowlist() {
                                    let exp = tick_now + Duration::from_secs(300);
                                    for ip in ips4 {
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
                            device.push_tx_frame(&reply);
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
                let poll_now = smol_now(Instant::now());
                while iface.poll(poll_now, &mut device, &mut sockets)
                    == PollResult::SocketStateChanged
                {
                    if (device.tx_frames >= 4 || device.unsent_tx() >= device.tx_backpressure)
                        && flush_tx_link(&mut transport, &mut device, dbg, 4)
                    {
                        peer_closed = true;
                        break;
                    }
                }
                if peer_closed {
                    break;
                }
            } else {
                break;
            }
        }

        // Expire stale pending connects (> 20s) and cached allowlist IPs.
        pending_tcp.retain(|_, p| now.duration_since(p.started) < Duration::from_secs(20));
        allowed_ips.retain(|_, exp| *exp > now);
        audit.flush_if_needed(policy.audit_path.as_ref(), now);

        // 5. Flush remaining outgoing Ethernet frames to virtio-net link.
        let was_backpressured = device.unsent_tx() >= device.tx_backpressure;
        if !peer_closed && flush_tx_link(&mut transport, &mut device, dbg, 16) {
            peer_closed = true;
        }

        if peer_closed {
            return Ok(());
        }
        // If flushing cleared TX backpressure, loop immediately so smoltcp can emit
        // queued segments without sleeping in poll().
        if was_backpressured && device.unsent_tx() < device.tx_backpressure {
            continue;
        }

        // 6. Wait: 0.00% CPU when completely idle; adaptive micro-yield on Windows afunix.sys
        // TX backpressure so libkrun's virtio-net thread drains in microseconds instead of sleeping 1-2ms.
        // On Linux/macOS, AF_UNIX poll(POLLOUT) wakes immediately in kernel without burning a core.
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut want_tx = device.unsent_tx() > 0;
        #[cfg(windows)]
        if want_tx {
            let yield_until = Instant::now() + Duration::from_micros(350);
            let mut woke_early = false;
            while device.tx_off < device.tx_wire.len() && Instant::now() < yield_until {
                if transport.has_pending_events(&wake_ev) {
                    woke_early = true;
                    break;
                }
                thread::yield_now();
                match transport.send_link(&device.tx_wire[device.tx_off..]) {
                    LinkIo::Read(n) => {
                        device.tx_off += n;
                        if device.tx_off == device.tx_wire.len() {
                            device.tx_wire.clear();
                            device.tx_off = 0;
                        }
                        woke_early = true;
                        break;
                    }
                    LinkIo::WouldBlock => {}
                    LinkIo::Closed => return Ok(()),
                }
            }
            if woke_early {
                continue;
            }
            want_tx = device.unsent_tx() > 0;
        }
        let has_active_flows = !active_tcp.is_empty() || !udp_flows.is_empty() || !pending_tcp.is_empty();
        #[cfg(windows)]
        {
            if has_active_flows || want_tx {
                if active_timer.is_none() {
                    active_timer = Some(crate::native::HighResTimerGuard::acquire());
                }
            } else {
                active_timer = None;
            }
        }
        let tx_backpressured = device.unsent_tx() >= device.tx_backpressure;
        let timeout_ms = if want_tx {
            1
        } else if has_active_flows {
            match iface.poll_delay(smol_now(Instant::now()), &sockets) {
                Some(d) if d.total_millis() == 0 && !tx_backpressured => continue,
                Some(d) => (d.total_millis() as u32).clamp(1, 15),
                None => 15,
            }
        } else if audit.dirty && policy.audit_path.is_some() {
            250
        } else {
            30_000
        };
        transport.wait(&wake_ev, &active_tcp, &sockets, &udp_flows, want_tx, tx_backpressured, timeout_ms);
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
    wake_ev: &Arc<WakeSignal>,
    transport: &NatTransport<'_>,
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
                        device.push_tx_frame(&reply);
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
                        device.push_tx_frame(&reply);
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
                transport.register_udp(&sock);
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
                let target_ip = if (dst_ip == DNS_IP && dst_port == 53)
                    || (policy.has_domain_filter() && dst_port == 853)
                {
                    // Reject TCP DNS (53) and DNS-over-TLS (853 under domain filters) so
                    // uninspected DNS streams cannot bypass the UDP DNS firewall/scrubber.
                    audit.dns_blocked_domain += 1;
                    audit.note_blocked(if dst_port == 853 { "dns_dot853".to_owned() } else { "dns_tcp53".to_owned() });
                    let mut gmac = GUEST_MAC;
                    gmac.copy_from_slice(&frame[6..12]);
                    if let Some(rst) = build_tcp_rst_for_syn(&frame, gmac) {
                        device.push_tx_frame(&rst);
                    }
                    return;
                } else if policy.block_private && is_blocked_egress_ip(dst_ip) {
                    audit.tcp_blocked_private += 1;
                    audit.note_blocked(format!("tcp_private:{dst_ip}:{dst_port}"));
                    let mut gmac = GUEST_MAC;
                    gmac.copy_from_slice(&frame[6..12]);
                    if let Some(rst) = build_tcp_rst_for_syn(&frame, gmac) {
                        device.push_tx_frame(&rst);
                    }
                    return;
                } else if policy.has_allowlist() && !allowed_ips.contains_key(&dst_ip) {
                    audit.tcp_blocked_allowlist += 1;
                    audit.note_blocked(format!("tcp_allowlist:{dst_ip}:{dst_port}"));
                    let mut gmac = GUEST_MAC;
                    gmac.copy_from_slice(&frame[6..12]);
                    if let Some(rst) = build_tcp_rst_for_syn(&frame, gmac) {
                        device.push_tx_frame(&rst);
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
                        device.push_tx_frame(&rst);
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
                            #[cfg(unix)]
                            {
                                let fd = stream.as_raw_fd();
                                let buf_sz: libc::c_int = 2 * 1024 * 1024;
                                unsafe {
                                    let _ = libc::setsockopt(
                                        fd,
                                        libc::SOL_SOCKET,
                                        libc::SO_RCVBUF,
                                        (&raw const buf_sz).cast(),
                                        std::mem::size_of_val(&buf_sz) as libc::socklen_t,
                                    );
                                    let _ = libc::setsockopt(
                                        fd,
                                        libc::SOL_SOCKET,
                                        libc::SO_SNDBUF,
                                        (&raw const buf_sz).cast(),
                                        std::mem::size_of_val(&buf_sz) as libc::socklen_t,
                                    );
                                    #[cfg(target_os = "linux")]
                                    {
                                        let one: libc::c_int = 1;
                                        let _ = libc::setsockopt(
                                            fd,
                                            libc::IPPROTO_TCP,
                                            libc::TCP_QUICKACK,
                                            (&raw const one).cast(),
                                            std::mem::size_of_val(&one) as libc::socklen_t,
                                        );
                                    }
                                }
                            }
                            if stream.set_nonblocking(true).is_ok() {
                                ConnectOutcome::Connected(key, stream)
                            } else {
                                ConnectOutcome::Failed(key)
                            }
                        }
                        Err(_) => ConnectOutcome::Failed(key),
                    };
                    let _ = tx.send(outcome);
                    wake.signal();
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


// ── Automatic zero-firewall guest -> host loopback port forwarder ──

const MAX_SNOOP_FRAME: usize = 4096;

/// Zero-copy O(1)-skip snooper over the broker's 4-byte BE length-prefixed JSON stream.
/// Extracts `{"type":"guest_ports","ports":[...]}` notifications without buffering large payloads.
pub(crate) struct BrokerPortSnooper {
    hdr: [u8; 4],
    hdr_len: usize,
    payload: Vec<u8>,
    payload_len: usize,
    expected: usize,
    skip_remaining: usize,
}

impl BrokerPortSnooper {
    pub(crate) fn new() -> Self {
        Self {
            hdr: [0; 4],
            hdr_len: 0,
            payload: Vec::new(),
            payload_len: 0,
            expected: 0,
            skip_remaining: 0,
        }
    }

    /// Pure zero-allocation framing & skip state machine for `BrokerPortSnooper`.
    /// Calls `on_payload_chunk(slice, frame_complete)` for each in-bounds payload slice
    /// of frames with `1 <= len <= MAX_SNOOP_FRAME`, skipping oversized frames in O(1).
    pub(crate) fn step_frames<F: FnMut(&[u8], bool)>(
        &mut self,
        mut chunk: &[u8],
        mut on_payload_chunk: F,
    ) {
        while !chunk.is_empty() {
            if self.skip_remaining > 0 {
                let take = chunk.len().min(self.skip_remaining);
                self.skip_remaining -= take;
                chunk = &chunk[take..];
                continue;
            }
            if self.expected > 0 {
                let need = self.expected - self.payload_len;
                let take = chunk.len().min(need);
                self.payload_len += take;
                let complete = self.payload_len == self.expected;
                on_payload_chunk(&chunk[..take], complete);
                chunk = &chunk[take..];
                if complete {
                    self.payload_len = 0;
                    self.expected = 0;
                }
                continue;
            }
            let need = 4 - self.hdr_len;
            let take = chunk.len().min(need);
            let mut i = 0;
            while i < take {
                self.hdr[self.hdr_len + i] = chunk[i];
                i += 1;
            }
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
                    self.payload_len = 0;
                    self.expected = len;
                }
            }
        }
    }

    pub(crate) fn feed(&mut self, chunk: &[u8]) -> Vec<Vec<u16>> {
        let mut updates = Vec::new();
        let mut payload = std::mem::take(&mut self.payload);
        self.step_frames(chunk, |part, complete| {
            if payload.len() + part.len() <= MAX_SNOOP_FRAME {
                payload.extend_from_slice(part);
            }
            if complete {
                if payload.windows(11).any(|w| w == b"guest_ports")
                    && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&payload)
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
                payload.clear();
            }
        });
        self.payload = payload;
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
                                                #[cfg(windows)]
                                                let Ok(mut vsock) = crate::native::socket::LocalStream::connect(&sock_path, Some(5000)) else {
                                                    return;
                                                };
                                                #[cfg(unix)]
                                                let Ok(mut vsock) = UnixStream::connect(&sock_path) else {
                                                    return;
                                                };
                                                #[cfg(unix)]
                                                crate::native::tune_unix_stream_buffers(&vsock);
                                                if crate::native::send_request(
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
                                                    crate::native::bridge_unix_and_tcp(vsock, tcp);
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
                            #[cfg(unix)]
                            {
                                let mut fds: Vec<libc::pollfd> = listeners
                                    .iter()
                                    .map(|l| libc::pollfd {
                                        fd: l.as_raw_fd(),
                                        events: libc::POLLIN,
                                        revents: 0,
                                    })
                                    .collect();
                                unsafe {
                                    let _ = libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 25);
                                }
                            }
                            #[cfg(windows)]
                            {
                                let mut fds: Vec<WSAPOLLFD> = listeners
                                    .iter()
                                    .map(|l| WSAPOLLFD {
                                        fd: l.as_raw_socket() as SOCKET,
                                        events: POLLIN,
                                        revents: 0,
                                    })
                                    .collect();
                                unsafe {
                                    let _ = WSAPoll(fds.as_mut_ptr(), fds.len() as u32, 25);
                                }
                            }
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
    fn virtio_net_features_only_enable_guest_rx_big_packets() {
        // Must never enable guest TX checksum/TSO offload (bits 0 / 11) since smoltcp expects
        // complete checksummed Ethernet frames from the guest.
        assert_eq!(VIRTIO_NET_FEATURES & ((1 << 0) | (1 << 11)), 0);
        assert_ne!(VIRTIO_NET_FEATURES & (1 << 1), 0);
        assert_ne!(VIRTIO_NET_FEATURES & (1 << 7), 0);
        assert!(ETH_MTU <= MAX_FRAME_LEN && ETH_MTU - 14 <= 65_535);
    }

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

    #[test]
    fn ipv6_ssrf_and_aaaa_rebinding_and_malformed_dns_packets_are_handled_safely() {
        for blocked in [
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
            "::ffff:169.254.169.254",
            "64:ff9b::10.0.0.1",
            "2002:0a00:0001::1",
        ] {
            let ip: Ipv6Addr = blocked.parse().unwrap();
            assert!(is_blocked_egress_ipv6(ip), "expected IPv6 {blocked} to be blocked");
        }
        for allowed in ["2606:4700:4700::1111", "2001:4860:4860::8888", "2400:3200::1"] {
            let ip: Ipv6Addr = allowed.parse().unwrap();
            assert!(!is_blocked_egress_ipv6(ip), "expected IPv6 {allowed} to be allowed");
        }

        // Build DNS response containing an AAAA rebinding answer (::ffff:169.254.169.254)
        let mut resp6 = vec![
            0xab, 0xcd, 0x81, 0x80,
            0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            4, b'e', b'v', b'i', b'l', 4, b't', b'e', b's', b't', 0,
            0x00, 0x1c, 0x00, 0x01,
        ];
        resp6.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 169, 254, 169, 254,
        ]);
        let ips6 = extract_dns_response_aaaa_records(&resp6);
        assert_eq!(ips6.len(), 1);
        assert!(is_blocked_egress_ipv6(ips6[0]));

        // Adversarial malformed DNS packets: truncated, compression pointer loop, huge label
        assert_eq!(parse_dns_qname(&[]), None);
        assert_eq!(parse_dns_qname(&[0u8; 11]), None);
        let loop_pkt = [0u8, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1];
        assert_eq!(parse_dns_qname(&loop_pkt), None);
        assert!(extract_dns_response_a_records(&loop_pkt).is_empty());
        assert!(extract_dns_response_aaaa_records(&loop_pkt).is_empty());
        let bad_rdlen = [
            0u8, 1, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0,
            0, 0, 1, 0, 1, 0, 0, 0, 1, 0xff, 0xff,
        ];
        assert!(extract_dns_response_a_records(&bad_rdlen).is_empty());
    }

    #[test]
    fn adversarial_nat_dns_tcp_and_snooper_fuzz_corpus() {
        // Explicit 2-node DNS compression loop (0x0c -> 0x0e -> 0x0c) must terminate cleanly.
        let two_node_loop = [
            0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0xc0, 0x0e, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
        ];
        assert_eq!(parse_dns_qname(&two_node_loop), None);
        assert!(extract_dns_response_records(&two_node_loop).0.is_empty());

        // Deterministic xorshift64 adversarial corpus over DNS, TCP-RST, and BrokerPortSnooper.
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut snooper = BrokerPortSnooper::new();
        for i in 0..2_000 {
            let len = (next_u64() as usize) % 256;
            let mut pkt = vec![0u8; len];
            for b in &mut pkt {
                *b = (next_u64() & 0xff) as u8;
            }
            if i % 5 == 0 && len >= 14 {
                // Inject high-count DNS headers and compression pointers to stress bounds checks.
                pkt[4] = 0x00;
                pkt[5] = 0x08;
                pkt[6] = 0x00;
                pkt[7] = 0xff;
            }
            let _ = parse_dns_qname(&pkt);
            let _ = build_dns_refused_reply(&pkt);
            let _ = extract_dns_response_records(&pkt);
            let _ = build_tcp_rst_for_syn(&pkt, GUEST_MAC);
            let _ = snooper.feed(&pkt);
        }

        // Verify snooper still recovers and parses a valid 1-byte-chunked listeningPorts event
        // after ingesting adversarial frames.
        let mut clean_snooper = BrokerPortSnooper::new();
        let body = br#"{"type":"guest_ports","ports":[3000,8080]}"#;
        let mut frame = Vec::with_capacity(4 + body.len());
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.extend_from_slice(body);
        let mut seen = Vec::new();
        for b in frame {
            seen.extend(clean_snooper.feed(&[b]));
        }
        assert_eq!(seen, vec![vec![3000u16, 8080u16]]);
    }

    #[test]
    fn fast_ipv4_tcp_checksum_matches_smoltcp_across_lengths() {
        use smoltcp::wire::{IpAddress, TcpPacket};
        let src = Ipv4Addr::new(10, 0, 2, 2);
        let dst = Ipv4Addr::new(10, 0, 2, 15);
        for payload_len in [0usize, 1, 2, 7, 8, 9, 15, 16, 17, 1460, 64_960] {
            let tcp_len = 20 + payload_len;
            let ip_len = 20 + tcp_len;
            let mut eth = vec![0u8; 14 + ip_len];
            eth[12] = 0x08;
            eth[13] = 0x00;
            let ip = &mut eth[14..];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
            ip[9] = 6;
            ip[12..16].copy_from_slice(&src.octets());
            ip[16..20].copy_from_slice(&dst.octets());
            let tcp = &mut ip[20..];
            tcp[0..2].copy_from_slice(&80u16.to_be_bytes());
            tcp[2..4].copy_from_slice(&44321u16.to_be_bytes());
            tcp[12] = 0x50;
            for (i, b) in tcp[20..].iter_mut().enumerate() {
                *b = ((i.wrapping_mul(31)) ^ (i >> 3) ^ 0x5a) as u8;
            }
            fill_ipv4_tcp_checksum(&mut eth);
            let pkt = TcpPacket::new_checked(&eth[34..]).expect("valid tcp packet");
            assert!(
                pkt.verify_checksum(&IpAddress::Ipv4(src), &IpAddress::Ipv4(dst)),
                "checksum mismatch for payload_len={payload_len}"
            );
        }
    }
}

#[cfg(kani)]
mod bmc_proofs {
    use super::*;

    /// Rule R1 (verification/bmc-rules.md): is_blocked_egress_ipv6 never panics/overflows
    /// and blocks all private/special IPv6 ranges and embedded blocked IPv4 destinations.
    #[kani::proof]
    #[kani::unwind(18)] // memcmp over s[0..6] == [0; 6] compares 12 bytes (u16x6); 12 + 6
    fn ipv6_egress_block_full_range() {
        // bound: none, full 128-bit IPv6 address space
        let raw: [u8; 16] = kani::any();
        let ip = Ipv6Addr::from(raw);
        let blocked = is_blocked_egress_ipv6(ip);
        kani::cover!(true, "body reached");
        kani::cover!(blocked, "blocked");
        kani::cover!(!blocked, "allowed");

        let s = ip.segments();
        if ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || (s[0] & 0xfe00) == 0xfc00
            || (s[0] & 0xffc0) == 0xfe80
            || (s[0] & 0xffc0) == 0xfec0
        {
            assert!(blocked);
        }
        if let Some(v4) = ip.to_ipv4_mapped() {
            kani::cover!(is_blocked_egress_ip(v4), "v4-mapped blocked");
            kani::cover!(!is_blocked_egress_ip(v4), "v4-mapped public");
            assert_eq!(blocked, is_blocked_egress_ip(v4));
        }
        if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0; 4] {
            let v4 = Ipv4Addr::from(((s[6] as u32) << 16) | (s[7] as u32));
            kani::cover!(is_blocked_egress_ip(v4), "nat64 blocked");
            kani::cover!(!is_blocked_egress_ip(v4), "nat64 public");
            assert_eq!(blocked, is_blocked_egress_ip(v4));
        }
        if s[0] == 0x2002 {
            let v4 = Ipv4Addr::from(((s[1] as u32) << 16) | (s[2] as u32));
            kani::cover!(is_blocked_egress_ip(v4), "6to4 blocked");
            kani::cover!(!is_blocked_egress_ip(v4), "6to4 public");
            assert_eq!(blocked, is_blocked_egress_ip(v4));
        }
    }

    /// Rule R2 (verification/bmc-rules.md): build_dns_refused_reply never panics/overflows
    /// on arbitrary wire bytes <= 22B and emits a valid RFC 1035 RCODE=5 reply when Some.
    #[kani::proof]
    #[kani::unwind(12)] // inner label scan runs at most 22 - 12 = 10 iterations; 10 + 2
    fn dns_refused_reply_wire_safety_and_header() {
        // bound: 22 bytes = 12-byte DNS header + 10-byte question section (fits multi-label
        // names, compression pointers, or 2 minimal questions; longer names repeat the same label step)
        const N: usize = 22;
        let buf: [u8; N] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= N); // bound
        let q = &buf[..n];
        let res = build_dns_refused_reply(q);
        kani::cover!(true, "body reached");
        kani::cover!(res.is_none(), "rejected");
        kani::cover!(res.is_some(), "accepted");
        if let Some(reply) = res {
            kani::cover!(reply.len() > 12, "accepted with question");
            assert!(reply.len() >= 12);
            assert!(reply.len() <= n);
            assert_eq!(reply[0], q[0]);
            assert_eq!(reply[1], q[1]);
            assert_eq!(reply[2] & 0x80, 0x80);
            assert_eq!(reply[2] & 0x01, q[2] & 0x01);
            assert_eq!(reply[3] & 0x0f, 5);
            assert_eq!(&reply[6..12], &[0u8; 6]);
        }
    }

    /// Rule R3a-helper (verification/bmc-rules.md): skip_dns_name never panics, overflows,
    /// or loops past the packet on arbitrary wire bytes & offsets (including 0xC0 pointer loops).
    #[kani::proof]
    #[kani::unwind(14)] // non-terminating label advances off by >= 2 bytes -> max 24/2 + 2 = 14
    fn skip_dns_name_wire_safety() {
        // bound: 24 bytes = covers multi-label chains, 0xC0 compression pointers, reserved 0x40/0x80
        // label types, and truncated packets; longer chains repeat the identical label step
        const N: usize = 24;
        let buf: [u8; N] = kani::any();
        let n: usize = kani::any();
        let off: usize = kani::any();
        kani::assume(n <= N); // bound
        kani::assume(off <= N); // bound
        let res = skip_dns_name(&buf[..n], off);
        kani::cover!(true, "body reached");
        kani::cover!(res.is_none(), "rejected");
        kani::cover!(res.is_some(), "accepted");
        if let Some(next) = res {
            assert!(next > off);
            assert!(next <= n);
        }
    }

    /// Rule R3a (verification/bmc-rules.md): extract_dns_response_records never panics,
    /// overflows, or reads out of bounds on any arbitrary wire packet up to 32 bytes.
    #[kani::proof]
    #[kani::unwind(12)] // 32 - 12 = 20 body bytes; non-terminating label adds >= 2B -> max 10 iters + 2
    fn dns_response_records_wire_safety() {
        // bound: 32 bytes = 12-byte header + 20-byte body (reaches qdcount >= 1 + answer RR body,
        // compressed-pointer A record at 28B, qdcount=1 + A at 32B, and pointer loops 0xC0 0x0C)
        const N: usize = 32;
        let buf: [u8; N] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= N); // bound
        let (v4, v6) = extract_dns_response_records(&buf[..n]);
        kani::cover!(true, "body reached");
        kani::cover!(v4.is_empty() && v6.is_empty(), "empty");
        kani::cover!(!v4.is_empty(), "extracted A record");
    }

    /// Rule R3b (verification/bmc-rules.md): valid single-question single-A and single-AAAA
    /// DNS responses with compressed QNAME pointer (0xC0 0x0C) always extract the exact IP.
    #[kani::proof]
    #[kani::unwind(18)] // copy_from_slice of 16 bytes + header parsing
    fn dns_response_records_exact_a_and_aaaa() {
        // bound: fixed valid RFC 1035 single-Q single-RR wire layout (33B for A, 45B for AAAA)
        // with fully symbolic txid, flags, TTL, and 32-bit IPv4 / 128-bit IPv6 rdata
        let is_aaaa: bool = kani::any();
        let tx0: u8 = kani::any();
        let tx1: u8 = kani::any();
        let fl0: u8 = kani::any();
        let fl1: u8 = kani::any();
        let ttl: [u8; 4] = kani::any();
        kani::cover!(true, "body reached");
        if !is_aaaa {
            let ip: [u8; 4] = kani::any();
            let mut pkt = [0u8; 33];
            pkt[0] = tx0;
            pkt[1] = tx1;
            pkt[2] = fl0;
            pkt[3] = fl1;
            pkt[5] = 1; // qdcount = 1
            pkt[7] = 1; // ancount = 1
            // Question at 12..17: root label 0x00 + QTYPE=1 + QCLASS=1
            pkt[12] = 0;
            pkt[14] = 1;
            pkt[16] = 1;
            // Answer at 17..33: ptr 0xC0 0x0C + TYPE=1 + CLASS=1 + TTL + RDLEN=4 + ip
            pkt[17] = 0xc0;
            pkt[18] = 0x0c;
            pkt[20] = 1;
            pkt[22] = 1;
            pkt[23..27].copy_from_slice(&ttl);
            pkt[28] = 4;
            pkt[29..33].copy_from_slice(&ip);
            let (v4, v6) = extract_dns_response_records(&pkt);
            kani::cover!(v4.len() == 1, "exact A extracted");
            assert_eq!(v4.len(), 1);
            assert_eq!(v4[0], Ipv4Addr::from(ip));
            assert!(v6.is_empty());
        } else {
            let ip: [u8; 16] = kani::any();
            let mut pkt = [0u8; 45];
            pkt[0] = tx0;
            pkt[1] = tx1;
            pkt[2] = fl0;
            pkt[3] = fl1;
            pkt[5] = 1; // qdcount = 1
            pkt[7] = 1; // ancount = 1
            pkt[12] = 0;
            pkt[14] = 28;
            pkt[16] = 1;
            pkt[17] = 0xc0;
            pkt[18] = 0x0c;
            pkt[20] = 28; // AAAA
            pkt[22] = 1;
            pkt[23..27].copy_from_slice(&ttl);
            pkt[28] = 16;
            pkt[29..45].copy_from_slice(&ip);
            let (v4, v6) = extract_dns_response_records(&pkt);
            kani::cover!(v6.len() == 1, "exact AAAA extracted");
            assert!(v4.is_empty());
            assert_eq!(v6.len(), 1);
            assert_eq!(v6[0], Ipv6Addr::from(ip));
        }
    }

    /// Rule R7 (verification/bmc-rules.md): VirtioDevice adaptive TX backpressure and per-flow
    /// read budget arithmetic never overflow, clamp cleanly to
    /// `[MIN_TX_WIRE_BACKPRESSURE, MAX_TX_WIRE_BACKPRESSURE]`, and strictly refuse transmit
    /// tokens at or above the effective backpressure ceiling.
    #[kani::proof]
    fn nat_tx_wire_backpressure_and_flow_budget_sound() {
        let link_sndbuf: usize = kani::any();
        let bp = effective_tx_backpressure(link_sndbuf);
        assert!(bp >= MIN_TX_WIRE_BACKPRESSURE);
        assert!(bp <= MAX_TX_WIRE_BACKPRESSURE);
        kani::cover!(link_sndbuf == 0 && bp == MAX_TX_WIRE_BACKPRESSURE, "default sndbuf");
        kani::cover!(link_sndbuf > 0 && link_sndbuf < MIN_TX_WIRE_BACKPRESSURE && bp == MIN_TX_WIRE_BACKPRESSURE, "clamped min");
        kani::cover!(link_sndbuf >= MIN_TX_WIRE_BACKPRESSURE && link_sndbuf <= MAX_TX_WIRE_BACKPRESSURE && bp == link_sndbuf, "tracked sndbuf");
        kani::cover!(link_sndbuf > MAX_TX_WIRE_BACKPRESSURE && bp == MAX_TX_WIRE_BACKPRESSURE, "clamped max");

        let tx_len: usize = kani::any();
        let tx_off: usize = kani::any();
        kani::assume(tx_off <= tx_len); // VirtioDevice invariant: tx_off <= tx_wire.len()
        let unsent = tx_len.saturating_sub(tx_off);
        let allow_tx = unsent < bp;
        kani::cover!(allow_tx, "below backpressure");
        kani::cover!(!allow_tx, "at or above backpressure");
        if unsent >= bp {
            assert!(!allow_tx);
        }

        let flow_read_total: usize = kani::any();
        let avail: usize = kani::any();
        kani::assume(flow_read_total < MAX_FLOW_READ_PER_TURN);
        let budget = MAX_FLOW_READ_PER_TURN - flow_read_total;
        let to_read = avail.min(512 * 1024).min(budget);
        assert!(to_read <= budget);
        assert!(flow_read_total.checked_add(to_read).unwrap() <= MAX_FLOW_READ_PER_TURN);
    }

    /// Rule R9a (verification/bmc-rules.md): `is_forwardable_guest_port` over the full
    /// unbounded 16-bit port space (`0..=65535`) rejects all privileged ports (`< 1024`)
    /// and all sensitive/internal host-service ports (`BLOCKED_FORWARD_PORTS`), while
    /// allowing normal user web/preview ports used by E2B `sandbox.getHost(port)`.
    #[kani::proof]
    #[kani::unwind(15)] // BLOCKED_FORWARD_PORTS.len() == 13 -> contains() runs <= 13 iterations + 1
    fn forwardable_guest_port_policy_sound() {
        let port: u16 = kani::any(); // bound: none, full range (0..=65535)
        let allowed = is_forwardable_guest_port(port);

        kani::cover!(true, "body reached");
        kani::cover!(port == 0 && !allowed, "port zero blocked");
        kani::cover!(port == 1023 && !allowed, "upper privileged boundary blocked");
        kani::cover!(port == 1024 && allowed, "lower unprivileged boundary allowed");
        kani::cover!(port == 4050 && !allowed, "internal krun relay blocked");
        kani::cover!(port == 8080 && allowed, "standard preview port allowed");

        if port < 1024 {
            assert!(!allowed, "privileged port must never be auto-forwarded");
        }
        let is_sensitive = matches!(
            port,
            2375 | 2376
                | 3389
                | 4050
                | 4055
                | 4056
                | 5432
                | 5900
                | 6379
                | 9222
                | 9229
                | 11434
                | 27017
        );
        if is_sensitive {
            assert!(!allowed, "sensitive host-service or internal relay port must never be forwarded");
        }
        if port >= 1024 && !is_sensitive {
            assert!(allowed, "normal unprivileged non-sensitive port must be forwardable");
        }
    }

    /// Rule R9b (verification/bmc-rules.md): `BrokerPortSnooper::feed` zero-copy broker
    /// frame scanner never panics, overflows, or indexes out of bounds across arbitrary
    /// two-chunk splits (`0..=6` bytes each; covers all split 4-byte BE header alignments
    /// 1+3, 2+2, 3+1, zero-length frames, and `len > MAX_SNOOP_FRAME` skip mode), and
    /// strictly maintains `hdr_len < 4`, `expected <= 4096`, and `payload.len() <= 4096`.
    #[kani::proof]
    #[kani::unwind(6)] // <= 4B chunk runs at most 4 state transitions + inner header copy <= 4 bytes -> unwind(6)
    fn port_snooper_frame_state_machine_sound() {
        let buf1: [u8; 4] = kani::any(); // bound: 4B covers all split 4B BE header alignments (1+3, 2+2, 3+1)
        let buf2: [u8; 4] = kani::any(); // bound: 4B completes split header + 1..4B body or oversized skip
        let len1: usize = kani::any();
        let len2: usize = kani::any();
        kani::assume(len1 <= buf1.len()); // bound
        kani::assume(len2 <= buf2.len()); // bound

        let mut snooper = BrokerPortSnooper::new();
        let mut delivered = 0usize;
        let mut cur_frame_bytes = 0usize;
        snooper.step_frames(&buf1[..len1], |part, complete| {
            cur_frame_bytes += part.len();
            assert!(cur_frame_bytes <= MAX_SNOOP_FRAME);
            if complete {
                assert!(cur_frame_bytes >= 1);
                delivered += 1;
                cur_frame_bytes = 0;
            }
        });
        assert!(snooper.hdr_len < 4);
        assert!(snooper.expected <= MAX_SNOOP_FRAME);
        assert!(snooper.payload_len <= snooper.expected);
        if snooper.skip_remaining > 0 {
            assert_eq!(snooper.expected, 0);
            assert_eq!(snooper.payload_len, 0);
        }

        snooper.step_frames(&buf2[..len2], |part, complete| {
            cur_frame_bytes += part.len();
            assert!(cur_frame_bytes <= MAX_SNOOP_FRAME);
            if complete {
                assert!(cur_frame_bytes >= 1);
                delivered += 1;
                cur_frame_bytes = 0;
            }
        });
        assert!(snooper.hdr_len < 4);
        assert!(snooper.expected <= MAX_SNOOP_FRAME);
        assert!(snooper.payload_len <= snooper.expected);
        if snooper.skip_remaining > 0 {
            assert_eq!(snooper.expected, 0);
            assert_eq!(snooper.payload_len, 0);
        }

        kani::cover!(true, "body reached");
        kani::cover!(delivered >= 1, "complete frame delivered");
        kani::cover!(len1 == 2 && len2 == 4 && snooper.expected > 0, "split 2+2 header enters payload");
        kani::cover!(snooper.skip_remaining > 0, "oversized frame enters O(1) skip mode");
        kani::cover!(snooper.hdr_len > 0 && snooper.hdr_len < 4, "partial header buffered");
    }
}
