//! Zero-dependency RFC 1035 DNS packet parser & REFUSED builder (shared with Kani & cargo-fuzz).

use std::net::{Ipv4Addr, Ipv6Addr};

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
            return if labels.is_empty() {
                None
            } else {
                Some(labels.join("."))
            };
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

pub(crate) fn skip_dns_name(pkt: &[u8], mut off: usize) -> Option<usize> {
    let mut hops = 0usize;
    while off < pkt.len() {
        let len = pkt[off] as usize;
        if len == 0 {
            return Some(off + 1);
        }
        if (len & 0xc0) == 0xc0 {
            return if off + 2 <= pkt.len() {
                Some(off + 2)
            } else {
                None
            };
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

/// Extract all IPv4 `A` and IPv6 `AAAA` answer records from an RFC 1035 DNS response packet.
pub(crate) fn extract_dns_response_records(pkt: &[u8]) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    if pkt.len() < 12 {
        return (v4, v6);
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut off = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, off) else {
            return (v4, v6);
        };
        off = next.saturating_add(4);
        if off > pkt.len() {
            return (v4, v6);
        }
    }
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(pkt, off) else {
            break;
        };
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
            v4.push(Ipv4Addr::new(
                pkt[off],
                pkt[off + 1],
                pkt[off + 2],
                pkt[off + 3],
            ));
        } else if rtype == 28 && rclass == 1 && rdlen == 16 {
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&pkt[off..off + 16]);
            v6.push(Ipv6Addr::from(raw));
        }
        off += rdlen;
    }
    (v4, v6)
}
