namespace krun_net_policy;

enum NetworkMode { Offline, Loopback, Online }

let MAX_DNS_PACKET: i64 = 512;
let MAX_DNS_JUMPS: i64 = 16;
let DNS_HEADER_LEN: i64 = 12;

fn ipv4_be(a: u8, b: u8, c: u8, d: u8) -> u32 {
    return ((a as u32) << 24) | ((b as u32) << 16) | ((c as u32) << 8) | d;
}

fn parse_network_mode(s: const u8[:]) -> NetworkMode, bool {
    if s == "offline" || s == "none" { return .Offline, true; }
    if s == "loopback" { return .Loopback, true; }
    if s == "online" { return .Online, true; }
    return .Offline, false;
}

// Fail-closed private/special-use IPv4 egress classifier (RFC 1918, loopback,
// link-local/IMDS, CGNAT, 0/8, TEST-NET, benchmarking, multicast, reserved).
fn is_blocked_egress_ipv4(ip: u32) -> bool {
    let a = (ip >> 24) & 0xff;
    let b = (ip >> 16) & 0xff;
    let c = (ip >> 8) & 0xff;
    if a == 0 { return true; }
    if a == 10 { return true; }
    if a == 100 && (b >= 64 && b <= 127) { return true; }
    if a == 127 { return true; }
    if a == 169 && b == 254 { return true; }
    if a == 172 && (b >= 16 && b <= 31) { return true; }
    if a == 192 && b == 0 && c == 0 { return true; }
    if a == 192 && b == 0 && c == 2 { return true; }
    if a == 192 && b == 168 { return true; }
    if a == 198 && (b == 18 || b == 19) { return true; }
    if a == 198 && b == 51 && c == 100 { return true; }
    if a == 203 && b == 0 && c == 113 { return true; }
    if a >= 224 { return true; }
    return false;
}

// Fail-closed private/special-use IPv6 egress classifier over full 128-bit space (hi:lo big-endian).
fn is_blocked_egress_ipv6(hi: u64, lo: u64) -> bool {
    if hi == 0 && lo == 0 { return true; }
    if hi == 0 && lo == 1 { return true; }
    let top8 = (hi >> 56) & 0xff;
    let top16 = (hi >> 48) & 0xffff;
    let top32 = (hi >> 32) & 0xffffffff;
    if (top8 & 0xfe) == 0xfc { return true; }
    if (top16 & 0xffc0) == 0xfe80 { return true; }
    if (top16 & 0xffc0) == 0xfec0 { return true; }
    if top8 == 0xff { return true; }
    if top32 == 0x20010db8 { return true; }
    if top32 == 0x20010000 { return true; }
    if hi == 0 && (lo >> 32) == 0x0000ffff {
        return is_blocked_egress_ipv4((lo & 0xffffffff) as u32);
    }
    if hi == 0 && (lo >> 32) == 0 && (lo & 0xffffffff) != 0 {
        return is_blocked_egress_ipv4((lo & 0xffffffff) as u32);
    }
    if hi == 0x0064ff9b00000000 && (lo >> 32) == 0 {
        return is_blocked_egress_ipv4((lo & 0xffffffff) as u32);
    }
    if (hi >> 16) == 0x0064ff9b0001 {
        return is_blocked_egress_ipv4((lo & 0xffffffff) as u32);
    }
    if top16 == 0x2002 {
        return is_blocked_egress_ipv4(((hi >> 16) & 0xffffffff) as u32);
    }
    return false;
}

// Preview port security guard: denies privileged non-HTTP/HTTPS ports (<1024 except 80/443),
// internal krun reserved relay range (4050..=4058), and sensitive local daemon ports.
fn is_allowed_preview_port(port: u16) -> bool {
    if port == 0 { return false; }
    if port < 1024 && port != 80 && port != 443 { return false; }
    if port >= 4050 && port <= 4058 { return false; }
    if port == 2375 || port == 2376 || port == 5432 || port == 6379 { return false; }
    return true;
}

fn ascii_lower(b: u8) -> u8 {
    return if b >= 65 && b <= 90 { b + 32 } else { b };
}

fn eq_ci(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len {
        if ascii_lower(a[i]) != ascii_lower(b[i]) { return false; }
    }
    return true;
}

fn domain_matches_rule(host_raw: const u8[:], rule_raw: const u8[:]) -> bool {
    var hlen = host_raw.len;
    if hlen > 0 && host_raw[hlen - 1] == 46 { hlen -= 1; }
    var rstart: i64 = 0;
    var rlen = rule_raw.len;
    if rlen > rstart && rule_raw[rlen - 1] == 46 { rlen -= 1; }
    if hlen == 0 || rlen <= rstart { return false; }
    var wildcard = false;
    if rlen - rstart >= 2 && rule_raw[rstart] == 42 && rule_raw[rstart + 1] == 46 {
        wildcard = true;
        rstart += 2;
    } else if rule_raw[rstart] == 46 {
        wildcard = true;
        rstart += 1;
    }
    let suffix = rule_raw[rstart..rlen];
    let host = host_raw[..hlen];
    if suffix.len == 0 || host[0] == 46 || suffix[0] == 46 ||
       host[host.len - 1] == 46 || suffix[suffix.len - 1] == 46 { return false; }
    for i in host.len {
        let c = host[i];
        if c <= 32 || c >= 127 { return false; }
        if c == 46 && i + 1 < host.len && host[i + 1] == 46 { return false; }
    }
    for i in suffix.len {
        let c = suffix[i];
        if c <= 32 || c >= 127 { return false; }
        if c == 46 && i + 1 < suffix.len && suffix[i + 1] == 46 { return false; }
    }
    if eq_ci(host, suffix) { return true; }
    if !wildcard { return false; }
    if host.len > suffix.len + 1 && host[host.len - suffix.len - 1] == 46 {
        return eq_ci(host[(host.len - suffix.len)..], suffix);
    }
    return false;
}

fn read_be16(buf: const u8[:], off: i64) -> u16 {
    return ((buf[off] as u16) << 8) | buf[off + 1];
}

fn read_be32(buf: const u8[:], off: i64) -> u32 {
    return ((buf[off] as u32) << 24) | ((buf[off + 1] as u32) << 16) |
           ((buf[off + 2] as u32) << 8) | buf[off + 3];
}

fn read_be64(buf: const u8[:], off: i64) -> u64 {
    return ((read_be32(buf, off) as u64) << 32) | read_be32(buf, off + 4);
}

fn skip_dns_name(pkt: const u8[:], start: i64) -> i64 {
    if start < 0 || start >= pkt.len { return -1; }
    var pos = start;
    var steps: i64 = 0;
    while steps < 128 {
        if pos >= pkt.len { return -1; }
        let tag = pkt[pos];
        if tag == 0 { return pos + 1; }
        let top2 = tag & 0xc0;
        if top2 == 0xc0 {
            if pos + 2 > pkt.len { return -1; }
            return pos + 2;
        }
        if top2 != 0 { return -1; }
        let lab = tag as i64;
        if pos + 1 + lab > pkt.len { return -1; }
        pos += 1 + lab;
        steps += 1;
    }
    return -1;
}

fn dns_reply_has_blocked_ip(pkt: const u8[:], block_private: bool) -> bool {
    if !block_private { return false; }
    if pkt.len < DNS_HEADER_LEN || pkt.len > MAX_DNS_PACKET { return true; }
    let qdcount = read_be16(pkt, 4) as i64;
    let ancount = read_be16(pkt, 6) as i64;
    if qdcount > 16 || ancount > 32 { return true; }
    var pos: i64 = DNS_HEADER_LEN;
    for _ in qdcount {
        let next = skip_dns_name(pkt, pos);
        if next < 0 || next + 4 > pkt.len { return true; }
        pos = next + 4;
    }
    for _ in ancount {
        let next = skip_dns_name(pkt, pos);
        if next < 0 || next + 10 > pkt.len { return true; }
        let rtype = read_be16(pkt, next);
        let rdlen = read_be16(pkt, next + 8) as i64;
        let rdata = next + 10;
        if rdata + rdlen > pkt.len { return true; }
        if rtype == 1 && rdlen == 4 {
            let ip4 = read_be32(pkt, rdata);
            if is_blocked_egress_ipv4(ip4) { return true; }
        } else if rtype == 28 && rdlen == 16 {
            let hi = read_be64(pkt, rdata);
            let lo = read_be64(pkt, rdata + 8);
            if is_blocked_egress_ipv6(hi, lo) { return true; }
        }
        pos = rdata + rdlen;
    }
    return false;
}

fn is_ascii_alnum(c: u8) -> bool {
    return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
}

// Strict dotted-quad IPv4 parser (rejects leading zeroes, overflow >255, trailing chars).
fn parse_ipv4_literal(s: const u8[:]) -> u32, bool {
    if s.len < 7 || s.len > 15 { return 0, false; }
    var ip: u32 = 0;
    var parts: i64 = 0;
    var pos: i64 = 0;
    while pos < s.len {
        if parts >= 4 { return 0, false; }
        let start = pos;
        var val: u32 = 0;
        while pos < s.len && s[pos] != 46 {
            let c = s[pos];
            if c < 48 || c > 57 { return 0, false; }
            if pos > start && s[start] == 48 { return 0, false; }
            val = val * 10 + (c - 48);
            if val > 255 { return 0, false; }
            pos += 1;
        }
        if pos == start || pos - start > 3 { return 0, false; }
        ip = (ip << 8) | val;
        parts += 1;
        if pos < s.len {
            if s[pos] != 46 || pos + 1 >= s.len { return 0, false; }
            pos += 1;
        }
    }
    if parts != 4 { return 0, false; }
    return ip, true;
}

// Validate a dynamic egress allowlist rule ("host" or "host=ipv4").
// Fail-closed: rejects wildcards, control chars, invalid labels, and private/reserved IPs
// (including RFC 1918, loopback, link-local, CGNAT, and 198.18.0.0/15) when block_private is true.
fn validate_egress_grant_rule(rule: const u8[:], block_private: bool) -> bool {
    if rule.len == 0 || rule.len > 270 { return false; }
    var eq: i64 = -1;
    for i in rule.len {
        let c = rule[i];
        if c <= 32 || c >= 127 || c == 44 || c == 47 || c == 92 || c == 34 || c == 39 { return false; }
        if c == 61 {
            if eq >= 0 { return false; }
            eq = i;
        }
    }
    let host = if eq >= 0 { rule[..eq] } else { rule };
    if host.len == 0 || host.len > 253 { return false; }
    var label_len: i64 = 0;
    var dots: i64 = 0;
    for i in host.len {
        let c = host[i];
        if c == 46 {
            if label_len == 0 || host[i - 1] == 45 { return false; }
            dots += 1;
            label_len = 0;
        } else if is_ascii_alnum(c) || (c == 45 && label_len > 0) {
            label_len += 1;
            if label_len > 63 { return false; }
        } else {
            return false;
        }
    }
    if label_len == 0 || host[host.len - 1] == 45 || dots == 0 { return false; }
    if eq >= 0 {
        let pin = rule[(eq + 1)..];
        let ip, ok = parse_ipv4_literal(pin);
        if !ok { return false; }
        if block_private && is_blocked_egress_ipv4(ip) { return false; }
        return true;
    }
    let lit_ip, is_lit = parse_ipv4_literal(host);
    if is_lit && block_private && is_blocked_egress_ipv4(lit_ip) { return false; }
    return true;
}

fn build_dns_refused_reply(req: const u8[:], out: u8[:]) -> i64 {
    if req.len < DNS_HEADER_LEN || out.len < DNS_HEADER_LEN { return -1; }
    let qdcount = read_be16(req, 4);
    var copy_len: i64 = DNS_HEADER_LEN;
    if qdcount == 1 {
        let qend = skip_dns_name(req, DNS_HEADER_LEN);
        if qend > DNS_HEADER_LEN && qend + 4 <= req.len && qend + 4 <= out.len {
            copy_len = qend + 4;
        }
    }
    for i in copy_len { out[i] = req[i]; }
    let rd = req[2] & 0x01;
    out[2] = 0x80 | rd;
    out[3] = 0x80 | 5;
    out[4] = 0;
    out[5] = if copy_len > DNS_HEADER_LEN { 1 } else { 0 };
    for i in 6..12 { out[i] = 0; }
    return copy_len;
}
