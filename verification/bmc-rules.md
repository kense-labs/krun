# Bounded Model Checking Rules (`krun`)

Base commit: `d349372c66c01bc5958e96ed0217ac0e954862a7`
Approved by user via `/goal 按规划完成优化和端到端测试`.

## Target 1: `crates/krun-vm/src/net_nat.rs:92-122` (`is_blocked_egress_ipv6`)

- **Rule R1 (`ipv6_private_and_embedded_v4_blocked`)**:
  - Source: `crates/krun-vm/src/net_nat.rs:90-91` doc comment ("Returns `true` if an IPv6 address resolves to loopback, private/ULA, link-local, multicast, or an embedded private IPv4 address (IPv4-mapped / NAT64 / 6to4)") and `README.md` L3/DNS egress firewall spec.
  - Built-in checks: no panic, no arithmetic overflow, no out-of-bounds indexing over the entire 128-bit `[u8; 16]` IPv6 address space (bound: none, full range).
  - Assertion:
    - Any loopback (`::1`), unspecified (`::`), multicast (`ff00::/8`), ULA (`fc00::/7`), link-local (`fe80::/10`), or deprecated site-local (`fec0::/10`) address returns `true`.
    - Any IPv4-mapped (`::ffff:a.b.c.d`), IPv4-compatible (`::a.b.c.d`), NAT64 (`64:ff9b::a.b.c.d`), or 6to4 (`2002:aabb:ccdd::`) address returns `true` whenever `is_blocked_egress_ip(Ipv4Addr::new(a, b, c, d))` is `true`, and returns `false` when the embedded IPv4 is public (except IPv4-compatible `::0.0.0.0` / `::0.0.0.1` which are unspecified/loopback).
  - Open cases left by source: RFC 6666 discard (`100::/64`), documentation (`2001:db8::/32`), Teredo (`2001:0000::/32`), and RFC 8215 local-use NAT64 (`64:ff9b:1::/48`) are not explicitly listed in the doc comment.

## Target 2: `crates/krun-vm/src/net_nat.rs:207-313` (`build_dns_refused_reply`, `extract_dns_response_records`)

- **Rule R2 (`dns_refused_reply_wire_safety_and_header`)**:
  - Source: `crates/krun-vm/src/net_nat.rs:206` ("Build a valid RFC 1035 DNS `REFUSED` (RCODE=5) reply mirroring the client's query header & question") and RFC 1035 Section 4.1.1.
  - Built-in checks: no panic, no overflow, no out-of-bounds slice access for any arbitrary byte slice of length `0..=24` (12-byte RFC 1035 header + up to 12-byte question section).
  - Assertion: whenever `Some(reply)` is returned:
    - `12 <= reply.len() && reply.len() <= query.len()`
    - `reply[0..2] == query[0..2]` (transaction ID preserved)
    - `(reply[2] & 0x80) == 0x80` (`QR = 1`, response bit set)
    - `(reply[2] & 0x01) == (query[2] & 0x01)` (`RD` bit preserved)
    - `(reply[3] & 0x0f) == 5` (`RCODE = 5`, `REFUSED`)
    - `reply[6..12] == [0; 6]` (`ANCOUNT = NSCOUNT = ARCOUNT = 0`).
  - Open cases left by source: malformed reserved label types (`0x40`/`0x80` in the high 2 bits) in a question name.

- **Rule R3 (`dns_response_records_safety_and_exact_extract`)**:
  - Source: `crates/krun-vm/src/net_nat.rs:262-274` ("Extract all IPv4 `A` / IPv6 `AAAA` answer records from an RFC 1035 DNS response packet") and `README.md` DNS-rebinding scrubber spec.
  - Built-in checks: no panic, no overflow, no out-of-bounds slice access on any arbitrary wire packet up to `32` bytes (including truncated headers, pointer loops `0xC0 0x0C`, oversized `qdcount`/`ancount`, and oversized `rdlen`).
  - Assertion (separate exact-extraction harness): on any valid single-question, single-`A` (or single-`AAAA`) RFC 1035 answer with compressed QNAME pointer (`0xC0 0x0C`), `extract_dns_response_records` returns `[expected_v4]` (or `[expected_v6]`) without dropping the record.

## Target 3: `crates/tools/src/workspace_io.rs:616-674` (`encode_b64`, `decode_b64`)

- **Rule R4 (`b64_roundtrip_and_strict_decode`)**:
  - Source: `crates/tools/src/workspace_io.rs:616-674` and `workspace_io_b64_round_trips_256k_chunks_and_rejects_oversized` (`workspace_io.rs:681`) — RFC 4648 standard base64 codec for untrusted guest FUSE I/O payloads.
  - Built-in checks: no panic, no overflow, no out-of-bounds indexing.
  - Assertion:
    - Roundtrip harness (`len <= 9`, covering all `len % 3` classes `0, 1, 2` across multiple 3-byte blocks): `decode_b64(&encode_b64(data)) == Ok(data)`.
    - Arbitrary decoder harness (`len <= 12` ASCII bytes): `decode_b64` never panics; any input with `len % 4 != 0` returns `Err`; any valid decoded output length equals `(len / 4) * 3 - pad_count` (where `pad_count` is `0`, `1`, or `2` trailing `=` bytes).
  - Open cases left by source: non-canonical non-zero trailing pad bits (RFC 4648 Section 3.5) are not rejected by `decode_b64`.
