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

## Target 4: `crates/krun-vm/src/broker.rs:435-610` (`build_seccomp_x86_64_filter`, `build_seccomp_aarch64_filter`, `eval_seccomp_bpf`)

- **Rule R5 (`seccomp_filter_sound_and_allows_sci_syscalls`)**:
  - Source: `crates/krun-vm/src/broker.rs:330-560` seccomp-bpf denylist policy for untrusted guest sandboxes (`x86_64` and `aarch64`).
  - Built-in checks: no panic, no arithmetic overflow, no out-of-bounds BPF jump target across the **entire unbounded $2^{96}$ `(arch: u32, nr: u32, arg0_lo: u32)` space**.
  - Assertion (both `x86_64` and `aarch64` harnesses):
    - Every reachable execution terminates cleanly inside the BPF program (`eval_seccomp_bpf(...).is_some()`).
    - Any mismatched architecture returns `SECCOMP_RET_KILL_PROCESS`; x32 ABI syscalls (`nr & 0x4000_0000 != 0`) on `x86_64` return `SECCOMP_RET_ERRNO_EPERM`.
    - `clone3` returns `SECCOMP_RET_ERRNO_ENOSYS` so libc/OpenBLAS/Python threads fall back cleanly to `clone`.
    - `clone` with `CLONE_NEWUSER` returns `SECCOMP_RET_ERRNO_EPERM`; `clone` without `CLONE_NEWUSER` returns `SECCOMP_RET_ALLOW`.
    - Dangerous syscalls (`ptrace`, `mount`, `unshare`, `setns`, `bpf`, `io_uring_setup`) return `SECCOMP_RET_ERRNO_EPERM`.
    - Core scientific-computing syscalls (`mmap`, `mprotect`, `madvise`, `shmget`, `shmat`, `futex`, `sched_setaffinity`, `sched_getaffinity`, `memfd_create`) return `SECCOMP_RET_ALLOW`.

## Target 5: `crates/krun-vm/src/broker.rs:620-730` (`is_valid_env_entry`, `has_colon_segment`, `clamp_sci_threads`)

- **Rule R6 (`job_env_validation_sci_segment_and_thread_budget`)**:
  - Source: `crates/krun-vm/src/broker.rs:620-730` child process environment sanitization, `/opt/krun/sci` colon-delimited path deduplication, and BLAS/OpenMP thread budget clamping.
  - Built-in checks: no panic, no arithmetic overflow, no out-of-bounds indexing; all CBMC unwinding assertions verified (`SUCCESS`).
  - Assertion:
    - `env_entry_validation_sound_all_bytes` (all arbitrary `[u8; 8]` key/value slices `0..=8` bytes): returns `true` iff key is non-empty, contains neither `=` nor `\0`, and value contains no `\0`.
    - `sci_colon_segment_and_thread_budget_sound` (all arbitrary ASCII slices `0..=10` bytes + all `u8` thread counts `0..=255`): `has_colon_segment` matches an independent colon-boundary oracle (never false-positives on partial prefixes/suffixes), and `clamp_sci_threads` always returns a value in `1..=64` monotonically.

## Target 6: `crates/tools/src/workspace_io.rs` & `crates/krun-vm/src/workspace_mount.rs` (Binary FUSE Metadata Protocol & Inode Refcounting)

- **Rules R6a–R6g (`bin_meta_fixed_reply_encoders_sound`, `bin_list_entry_bounds_and_roundtrip`, `bin_open_inline_reply_bounds_and_roundtrip`, `fuse_bin_list_decode_wire_safety`, `fuse_inode_nlookup_reserve_rollback_forget_sound`, `fuse_bin_open_inline_decode_wire_safety`, `fuse_inline_handle_slice_bounds_sound`)**:
  - Source: Binary FUSE metadata wire protocol (`BIN_OP_STAT = 0x03`, `BIN_OP_OPEN = 0x04`, `BIN_OP_CLOSE = 0x05`, `BIN_OP_LIST = 0x06`, `BIN_OP_OPEN_INLINE = 0x07`) and unlocked `WorkspaceMount` `readdirplus` `reserve_inode` / `confirm_reserved_inode` / `rollback_reserved_inode` / `forget_inode` + zero-RTT inline RO handle slicing.
  - Built-in checks: no panic, no integer overflow, no out-of-bounds indexing.
  - Assertion:
    - `R6a`: `encode_bin_stat_reply` (27B), `encode_bin_open_reply` (18B), and `encode_bin_close_reply` (10B) preserve exact opcodes, 64-bit request IDs, status codes, sizes, timestamps, and FDs across all symbolic 64-bit values.
    - `R6b`: `append_bin_list_entry` never exceeds `MAX_BIN_LIST_PAYLOAD` (512 KiB), never overflows length arithmetic, and encodes exact kind/size/mtime/name_len fields.
    - `R6c`: `decode_bin_list_header` + `decode_bin_list_next` never panic or overflow on arbitrary wire slices up to 48 bytes (short header, anti-prealloc DoS count, truncated entry/name, invalid kind, trailing bytes, 0-, 1-, and 2-entry lists).
    - `R6d`: `WorkspaceMount` reserve -> confirm/rollback -> forget sequences maintain exact `nodes` / `path_to_inode` / `lookups` bijection with zero inode leaks.
    - `R6e`: `encode_bin_open_inline_header` (19B) enforces `len <= MAX_INLINE_OPEN_BYTES` (64 KiB, rejecting oversize payloads with `InvalidInput`) and preserves exact opcodes, IDs, flags, lengths, and fallback FDs across all 64-bit values.
    - `R6f`: `decode_bin_open_inline_header` never panics on arbitrary 19-byte wire headers, enforces `len <= MAX_INLINE_OPEN_BYTES`, rejects fallback FDs colliding with `INLINE_FD_BIT` (`1 << 63`), and rejects invalid opcodes/flags.
    - `R6g`: `slice_inline_file` never panics or overflows across all 64-bit offsets and 32-bit read sizes, returning exact in-bounds slices (`<= size` and `<= data.len()`).

## Target 7: `crates/krun-vm/src/net_nat.rs` (`VirtioDevice::transmit` Adaptive Backpressure & Fair Per-Flow Budget)

- **Rule R7 (`nat_tx_wire_backpressure_and_flow_budget_sound`)**:
  - Source: `crates/krun-vm/src/net_nat.rs` `effective_tx_backpressure` (`[256 KiB, 2 MiB]`), `MAX_TX_WIRE_BACKPRESSURE` (2 MiB), and `MAX_FLOW_READ_PER_TURN` (128 KiB).
  - Built-in checks: no panic, no arithmetic overflow across all `usize` `(link_sndbuf, tx_len, tx_off, flow_read_total, avail)`.
  - Assertion: `effective_tx_backpressure(link_sndbuf)` always clamps into `[256 KiB, 2 MiB]` (defaulting to `2 MiB` when `0`); whenever `tx_len - tx_off >= bp`, `transmit()` refuses new egress tokens (`!allow_tx`), and per-flow read slicing never exceeds `MAX_FLOW_READ_PER_TURN`.

## Target 8: `crates/krun-vm/src/native.rs` (`compute_root_ext4_size_bytes`)

- **Rule R8 (`ext4_template_size_calc_sound`)**:
  - Source: `crates/krun-vm/src/native.rs` cached read-only `rootfs.ext4` template image sizer (`[64 MiB, 4 GiB]`, 16 MiB-aligned, `>= 64 MiB` headroom).
  - Built-in checks: no panic, no arithmetic overflow across all arbitrary 64-bit `dir_bytes: u64`.
  - Assertion: output is always within `[64 MiB, 4 GiB]`, always a multiple of `16 MiB`, and guarantees `>= dir_bytes + 64 MiB` whenever unclipped by the 4 GiB cap.

## Target 9: `crates/krun-vm/src/net_nat.rs` (`is_forwardable_guest_port`, `BrokerPortSnooper::step_frames`)

- **Rule R9a (`forwardable_guest_port_policy_sound`)**:
  - Source: `crates/krun-vm/src/net_nat.rs:1793-1799` automatic host loopback preview filter backing E2B `sandbox.getHost(port)` and `BrokerPortForwarder`.
  - Built-in checks: no panic, no arithmetic overflow across the full unbounded 16-bit `u16` port space (`0..=65535`).
  - Assertion: all privileged ports (`< 1024`) and all sensitive host-service / internal relay ports (`2375, 2376, 3389, 4050, 4055, 4056, 5432, 5900, 6379, 9222, 9229, 11434, 27017`) return `false`; all other unprivileged ports return `true`.
- **Rule R9b (`port_snooper_frame_state_machine_sound`)**:
  - Source: `crates/krun-vm/src/net_nat.rs:1711-1800` zero-allocation O(1)-skip broker frame snooper (`step_frames`) extracting `guest_ports` without buffering large payloads.
  - Built-in checks: no panic, no integer overflow, no out-of-bounds slice access across arbitrary two-chunk splits (`0..=4` bytes each, covering all split 4-byte BE header alignments `1+3`, `2+2`, `3+1`, zero-length frames, complete frame delivery `1..=4096`, and oversized `len > 4096` frames).
  - Assertion: every delivered frame satisfies `1 <= payload_bytes <= 4096`; after every chunk, `hdr_len < 4`, `expected <= 4096`, `payload_len <= expected`, and whenever `skip_remaining > 0`, `expected == 0 && payload_len == 0`.

## Target 10: `crates/krun-vm/src/protocol.rs` (`validate_broker_lease_id`, `validate_guest_mount_path`, `validate_cache_subdir`)

- **Rule R10a (`broker_lease_id_validation_sound`)**:
  - Source: `crates/krun-vm/src/protocol.rs:327-341` security validator guarding host-workspace FUSE lease IDs across `krun-vm`, `krun-guest`, and E2B `workspaceDir` mounts.
  - Built-in checks: no panic, no arithmetic overflow, no out-of-bounds slice access across arbitrary ASCII slices up to 8 bytes (`0..=8`) plus the explicit 65-byte oversize boundary.
  - Assertion: every accepted `lease_id` satisfies `1 <= len <= 64`, consists solely of ASCII `[A-Za-z0-9._-]`, contains no adjacent `".."` traversal pair, no slashes, and no control/NUL bytes; a 65-byte input is rejected.
- **Rule R10b (`guest_mount_and_cache_subdir_validation_sound`)**:
  - Source: `crates/krun-vm/src/protocol.rs:344-373` security validators guarding guest mount paths (`/mnt/...`) and ext4 cache subdirectories.
  - Built-in checks: no panic, no arithmetic overflow, no out-of-bounds slice access across arbitrary ASCII inputs (`0..=11` bytes for mount paths, `0..=6` bytes for cache subdirs) plus explicit 257-byte and 129-byte oversize boundaries.
  - Assertion: every accepted guest mount path starts with `"/mnt/"`, has `len <= 256`, contains no control/DEL bytes (`< 0x20` or `== 0x7f`), and contains no `".."` path segment; every accepted cache subdir satisfies `1 <= len <= 128`, has no leading/trailing `'/'`, no `'\\'`, no control/DEL bytes, and no empty/`"."`/`".."` segments; oversize inputs are rejected.

## Target 11: `crates/krun-vm/src/native_windows_pe.rs` (`parse_pe_layout`)

- **Rule R11a (`pe_layout_parser_wire_safety_x64_and_arm64`)**:
  - Source: `crates/krun-vm/src/native_windows_pe.rs:33-115` PE32+ Authenticode signing-content layout parser supporting both Windows x64 (`IMAGE_FILE_MACHINE_AMD64 = 0x8664`) and Windows ARM64 (`IMAGE_FILE_MACHINE_ARM64 = 0xAA64`) DLLs/EXEs. (Not approved by a human; derived directly from `native_windows_pe.rs` and Microsoft PE/COFF Authenticode spec.)
  - Built-in checks: no panic, no integer overflow, no out-of-bounds slice access across unbounded `u64` `pe_offset` and `file_size`, full 24-byte symbolic COFF header, and all symbolic optional-header fields read by `parse_pe_layout`.
  - Assertion: every accepted `PeLayout` satisfies `layout.machine == expected_machine`, `layout.checksum_offset + 4 <= layout.security_dir_offset`, `layout.security_dir_offset + 8 <= layout.body_size <= file_size`, `layout.pad_bytes < 8`, and `(layout.body_size + layout.pad_bytes) % 8 == 0`; whenever a certificate table is present (`cert_off != 0 || cert_len != 0`), `layout.body_size < file_size`, `layout.body_size % 8 == 0`, and `layout.pad_bytes == 0`.
- **Rule R11b (`pe_layout_rejects_cross_arch_and_type_confusion`)**:
  - Source: `crates/krun-vm/src/native_windows_pe.rs:41-100` cross-architecture (`x64` vs `ARM64`), DLL/EXE characteristic bit (`0x2000`), and certificate-EOF span enforcement.
  - Built-in checks: no panic, no integer overflow across all symbolic inputs.
  - Assertion: any cross-architecture header (`x64` given `ARM64` or `ARM64` given `x64`), any DLL/EXE characteristic mismatch (`is_dll != expect_dll`), or any non-zero Authenticode certificate span whose `offset + length != file_size` is strictly rejected (`Err`).

## Target 12: `crates/krun-vm/src/ssh_agent.rs` (`parse_frame_header`, `classify_client_message`, `validate_ssh_agent_endpoint`)

- **Rule R12a (`ssh_agent_opcode_policy_fail_closed_full_range`)**:
  - Source: `crates/krun-vm/src/ssh_agent.rs:51-77` RFC draft-miller-ssh-agent frame header parser and fail-closed opcode policy guarding host SSH Agent forwarding over `vsock:4058`. (Derived directly from `ssh_agent.rs` and RFC draft-miller-ssh-agent.)
  - Built-in checks: no panic, no arithmetic overflow, no out-of-bounds access across the full unbounded `u32` `msg_len` (`0..=u32::MAX`) and full unbounded `u8` `opcode` (`0..=255`).
  - Assertion: `parse_frame_header(msg_len.to_be_bytes())` returns `Some(len)` iff `1 <= msg_len <= MAX_SSH_AGENT_MSG` with `len == msg_len as usize`; `classify_client_message(msg_len, opcode) == Allow` iff `1 <= msg_len <= MAX_SSH_AGENT_MSG` and `opcode` is `11` (`REQUEST_IDENTITIES`) or `13` (`SIGN_REQUEST`); all other opcodes with valid length return `RejectFailure`; zero or oversized lengths (`msg_len == 0 || msg_len > MAX_SSH_AGENT_MSG`) always return `ProtocolError`.
- **Rule R12b (`ssh_agent_endpoint_validation_cross_platform_sound`)**:
  - Source: `crates/krun-vm/src/ssh_agent.rs:88-127` cross-platform host SSH Agent endpoint validator (Unix `$SSH_AUTH_SOCK` absolute path and Windows `\\.\pipe\<name>` named pipe). (Derived directly from `ssh_agent.rs`.)
  - Built-in checks: no panic, no integer overflow, no out-of-bounds slice access across symbolic `is_windows: bool` and arbitrary ASCII slices up to 14 bytes (`0..=14`, covering `"auto"`, `\\.\pipe\a`, `\\.\pipe\..`, `\\.\pipe\a\b`, `"/a/../b"`, `"/a/"`, control/NUL bytes, whitespace ends) plus the explicit 257-byte oversize boundary.
  - Assertion: every accepted `Ok(ep)` satisfies `1 <= ep.len() <= MAX_ENDPOINT_BYTES`, has no leading/trailing ASCII whitespace, and contains no control/DEL bytes (`< 0x20` or `== 0x7f`); for non-`"auto"` Unix endpoints, `ep` starts with `'/'`, does not end with `'/'`, and contains no `".."` path segment; for non-`"auto"` Windows endpoints, `ep` starts with `"\\\\.\\pipe\\"` and the pipe suffix is non-empty with no `'/'`, `'\\'`, or `".."`; 257-byte inputs are rejected on both platforms.
