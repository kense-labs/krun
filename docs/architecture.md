# krun Architecture

## Process & Trust Boundaries

```
Host OS (Windows x64 WHP / macOS arm64 HVF / Linux KVM)
├── krun (CLI / krun.control.v1 control server / support-bundle / SDKs: Rust, TypeScript, Python)
├── krun-vm (native libkrun VMM worker + KRUN_POLICY_FILE lock + KRUN_AUDIT_LOG JSONL + smoltcp NAT & firewall + auto port forwarder)
├── krun-vm native-workspace-io (cross-platform capability-gated host workspace lease server; owner-only 0600 / NTFS DACL sockets)
└── Private vsock mux (ports 4050–4056)
      │
      ▼
Linux MicroVM Guest (libkrunfw kernel + minimal rootfs)
└── krun-guest (PID 1 init + warm execution broker + FUSE workspace mounts)
      ├── 16-slot cgroup2 (/sys/fs/cgroup/krun-slot-*)
      ├── Per-job namespaces: PID (hidepid), Mount (MS_PRIVATE + RO locks), Net (online/loopback/offline)
      ├── Privilege drop: uid=2000, empty groups, NoNewPrivs=1, RLIMIT_NOFILE<=4096, RLIMIT_FSIZE, seccomp-bpf (x86_64 & aarch64)
      └── Sparse ext4 cache volume (--cache-block -> $KRUN_CACHE_ROOT or /var/lib/krun/caches)
```

## Cold-Start Fast Path & Runtime Bundle Verification

- **Single-process cold boot (`krun-vm machine broker --name <vm> --start`)**: Starts the microVM in-process if stopped and uses a single fused `OpenBroker` + `clock_sync` handshake over `vsock:4050` across Windows WHP, macOS HVF, and Linux KVM (consumed directly by `krun-client::BrokerClient` and `backend-vm`).
- **Deterministic sealing (`krun-vm bundle seal --dir <dir> [--chunk-mib 16]`)**: Generates `bundle.json` for both Windows (`krun.native-windows-runtime.v1` with optional parallel chunk hashes) and Unix (`krun.native-runtime.v1`).
- **Windows WHP runtime sealing (`bundle.json`)**:
  - `krun.dll` and `libkrunfw.dll` are verified in parallel via Authenticode-normalized PE SHA-256 (`native_windows_pe.rs`, 256 KiB L2-hot buffers), overlapped with `rootfs.ext4` verification.
  - Optional `rootfs_chunk_bytes`/`rootfs_chunk_sha256` and `private_state_chunk_bytes`/`private_state_chunk_sha256` fields in `bundle.json` enable up to 12-thread parallel chunk verification over a single `FILE_FLAG_OVERLAPPED | FILE_SHARE_READ` handle (`nNumberOfLinks == 1`, per-thread `OVERLAPPED` reads without reopening the file). `bundle seal` hashes `rootfs.ext4` and `private-state.ext4` concurrently (and hashes the decompressed ext4 stream for `.ext4.gz` inputs).
  - Raw `machine create` hashes while copying in a single 4 MiB streaming pass (`HashingReader`), avoiding a full disk read-back.
  - Worker spawn uses `CREATE_NO_WINDOW | CREATE_SUSPENDED` with a single metadata `fsync`, a scoped `timeBeginPeriod(1)` 1 ms `WaitForSingleObject` readiness wait, and a fused `OpenBroker` + `clock_sync` handshake.
  - Set `KRUN_VM_BOOT_TRACE=1` to emit per-phase boot latency diagnostics to stderr.
- **Cross-platform preflight diagnostics**: `krun-vm native-probe [--hypervisor-only | --diagnostics]` (Windows WHP, macOS HVF, Linux KVM), `krun-vm native-enable-whp` (Windows WHP), and `krun support-bundle [--out <path>]` (redacted host diagnostics JSON).
- **Unix (macOS HVF / Linux KVM) runtime sealing & networking**: `boot()` verifies `libkrun` / `libkrunfw` / `krun-guest` in parallel with 256 KiB buffers and polls readiness at 500 µs intervals; repeated `machine create` calls clone the pre-unpacked rootfs via APFS `clonefile` (macOS) or `cp --reflink=auto` (Linux), while `--private-block` prefers native `mkfs.ext4` before falling back to Docker. Shared `net_nat.rs` drives `virtio-net` over a private `UnixStream::pair()` with `VIRTIO_NET_F_GUEST_CSUM | GUEST_TSO4` 65,000 B jumbo MTU, 1 MiB TCP windows (`tcp_rmem = 1 MiB`), zero-copy TX wire framing with 64-bit word-folded IPv4 TCP checksums, IPv4 `A` + IPv6 `AAAA` DNS-rebinding scrubbing, DoT TCP/853 blocking, and automatic dual-stack `BrokerPortForwarder`.
- **Enterprise governance & host IPC hardening**: Fail-closed `KRUN_POLICY_FILE` host ceilings (`max_memory_mib`, `max_cpus`, `allow_online_network`, `require_block_private`, `required_egress_allow_domains`, `denied_host_mount_prefixes`) enforced at create/start/broker/boot; structured redacted JSONL audit logging (`KRUN_AUDIT_LOG`, `krun.audit.v1`); Unix atomic `0600` socket creation + `(dev, ino, ctime)` pinning; Windows protected owner-only NTFS DACL (`D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)`). See [threat-model.md](threat-model.md), [operations.md](operations.md), and [protocol-compatibility.md](protocol-compatibility.md).

## Vsock Port Map

| Port | Channel | Direction |
| --- | --- | --- |
| `4050` | Control & Warm Broker RPC (4-byte BE length-prefixed JSON frames) + Reverse TCP Tunnels | Host ↔ Guest |
| `4051` | Host Tools / Workspace FUSE I/O (`--host-tools-endpoint`) | Guest → Host |
| `4052` | Service Channel 1 (`--core-agent`) | Host ↔ Guest |
| `4053` | Service Channel 2 (`--core-broker`) | Host ↔ Guest |
| `4054` | Host Extension Channel (`/run/krun/host-ext.sock`) | Guest → Host |
| `4056` | Egress HTTP Proxy Relay (`--egress-proxy-endpoint`, supports `@<addr-file>`) | Guest → Host |

## Warm Broker RPC Operations (`krun-vm machine broker --name <vm> [--start]`)

Machine-readable schema: [contracts/broker-rpc.schema.json](../contracts/broker-rpc.schema.json). Compatibility contract: [protocol-compatibility.md](protocol-compatibility.md). Official SDKs: Rust (`crates/krun-client`), TypeScript/Node.js (`sdks/typescript`), Python sync & `asyncio` (`sdks/python`).

| Operation | Description |
| --- | --- |
| `health` | Returns guest RSS, open FD count, active workspace mounts, uptime, and cache disk free space |
| `clock_sync` | Synchronizes guest wall clock (`CLOCK_REALTIME`) from host epoch milliseconds |
| `mount_workspace` / `unmount_workspace` | Dynamically mounts/unmounts a capability-token-authenticated host directory over FUSE |
| `broker_exec` | Runs one-shot command in isolated cgroup2/namespace/seccomp slot with streaming stdout/stderr and timeout/cancellation |
| `broker_cancel` | Sends `SIGKILL` to an active job's cgroup process tree |
| `session_open` / `session_stdin` / `session_resize` / `session_signal` | Long-lived interactive pipe or PTY session |
| `service_start` / `service_logs` / `service_stop` / `service_list` | Cross-turn managed background services with auto-eviction of stopped entries |
| `reclaim` | Asynchronous LRU cache pruning (skipping active leases and persistent tool dirs), `drop_caches=3`, and `FITRIM` hole-punching |
| `shutdown` | Gracefully tears down active sessions, leases, and broker loop |

## Block Volumes

- `--ro-block <HOST_IMG>:<GUEST_PATH>:<FSTYPE>`: Mounted `MS_RDONLY|MS_NOSUID|MS_NODEV` at boot and automatically locked read-only inside every job's mount namespace.
- `--cache-block <HOST_IMG>:<GUEST_PATH>`: Writable sparse ext4 cache volume automatically detected by the broker for `.tmp`, per-workspace `ext4CacheSubdirs` bind-mounts (`ws-<hash>`), lock-guarded `.reclaiming` LRU eviction, and `FITRIM`.

## Formal Verification Artifacts

- **TLA+ / TLC specs (`specs/tla/`)**: `FuseBulkBarrier.tla` (4-thread FUSE-over-vsock bulk flow-control barrier) and `BrokerLeaseReclaim.tla` (`Arc<MountedLease>` pinning, atomic `.reclaiming` LRU eviction, `broker_cancel`, and cgroup slot pool), each code-anchored (`file:line@commit`) and SHA-256 frozen (`.frozen`).
- **Rust Kani / CBMC proofs (`verification/bmc-rules.md`)**: 12 `#[kani::proof]` harnesses inside `crates/krun-vm/src/net_nat.rs` and `crates/tools/src/workspace_io.rs` covering `is_blocked_egress_ipv6` (full $2^{128}$ space), RFC 1035 DNS wire parsers (`0..=32` bytes + exact `A`/`AAAA`), and base64 codecs (`0..=9` byte roundtrip + `0..=12` byte strict decode).
