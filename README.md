<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kense-mark-dark.svg">
  <img src="docs/logo/kense-mark-light.svg" alt="Kense mark for krun" width="96" height="96">
</picture>

# krun

[![Release](https://img.shields.io/badge/release-v1.1.0-0A7E3A.svg)](https://github.com/kense-labs/krun/releases/tag/v1.1.0)
[![CI](https://github.com/kense-labs/krun/actions/workflows/ci.yml/badge.svg)](https://github.com/kense-labs/krun/actions/workflows/ci.yml)
[![Formal Verification](https://github.com/kense-labs/krun/actions/workflows/formal-verify.yml/badge.svg)](https://github.com/kense-labs/krun/actions/workflows/formal-verify.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.88%2B%20(2024)-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20WHP%20%7C%20macOS%20HVF%20%7C%20Linux%20KVM-394DF2.svg)](#core-architecture)

English · [简体中文](README.zh-CN.md)

[Why krun](#why-krun) · [Architecture](#core-architecture) · [Formal Verification](#formal-verification) · [Performance](#measured-performance) · [Windows Engineering](#windows-engineering) · [Isolation & Networking](#isolation-and-networking) · [Workspace](#workspace-layout) · [Install](#install) · [Quick Start](#quick-start) · [Build & Test](#build-and-test)

`krun` is a cross-platform Linux microVM sandbox runtime written in Rust on [`libkrun`](https://github.com/containers/libkrun) (Windows WHP, macOS Apple Silicon HVF, and Linux KVM). It delivers hardware-isolated, sub-second Linux execution environments for AI agents, developer tooling, and untrusted workloads—with zero WSL, zero Docker Desktop, and zero virtual network drivers.

## Why krun

- **True hardware isolation with zero runtime bloat**: Boots sealed Linux microVMs directly on native Windows x64 WHP, macOS Apple Silicon HVF, and Linux KVM. No WSL2, no Docker daemon, no background PowerShell, no TAP/TUN drivers, and no Windows Firewall dialogs.
- **Sub-second cold boot, millisecond warm execution & fast teardown**: Single-process fused `krun-vm machine broker --start --image ... --inline-workspace-io --ephemeral` combines parallel bundle verification (4 MiB Unix / 16 MiB Windows chunk SHA-256 + overlapped Linux `libkrunfw`/`libkrun` `dlopen`), zero-copy rootfs (`overlayfs` over read-only shared `virtiofs` template on macOS; cached read-only `rootfs.ext4` + sparse `root-upper.ext4` / `tmpfs` `overlayfs` on Linux KVM with **0 `virtiofs` VM exits**; QCOW2 Overlay over 256 MiB sealed ext4 on Windows), in-process dynamic workspace-io FUSE server, in-process VMM (Windows WHP / Linux KVM), `clock_sync`, and zero-fork `guestTools` probing into **one process** — reaching full FUSE-mounted first command in **152.7 ms** (min, P50 **157.6 ms**) on macOS HVF, **221.3 ms** (min, P50 **238.2 ms**) on Linux KVM, and **376.4 ms** (min, P50 **383.7 ms**) on Windows 11 WHP (with enterprise EDR active; optional `warmup()` delivers **9.8–34.4 ms** perceived first command; ephemeral `dispose()` tears down in **2.2–3.4 ms** macOS / **31.9–33.6 ms** Linux / **145.5 ms** Windows). A 16-slot persistent `cgroup2` warm pool using single-syscall `clone3(CLONE_INTO_CGROUP|CLONE_PIDFD)`, reusable worker threads, and per-slot pinned offline netns runs fully isolated jobs at **P50 1.04–1.30 ms** across **all three platforms** (macOS **1.04–1.23 ms** · Windows **1.18–1.31 ms** · Linux KVM **1.26 ms**, min **1.11 ms**, `health` RTT **0.27–0.30 ms**) with per-job PID/mount/net namespaces, `RLIMIT_FSIZE` disk write caps, and native `x86_64`/`aarch64` `seccomp-bpf`.
- **Cross-platform pure-Rust jumbo-MTU networking & automatic `localhost` preview**: Embeds a shared pure-Rust `smoltcp` userspace NAT (`VIRTIO_NET_F_GUEST_CSUM | GUEST_TSO4`, 65,000 B `eth0` MTU, static gateway ARP pre-seeding, 512 KiB guest `tcp_rmem`, zero-copy TX wire framing with adaptive socket-buffer backpressure (`SO_SNDBUFFORCE`/`SO_RCVBUFFORCE` on Linux, `[256 KiB, 2 MiB]`) + 128 KiB fair per-flow pacing, reusable `poll` sets, 64-bit word-folded IPv4 TCP checksums, and 1 MiB TCP windows + Linux `TCP_QUICKACK`: **663.0 MB/s 1-flow · 962.7 MB/s 8-flow** on Windows · **1,141.8–1,384.6 MB/s 1-flow · 1,017.7 MB/s 8-flow** on macOS · **1,236.8 MB/s 1-flow · 1,294.4 MB/s 8-flow** on Linux KVM), an L3/DNS egress firewall (IPv4 `A` + IPv6 `AAAA` DNS-rebinding protection, SSRF & DoT TCP/853 blocking, domain allow/deny rules), kernel-enforced `online` / `loopback` / `offline` modes, and event-driven dual-stack `127.0.0.1` / `[::1]` host preview (**144.0 MB/s** on Windows · **603.3 MB/s** on macOS · **177.7–229.2 MB/s** on Linux KVM under 8-way concurrency).
- **High-throughput capability-gated workspace I/O & multi-language SDKs**: Streams 1 MiB binary FUSE-over-vsock frames + binary metadata opcodes (`STAT`/`OPEN`/`CLOSE`/`LIST` + zero-RTT `BIN_OP_OPEN_INLINE` for `<= 64 KiB` read-only files, `readdirplus`, `FUSE_PARALLEL_DIROPS`, lock-free host RPCs, Win32 handle-relative `GetFileInformationByHandleEx` EDR bypass, and per-command `--inval-pipe` zero-staleness cache flush) over a 4-thread full-duplex pipelined transport (pooled `AsyncUnixWriter` + `writev` batching eliminating 1 MiB glibc TLB shootdowns, 2 MiB `AF_VSOCK` window, 2 MiB BDI `read_ahead_kb`, and `FOPEN_KEEP_CACHE` + `--ro-ttl-ms` / `--rw-ttl-ms`) with dynamic hot-mount leases (`native-workspace-io`, owner-only `0600` Unix sockets / protected NTFS DACL on Windows) and per-file read-only locks (**244.7–255.0 MB/s write · 408.9 MB/s read · 62.0 ms `ls -la 500`** on Windows · **889.0–1,038.7 MB/s write · 1,554.4–2,246.1 MB/s read · 33.3 ms `ls -la 500`** on macOS · **252.0–375.3 MB/s write · 579.5–661.7 MB/s buffered read · 41.4–57.6 ms `ls -la 500`** on Linux KVM), backs scratch/package caches with sparse ext4 volumes and online `FITRIM`, and ships official zero-bloat SDKs for **Rust** (`crates/krun-client`), **TypeScript/Node.js** (`sdks/typescript` with O(N) `FrameAccumulator` and bounded `collectOutput: false` streaming), and **Python 3.9+ sync/`asyncio`** (`sdks/python`) backed by a frozen `v1` protocol contract ([docs/protocol-compatibility.md](docs/protocol-compatibility.md)).
- **AI harness & zero-copy scientific computing ready**: Ships the drop-in [DeepSeek Harness (`@kense-labs/dsh-krun`)](docs/guides/deepseek-harness.md) adapter, a reproducible immutable `--ro-block` Scientific Computing Pack (`/opt/krun/sci`: OpenBLAS, LAPACK, NumPy, SciPy, Pandas, Matplotlib, scikit-learn, SymPy, statsmodels, h5py, `uv`, per-job private `/dev/shm`, and `MS_RDONLY` tamper protection delivering **144–290 GFLOPS** `DGEMM(1024)`), and a persistent `KrunPythonWorker` keeping NumPy/SciPy warm across turns (**0.50–1.19 ms** 256×256 matmul, **150×–350×** faster than subprocess startup).
- **Enterprise governance, observability & supply-chain verification**: Enforces fail-closed host policy ceilings via `KRUN_POLICY_FILE`, emits structured secret-redacted JSONL audit events via `KRUN_AUDIT_LOG` (`krun.audit.v1`), provides cross-platform `krun-vm native-probe --diagnostics` and `krun support-bundle`, runs continuous `cargo-fuzz` + `cargo-deny` + automated TLA+/Kani CI workflows, and documents security boundaries and SRE procedures in [SECURITY.md](SECURITY.md), [docs/threat-model.md](docs/threat-model.md), and [docs/operations.md](docs/operations.md).
- **Formally verified concurrency & security parsers**: Core concurrency protocols are exhaustively model-checked with **TLA+ / TLC** (`specs/tla/`, 6 specs, 0 deadlocks, 100% action coverage, 28/28 `able-to-fail` mutants verified), and untrusted network/storage/sandbox boundaries are mathematically verified with **Rust Kani / CBMC** (25/25 harnesses `VERIFIED` across `krun-vm`, `krun-guest`, and `tools` — including exhaustive verification across all $2^{128}$ IPv6 egress addresses, all $2^{96}$ `x86_64`/`aarch64` `seccomp-bpf` syscall tuples, binary FUSE metadata & `BIN_OP_OPEN_INLINE` codecs, inode `nlookup` accounting, adaptive NAT backpressure pacing, and `rootfs.ext4` sizing).

## Core architecture

[![krun core architecture. Multi-language SDKs and enterprise policy/audit governance connect to hardware-isolated Linux microVMs via libkrun (WHP/HVF/KVM), with a 16-slot cgroup2 clone3 warm broker, FUSE-over-vsock workspace mounts, 65 KB jumbo-MTU pure-Rust smoltcp NAT, A+AAAA DNS/DoT firewall, and 5 TLA+ specs / 21 Kani BMC proofs.](docs/diagrams/core-architecture.png)](docs/diagrams/svg/core-architecture.svg)

Select the diagram to open the editable SVG source.

`krun` separates host orchestration from untrusted Linux execution across a hardware virtualization boundary and private `vsock` channels (`4050–4056`):

- **Host VMM & Bridges (`krun-vm`)** manages VM lifecycle, deterministic bundle sealing (`krun-vm bundle seal`), enterprise policy enforcement (`KRUN_POLICY_FILE`), redacted JSONL audit logging (`KRUN_AUDIT_LOG`), dynamic workspace FUSE leases (`native-workspace-io`), shared pure-Rust `smoltcp` `virtio-net` NAT + L3/DNS/DoT firewall (`net_nat.rs`), automatic dual-stack loopback preview forwarding (`127.0.0.1` and `[::1]`), single-process cold-boot broker (`krun-vm machine broker --start`), reverse preview tunnels (`krun-vm machine forward`), and cross-platform hypervisor probes (`krun-vm native-probe [--diagnostics]`) across Windows WHP, macOS HVF, and Linux KVM (plus `krun-vm native-enable-whp` on Windows).
- **Guest Init & Warm Broker (`krun-guest`)** runs as Linux PID 1 inside the microVM (single static `musl` binary for `x86_64` and `aarch64`). It mounts `--ro-block` and `--cache-block` volumes, pins a zero-internet loopback network namespace (`/run/krun-loopback-netns`), serves dynamic FUSE workspace mounts over binary `vsock` frames, and schedules isolated jobs across a 16-slot `cgroup2` warm pool with `RLIMIT_FSIZE` quotas and architecture-native `seccomp-bpf`.
- **SDKs, Control Plane & Sandboxed Tools (`krun-client`, `sdks/typescript`, `sdks/python`, `runtime`, `backend-vm`, `tools`, `cli`)** provide typed Broker SDKs for Rust, TypeScript/Node.js, and Python (sync & `asyncio`), unified `backend-vm` warm-pool execution, cross-platform local control server (`krun.control.v1`), workspace-rooted builtin tools (`krun.tools.v1`), host diagnostics (`krun doctor`, `krun support-bundle`), and optional mutually pinned mTLS QUIC transport (`pinned-quic`, ALPN `krun-agent/1`).

See [docs/architecture.md](docs/architecture.md), [docs/protocol-compatibility.md](docs/protocol-compatibility.md), [docs/threat-model.md](docs/threat-model.md), and [docs/operations.md](docs/operations.md) for the vsock port map, compatibility contract, threat model, and production runbook.

## Formal verification

`krun` pairs real-hardware E2E testing with **machine-checked formal verification** across both concurrent protocol design (**TLA+ / TLC 2.19**) and Rust security-boundary implementations (**Kani 0.68.0 / CBMC 6.11.0 / CaDiCaL 3.0.0**), using fail-closed runners, SHA-256 frozen invariants/rules, and mutation-tested checks (`0` escape hatches):

### Design-level concurrent model checking (TLA+ / TLC)

| Model (`specs/tla/`) | Verified concurrent mechanism | Reachable states (small / large) | Verified invariants & mutants |
| --- | --- | --- | --- |
| [`FuseBulkBarrier.tla`](specs/tla/FuseBulkBarrier.tla) | 4-thread full-duplex FUSE-over-vsock directional bulk barrier, TX failure cleanup, and RX crash wakeup (`workspace_mount.rs`) | **172** / **2,660** distinct states · 14/14 actions · 0 deadlocks | `MutualExclusion`, `NoCounterLeak`, `NoSlotLeak` · **3/3** `able-to-fail` mutants `VIOLATION` |
| [`BrokerLeaseReclaim.tla`](specs/tla/BrokerLeaseReclaim.tla) | Warm broker `Arc<MountedLease>` lease pinning (monotonic `/mnt/ws/<lease>-<gen>` + `Drop` teardown), lock-guarded `.reclaiming` LRU eviction, `broker_cancel`, and cgroup slot pool (`broker.rs`) | **2,454** / **301,932** distinct states (1.52M generated) · 14/14 actions · 0 deadlocks | `NoActiveCacheEviction`, `NoTornDownLeaseUse`, `CancelNeverMissed`, `SlotConservation`, `LeaseRefConservation` · **5/5** `able-to-fail` mutants `VIOLATION` |
| [`DshKrunLifecycle.tla`](specs/tla/DshKrunLifecycle.tla) | `@kense-labs/dsh-krun` single-flight FUSE mount dedup, first-cause abort classification (`timeout` vs `abort` vs `kill`), overflow spill cleanup, and disposal drain (`executor.mjs`, `runtime.mjs`) | **5,499** / **126,067** distinct states (578K generated) · 11/11 actions · 0 deadlocks | `ExclusiveFirstCause`, `NoMountLeak`, `NoActiveJobAfterDispose`, `NoSpillLeakAfterDispose`, `SingleFlightMountDedup` · **5/5** `able-to-fail` mutants `VIOLATION` |
| [`SciPackOverlayLifecycle.tla`](specs/tla/SciPackOverlayLifecycle.tla) | Immutable `--ro-block` `/opt/krun/sci` overlay lifecycle, `MS_RDONLY` per-job remount enforcement, per-job private `/dev/shm` isolation, and BLAS/OpenMP thread budget activation (`broker.rs`, `runtime.mjs`) | **128** / **976** distinct states (2,704 generated) · 8/8 actions · 0 deadlocks | `PackNeverWritable`, `ShmPrivatePerJob`, `SciEnvMatchesPack`, `NoBootWithMissingPack`, `NoShmLeakAfterJob` · **5/5** `able-to-fail` mutants `VIOLATION` |
| [`FuseMetadataConcurrency.tla`](specs/tla/FuseMetadataConcurrency.tla) | Lock-free `WorkspaceMount` RPCs, `meta_epoch` stale-resurrection guard, `readdirplus` reserve/confirm/rollback `nlookup` bijection, and synchronous `--inval-pipe` cache invalidation (`workspace_mount.rs`) | **6,964** distinct states (23,055 generated) · 100% action coverage · 0 deadlocks | `BijectionConsistent`, `NoZeroLookupResidentInode`, `LookupBoundedByKernelRefs`, `NoInodeLeakWhenForgotten`, `NoStaleResurrection` · **5/5** `able-to-fail` mutants `VIOLATION` |
| [`RootExt4OverlayLifecycle.tla`](specs/tla/RootExt4OverlayLifecycle.tla) | Linux digest-keyed RO `rootfs.ext4` template `flock` build/atomic publish, per-VM persistent `root-upper.ext4` exclusive `LOCK_EX\|LOCK_NB` single-writer ownership, guest `pivot_root` + `MNT_DETACH`, and pre-stop `sync()` durability (`native.rs`, `guest.rs`, `broker.rs`) | **43** distinct states (74 generated) · 9/9 actions · 0 deadlocks | `TemplateExt4NeverReadUnready`, `RoTemplateNeverMutated`, `UpperExt4SingleWriter`, `RunningVmAlwaysPivotedAndRoLower`, `StoppedVmAlwaysSyncedAndUnlocked` · **5/5** `able-to-fail` mutants `VIOLATION` |

### Implementation-level bounded model checking (Rust Kani / CBMC)

Frozen specification: [`verification/bmc-rules.md`](verification/bmc-rules.md) (`25/25` harnesses `VERIFIED` across `krun-vm`, `krun-guest`, and `tools`; zero escape hatches):

| Target function | Proof scope | Harnesses & covers | Mutation proof |
| --- | --- | --- | --- |
| `net_nat::is_blocked_egress_ipv6` | **Full $2^{128}$ IPv6 space** (unbounded): loopback, unspecified, multicast, ULA, link-local, site-local, IPv4-mapped, IPv4-compatible, NAT64, and 6to4 | 1 harness · **9/9** covers | `CAUGHT` (`net_nat.rs:97` ULA removal) |
| `net_nat::build_dns_refused_reply` | All arbitrary RFC 1035 wire queries `0..=22` bytes: zero panic/overflow/OOB, exact TXID/RD preservation, `QR=1`, `RCODE=5`, zeroed answer counts | 1 harness · **4/4** covers | `CAUGHT` (`net_nat.rs:235` wrong RCODE) |
| `net_nat::skip_dns_name` & `extract_dns_response_records` | All arbitrary wire packets `0..=32` bytes (including `0xC0` pointer loops & truncated `RDLEN`) + exact `A` ($2^{32}$) / `AAAA` ($2^{128}$) extraction | 3 harnesses · **9/9** covers | **3/3** `CAUGHT` (`net_nat.rs:248`, `277`, `303`) |
| `net_nat` adaptive TX backpressure & fair per-flow pacing | Unbounded `usize` socket buffer clamping (`effective_tx_backpressure` into `[256 KiB, 2 MiB]`), TX backlog refusal, and per-flow turn cap (`MAX_FLOW_READ_PER_TURN = 128 KiB`): zero overflow | 1 harness · **6/6** covers | `CAUGHT` (backpressure inversion) |
| `native::compute_root_ext4_size_bytes` | Unbounded `u64` directory byte totals: zero overflow, guaranteed `[64 MiB, 4 GiB]` bounds, 16 MiB alignment, and `>= 64 MiB` headroom whenever unclipped | 1 harness · **3/3** covers | CI-gated (`krun-vm`) |
| `workspace_io::encode_b64`, `decode_b64`, binary metadata & `BIN_OP_OPEN_INLINE` | Complete base64 roundtrip (`0..=9` bytes) & strict ASCII decode (`0..=12` bytes) + fixed binary `STAT`/`OPEN`/`CLOSE`/`OPEN_INLINE` (`<= 64 KiB` cap) reply preservation & `LIST` 512 KiB bounds | 10 harnesses · **38/38** covers | **9/9** `CAUGHT` + CI-gated (`tools`) |
| `workspace_mount` binary `LIST`/`OPEN_INLINE` decoders, inline slice bounds & inode `nlookup` (`krun-guest`) | Arbitrary binary `LIST` (`0..=48` B) & 19 B `OPEN_INLINE` headers (`<= 64 KiB`, `INLINE_FD_BIT` collision denial), arbitrary 64-bit `slice_inline_file` bounds, and unbounded 64-bit `checked_alloc_inode` / `step_nlookup_{confirm,forget}` | 4 harnesses · **18/18** covers | CI-gated (`krun-guest`) |
| `broker::build_seccomp_{x86_64,aarch64}_filter` | **Full $2^{96}$ `(arch, nr, arg0_lo)` space** (unbounded): bounded BPF termination, arch/x32 enforcement, `clone3 -> ENOSYS`, `CLONE_NEWUSER` / `ptrace` / `mount` / `bpf` / `io_uring_setup -> EPERM`, and scientific syscalls (`mmap`, `shmget`, `futex`, `sched_*affinity`, `memfd_create`) `ALLOW` | 2 harnesses · **13/13** covers | **2/2** `CAUGHT` (`broker.rs` `CLONE_NEWUSER` / `ptrace` allow) |
| `broker::is_valid_env_entry`, `has_colon_segment` & `clamp_sci_threads` | All arbitrary `[u8; 8]` env key/value slices (`=`/`\0` rejection), all ASCII `0..=10` colon-path segment boundary checks, and all `u8` thread counts `0..=255` clamped monotonically into `1..=64` | 2 harnesses · **7/7** covers | **2/2** `CAUGHT` (`broker.rs` `=` accept / substring match) |

## Measured performance

Real-hardware measurements with full `cgroup2`, PID/mount/net namespace, and architecture-native `seccomp-bpf` isolation enabled:

- **Windows 11 x64 (WHP)**: Intel Xeon w5-2445, `libkrun` + `libkrunfw` Linux `6.18.60 x86_64`, `--net --block-private`, 461 MiB Ubuntu 24.04 (core) & 256 MiB Alpine 3.24 + Python 3.14 + Node 24 (fused harness), enterprise EDR active.
- **macOS Apple Silicon (HVF)**: Apple M6, `libkrun 1.19.8` + `libkrunfw 5.6.4` Linux `6.12.115 aarch64`, `--net --block-private`, Alpine 3.24 + Python 3.14 + Node 24.
- **Linux x86_64 (KVM)**: Intel Xeon Gold 5418Y (Ubuntu Linux `6.8.0` host, default 208 KiB `rmem_max`/`wmem_max`), `libkrun 1.19.8` + `libkrunfw 5.6.4` Linux `6.12.115 x86_64`, `--net --block-private`, Alpine 3.24 + Python 3.14 + Node 24.

| Metric | Windows 11 x64 (WHP) | macOS Apple Silicon (HVF) | Linux x86_64 (KVM) |
| --- | --- | --- | --- |
| Host readiness check (`krun doctor`) | **212–244 ms** (parallel DLL + chunked disk verify) | **11–15 ms** | **4–19 ms** |
| Single-process fused cold boot → FUSE 1st cmd (`--ephemeral` / `warmup()`) | **376.4 ms** min · **383.7 ms** P50 (**34.4 ms** prewarmed) | **152.7–162.3 ms** min · **157.6 ms** P50 (**9.8 ms** prewarmed) | **221.3 ms** min · **238.2 ms** P50 (**16.6 ms** prewarmed) |
| Cold boot → 1st `broker_exec` (`--start`, pre-created VM, 512 MiB / 2 GiB) | **416.1–451.1 ms** (512M) · **483.2–494.1 ms** (2G) | **P50 114.3–130.1 ms** (min **104.5 ms**) | **P50 223.4 ms** (min **187.1 ms**) · **313.1 ms** (2G+sci) |
| `machine create` core work | **70–92 ms** (Overlay) · **648.4 ms** (Raw) | **46–59 ms** (APFS clonefile) | **18–22 ms** (`root-upper.ext4` + cached RO `rootfs.ext4`) |
| `machine start` core work | **451.9 ms** (fused `OpenBroker` + `clock_sync`) | **107–138 ms** | **203 ms** |
| Warm pool `broker_exec` (100 runs, full isolation) | **P50 1.18–1.31 ms** · **P99 1.42–1.54 ms** (min **1.08 ms**) | **P50 1.04–1.23 ms** · **P99 1.30–1.64 ms** (min **0.88 ms**) | **P50 1.26 ms** · **P99 1.93 ms** (min **1.11 ms**; `health` **0.27–0.30 ms**) |
| Multiplexed burst (4×25 = 100 jobs, 0 errors) | **62.4–64.8 ms** total | **46.9–49.6 ms** total | **87.7 ms** total |
| `machine stop` / ephemeral `dispose()` | **145.5 ms** ephemeral `dispose()` · graceful EOF (`rc=0`) | **2.2–3.4 ms** ephemeral `dispose()` · **1.0 ms** EOF | **31.9–33.6 ms** ephemeral `dispose()` · **95 ms** synced stop |
| Dynamic FUSE-over-vsock (1 MiB frames, 10–32 MiB) | **244.7–255.0 MB/s write** · **408.9 MB/s read** | **889.0–1,038.7 MB/s write** · **1,554.4–2,246.1 MB/s read** (plus `virtiofs`) | **252.0–375.3 MB/s write** · **579.5–661.7 MB/s buffered read** (plus `virtiofs`) |
| FUSE RW metadata (`ls -la 500` / `find+stat 1000` / `open+read 500`) | **62.0 ms** (`164×`) · **120.5 ms** `find+stat` | **33.3 ms** (`40×`) · **48.1 ms** `find+stat` | **41.4–57.6 ms** (`24.3 ms` `listdir`) · **65.8 ms** `find+stat` · **214.8 ms** `open+read 500` |
| 16 MiB stdout stream (`FrameAccumulator` + `collectOutput: false`) | **189.5 ms** · **ΔRSS +1.9 MiB** (`22×` less RAM) | **83.9 ms** · **ΔRSS +8.1 MiB** (`8.9×` less RAM) | **154.5 ms** · **ΔRSS +3.8 MiB** |
| Persistent `KrunPythonWorker` (256×256 NumPy matmul) | **0.82–1.19 ms** (`150–200×` vs subprocess) | **0.46–0.87 ms** (`~180×` vs subprocess) | **0.50–0.55 ms** (`~350×` vs `188.7 ms` cold `import numpy`) |
| OpenBLAS `DGEMM(1024×1024)` (4 vCPUs, `--ro-block` sci pack) | **287.2–290.1 GFLOPS** (`7.4–7.5 ms`) | **144.0 GFLOPS** (`14.9 ms`) | **162.7–174.8 GFLOPS** steady (`12.3–13.2 ms`) |
| 4-thread concurrent FUSE (16 MiB RW) & RO 200-stat cache | **105.5–110.9 ms** · **0.29–0.32 ms** warm stat | **21.6–25.1 ms** · **0.13–0.21 ms** warm stat | **55.7 ms** · **0.58 ms** warm stat (`625.6 MB/s` 4T 32 MiB read) |
| Pure-Rust `smoltcp` NAT TCP (`mtu=65000`, 1-flow / 8-flow) | **663.0 MB/s** 1-flow · **962.7 MB/s** 8-flow (`14.5×`) | **1,141.8–1,384.6 MB/s** 1-flow · **1,017.7 MB/s** 8-flow (`7.8×`) | **1,236.8 MB/s** 1-flow · **1,294.4 MB/s** 8-flow (`3.7–4.8×`, `361.1 MB/s` UL) |
| 8-way concurrent dual-stack loopback preview (4 MiB) | **118.2–144.0 MB/s** (`27.8–33.8 ms`) | **470.5–603.3 MB/s** (`6.6–8.5 ms`) | **177.7–229.2 MB/s** (`17.5–22.5 ms`) |
| Concurrent multi-VM isolation (2 simultaneous VMs) | **941–945 ms** (`0` cross-talk) | **321–383 ms** (`0` cross-talk) | **446 ms** (`0` cross-talk) |
| Concurrent `health` RPC during async `reclaim` | **0.50–0.71 ms** | **< 1 ms** | **0.88–0.91 ms** |
| Sparse ext4 reclamation (`reclaim` + `FITRIM`) | **122 MiB → 28 MiB** (up to **94%** sparse on NTFS) | — | **96 MiB LRU evicted · `FITRIM = ok`** |
| Soak & leak gate (`500 exec + 50 FUSE + 50 PTY`) | **1.3 s** · **FDs 9→9** · **RSS Δ +0.2 MiB** | **0.8–1.0 s** · **FDs 10→10** · **RSS Δ +0.1 MiB** | **0.8 s** · **FDs 10→10** · **RSS Δ +0.2 MiB** |
| Warm pool / auto loopback preview caps | **16 cgroup2 slots** · **32 ports / 128 conns** | **16 cgroup2 slots** · **32 ports / 128 conns** | **16 cgroup2 slots** · **32 ports / 128 conns** |
| Core VM crash durability (20× hard kill, SQLite WAL) | **0 rows lost · `integrity_check = ok`** | **0 rows lost · `integrity_check = ok`** | **0 rows lost · `integrity_check = ok`** |

## Windows engineering

Running production Linux microVMs on consumer and enterprise Windows endpoints introduces platform-specific failure modes that `krun` handles directly in the runtime:

### Deployment, endpoint AV/EDR & cold-boot speed

| Platform challenge | `krun` implementation |
| --- | --- |
| **WSL2 fragility & endpoint AV/HIPS alerts** | Boots directly on native **Windows Hypervisor Platform (WHP)** using pinned `libkrun`/`libkrunfw` DLLs verified by Authenticode-normalized PE SHA-256 (`native_windows_pe.rs`, deterministic across signed and unsigned builds), with native Win32/WHP probes (`native-probe` / `native-enable-whp`), zero WSL, and zero background PowerShell. |
| **Enterprise EDR CLI exit stalls & disk verification overhead** | `krun-vm machine broker --name <vm> --start` boots, syncs clocks, and attaches the broker over a single fused `OpenBroker` handshake in one process with zero intermediate CLI exit. Combines hardware-accelerated SHA-256 (`ring` SHA-NI/AVX2 on Windows, ARMv8 Crypto on macOS), single-pass 4 MiB streaming `HashingReader` copies, concurrent `bundle seal` hashing (including uncompressed `.ext4.gz` streams), parallel DLL + single-handle `FILE_FLAG_OVERLAPPED` 12-worker L2-hot 256 KiB chunked `rootfs.ext4` and `private-state.ext4` verification (`rootfs_chunk_*` / `private_state_chunk_*` in `bundle.json`), `CREATE_SUSPENDED` single-`fsync` launch, scoped `timeBeginPeriod(1)` 1 ms readiness waits, and async guest environment + worker pre-warming (`KRUN_VM_BOOT_TRACE=1` for phase timing). |
| **Windows Defender Firewall prompts & TAP/TUN drivers** | Routes control, FUSE, and `virtio-net` over private `AF_UNIX` + `vsock` channels, runs NAT purely in host userspace, and binds forwarded preview ports strictly to `127.0.0.1` and `[::1]`—zero drivers, zero firewall popups, zero LAN exposure. |

### Networking, `AF_UNIX` & host `localhost` preview

| Platform challenge | `krun` implementation |
| --- | --- |
| **TSI `127.0.0.1` collisions & missing NIC DNS** | Attaches a real `virtio-net` `eth0` backed by an embedded pure-Rust `smoltcp` userspace NAT (`net_nat.rs`) with host DNS discovery via `GetNetworkParams` (Windows) or `/etc/resolv.conf` (Unix). Guest `lo` stays inside Linux, while `CLONE_NEWNET` and `/run/krun-loopback-netns` drop `eth0` at the kernel level. |
| **DNS rebinding, SSRF, DoT & raw-IP egress bypasses** | Inspects RFC 1035 DNS responses (`A` and `AAAA`) in host NAT, rewrites private IPv4/IPv6/IPv4-mapped answers to `REFUSED`, rejects TCP-53 and DoT TCP-853 (when domain filters are active) with RST, blocks malformed UDP-53 fail-closed, drops RFC1918/loopback/link-local/CGNAT (`--block-private`), blocks raw IPs under `--egress-allow-domains`, and logs `net-audit.json`. |
| **Guest dev servers, `localhost` → `::1` & rapid restart `EADDRINUSE`** | `krun-guest` scans `/proc/thread-self/net/{tcp,tcp6}` across root and loopback netns. `BrokerPortForwarder` auto-binds `127.0.0.1:<port>` and `[::1]:<port>` over multiplexed `vsock` tunnels, blocks privileged/sensitive ports (`<1024`, RDP/Docker/DB/CDP/vsock), enforces 32-port / 128-connection limits, and synchronously joins listener threads on stop. `--egress-proxy-endpoint @<addr-file>` supports live host proxy swaps without recreating the VM. |
| **108-byte `AF_UNIX` path cap, multi-user ACLs, `afunix.sys` stalls & stale sockets** | `native_windows_socket.rs` compacts parent paths with Win32 `GetShortPathNameW`, applies a protected owner-only NTFS DACL (`D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)`) blocking inherited `Users`/`Everyone` access, uses short socket names (`a.sock`–`n.sock`) with `WSA_FLAG_NO_HANDLE_INHERIT`, bridges I/O via `WSAEventSelect` + `WaitForMultipleObjects` with `Arc<OwnedWinEvent>` lifetime safety and bounded micro-yields on active TX backpressure (~0% idle CPU, zero dropped `FD_WRITE` stalls), and probes/unlinks dead sockets on startup. |

### Storage, FUSE & Linux guest lifecycle

| Platform challenge | `krun` implementation |
| --- | --- |
| **Thin-provisioned disks vs. `ENOSPC` & NTFS shrinking** | Materializes compact `KRS1` sparse ext4 descriptors via Win32 `FSCTL_SET_SPARSE` (64 GiB logical disk uses ~6 MiB on NTFS initially), bind-mounts `/tmp`, `/var/tmp`, and workspace `ext4CacheSubdirs` onto native sparse ext4, and runs async `reclaim` (`prune_cache_dir_lru_guarded` with atomic lock-checked rename into `.reclaiming/` before out-of-lock deletion → `sync()` + `drop_caches=3` → `syncfs(fd)` → Linux `FITRIM` ioctl `0xC0185879`, zero `util-linux` dependency) while pinning active FUSE workspace leases via `Arc<MountedLease>` + monotonic mount paths. |
| **FUSE throughput, EDR metadata stalls, inode GC & NTFS path safety** | Streams **1 MiB raw binary frames** + **binary metadata opcodes (`STAT`/`OPEN`/`CLOSE`/`LIST`)** over `vsock:4051` through a 4-thread full-duplex pipelined FUSE client with lock-free host RPCs, `readdirplus` + `FUSE_PARALLEL_DIROPS`, `meta_epoch` stale-resurrection protection, synchronous `--inval-pipe` per-command cache flush (0 ms host→guest coherence), directional bulk flow control, `AsyncUnixWriter`, `writev` zero-copy writes, 2 MiB `AF_VSOCK` & host socket buffers, 2 MiB BDI `read_ahead_kb`, positional host I/O (`seek_read`/`read_at`), and `FOPEN_KEEP_CACHE`; on Windows uses handle-relative `GetFileInformationByHandleEx` (`FileFullDirectoryRestartInfo`/`FileFullDirectoryInfo`, skipping reparse points) to bypass ~2.7 ms/file enterprise EDR minifilter hooks (`ls -la 500`: **10,160 ms → 62.0 ms**, **164× faster**), opens directories with `FILE_FLAG_BACKUP_SEMANTICS` (`crates/tools/src/path.rs`), and enforces canonical path sandboxing plus per-file `read_only_files` locks. |
| **Read-only volumes & zero-WSL cross-builds** | Mounts read-only `ext4`/`erofs` volumes (`--ro-block`, remounted `MS_RDONLY` per job) and cross-links static `x86_64-unknown-linux-musl` `krun-guest` directly on Windows via Rust's bundled `rust-lld.exe`. |
| **`cgroup2`, `seccomp-bpf` compatibility & standby clock drift** | Activates `+cpu +memory +pids +io` at PID 1 init across 16 persistent slot cgroups (`/sys/fs/cgroup/krun-slot-0..15`), spawns jobs atomically via `clone3(CLONE_INTO_CGROUP|CLONE_PIDFD)` with `SYS_pidfd_open + poll` wait fallback, pre-mounted `/run/.krun-empty` bind-masking, OOM attribution (`oomKilled`), `Weak<FrameWriter>` fast ephemeral shutdown, and fail-safe `cgroup.kill` teardown; sets `max_user_namespaces=0`, enforces native `seccomp-bpf` on `x86_64` (blocking x32 ABI) and `aarch64` with `clone3 -> ENOSYS` so glibc/Node.js 24/NumPy fall back cleanly to filtered `clone`; resyncs guest clocks via `clock_sync` and fused `OpenBroker`. |

## Isolation and networking

- **Per-job kernel containment**: Every `broker_exec`, interactive session, and managed service runs in its own `cgroup2` slice (`/sys/fs/cgroup/krun-{slot,svc}-*` with `cpu`, `memory`, `pids`, and OOM detection), PID namespace (`hidepid=2`), private mount namespace (`MS_PRIVATE`, kernel `MS_RDONLY` on `--ro-block` mounts, fresh per-job `tmpfs(mode=1777)` at `/dev/shm` isolating POSIX shared memory across concurrent jobs, `/run/.krun-empty` masked `/mnt/ws` and `/run/krun`), unprivileged `uid=2000`, empty supplementary groups, `PR_SET_NO_NEW_PRIVS`, hard `RLIMIT_NOFILE <= 4096`, optional `RLIMIT_FSIZE` (`maxFileSizeBytes`), auto-activated `/opt/krun/sci` scientific overlay + bounded BLAS/OpenMP thread budgets (`1..=64`), and native `seccomp-bpf`.
- **Three network modes**:
  - `online`: Pure-Rust `smoltcp` NAT governed by the L3/DNS firewall (`--block-private`, `--egress-allow-domains`, `--egress-deny-domains`, DNS-rebinding scrubbing, `net-audit.json`) plus optional `@<addr-file>` HTTP egress proxy over `vsock:4056`.
  - `loopback`: Dedicated `/run/krun-loopback-netns` (`lo` UP only, no `eth0`, zero outbound internet) while keeping host preview access to guest localhost listeners.
  - `offline`: Exclusive per-slot pinned isolated network namespace (`/run/krun-offline-netns-*`, no external interfaces).
- **Interactive PTY & managed services**: Full `/dev/ptmx` PTY sessions (`session_open`, `session_stdin`, `session_resize`, `session_signal` with `killpg`) and cross-turn background services (`service_start`, `service_logs`, `service_stop`, `service_list`) with automatic eviction of stopped entries and guarded host loopback port forwarding.

## Workspace layout

| Crate | Purpose |
| --- | --- |
| `crates/krun-vm` | MicroVM host driver (`krun-vm`), enterprise policy & audit log (`policy.rs`), shared `smoltcp` NAT & port forwarder (`net_nat.rs`), RFC 1035 DNS parser (`dns.rs`), and static Linux guest daemon (`krun-guest`) |
| `crates/krun-client` | Typed Rust SDK for the persistent warm execution broker (`krun.broker.v1`, see [contracts/broker-rpc.schema.json](contracts/broker-rpc.schema.json)) |
| `sdks/typescript` & `sdks/python` | Zero-dependency Node.js/TypeScript ESM SDK and Python 3.9+ sync/`asyncio` SDK with PTY, streaming, managed services, and `WsIoLeaseServer` |
| `integrations/deepseek-harness` | Out-of-the-box [DeepSeek Harness (`dsh`)](https://github.com/deepseek-ai/deepseek-harness) `ctx.shell` microVM bundle plugin (`@kense-labs/dsh-krun`), persistent `KrunPythonWorker`, and zero-copy `--ro-block` `/opt/krun/sci` scientific pack integration (see [tutorial](docs/guides/deepseek-harness.md)) |
| `crates/tools` | Workspace-rooted path sandbox, FUSE host I/O server, and `krun.tools.v1` builtin tools |
| `crates/runtime` | Cross-platform control server (`krun.control.v1`), capability grants, egress admission, host `doctor` |
| `crates/backend-vm` | `runtime::Backend` adapter powered by `krun-client::BrokerClient` |
| `crates/cli` | `krun` CLI (`doctor`, `backends`, `serve`, `call`, `run`, `support-bundle`) |
| `crates/pinned-quic` | Additive mutually pinned mTLS QUIC transport (`ALPN: krun-agent/1`) |

## Install

Download prebuilt `v1.1.0` archives, checksums (`SHA256SUMS.txt`), and SBOMs (`sbom.json`) from [GitHub Releases](https://github.com/kense-labs/krun/releases/tag/v1.1.0):

| Platform | Release archive | Support tier |
| --- | --- | --- |
| **Windows x86_64 (WHP)** | `krun-v1.1.0-windows-x86_64.zip` | **Production / Core GA** (real-hardware WHP + EDR verified) |
| **macOS Apple Silicon (HVF)** | `krun-v1.1.0-darwin-arm64.tar.gz` | **Production / Core GA** (real-hardware HVF verified) |
| **Linux x86_64 (KVM)** | `krun-v1.1.0-linux-x86_64.tar.gz` | **Production / Core GA** (real-hardware KVM verified) |
| **Linux aarch64 (KVM)** | `krun-v1.1.0-linux-aarch64.tar.gz` | Experimental (CI cross-built; bare-metal E2E pending) |

> **Current release status**: `main` (`v1.1.0+`) ships all verified core & Linux KVM full-stack optimizations (cached RO `rootfs.ext4` + persistent sparse `root-upper.ext4` overlay, pooled `AsyncUnixWriter` + `writev`, zero-RTT `BIN_OP_OPEN_INLINE`, `SO_SNDBUFFORCE` + adaptive NAT backpressure, FUSE binary metadata & EDR bypass, streaming memory, fast ephemeral teardown, DeepSeek Harness + scientific computing pack, `KrunPythonWorker`) and passes all CI + formal verification gates (`6` TLA+ specs + `25` Kani harnesses). Optional organization-level macOS `notarytool` notarization / Windows EV Authenticode signing secrets, 24h multi-tenant soak runs, and bare-metal Linux `aarch64` KVM E2E are tracked for downstream signed enterprise distribution.

Each archive bundles `krun`, `krun-vm`, static `krun-guest`, `contracts/`, and `sbom.json` (plus `krun-tools` and `krun-tools-probe` on Unix), accompanied by GitHub Build Provenance attestations (`gh attestation verify`).

```bash
# Verify archive integrity against SHA256SUMS.txt (macOS / Linux)
shasum -a 256 -c SHA256SUMS.txt --ignore-missing   # or: sha256sum -c --ignore-missing SHA256SUMS.txt

# Verify SLSA Build Provenance attestation via GitHub CLI
gh attestation verify krun-v1.1.0-darwin-arm64.tar.gz -R kense-labs/krun
```

- **Package manager manifests**: Ready-to-use manifests are maintained in [`packaging/homebrew/krun.rb`](packaging/homebrew/krun.rb) (Homebrew for macOS/Linux) and [`packaging/winget/kense-labs.krun.yaml`](packaging/winget/kense-labs.krun.yaml) (WinGet for Windows x64).
- **Official SDKs**: Embed the persistent warm broker directly from Rust (`crates/krun-client`), zero-dependency TypeScript/Node.js ESM (`sdks/typescript`), or zero-dependency Python 3.9+ sync/`asyncio` (`sdks/python`).
- **DeepSeek Harness (`dsh`) showcase adapter**: Run [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) inside hardware-isolated `krun` microVMs in 2 commands (`dsh plugin --profile web-krun add ./integrations/deepseek-harness`) — see the [DeepSeek Harness integration guide](docs/guides/deepseek-harness.md).

## Quick start

```bash
# Check host capabilities and backend readiness
krun doctor

# Run a one-shot command inside an isolated microVM via the warm broker
krun run --harness echo -- printf 'ok\n'

# Seal a Windows or Unix runtime directory into bundle.json (16 MiB parallel chunks on Windows)
krun-vm bundle seal --dir /path/to/runtime --chunk-mib 16

# Inspect native hypervisor status & diagnostics (Windows WHP / macOS HVF / Linux KVM)
krun-vm native-probe --diagnostics

# Export a redacted support diagnostics bundle
krun support-bundle --out /tmp/krun-support.json

# Create a microVM with pure-Rust NAT firewall, read-only and sparse cache block volumes
krun-vm machine create --name sandbox \
  --image /path/to/rootfs.ext4 \
  --net --block-private \
  --ro-block /path/to/assets.ext4:/opt/krun/assets:ext4 \
  --cache-block /path/to/cache.ext4:/var/lib/krun/caches

# Single-process cold boot + persistent warm broker over stdio (4-byte BE JSON frames)
krun-vm machine broker --name sandbox --start

# Forward a guest loopback port to host stdio
krun-vm machine forward --name sandbox --guest-port 8080
```

## Build and test

Requires Rust `>= 1.88` (Edition 2024).

```bash
# Run workspace unit tests
cargo test --workspace -- --test-threads=4

# Run formal verification proofs (Rust Kani BMC + TLA+/TLC specs)
cargo kani -p krun-vm --bin krun-vm
cargo kani -p krun-vm --bin krun-guest --harness fuse_   # on Linux
cargo kani -p tools --lib
java -cp tla2tools.jar tlc2.TLC -config specs/tla/FuseBulkBarrier.cfg specs/tla/FuseBulkBarrier.tla
java -cp tla2tools.jar tlc2.TLC -config specs/tla/BrokerLeaseReclaim.cfg specs/tla/BrokerLeaseReclaim.tla
java -cp tla2tools.jar tlc2.TLC -config specs/tla/DshKrunLifecycle.cfg specs/tla/DshKrunLifecycle.tla
java -cp tla2tools.jar tlc2.TLC -config specs/tla/SciPackOverlayLifecycle.cfg specs/tla/SciPackOverlayLifecycle.tla
java -cp tla2tools.jar tlc2.TLC -config specs/tla/FuseMetadataConcurrency.cfg specs/tla/FuseMetadataConcurrency.tla

# Run real-hardware L1-L7 E2E, security, performance SLO, crash-durability & soak suites
python3 tests/e2e/run_e2e.py --suite all     # or: just e2e-all
python3 tests/e2e/run_soak.py --profile quick  # or: --profile 24h
just sdk-test                                # TypeScript & Python SDK test suites

# Build host binaries (krun-vm + krun CLI)
cargo build --release -p krun-vm --bin krun-vm
cargo build --release -p cli --bin krun

# Cross-compile static Linux x86-64 musl guest binary
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl -p krun-vm --bin krun-guest
```

On Windows without WSL, `scripts/setup-windows-runtime.ps1` builds `krun-vm.exe`, `krun.exe`, cross-links static `x86_64-unknown-linux-musl` `krun-guest` via Rust's bundled `rust-lld.exe`, and seals a runtime bundle with 16 MiB parallel verification chunks:

```powershell
.\scripts\setup-windows-runtime.ps1 -RuntimeDir C:\path\to\runtime -ChunkMiB 16
```

On macOS Apple Silicon (HVF) and Linux (`x86_64` GA / `aarch64` experimental KVM), `./scripts/setup-libkrun-vm.sh` builds a self-contained offline native runtime bundle from SHA-256 pinned upstream `libkrun` (`--features blk,net`), `libkrunfw`, and Alpine 3.24 minirootfs (pass `--minimal` to skip Python/Node/Git baking, or `--sci` to bake the scientific Python stack directly into rootfs; set `KRUN_MACOS_SIGN_IDENTITY` on macOS to sign with a `Developer ID Application` certificate). `scripts/build-windows-rootfs.py` builds reproducible Windows WHP `rootfs.ext4` (with optional `--sci`) and sparse `private-state.ext4.gz` images from SHA-256 pinned Alpine 3.24 + static musl `krun-guest`, and `scripts/build-sci-pack.py` builds standalone immutable 640 MiB ext4 `--ro-block` Scientific Computing Packs (`/opt/krun/sci`, ~185 MiB compressed) for zero-copy mount across all platforms.

## License

[MIT](LICENSE)
