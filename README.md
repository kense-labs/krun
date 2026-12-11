<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kense-mark-dark.svg">
  <img src="docs/logo/kense-mark-light.svg" alt="Kense mark for krun" width="96" height="96">
</picture>

# krun

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.85%2B%20(2024)-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20WHP%20%7C%20macOS%20HVF%20%7C%20Linux%20KVM-394DF2.svg)](#core-architecture)

English · [简体中文](README.zh-CN.md)

[Why krun](#why-krun) · [Architecture](#core-architecture) · [Performance](#measured-performance) · [Windows Engineering](#windows-engineering) · [Isolation & Networking](#isolation-and-networking) · [Workspace](#workspace-layout) · [Build & Test](#build-and-test) · [Quick Start](#quick-start)

`krun` is a cross-platform Linux microVM sandbox runtime written in Rust on [`libkrun`](https://github.com/containers/libkrun) (Windows WHP, macOS Apple Silicon HVF, and Linux KVM). It delivers hardware-isolated, sub-second Linux execution environments for AI agents, developer tooling, and untrusted workloads—with zero WSL, zero Docker Desktop, and zero virtual network drivers.

## Why krun

- **True hardware isolation with zero runtime bloat**: Boots sealed Linux microVMs directly on native Windows x64 WHP, macOS Apple Silicon HVF, and Linux KVM. No WSL2, no Docker daemon, no background PowerShell, no TAP/TUN drivers, and no Windows Firewall dialogs.
- **Sub-second cold boot & ~1 ms warm execution**: Single-process `krun-vm machine broker --start` fuses VM launch, `clock_sync`, and broker attachment into one handshake to run the first command in **416–494 ms** on Windows WHP (min **462.6 ms** at 2 GiB Overlay) and **114–133 ms** (min **104.5 ms**) on macOS HVF; a 16-slot persistent `cgroup2` warm pool using single-syscall `clone3(CLONE_INTO_CGROUP|CLONE_PIDFD)`, reusable worker threads, and per-slot pinned offline netns runs fully isolated jobs at **P50 1.04–1.30 ms · P99 1.30–1.54 ms** with per-job PID/mount/net namespaces, `RLIMIT_FSIZE` disk write caps, and native `x86_64`/`aarch64` `seccomp-bpf`.
- **Cross-platform pure-Rust networking & automatic `localhost` preview**: Embeds a shared pure-Rust `smoltcp` userspace NAT with full-window egress draining (**43.6–63.7 MB/s DL · 62.7–69.3 MB/s UL** on Windows · **264.7–301.7 MB/s DL · 771.8–888.9 MB/s UL** on macOS), an L3/DNS egress firewall (IPv4 `A` + IPv6 `AAAA` DNS-rebinding protection, SSRF & DoT TCP/853 blocking, domain allow/deny rules), kernel-enforced `online` / `loopback` / `offline` modes, and event-driven dual-stack `127.0.0.1` / `[::1]` host preview (**117.9 MB/s** on Windows · **525.7 MB/s** on macOS under 8-way concurrency).
- **High-throughput capability-gated workspace I/O & Rust SDK**: Streams 1 MiB binary FUSE-over-vsock frames over a 4-thread full-duplex pipelined transport (`writev`, 2 MiB `AF_VSOCK` window, 2 MiB BDI `read_ahead_kb`, and `FOPEN_KEEP_CACHE` + `--ro-ttl-ms` for read-only leases) with dynamic hot-mount leases (`native-workspace-io`) and per-file read-only locks (**251.9 MB/s write · 262.6 MB/s read** on Windows · **1,038.7 MB/s write · 2,246.1 MB/s read** on macOS), backs scratch/package caches with sparse NTFS ext4 volumes and online `FITRIM`, and exposes a typed Rust Broker SDK (`krun-client`) plus JSON Schema (`contracts/broker-rpc.schema.json`).

## Core architecture

[![krun core architecture. krun runs hardware-isolated Linux microVMs via libkrun with a 16-slot cgroup2 warm broker, FUSE-over-vsock workspace mounts, and a pure-Rust host smoltcp NAT and L3/DNS firewall.](docs/diagrams/core-architecture.png)](docs/diagrams/svg/core-architecture.svg)

Select the diagram to open the editable SVG source.

`krun` separates host orchestration from untrusted Linux execution across a hardware virtualization boundary and private `vsock` channels (`4050–4056`):

- **Host VMM & Bridges (`krun-vm`)** manages VM lifecycle, deterministic bundle sealing (`krun-vm bundle seal`), dynamic workspace FUSE leases (`native-workspace-io`), shared pure-Rust `smoltcp` `virtio-net` NAT + L3/DNS/DoT firewall (`net_nat.rs`), automatic dual-stack loopback preview forwarding (`127.0.0.1` and `[::1]`), single-process cold-boot broker (`krun-vm machine broker --start`), and reverse preview tunnels (`krun-vm machine forward`) across Windows WHP, macOS HVF, and Linux KVM. On Windows, `krun-vm native-probe` / `native-enable-whp` handle WHP detection and provisioning.
- **Guest Init & Warm Broker (`krun-guest`)** runs as Linux PID 1 inside the microVM (single static `musl` binary for `x86_64` and `aarch64`). It mounts `--ro-block` and `--cache-block` volumes, pins a zero-internet loopback network namespace (`/run/krun-loopback-netns`), serves dynamic FUSE workspace mounts over binary `vsock` frames, and schedules isolated jobs across a 16-slot `cgroup2` warm pool with `RLIMIT_FSIZE` quotas and architecture-native `seccomp-bpf`.
- **SDK, Control Plane & Sandboxed Tools (`krun-client`, `runtime`, `backend-vm`, `tools`, `cli`)** provide the typed Rust Broker SDK (`krun_client::BrokerClient`), unified `backend-vm` warm-pool execution, cross-platform local control server (`krun.control.v1`), workspace-rooted builtin tools (`krun.tools.v1`), host diagnostics (`krun doctor`), and optional mutually pinned mTLS QUIC transport (`pinned-quic`, ALPN `krun-agent/1`).

See [docs/architecture.md](docs/architecture.md) for the vsock port map, bundle sealing format, broker RPC operations, and block volume specifications.

## Measured performance

Real-hardware measurements with full `cgroup2`, PID/mount/net namespace, and architecture-native `seccomp-bpf` isolation enabled:

- **Windows 11 x64 (WHP)**: Intel Xeon w5-2445, `libkrun` + `libkrunfw` Linux `6.18.60 x86_64`, `--net --block-private`, 461 MiB Ubuntu 24.04 rootfs, enterprise EDR active.
- **macOS Apple Silicon (HVF)**: Apple M6, `libkrun 1.19.8` + `libkrunfw 5.6.4` Linux `6.12.115 aarch64`, `--net --block-private`, Alpine 3.24 + Python 3.14 + Node 24.
- **Linux KVM (`x86_64` / `aarch64`)**: Driver implemented in `native.rs` (`libkrun.so` + `/dev/kvm`) and verified via cross-compilation and CI; bare-metal KVM benchmarks are not yet recorded here.

| Metric | Windows 11 x64 (WHP) | macOS Apple Silicon (HVF) |
| --- | --- | --- |
| Host readiness check (`krun doctor`) | **212–244 ms** (parallel DLL + chunked disk verify) | **11–15 ms** |
| Cold boot → 1st `broker_exec` (`--start`, 2 GiB) | **494.1 ms** (Raw) · **490.9–511.3 ms** (Overlay, min **462.6 ms**) | **P50 114.3–157.7 ms** (min **104.5 ms**) |
| Cold boot → 1st `broker_exec` (`--start`, 512 MiB) | **416.1 ms** (Raw) · **451.1 ms** (Overlay) | — |
| `machine create` core work | **89.9–92.3 ms** (Overlay) · **648.4 ms** (Raw) | **46–59 ms** (APFS clonefile) |
| `machine start` core work | **451.9 ms** (fused `OpenBroker` + `clock_sync`) | **107–138 ms** |
| Warm pool `broker_exec` (100 runs, full isolation) | **P50 1.18–1.31 ms** · **P99 1.42–1.54 ms** (min **1.08 ms**) | **P50 1.04–1.23 ms** · **P99 1.30–1.49 ms** (min **0.88 ms**) |
| Multiplexed burst (4×25 = 100 jobs, 0 errors) | **62.4–64.8 ms** total | **46.9–48.9 ms** total |
| `machine stop` / broker EOF teardown | graceful EOF (`rc=0`) | **8–11 ms** stop · **1.0 ms** EOF |
| Dynamic FUSE-over-vsock (1 MiB frames, 10 MiB) | **211.3–251.9 MB/s write** · **239.3–262.6 MB/s read** | **862.5–1,038.7 MB/s write** · **1,629.6–2,246.1 MB/s read** (plus `virtiofs`) |
| 4-thread concurrent FUSE (16 MiB RW) & RO 200-stat cache | **131.8 ms** · **0.29 ms** warm stat | **21.6 ms** · **0.13 ms** warm stat |
| Pure-Rust `smoltcp` NAT TCP (4 MiB / 8-flow 8 MiB) | **41.4–63.7 MB/s DL** · **62.7–69.3 MB/s UL** · **42.9 MB/s** 8-flow | **255.4–301.7 MB/s DL** · **634.0–888.9 MB/s UL** · **113.2 MB/s** 8-flow |
| 8-way concurrent dual-stack loopback preview (4 MiB) | **71.5–117.9 MB/s** (`33.9 ms`) | **348.4–525.7 MB/s** (`7.6 ms`) |
| Concurrent multi-VM isolation (2 simultaneous VMs) | **941 ms** (`0` cross-talk) | **383 ms** (`0` cross-talk) |
| Concurrent `health` RPC during async `reclaim` | **0.50–0.71 ms** | **< 1 ms** |
| Sparse ext4 NTFS reclamation (`reclaim` + `FITRIM`) | **122 MiB → 28 MiB** (up to **94%** sparse) | — |
| Soak & leak gate (`500 exec + 50 FUSE + 50 PTY`) | **1.3 s** · **FDs 9→9** · **RSS Δ +0.2 MiB** | **0.8–1.0 s** · **FDs 10→10** · **RSS Δ +0.1 MiB** |
| Warm pool / auto loopback preview caps | **16 cgroup2 slots** · **32 ports / 128 conns** | **16 cgroup2 slots** · **32 ports / 128 conns** |
| Core VM crash durability (20× hard kill, SQLite WAL) | **0 rows lost · `integrity_check = ok`** | **0 rows lost · `integrity_check = ok`** |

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
| **108-byte `AF_UNIX` path cap, `afunix.sys` stalls & stale sockets** | `native_windows_socket.rs` compacts parent paths with Win32 `GetShortPathNameW`, uses short socket names (`a.sock`–`n.sock`) with `WSA_FLAG_NO_HANDLE_INHERIT`, bridges I/O via `WSAEventSelect` + `WaitForMultipleObjects` with `Arc<OwnedWinEvent>` lifetime safety and bounded micro-yields on active TX backpressure (~0% idle CPU, zero dropped `FD_WRITE` stalls), and probes/unlinks dead sockets on startup. |

### Storage, FUSE & Linux guest lifecycle

| Platform challenge | `krun` implementation |
| --- | --- |
| **Thin-provisioned disks vs. `ENOSPC` & NTFS shrinking** | Materializes compact `KRS1` sparse ext4 descriptors via Win32 `FSCTL_SET_SPARSE` (64 GiB logical disk uses ~6 MiB on NTFS initially), bind-mounts `/tmp`, `/var/tmp`, and workspace `ext4CacheSubdirs` onto native sparse ext4, and runs async `reclaim` (`prune_cache_dir_lru` → `sync()` + `drop_caches=3` → `syncfs(fd)` → Linux `FITRIM` ioctl `0xC0185879`, zero `util-linux` dependency). |
| **FUSE throughput, inode GC & NTFS path safety** | Streams **1 MiB raw binary frames** over `vsock:4051` through a 4-thread full-duplex pipelined FUSE client with directional bulk flow control, a dedicated async Unix writer thread (`AsyncUnixWriter`), idle-safe timeout-cleared streams, `writev` zero-copy writes, recycled 1 MiB reply buffers, 2 MiB `AF_VSOCK` credit windows (`SO_VM_SOCKETS_BUFFER_SIZE`), 2 MiB host socket buffers, 2 MiB BDI `read_ahead_kb`, positional host I/O (`seek_read`/`read_at`), and `FOPEN_KEEP_CACHE` for read-only leases; implements FUSE `forget()` GC and subtree path rewriting on `rename`, opens Windows directories with `FILE_FLAG_BACKUP_SEMANTICS` (`crates/tools/src/path.rs`), and enforces canonical path sandboxing plus per-file `read_only_files` locks. |
| **Read-only volumes & zero-WSL cross-builds** | Mounts read-only `ext4`/`erofs` volumes (`--ro-block`, remounted `MS_RDONLY` per job) and cross-links static `x86_64-unknown-linux-musl` `krun-guest` directly on Windows via Rust's bundled `rust-lld.exe`. |
| **`cgroup2`, `seccomp-bpf` compatibility & standby clock drift** | Activates `+cpu +memory +pids +io` at PID 1 init across 16 persistent slot cgroups (`/sys/fs/cgroup/krun-slot-0..15`), spawns jobs atomically via `clone3(CLONE_INTO_CGROUP|CLONE_PIDFD)` with pre-mounted `/run/.krun-empty` bind-masking, OOM attribution (`oomKilled`), and fail-safe `cgroup.kill` teardown; sets `max_user_namespaces=0`, enforces native `seccomp-bpf` on `x86_64` (blocking x32 ABI) and `aarch64` with `clone3 -> ENOSYS` so glibc/Node.js 24/NumPy fall back cleanly to filtered `clone`; resyncs guest clocks via `clock_sync` and fused `OpenBroker`. |

## Isolation and networking

- **Per-job kernel containment**: Every `broker_exec`, interactive session, and managed service runs in its own `cgroup2` slice (`/sys/fs/cgroup/krun-{slot,svc}-*` with `cpu`, `memory`, `pids`, and OOM detection), PID namespace (`hidepid=2`), private mount namespace (`MS_PRIVATE`, kernel `MS_RDONLY` on `--ro-block` mounts, `/run/.krun-empty` masked `/mnt/ws` and `/run/krun`), unprivileged `uid=2000`, empty supplementary groups, `PR_SET_NO_NEW_PRIVS`, hard `RLIMIT_NOFILE <= 4096`, optional `RLIMIT_FSIZE` (`maxFileSizeBytes`), and native `seccomp-bpf`.
- **Three network modes**:
  - `online`: Pure-Rust `smoltcp` NAT governed by the L3/DNS firewall (`--block-private`, `--egress-allow-domains`, `--egress-deny-domains`, DNS-rebinding scrubbing, `net-audit.json`) plus optional `@<addr-file>` HTTP egress proxy over `vsock:4056`.
  - `loopback`: Dedicated `/run/krun-loopback-netns` (`lo` UP only, no `eth0`, zero outbound internet) while keeping host preview access to guest localhost listeners.
  - `offline`: Exclusive per-slot pinned isolated network namespace (`/run/krun-offline-netns-*`, no external interfaces).
- **Interactive PTY & managed services**: Full `/dev/ptmx` PTY sessions (`session_open`, `session_stdin`, `session_resize`, `session_signal` with `killpg`) and cross-turn background services (`service_start`, `service_logs`, `service_stop`, `service_list`) with automatic eviction of stopped entries and guarded host loopback port forwarding.

## Workspace layout

| Crate | Purpose |
| --- | --- |
| `crates/krun-vm` | MicroVM host driver (`krun-vm`), shared `smoltcp` NAT & port forwarder (`net_nat.rs`), and static Linux guest daemon (`krun-guest`) |
| `crates/krun-client` | Typed Rust SDK for the persistent warm execution broker (`krun.broker.v1`, see [contracts/broker-rpc.schema.json](contracts/broker-rpc.schema.json)) |
| `crates/tools` | Workspace-rooted path sandbox, FUSE host I/O server, and `krun.tools.v1` builtin tools |
| `crates/runtime` | Cross-platform control server (`krun.control.v1`), capability grants, egress admission, host `doctor` |
| `crates/backend-vm` | `runtime::Backend` adapter powered by `krun-client::BrokerClient` |
| `crates/cli` | `krun` CLI (`doctor`, `backends`, `serve`, `call`, `run`) |
| `crates/pinned-quic` | Additive mutually pinned mTLS QUIC transport (`ALPN: krun-agent/1`) |

## Build and test

Requires Rust `>= 1.85` (Edition 2024).

```bash
# Run workspace unit tests
cargo test --workspace -- --test-threads=4

# Run real-hardware L1-L7 E2E, security, performance SLO, and crash-durability suite
python3 tests/e2e/run_e2e.py --suite all   # or: just e2e-full / just e2e-all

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

On macOS Apple Silicon (HVF), `./scripts/setup-libkrun-vm.sh` builds a self-contained offline native runtime bundle from pinned upstream `libkrun` (`--features blk,net`) and `libkrunfw` sources (pass `--minimal` for a Dockerless minimal Alpine rootfs).

## Quick start

```bash
# Check host capabilities and backend readiness
krun doctor

# Run a one-shot command inside an isolated microVM via the warm broker
krun run --harness echo -- printf 'ok\n'

# Seal a Windows or Unix runtime directory into bundle.json (16 MiB parallel chunks on Windows)
krun-vm bundle seal --dir /path/to/runtime --chunk-mib 16

# Inspect Windows Hypervisor Platform status & diagnostics (Windows x64)
krun-vm native-probe --diagnostics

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

## License

[MIT](LICENSE)
