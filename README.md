<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kense-mark-dark.svg">
  <img src="docs/logo/kense-mark-light.svg" alt="Kense mark for krun" width="96" height="96">
</picture>

# krun

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.85%2B%20(2024)-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20WHP%20%7C%20macOS%20HVF%20%7C%20Linux%20KVM-394DF2.svg)](#core-architecture)

English · [简体中文](README.zh-CN.md)

[Architecture](#core-architecture) · [Windows Pitfalls Solved](#windows-engineering-real-world-pitfalls-solved) · [Isolation & Networking](#isolation-and-networking) · [Measured Performance](#measured-characteristics) · [Workspace](#workspace-layout) · [Build & Test](#build-and-test) · [Quick Start](#quick-start)

`krun` is a cross-platform microVM sandbox runtime written in Rust and built on [`libkrun`](https://github.com/containers/libkrun) (Windows WHP, macOS Apple Silicon HVF, and Linux KVM). It boots hardware-virtualized, low-latency Linux execution environments for AI agents, developer tooling, and untrusted workloads—with zero WSL dependency on Windows, pure-Rust user-space networking, FUSE-over-vsock host workspace mounting, and defense-in-depth guest isolation.

## Core architecture

[![krun core architecture. krun runs hardware-isolated Linux microVMs via libkrun with a 16-slot cgroup2 warm broker, FUSE-over-vsock workspace mounts, and a pure-Rust host smoltcp NAT and L3/DNS firewall.](docs/diagrams/core-architecture.png)](docs/diagrams/svg/core-architecture.svg)

Select the diagram to open the editable SVG source.

`krun` splits host orchestration from untrusted Linux execution across a strict hardware virtualization boundary and private `vsock` channels (`4050–4056`):

- **Host VMM & Bridges (`krun-vm`)** manages VM lifecycle, seals guest disk digests, mounts dynamic workspace leases via `native-workspace-io`, runs an embedded `smoltcp` `virtio-net` NAT stack with an L3/DNS egress firewall, forwards guest loopback listeners (`127.0.0.1` and `::1`) back to the host without firewall prompts, and exposes single-process cold-boot broker (`krun-vm machine broker --start`) and reverse preview tunnels (`krun-vm machine forward`) on both Windows WHP and macOS HVF. On Windows, `krun-vm native-probe` / `native-enable-whp` handle Windows Hypervisor Platform provisioning.
- **Guest Init & Warm Broker (`krun-guest`)** runs as Linux PID 1 inside the microVM (compiled as a single static `musl` binary for `x86_64` and `aarch64`). It mounts `--ro-block` and `--cache-block` volumes, pins a dedicated zero-internet loopback network namespace (`/run/krun-loopback-netns`), serves dynamic FUSE workspace mounts over binary `vsock` frames, and dispatches isolated jobs across a 16-slot `cgroup2` warm execution pool with architecture-native `seccomp-bpf` (`x86_64` and `aarch64`).
- **Control Plane & Sandboxed Tools (`runtime`, `tools`, `cli`)** expose a cross-platform local control server (`krun.control.v1`), workspace-rooted builtin tools (`krun.tools.v1`) hardened against symlink, junction, ADS, and DOS-device escapes, host diagnostics (`krun doctor`), and an optional mutually pinned mTLS QUIC transport (`pinned-quic`, ALPN `krun-agent/1`).

See [docs/architecture.md](docs/architecture.md) for the vsock port map, broker RPC operations, and block volume specifications.

## Windows engineering: real-world pitfalls solved

Running production Linux microVMs on consumer and enterprise Windows machines exposes sharp platform pitfalls that rarely appear in Linux/macOS prototypes. `krun` absorbs these failure modes directly inside the runtime:

### Deployment, AV/EDR & firewall hygiene

| Real-world Windows pitfall | How `krun` solves it |
| --- | --- |
| **WSL2 fragility & endpoint AV/HIPS alerts**: WSL2 setups break on missing Store/MSI updates, Hyper-V skew, and VHDX bloat, while spawning `wsl.exe`, `powershell.exe`, or unsigned helper scripts triggers endpoint AV/EDR popups. | Boots Linux microVMs directly on native **Windows Hypervisor Platform (WHP)** via pinned `libkrun`/`libkrunfw` DLLs verified by Authenticode-normalized PE SHA-256 (`native_windows_pe.rs`, masking checksum and security directory so signed and unsigned builds share deterministic content hashes). Uses native Win32/WHP probes (`native-probe` / `native-enable-whp`) with zero WSL and zero background PowerShell shells. |
| **Enterprise EDR CLI exit-telemetry stalls & cold-boot I/O overhead**: Enterprise EDR agents can stall `ExitProcess` of short-lived CLI processes by ~2 s; sequential SHA-256 reads of 460+ MiB images, double disk read-back on `create`, double NTFS `fsync`, and 15.625 ms readiness polling compound cold-boot latency to 2.6–2.9 s. | `krun-vm machine broker --name <vm> --start` boots the VM and attaches the persistent broker in one process (zero intermediate CLI exit stall). `native_windows.rs` combines single-pass streaming `HashingReader` copies (4 MiB buffer), parallel DLL + 16 MiB chunked `rootfs.ext4` SHA-256 verification (`rootfs_chunk_bytes`/`rootfs_chunk_sha256` in `bundle.json`), `CREATE_SUSPENDED` single-`fsync` worker launch, scoped `timeBeginPeriod(1)` 2 ms readiness waits, and fused `clock_sync` readiness—cutting Windows cold boot by **>81%** (`2.6–2.9 s → 416–518 ms`). Set `KRUN_VM_BOOT_TRACE=1` for phase-level timing. |
| **Windows Defender Firewall dialogs & TAP/TUN drivers**: Virtual NIC drivers require admin elevation and binding `0.0.0.0` triggers Windows Firewall prompts on first launch. | Runs all host↔guest control, FUSE, and `virtio-net` streams over private `AF_UNIX` + `vsock` channels, executes NAT purely in host userspace, and binds forwarded preview ports strictly to `127.0.0.1` and `[::1]`—zero drivers, zero firewall popups, zero LAN exposure. |

### Networking & host `localhost` preview

| Real-world Windows pitfall | How `krun` solves it |
| --- | --- |
| **TSI hijacking guest `127.0.0.1` vs. missing NIC DNS failures**: `libkrun` TSI intercepts guest sockets, causing guest `127.0.0.1` binds to collide with host ports (`EACCES`) and bypassing Linux network namespaces; running without a NIC causes `npm`/`pip`/`curl` to fail with `EAI_AGAIN`. | Attaches a real `virtio-net` `eth0` backed by an embedded pure-Rust `smoltcp` userspace NAT (`native_windows_net.rs`), auto-discovering Windows host DNS via `GetNetworkParams` (with public fallback). Guest `lo` stays 100% inside Linux, while `CLONE_NEWNET` and `/run/krun-loopback-netns` drop `eth0` completely at the kernel level. |
| **DNS rebinding, SSRF & raw-IP egress bypasses**: Naive NAT or proxy layers leak host/LAN targets via `127.0.0.1.nip.io` DNS rebinding, TCP-53 fallback, malformed UDP-53 frames, or raw IP literals. | Inspects RFC 1035 DNS responses in the host NAT, rewrites private-IP answers to `REFUSED`, rejects TCP-53 with RST, blocks malformed UDP-53 fail-closed, drops RFC1918/loopback/link-local/CGNAT targets (`--block-private`), blocks raw IPs whenever `--egress-allow-domains` is active, and logs `net-audit.json` telemetry. |
| **Unreachable guest dev servers, `localhost` → `::1` & hot-restart `EADDRINUSE`**: Guest servers (`127.0.0.1`, `0.0.0.0`, `::1`) aren't reachable from Windows browsers; Windows resolves `localhost` to `::1`; Linux `/proc/self/net/*` reads the main thread's root netns after per-thread `setns()`; and async teardown leaves ports busy across rapid restarts. | `krun-guest` scans `/proc/thread-self/net/{tcp,tcp6}` across both root and loopback netns. `BrokerPortForwarder` auto-binds both `127.0.0.1:<port>` and `[::1]:<port>` over multiplexed `vsock` reverse tunnels, blocks privileged/sensitive ports (`<1024`, RDP/Docker/DB/CDP/vsock), enforces 32-port / 128-connection limits, and synchronously joins listener threads on stop. |
| **Ephemeral host proxy port churn**: Passing random host proxy ports into VM creation arguments invalidates the VM spec and triggers unnecessary cold rebuilds across restarts. | `--egress-proxy-endpoint @<addr-file>` reads the live host endpoint file on every `vsock:4056` connection, keeping VM specs stable and enabling zero-downtime live proxy swaps. |

### Windows `AF_UNIX`, `afunix.sys` & timer quirks

| Real-world Windows pitfall | How `krun` solves it |
| --- | --- |
| **108-byte `SOCKADDR_UN.sun_path` limit & long/CJK user paths**: Deep `C:\Users\<name>\AppData\Local\...` directories silently exceed Windows' 108-byte `AF_UNIX` path cap and fail `bind()`/`connect()`. | `native_windows_socket.rs` compacts parent directories via Win32 `GetShortPathNameW` (8.3 short paths), uses minimal socket filenames (`a.sock`, `b.sock`, `c.sock`, `ctl.sock`, `n.sock`), and creates sockets with `WSA_FLAG_NO_HANDLE_INHERIT`. |
| **15.625 ms timer quantum, `afunix.sys` `FD_WRITE` stalls, handle UAF & stale sockets**: Polling loops inherit Windows' 15.625 ms tick latency; `afunix.sys` can drop `FD_WRITE` re-arming after `WSAEWOULDBLOCK`; early `WSAEVENT` close risks async-thread UAF; and abrupt crashes leave dead `AF_UNIX` files on NTFS that fail restart with `WSAEADDRINUSE (10048)`. | Uses single-threaded `WSAEventSelect` + `WaitForMultipleObjects` bridges (~0% idle CPU) with a 1 ms bounded fallback after `WSAEWOULDBLOCK`, clones event handles via `Arc<OwnedWinEv>`, retries transient proxy accept timeouts, and probes/unlinks dead `AF_UNIX` sockets on startup for automatic crash recovery. |

### Storage, NTFS sparse disks & cross-OS filesystem semantics

| Real-world Windows pitfall | How `krun` solves it |
| --- | --- |
| **Installer bloat vs. `ENOSPC` in `npm`/`pip`/`/tmp` & non-shrinking disk images**: Multi-GiB raw images bloat installers, tiny rootfs images fail package installs, FUSE is ill-suited for heavy `node_modules`/execute-bit workloads, and deleting guest files never shrinks NTFS files unless `FITRIM` runs *after* ext4 journal commit. | Ships compact `KRS1` sparse ext4 descriptors materialized on first boot with Win32 `FSCTL_SET_SPARSE` (a 64 GiB logical disk uses ~6 MiB on NTFS initially). Bind-mounts `/tmp`, `/var/tmp`, and per-workspace `ext4CacheSubdirs` onto native sparse ext4, and executes non-blocking background `reclaim` (`prune_cache_dir_lru` → `sync()` + `drop_caches=3` → `syncfs(fd)` → direct Linux `FITRIM` ioctl `0xC0185879`, zero `util-linux` dependency) while protecting active leases, `lost+found`, and persistent tool caches. |
| **FUSE throughput bottlenecks, inode leaks & Windows NTFS directory/path traps**: Small JSON/Base64 FUSE payloads bottleneck I/O; warm VMs leak FUSE inodes without `forget()` GC; Windows rejects directory renames without `FILE_FLAG_BACKUP_SEMANTICS`; and NTFS permits symlink, junction/reparse-point, ADS, and DOS-device escapes. | Streams **1 MiB raw binary data frames** over `vsock:4051`, implements FUSE `forget()` lookup GC and directory-subtree path rewriting on `rename`, opens Windows directories with `FILE_FLAG_BACKUP_SEMANTICS` (`crates/tools/src/path.rs`), and enforces canonical path sandboxing plus per-file `read_only_files` locks. |
| **No `squashfs` in `libkrunfw` & zero-WSL Linux guest builds**: Upstream `libkrunfw` kernels omit `squashfs`, and compiling static Linux guest binaries on Windows usually pulls in WSL or Docker. | Mounts read-only `ext4`/`erofs` volumes (`--ro-block`, remounted `MS_RDONLY` inside every job) and cross-links static `x86_64-unknown-linux-musl` `krun-guest` directly on Windows using Rust's bundled `rust-lld.exe`. |

### Warm multi-job Linux guest & desktop lifecycle

| Real-world Windows pitfall | How `krun` solves it |
| --- | --- |
| **Silent `cgroup2` `ENOENT` resource-limit failures**: Creating child cgroups before enabling `+cpu +memory +pids +io` in `/sys/fs/cgroup/cgroup.subtree_control` causes `memory.max` and `pids.max` writes to fail silently. | `krun-guest` activates controllers explicitly at PID 1 init, reports active `cgroupControllers` in `ready`/`health`, and enforces real per-job `memory.max`, `pids.max`, OOM attribution (`oomKilled`), and `cgroup.kill` process-tree teardown. |
| **`seccomp-bpf` crashing glibc, Node.js 24 & NumPy + userns/x32 gaps**: Rejecting `clone3` with `EPERM` breaks modern thread creation, while leaving `CLONE_NEWUSER` or x32 syscalls open weakens containment. | Writes `/proc/sys/user/max_user_namespaces=0`, enforces architecture-native `seccomp-bpf` on both `x86_64` (rejecting x32 ABI with `EPERM`) and `aarch64` (`AUDIT_ARCH_AARCH64`), blocks high-risk syscalls fail-closed (`EPERM`), and returns `ENOSYS` for `clone3` so glibc, NumPy/OpenBLAS, and Node.js 24 fall back cleanly to filtered `clone`. |
| **Windows Modern Standby / hibernation clock drift**: Sleeping the host pauses guest timekeeping, breaking TLS certificate validation and OAuth/JWT tokens after wake. | Provides `clock_sync` (`clock_settime`) and `health.guestEpochMs` telemetry so hosts can resync guest wall-clock time immediately upon resume. |

## Isolation and networking

- **Per-job kernel containment**: Every `broker_exec`, interactive session, and managed service enters a dedicated `cgroup2` slice (`/sys/fs/cgroup/krun-{slot,svc}-*` with `cpu`, `memory`, `pids`, and OOM detection), PID namespace (`hidepid=2`), private mount namespace (`MS_PRIVATE`, kernel `MS_RDONLY` remount on all `--ro-block` mounts, masked `/mnt/ws` and `/run/krun`), unprivileged `uid=2000`, empty supplementary groups, `PR_SET_NO_NEW_PRIVS`, and hard `RLIMIT_NOFILE <= 4096`.
- **Three network modes**:
  - `online`: Pure-Rust `smoltcp` NAT governed by the L3/DNS firewall (`--block-private`, `--egress-allow-domains`, `--egress-deny-domains`, DNS-rebinding scrubbing, `net-audit.json`) plus optional `@<addr-file>` HTTP egress proxy over `vsock:4056`.
  - `loopback`: Dedicated `/run/krun-loopback-netns` (`lo` UP only, no `eth0`, zero outbound internet) while keeping Windows/host preview access to guest localhost listeners.
  - `offline`: Fresh `CLONE_NEWNET` with no external interfaces.
- **Interactive PTY & managed services**: Full `/dev/ptmx` PTY sessions (`session_open`, `session_stdin`, `session_resize`, `session_signal` with `killpg`) and cross-turn background services (`service_start`, `service_logs`, `service_stop`, `service_list`) with automatic eviction of stopped entries and guarded host loopback port forwarding.

## Measured characteristics

Real-hardware measurements with full `cgroup2`, PID/mount/net namespace, and architecture-native `seccomp-bpf` isolation enabled:

### Cold boot & warm pool (Windows 11 x64 WHP vs. macOS Apple Silicon HVF)

Measured on **Windows 11 x64 WHP** (Intel Xeon w5-2445, `libkrun` + `libkrunfw` Linux `6.18.60 x86_64`, `--net --block-private`, 461 MiB Ubuntu 24.04 rootfs, enterprise EDR active) and **macOS Apple Silicon HVF** (Apple M6, `libkrun 1.19.8` + `libkrunfw 5.6.4` Linux `6.12.115 aarch64`, Alpine 3.24 + Python 3.14 + Node 24):

| Metric | Windows 11 x64 WHP (Before) | Windows 11 x64 WHP (After) | macOS Apple Silicon HVF |
| --- | --- | --- | --- |
| Cold boot → 1st `broker_exec` (Raw, 2 GiB) | 2,618.1 ms | **494.1 ms** (min **462.7 ms**, **-81.1%**) | **238.6 ms** (min **202.3 ms**) |
| Cold boot → 1st `broker_exec` (Raw, 512 MiB) | — | **416.1 ms** (min **399.9 ms**) | — |
| Cold boot → 1st `broker_exec` (Overlay + 16 MiB chunks, 2 GiB) | 2,919.2 ms | **517.6 ms** (min **510.4 ms**, **-82.3%**) | — |
| Cold boot → 1st `broker_exec` (Overlay + 16 MiB chunks, 512 MiB) | — | **451.1 ms** (min **422.3 ms**) | — |
| `machine create` internal work (Overlay / APFS clonefile) | 82.4 ms (Overlay) / 1,490.7 ms (Raw) | **89.9–92.3 ms** (Overlay) / **648.4 ms** (Raw) | **260.5–332.0 ms** (APFS clonefile) |
| `machine start` (standalone `n=5`) | 495 ms work (+2,025 ms EDR exit) | **466.9 ms** work | **P50 201.8 ms** (min **196.1 ms**) |
| Warm pool `broker_exec` (50 runs, full isolation) | P50 2.39 ms · P99 17.89 ms | **P50 1.82 ms** · **P99 13.27 ms** (min **1.64 ms**) | **P50 1.61 ms** · **P99 2.32 ms** (min **1.26 ms**) |
| Multiplexed burst (4×25 = 100 jobs, 0 errors) | — | **104.4 ms** total | **79.3 ms** total |
| `machine stop` / broker EOF teardown | — | graceful EOF (`rc=0`) | **10.8 ms** stop · **1.0 ms** EOF |

### I/O, governance & crash durability (Windows 11 x64 WHP)

| Metric | Observed |
| --- | --- |
| Workspace FUSE-over-vsock (1 MiB binary frames, 10 MiB payload) | **243.7 MB/s write** · **109.5 MB/s read** (SHA-256 verified) |
| Concurrent `health` RPC during active async `reclaim` | **0.7 ms** |
| Sparse ext4 NTFS disk reclamation (`reclaim` + `FITRIM`) | **122 MiB → 28 MiB** (up to **94%** on sparse blocks) |
| Warm execution pool concurrency / loopback port caps | **16 cgroup2 slots** · **32 ports / 128 conns** |
| Core VM crash durability (20× hard kill, SQLite WAL) | **0 rows lost · `integrity_check = ok`** |

## Workspace layout

| Crate | Purpose |
| --- | --- |
| `crates/krun-vm` | MicroVM host driver (`krun-vm`) and static Linux guest init/broker/FUSE daemon (`krun-guest`) |
| `crates/tools` | Workspace-rooted path sandbox, FUSE host I/O server, and `krun.tools.v1` builtin tools |
| `crates/runtime` | Cross-platform control server (`krun.control.v1`), warm pool manager, capability grants, egress admission, host `doctor` |
| `crates/backend-vm` | `runtime::Backend` adapter backed by `krun-vm` |
| `crates/cli` | `krun` CLI (`doctor`, `backends`, `serve`, `call`, `run`) |
| `crates/pinned-quic` | Additive mutually pinned mTLS QUIC transport (`ALPN: krun-agent/1`) |

## Build and test

Requires Rust `>= 1.85` (Edition 2024).

```bash
# Run workspace tests
cargo test --workspace -- --test-threads=4

# Build host binaries (krun-vm + krun CLI)
cargo build --release -p krun-vm --bin krun-vm
cargo build --release -p cli --bin krun

# Cross-compile static Linux x86-64 musl guest binary
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl -p krun-vm --bin krun-guest
```

On Windows without WSL, link the static Linux musl `krun-guest` binary directly with Rust's bundled `rust-lld.exe`:

```powershell
$sysroot = (rustc --print sysroot).Trim()
$env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "$sysroot\lib\rustlib\x86_64-pc-windows-msvc\bin\rust-lld.exe"
$env:RUSTFLAGS = "-C linker-flavor=ld.lld -C link-self-contained=yes -C target-feature=+crt-static"
cargo build --release --target x86_64-unknown-linux-musl -p krun-vm --bin krun-guest
```

On macOS Apple Silicon (HVF), `./scripts/setup-libkrun-vm.sh` builds a self-contained offline native runtime bundle from pinned upstream `libkrun` / `libkrunfw` sources.

## Quick start

```bash
# Check host capabilities and backend readiness
krun doctor

# Inspect Windows Hypervisor Platform status & diagnostics (Windows x64)
krun-vm native-probe --diagnostics

# Create a microVM with dynamic read-only and sparse cache block volumes
krun-vm machine create --name sandbox \
  --image /path/to/rootfs.ext4 \
  --net --block-private \
  --ro-block /path/to/assets.ext4:/opt/krun/assets:ext4 \
  --cache-block /path/to/cache.ext4:/var/lib/krun/caches

# Single-process cold boot + persistent warm broker over stdio (4-byte BE JSON frames)
krun-vm machine broker --name sandbox --start

# Or start and attach separately
krun-vm machine start --name sandbox
krun-vm machine broker --name sandbox

# Forward a guest loopback port to host stdio
krun-vm machine forward --name sandbox --guest-port 8080
```

## License

[MIT](LICENSE)
