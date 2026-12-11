<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kense-mark-dark.svg">
  <img src="docs/logo/kense-mark-light.svg" alt="Kense mark for krun" width="96" height="96">
</picture>

# krun

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.85%2B%20(2024)-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20WHP%20%7C%20macOS%20HVF%20%7C%20Linux%20KVM-394DF2.svg)](#core-architecture)

English · [简体中文](README.zh-CN.md)

[Architecture](#core-architecture) · [Isolation & Networking](#isolation-and-networking) · [Measured Performance](#measured-characteristics) · [Workspace](#workspace-layout) · [Build & Test](#build-and-test) · [Quick Start](#quick-start)

`krun` is a cross-platform microVM sandbox runtime written in Rust and built on [`libkrun`](https://github.com/containers/libkrun) (Windows WHP, macOS Apple Silicon HVF, and Linux KVM). It boots hardware-virtualized, low-latency Linux execution environments for AI agents, developer tooling, and untrusted workloads—with zero WSL dependency on Windows, pure-Rust user-space networking, FUSE-over-vsock host workspace mounting, and defense-in-depth guest isolation.

## Core architecture

[![krun core architecture. krun runs hardware-isolated Linux microVMs via libkrun with a 16-slot cgroup2 warm broker, FUSE-over-vsock workspace mounts, and a pure-Rust host smoltcp NAT and L3/DNS firewall.](docs/diagrams/core-architecture.png)](docs/diagrams/svg/core-architecture.svg)

Select the diagram to open the editable SVG source.

`krun` splits host orchestration from untrusted Linux execution across a strict hardware virtualization boundary and private `vsock` channels (`4050–4056`):

- **Host VMM & Bridges (`krun-vm`)** manages VM lifecycle, seals guest disk digests, mounts dynamic workspace leases via `native-workspace-io`, runs an embedded `smoltcp` `virtio-net` NAT stack with an L3/DNS egress firewall, forwards guest loopback listeners (`127.0.0.1` and `::1`) back to the host without firewall prompts, and exposes explicit reverse preview tunnels (`krun-vm machine forward`). On Windows, `krun-vm whp-status` / `whp-enable` handle Windows Hypervisor Platform provisioning.
- **Guest Init & Warm Broker (`krun-guest`)** runs as Linux PID 1 inside the microVM (compiled as a single static `x86_64-unknown-linux-musl` binary). It mounts `--ro-block` and `--cache-block` volumes, pins a dedicated zero-internet loopback network namespace (`/run/krun-loopback-netns`), serves dynamic FUSE workspace mounts over binary `vsock` frames, and dispatches isolated jobs across a 16-slot `cgroup2` warm execution pool.
- **Control Plane & Sandboxed Tools (`runtime`, `tools`, `cli`)** expose a cross-platform local control server (`krun.control.v1`), workspace-rooted builtin tools (`krun.tools.v1`) hardened against symlink, junction, ADS, and DOS-device escapes, host diagnostics (`krun doctor`), and an optional mutually pinned mTLS QUIC transport (`pinned-quic`, ALPN `krun-agent/1`).

See [docs/architecture.md](docs/architecture.md) for the vsock port map, broker RPC operations, and block volume specifications.

## Isolation and networking

- **Per-job kernel containment**: Every `broker_exec`, interactive session, and managed service enters a dedicated `cgroup2` slice (`/sys/fs/cgroup/krun-{slot,svc}-*` with `cpu`, `memory`, `pids`, and OOM detection), PID namespace (`hidepid`), private mount namespace (`MS_PRIVATE`, kernel `MS_RDONLY` remount on all `--ro-block` mounts, masked `/mnt/ws` and `/run/krun`), unprivileged `uid=2000`, empty supplementary groups, `PR_SET_NO_NEW_PRIVS`, and hard `RLIMIT_NOFILE <= 4096`.
- **Hardened x86-64 seccomp-bpf**: Blocks privilege, namespace, keyring, and kernel-surface syscalls, rejects the x32 ABI with `EPERM`, and returns `ENOSYS` for `clone3` so glibc threads and modern runtimes (NumPy, Node.js 24) fall back cleanly to filtered `clone`.
- **Three network modes**:
  - `online`: Full pure-Rust `smoltcp` NAT governed by the L3/DNS firewall (wildcard allow/deny domain policy, DNS-rebinding private-IP scrubbing, fail-closed `REFUSED` on malformed UDP-53, TCP-53 RST rejection, raw-IP blocking when domain policy is active, and `net-audit.json` telemetry) plus optional `@<addr-file>` HTTP egress proxy over `vsock:4056`.
  - `loopback`: Runs inside `/run/krun-loopback-netns` (`lo` UP only, no `eth0`, zero outbound internet) while still allowing Windows/host preview access to guest localhost listeners.
  - `offline`: Fresh `CLONE_NEWNET` with no external interfaces.
- **Storage & workspace I/O**: Dynamic-lease FUSE-over-vsock with 1 MiB binary data frames, per-file `readOnlyFiles` write locks, FUSE `forget()` lookup GC, and full directory subtree rename support (including Windows `FILE_FLAG_BACKUP_SEMANTICS`). Sparse ext4 cache volumes (`KRS1` format) support per-workspace `ext4CacheSubdirs` bind-mounts, asynchronous LRU eviction (protecting active leases and persistent tool caches), `drop_caches=3`, and `FITRIM` hole-punching back to NTFS.
- **Interactive PTY & managed services**: Full `/dev/ptmx` PTY sessions (`session_open`, `session_stdin`, `session_resize`, `session_signal` with `killpg`) and cross-turn background services (`service_start`, `service_logs`, `service_stop`, `service_list`) with automatic stopped-service eviction and host loopback port forwarding guarded against privileged/sensitive ports.

## Measured characteristics

Measured on Windows 11 x64 (WHP, `libkrun` + `libkrunfw` Linux 6.18.60) with full `cgroup2`, PID/mount/net namespace, and `seccomp-bpf` isolation enabled:

| Metric | Observed |
| --- | --- |
| Warm pool execution latency (30 runs, full isolation) | **P50 2.39 ms** · **P99 17.89 ms** |
| Concurrent `health` RPC during active async `reclaim` | **0.7 ms** |
| Sparse ext4 NTFS disk reclamation (`reclaim` + `FITRIM`) | **122 MiB → 28 MiB** |
| Workspace FUSE binary frame size | **1 MiB** (zero JSON/base64 copy) |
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

# Inspect Windows Hypervisor Platform status (Windows x64)
krun-vm whp-status

# Create and start a microVM with dynamic read-only and sparse cache block volumes
krun-vm machine create --name sandbox   --image /path/to/rootfs.ext4   --net --block-private   --ro-block /path/to/assets.ext4:/opt/krun/assets:ext4   --cache-block /path/to/cache.ext4:/var/lib/krun/caches

krun-vm machine start --name sandbox

# Open the persistent warm broker channel over stdio (4-byte BE JSON frames)
krun-vm machine broker --name sandbox

# Forward a guest loopback port to host stdio
krun-vm machine forward --name sandbox --guest-port 8080
```

## License

[MIT](LICENSE)
