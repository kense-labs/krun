# krun

Cross-platform microVM sandbox runtime built on [`libkrun`](https://github.com/containers/libkrun) (Windows WHP / macOS HVF / Linux KVM), written in Rust.

`krun` provides hardware-virtualized, low-latency Linux execution environments for AI agents, developer tools, and untrusted workloads—with zero WSL dependency on Windows, pure-Rust user-space networking, FUSE-over-vsock host workspace mounting, and defense-in-depth guest isolation.

## Key Capabilities

- **Native MicroVM Lifecycle (`krun-vm` + `krun-guest`)**
  - Boots minimal Linux microVMs via `libkrun` + `libkrunfw` (Windows WHP, macOS Apple Silicon HVF).
  - Persistent 16-slot warm execution pool over private `vsock:4050` (`P50 ~2.4 ms` command dispatch).
  - Sparse ext4 cache disk (`KRS1` format) with online LRU pruning and `FITRIM` hole-punching back to NTFS/APFS.
  - Built-in Windows Hypervisor Platform (`WHP`) detection and elevation helper (`krun-vm whp-status` / `whp-enable`).
- **Defense-in-Depth Guest Isolation**
  - Per-job Linux `cgroup2` (`cpu`, `memory`, `pids`, OOM detection), PID namespace (`hidepid`), mount namespace (`MS_PRIVATE`, read-only lock on all `--ro-block` volumes, masked `/mnt/ws` & `/run/krun`), empty supplementary groups, `uid=2000`, `PR_SET_NO_NEW_PRIVS`, hard `RLIMIT_NOFILE <= 4096`.
  - x86-64 `seccomp-bpf` filter blocking privilege/namespace/kernel-surface syscalls, rejecting x32 ABI (`EPERM`), and returning `ENOSYS` for `clone3` (clean glibc fallback to `clone`).
  - Three network modes per execution: `online` (full NAT/firewall), `loopback` (dedicated zero-internet `/run/krun-loopback-netns` with host preview forwarding), and `offline` (`CLONE_NEWNET` with no NIC).
- **Pure-Rust User-Space Networking & L3/DNS Firewall**
  - Embedded `smoltcp` `virtio-net` NAT stack on Windows—no TUN/TAP drivers, no firewall popups.
  - L3/DNS egress firewall: domain allow/deny wildcards, DNS-rebinding private-IP scrubbing, fail-closed malformed UDP-53 (`REFUSED`), TCP-53 RST rejection, raw-IP blocking when domain policy is active, and structured `net-audit.json` telemetry.
  - Automatic host loopback port forwarder (`127.0.0.1` + `localhost`) with sensitive-port blocklist and connection/port caps, plus explicit reverse preview tunnels (`krun-vm machine forward`).
  - Dynamic `@<addr-file>` egress HTTP proxy endpoint resolution over `vsock:4056`.
- **High-Throughput Workspace Mounting & Sandboxed Builtin Tools**
  - Dynamic-lease FUSE-over-vsock (`native-workspace-io` + `krun-guest --workspace-mount`) with 1 MiB binary data frames, read-only file locks (`readOnlyFiles`), FUSE `forget()` GC, and full directory subtree rename support (including Windows `FILE_FLAG_BACKUP_SEMANTICS`).
  - Workspace-rooted `krun.tools.v1` builtin tool server (`crates/tools`) with symlink/junction/ADS/DOS-device defenses.
  - Interactive PTY sessions (`session_open` / `session_resize` / `session_signal`) and cross-turn managed background services (`service_start` / `service_logs` / `service_stop`).

## Workspace Layout

| Crate | Purpose |
| --- | --- |
| `crates/krun-vm` | MicroVM host driver (`krun-vm`) and static Linux guest init/broker/FUSE daemon (`krun-guest`) |
| `crates/tools` | Workspace-rooted path sandbox, FUSE host I/O server, and `krun.tools.v1` builtin tools |
| `crates/runtime` | Cross-platform control server (`krun.control.v1`), warm pool manager, capability grants, egress admission, host `doctor` |
| `crates/backend-vm` | `runtime::Backend` adapter backed by `krun-vm` |
| `crates/cli` | `krun` CLI (`doctor`, `backends`, `serve`, `call`, `run`) |
| `crates/pinned-quic` | Additive mutually pinned mTLS QUIC transport (`ALPN: krun-agent/1`) |

See [docs/architecture.md](docs/architecture.md) for protocol details and CLI usage.

## Build & Test

Requires Rust `>= 1.85` (Edition 2024).

```bash
# Run workspace tests
cargo test --workspace -- --test-threads=4

# Build host binaries (krun-vm + krun CLI)
cargo build --release -p krun-vm --bin krun-vm
cargo build --release -p cli --bin krun

# Cross-compile static Linux x86-64 musl guest binary (works directly on Windows via rust-lld)
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl -p krun-vm --bin krun-guest
```

On Windows without WSL, link the static musl guest binary using Rust's bundled `rust-lld.exe`:

```powershell
$sysroot = (rustc --print sysroot).Trim()
$env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "$sysroot\lib\rustlib\x86_64-pc-windows-msvc\bin\rust-lld.exe"
$env:RUSTFLAGS = "-C linker-flavor=ld.lld -C link-self-contained=yes -C target-feature=+crt-static"
cargo build --release --target x86_64-unknown-linux-musl -p krun-vm --bin krun-guest
```

## License

[MIT](LICENSE)
