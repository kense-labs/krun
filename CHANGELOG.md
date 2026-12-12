# Changelog

All notable releases of `krun` follow [Semantic Versioning 2.0.0](https://semver.org/) and the wire/bundle compatibility guarantees in [docs/protocol-compatibility.md](docs/protocol-compatibility.md).

## [1.0.0] - 2026-12-12

First Enterprise GA release of `krun` — a universal, zero-WSL, native `libkrun` microVM runtime across **Windows 11 x64 (WHP, GA)**, **macOS Apple Silicon (HVF, GA)**, **Linux x86_64 (KVM, GA)**, and **Linux aarch64 (KVM, Experimental / CI-built)**.

### Added
- **Universal 3-Platform Native MicroVM Driver (`krun-vm` & `krun`)**:
  - Hardware-isolated Linux microVMs over WHP (Windows), HVF (macOS), and KVM (Linux) with deterministic SHA-256 bundle sealing (`bundle.json`, 12-worker parallel chunked verification on Windows, Authenticode-normalized PE hashing).
  - Reproducible runtime builders: `scripts/setup-libkrun-vm.sh` (macOS/Linux) and `scripts/build-windows-rootfs.py` (Windows WHP ext4 rootfs + sparse `private-state.ext4.gz`).
- **Warm Execution Pool (`krun.broker.v1`)**:
  - Multiplexed 4-byte length-prefixed JSON broker over vsock supporting `broker_exec`, `cancel`, interactive PTY/pipe sessions (`session_open`/`session_stdin`/`session_resize`/`session_signal`), managed background services (`service_start`/`service_logs`/`service_stop`/`service_list`), `mount_workspace`/`unmount_workspace`, `clock_sync`, `health`, async `reclaim`, and clean EOF `shutdown`.
  - Per-job isolation: `cgroup v2` (`memory.max`, `pids.max`, `cpu.max`, `cgroup.kill`), `CLONE_NEWNET` (`offline`/`loopback`/`online`), `CLONE_NEWPID`, `RLIMIT_FSIZE`, `PR_SET_NO_NEW_PRIVS`, `uid=2000`, BPF `seccomp`, and read-only bind mounts.
- **High-Throughput Data Planes**:
  - Dynamic `FUSE-over-vsock` workspace leases (`256-bit` tokens, binary bulk read/write frames, read-only file locks, symlink escape rejection).
  - Pure-Rust 65 KB jumbo-MTU `smoltcp` userspace NAT with 64-bit word-folded TX TCP checksum, 1 MiB guest `tcp_rmem`, DNS firewall (`--block-private`, `--egress-allow-domains`, `--egress-deny-domains`, anti-DNS-rebinding `A`+`AAAA`), and zero-firewall reverse preview tunnels (`machine forward`).
- **Official Multi-Language Client SDKs**:
  - Rust (`crates/krun-client`), zero-dependency TypeScript/Node.js (`sdks/typescript`), and zero-dependency Python 3.9+ sync & `asyncio` (`sdks/python`) with full PTY, streaming, managed services, and `WsIoLeaseServer` support.
- **Enterprise Governance, Security & Observability**:
  - Fail-closed `KRUN_POLICY_FILE` host ceilings (`max_memory_mib`, `max_cpus`, `allow_online_network`, `require_block_private`, `required_egress_allow_domains`, `denied_host_mount_prefixes`).
  - Structured redacted JSONL audit logging (`KRUN_AUDIT_LOG`, schema `krun.audit.v1`).
  - Cross-platform `krun-vm native-probe [--hypervisor-only] [--diagnostics]` and `krun support-bundle [--out <path>]`.
  - Windows AF_UNIX protected owner-only NTFS DACL hardening (`D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)`) and Unix atomic `0600` socket creation + `(dev, ino, ctime)` pinning.
- **Formal Verification, Fuzzing & Release Automation**:
  - TLA+ TLC specifications (`specs/tla/FuseBulkBarrier.tla`, `specs/tla/BrokerLeaseReclaim.tla`), 12 Rust Kani BMC proofs, `cargo-fuzz` targets (`dns_parser`, `broker_frame`, `tools_protocol`), `cargo-deny` (`deny.toml`), CI workflows (`formal-verify.yml`, `fuzz.yml`, `hardware-e2e.yml`, `release.yml`), and multi-tenant soak/chaos suite (`tests/e2e/run_soak.py`).
  - Packaging templates (`packaging/homebrew/krun.rb`, `packaging/winget/kense-labs.krun.yaml`), `SECURITY.md`, `docs/threat-model.md`, `docs/protocol-compatibility.md`, and `docs/operations.md`.
