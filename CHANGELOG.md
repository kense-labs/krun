# Changelog

All notable releases of `krun` follow [Semantic Versioning 2.0.0](https://semver.org/) and the wire/bundle compatibility guarantees in [docs/protocol-compatibility.md](docs/protocol-compatibility.md).

## [1.1.0] - 2026-12-12

Major performance, AI Harness, scientific computing, and formal verification release across **Windows 11 x64 (WHP)**, **macOS Apple Silicon (HVF)**, and **Linux x86_64 (KVM)** — 100% wire-compatible with `krun.broker.v1`.

### Added
- **DeepSeek Harness (`@kense-labs/dsh-krun`) & Zero-Copy Scientific Computing Stack**:
  - Out-of-the-box [DeepSeek Harness](docs/guides/deepseek-harness.md) `ctx.shell` microVM plugin with single-process fused `--ephemeral --inline-workspace-io` boot (**152.7 ms** macOS / **376.4 ms** Windows+EDR / **369.5 ms** Linux KVM; **9.8–34.4 ms** prewarmed) and 13-area live E2E suite.
  - Modular read-only `--ro-block` Scientific Computing Pack builder (`scripts/build-sci-pack.py`, `/opt/krun/sci` with OpenBLAS, LAPACK, NumPy, SciPy, Pandas, Matplotlib, scikit-learn, SymPy, statsmodels, h5py, `uv`), per-job private `/dev/shm`, `MS_RDONLY` tamper enforcement, and 10-area scientific E2E suite (**144–290 GFLOPS** `DGEMM(1024)`).
  - Persistent `KrunPythonWorker` over `session_open` keeping NumPy/SciPy warm across turns (**0.51–1.19 ms** 256×256 matmul, **150×–300×** faster than subprocess startup).
- **Binary FUSE Metadata, `readdirplus`, EDR Bypass & Zero-Staleness Coherence**:
  - Binary FUSE metadata opcodes (`BIN_OP_STAT/OPEN/CLOSE/LIST`), 512-entry directory paging, lock-free host RPCs, `readdirplus` + `FUSE_PARALLEL_DIROPS`, `meta_epoch` stale-resurrection protection, synchronous `--inval-pipe` per-command cache flush, and Win32 handle-relative `GetFileInformationByHandleEx` EDR minifilter bypass (`ls -la 500`: **33.3 ms** macOS [40×], **62.0 ms** Windows+EDR [164×], **81.8 ms** Linux KVM).
- **Streaming Memory, Fast Teardown & Multi-Flow NAT Pacing**:
  - O(N) TypeScript SDK `FrameAccumulator`, `collectOutput: false` streaming, and O(1) chunk-deque spill buffering (**8.9×–22×** lower RSS on 16 MiB stdout streams).
  - Fast ephemeral `dispose()` (`Weak<FrameWriter>` port watcher + fast shutdown ack: **2.2–3.4 ms** macOS / **38.7 ms** Linux KVM / **145.5 ms** Windows WHP) and `SYS_pidfd_open + poll` wait fallback.
  - `smoltcp` NAT 2 MiB TX backpressure + 128 KiB fair per-flow pacing (**5.5×–14.5×** higher 8-flow aggregate throughput: **962.7 MB/s** Windows, **1,017.7 MB/s** macOS, **268.2 MB/s** Linux KVM).
- **Expanded Formal Verification**:
  - **5/5 TLA+ / TLC specs** (added `DshKrunLifecycle.tla`, `SciPackOverlayLifecycle.tla`, `FuseMetadataConcurrency.tla`; 0 deadlocks, 23/23 mutants `VIOLATION`) and **21/21 Rust Kani BMC harnesses** across `krun-vm`, `krun-guest`, and `tools` gated in CI.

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
