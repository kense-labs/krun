# Changelog

All notable releases of `krun` follow [Semantic Versioning 2.0.0](https://semver.org/) and the wire/bundle compatibility guarantees in [docs/protocol-compatibility.md](docs/protocol-compatibility.md).

## [Unreleased]

## [2.2.0] - 2026-12-14

**4-slot `KNIXW1` warm worker pool** (cutting macOS warm broker exec `8.27 -> 1.17 ms` — **7.0× faster** and 100-burst `180.7 -> 60.5 ms` — **3.0× faster**; Linux ARM64 67 KB glibc dyn exec `1.87 ms` / static `1.76 ms`; Linux x86_64 100-burst `145.86 ms`), 5-pass first-principles security & FFI hardening across OCI, CRI v1 HTTP/2 + HPACK, Broker, Control Plane, and SDKs/Integrations, expanded formal verification (**21/21 CBMC proofs + 22/22 mutants**, **18/18 TLA+ specs + 15/15 mutants**, **3-OS C FFI ASan/UBSan**), and **100% 4-platform bare-metal/VM certification** (macOS ARM64 `14/14`, Linux x86_64 `10/10`, Linux ARM64 `7/7`, Windows 11 x64 `22/22 + 6/6`).

### Added & Optimized
- **4-Slot `KNIXW1` Warm Worker Pool & In-Memory ELF Cache (`broker.k`, `knix` `worker_proto.k`)**:
  - Persistent pre-warmed `knix worker` pool with `(path, inode, size, mtime)`-keyed ELF caching on macOS ARM64, Linux ARM64/x86_64, and Windows x64, backed by `specs/tla/KnixWarmPool.tla` (`856` states, `3/3` mutants caught).
  - Cached Linux read-only system directory `realpath` mounts once per broker instance, improving Linux ARM64 warm exec by **-12.7%** and 100-job burst by **-15.0%**.
- **Expanded Formal Verification (`21 CBMC` + `22 Mutants` + `18 TLA+` + `15 TLA+ Mutants`)**:
  - Added 3 CBMC proofs (`proof_oci_shebang`, `proof_domain_hardening_guards`, `proof_oci_digest_and_bearer`) and 4 planted mutants (`m19`–`m22`), directly catching a real multi-trailing-dot DNS wildcard matching bug in `src/domain/net_policy.k`.
  - Added 3 new TLA+ specs (`PullLifetime.tla`, `KnixWarmPool.tla`, `CriStreamBuffer.tla`) with `15/15` invariant mutants verified in `tests/verify_port_lease.sh`.

### Security & Reliability Fixes
- **OCI Store & Runtime Hardening (`oci_store.k`, `oci.k`, `oci_runtime.k`)**:
  - Fixed TAR symlink-ancestor host write/delete escapes and symlink-to-directory overwrite deletions (`stat_kind(..., false) == 2`), `docker save` `manifest.json` `Config`/`Layers` path traversal, 64-char `lookup_image_hex_by_ref`/`image_store_remove` path traversal, PAX length overflow infinite loops, and `WWW-Authenticate: Bearer` SSRF/downgrade/curl-flag injection (`--proto =https --` + pure CBMC-proved `validate_bearer_realm_url`).
  - Added kernel-enforced 2 GiB `RLIMIT_FSIZE` decompression-bomb ceiling for `gzip`/`zstd` layers, 120s timeout + 256 MiB ceiling + strict 3-digit status check on `http_get_plain`, pre-`Running` bind mount policy checks, and `c_fast_exit()` after `fork()`.
- **CRI v1 Gateway, HTTP/2 & Streaming (`cri_gateway.k`, `cri_transport.k`, `cri_stream.k`, `sdks/k/wire.k`)**:
  - Added persistent per-connection RFC 7541 HPACK dynamic table (`H2DynPool`), fail-closed out-of-range HPACK index & `stream_id == 0` frame rejection, fail-closed nested filter parsing (gRPC `3`) in `ListImages`/`ListPodSandbox`/`ListContainers`, port/timeout/resource varint range checks, `log_directory`/`log_path` validation, WebSocket handshake/MSB guards, and fixed `STREAM_OP_PORTFWD` `POLLHUP`/`POLLERR` CPU spin.
- **C FFI, Broker, Control Plane, Sparse & Integrations (`abi_gen.k`, `broker.k`, `control_plane.k`, `sparse.k`, `bundle_store.k`, `sdks/`, `integrations/`)**:
  - Fixed 10 C FFI bugs (`krun_dns_stop` guard, macOS `accept()` `O_NONBLOCK`/`SO_NOSIGPIPE`/`EINTR`, `FD_CLOEXEC`, `waitpid`/`poll`/`sparse`/`sha256` `EINTR`, Windows UTF-8 `DeleteFileW`), `broker.k` `reclaim` symlink-safe deletion & shared `check_host_mount_policy` on dynamic `mount_workspace`/`fuseToken`, DEFLATE stored-block byte rewind in `sparse.k`, Apple Silicon XNU `x18` guest compilation (`-mcpu=generic+reserve_x18`), and DeepSeek Harness / E2B async cleanup races.

## [2.1.0] - 2026-12-14

Unified **100% zero-HV `knix` execution with zero host fallback** across macOS ARM64, Linux ARM64, Linux x86_64, and Windows 11 x64 — removing the legacy `linux_container.k` host-namespace fork, adding cross-platform Pod virtual TCP/UDP networking (`--net pod:<route>`) & DNS proxy, a native Pure-K client SDK (`sdks/k/`), an **85× CRI `Status` speedup** (`0.44 ms` P99), and expanded formal verification (**18/18 CBMC proofs + 18/18 mutants**, **15/15 TLA+ specs**, **3-OS C FFI ASan/UBSan**, and **100% 4-platform real-hardware E2E pass**).

### Added
- **Unified Zero-HV `knix` Execution & Supervision (`src/infrastructure/knix_session.k`, `image_tree.k`, `network_probe.k`)**:
  - Routed every execution surface (`krun run`, `krun-vm broker`, `krun oci`, `krun cri`) exclusively through `knix` with zero host-execution fallback; removed `src/infrastructure/linux_container.k` (`-1,164` lines) for a single consistent cross-OS security boundary.
  - Added embedded position-independent Linux ARM64/x86_64 syscall probe (`tests/probe/generate.py` -> `network_probe.k`) so `RuntimeReady` and `NetworkReady` verify real guest exit + TCP/UDP Pod delivery end-to-end.
  - Added container filesystem snapshot preparation (`image_tree.k`), `ExecSync` snapshot sharing, and real RSS/OOMKill reconciliation in `knix_session.k`.
- **Cross-Platform Pod Virtual Networking & DNS Proxy (`cri_net.k`, `cri_gateway.k`, `knix --net pod:<route>`)**:
  - Implemented zero-privilege Pod-to-Pod TCP/UDP routing and per-Pod private loopback isolation via `knix --net pod:<route>`, verified across macOS ARM64 and Linux ARM64/x86_64 (`tests/pod_network_e2e.py`).
  - Added `KRUN_DNS_PROXY=<virtual-ip>:<host-port>` virtual UDP/53 cluster DNS forwarding and CRI `DNSConfig` snapshot injection.
- **Native Pure-K Client SDK (`sdks/k/`)**:
  - Added zero-dependency Pure-K `krun_client` (`sdks/k/krun_client.k`, `sdks/k/wire.k`, `sdks/k/k.kcl`) alongside Python and TypeScript SDKs.
- **Expanded Formal Verification (`18 CBMC` + `15 TLA+`)**:
  - Added 18th CBMC proof + 18th planted mutant (`tests/cbmc_proof/krun_proofs.c`, `proof_cross_platform_boundaries`) covering cross-platform path/boundary guards, plus 2 new TLA+ specs (`specs/tla/PodPortLease.tla` — 3,334 states, 3/3 mutants caught; `specs/tla/PodRoute.tla` — 636 states, 2/2 mutants caught; gated in `tests/verify_port_lease.sh`).

### Fixed & Optimized
- **85× Faster CRI `Status` & Concurrency Hardening (`cri_gateway.k`, `cri_transport.k`, `cri_store.k`)**:
  - Cached live `RuntimeReady`/`NetworkReady` probe results keyed on `(dev, ino)` of the `knix` binary + TTL, cutting `Status` P99 from ~37 ms to **0.44 ms** on macOS ARM64 while maintaining strict invalidation on binary replacement.
  - Added exclusive `flock` state-dir/socket locking, k3s parent-pipe startup confirmation + parent-death supervision, and atomic port/route lease reclamation.
- **Cross-Platform Boundary & Build Fixes (`abi_gen.k`, `posix.k`, `oci_store.k`, `broker.k`, `wsio.k`)**:
  - Fixed Windows `WaitForSingleObject` / sibling `knix.exe` discovery, Linux/macOS FD/RSS zero-leak supervision (`FDs 3->3`, `RSS Δ <= 0.2 MiB` under 500-exec soak), and `krun` binary size shrinkage (`889 KB` `krun` / `633 KB` `krun-vm` on macOS ARM64).
  - Fixed CI/Release workflows to install `zig 0.16.0` across all Unix and Windows runners for reproducible probe verification and cross-arch ELF test compilation.

## [2.0.1] - 2026-12-14

Self-contained zero-config Release archives (bundling zero-HV `knix` on all 4 GA platforms with out-of-the-box CI verification), developer-path sanitization, complete v2.0 documentation/diagram/security-model alignment, and synchronized `v2.0.1` SDK/integration/Homebrew/WinGet manifests.

### Fixed & Improved
- **Self-Contained Release Archives (`.github/workflows/release.yml`)**: Bundled `knix` (and `knix-bootstrap` on Linux) alongside `krun` and `krun-vm` in `darwin-arm64`, `linux-x86_64`, `linux-aarch64`, and `windows-x86_64` archives, and added staged `env -u KRUN_KNIX_BIN` `doctor` + `native-probe --diagnostics` out-of-the-box verification in Release CI.
- **Portable `knix` Discovery & Path Hygiene (`src/infrastructure/posix.k`, `Makefile`, `tests/cbmc_proof/check.sh`)**: Removed hardcoded developer paths, added standard `$PATH`, `$HOME/.local/bin`, `/usr/local/bin`, `/opt/homebrew/bin`, and `%LOCALAPPDATA%\krun\bin` discovery for `knix`.
- **Documentation, Security Model & Package Manifests**: Redrew Kense-style `v2.0` EN/ZH architecture diagrams (`docs/diagrams/`), restructured bilingual READMEs (removing stale `smoltcp` reference), updated `docs/threat-model.md`, `docs/operations.md`, `docs/protocol-compatibility.md`, `SECURITY.md`, DeepSeek Harness / E2B guides, all 5 SDK/integration manifests, and Homebrew/WinGet manifests to `v2.0.1`.

## [2.0.0] - 2026-12-14

Complete **100% Pure-K DDD rewrite** unifying a **zero-hardware-virtualization AI Agent sandbox (`knix`)**, **OCI Distribution v2 / Runtime Spec v1.0.2 container engine**, and a **production multi-process Linux Kubernetes CRI v1 + K3s/Kiri dual-protocol runtime** — with zero Docker Desktop, zero WSL, zero Rust/Cargo dependencies, **17/17 CBMC proofs + 17/17 planted mutants**, **3-OS C FFI ASan/UBSan**, **13/13 TLA+/TLC specs**, and **100.0% E2E pass rate across all 4 real hardware platforms** (Linux x86_64 bare-metal, Linux ARM64, macOS ARM64, Windows 11 x64) plus Windows ARM64 PE32+ cross-build.

### Added
- **Pure-K Dual-Protocol CRI v1 + K3s/Kiri Gateway (`krun cri serve`, `krun cri status`, `krun cri gc`, `krun cri load`)**:
  - Native Pure-K HTTP/2 (`h2c`) + HPACK/Huffman + gRPC + Protobuf v3 server (64 concurrent connections × 32 streams × 256 KiB payload) implementing Kubernetes `runtime.v1.RuntimeService` and `ImageService` with zero third-party gRPC/Protobuf libraries, verified against official `crictl`.
  - Non-blocking async worker pipes with single-flight `PullImage` deduplication (`Status` P99 = **0.29–1.41 ms** under concurrent pulls) and graceful `SIGTERM`/`SIGINT` (`os::is_cancelled()`) shutdown.
  - Pure-K RFC 6455 WebSocket `v5.channel.k8s.io` streaming server (`src/infrastructure/cri_stream.k`) with CSPRNG 64-hex single-use TTL tokens (404 anti-replay), interactive PTY `Exec` (`TIOCSWINSZ` resize channel 4), `Attach`, and `PortForward`.
  - Optional `--docker-socket` K3s/Kiri HTTP/1.1 compatibility surface sharing the exact same internal state machine for running `k3s server --kiri-socket` without Docker/OrbStack.
  - Default `0660` Unix sockets rejecting `0666` fail-closed, `SO_PEERCRED`/`getpeereid` ACL with `"PeerDenied"` `krun.audit.v1` logging, and safe `krun cri gc` image garbage collection.
- **Native Multi-Process Linux Container Backend & Enterprise Networking (`LinuxNativeBackend`, `cri_net.k`)**:
  - Real `clone`/`unshare` namespaces (PID/MOUNT/NET/IPC/UTS/+USER), per-container `overlayfs` CoW layers + `readonly_rootfs`, `pivot_root`, `/dev/shm`, `cgroup v2` (`memory.max`, `memory.swap.max=0`, `cpu.max`, `pids.max`, real `ContainerStats`/`PodSandboxStats`, atomic `OOMKilled` reporting), `krun-conmon` bounded CRI log rotation + `SIGUSR1` `ReopenContainerLog`, and `SIGTERM -> SIGKILL` process-group reclamation (0 orphans/zombies).
  - Verified live multi-process OCI workloads: official `pgvector/pgvector:pg17` (SCRAM-SHA-256, 20+ postmaster/workers, PVC persistence) and `redis:7-alpine` (`--requirepass`, `--appendonly yes`, `BGSAVE` fork) with cross-Pod IPv4 routing.
  - Standard **CNI v1.0.0** (`ADD`/`DEL`) plugin executor (`--cni-conf-dir`, `--cni-bin-dir`), TCP + UDP `hostPort` forwarders with protocol-aware conflict checks, and host `krun0` stale-ARP flushing (`ip neigh del`) on Pod IP recycle.
- **Full Pure-K OCI Engine & Zero-HV Cross-Platform Broker (`krun oci`, `krun-vm`)**:
  - Pure-K OCI Distribution v2 pull (HTTPS TLS + RFC 6750 Bearer negotiation + credential-stripped CDN redirects + `curl -K -` stdin auth + multi-arch Image Index), TAR/TAR.GZ unpacker (PAX/GNU longname, hardlinks, `.wh.*`/`.wh..wh..opq` whiteouts, symlink/SHA-256 fail-closed guards), HMAC-SHA256 bundle sealing (`KRUN_STRICT_BUNDLE=1`), zero-fork `guestTools` discovery, real kernel `wait4` / `GetProcessTimes` + `JobObject` metrics, and full DeepSeek Harness / E2B / Scientific Computing / fail-closed SSH Agent parity.
- **Formal Verification & Automated 5-Platform GitHub Actions Release Pipeline**:
  - **17/17 CBMC proofs** (0 failed, 100% cover) + **17/17 planted mutants caught** + **3-platform C FFI ASan/UBSan** (`tests/cbmc_proof/check.sh`).
  - **13/13 TLA+/TLC specs** (0 deadlocks, 0 states left on queue), adding `CriPodLifecycle.tla` and `CriAsyncConcurrency.tla` (193,117 states, 5/5 invariant mutants caught).
  - Unified cross-platform Enterprise GA gate (`tests/ga_gate.py`) + 10-gate CRI chaos/soak suite (`tests/cri_soak_chaos.py`), plus SHA-256-verified `klang v0.5.0` GitHub Actions CI, formal verification, and 5-platform release workflows (`darwin-arm64`, `linux-x86_64`, `linux-aarch64`, `windows-x86_64`, `windows-aarch64`).

## [1.5.0] - 2026-12-13

Cross-platform fail-closed SSH Agent forwarding over private `vsock:4058` (Windows Named Pipe, macOS Seatbelt-scoped `$SSH_AUTH_SOCK`, Linux Unix socket — zero private keys inside the microVM), full 4-platform real-hardware E2E pass (`Windows 11 x64 WHP`, `macOS Apple Silicon HVF`, `Linux x86_64 KVM`, `Linux ARM64 KVM`), upstream `libkrun` vsock `txq`/Windows `afunix.sys` tail-drain hardening, and expanded formal verification (`10` TLA+ specs, `33` Kani BMC harnesses) — 100% wire-compatible with `krun.broker.v1`.

### Added
- **Cross-Platform Fail-Closed SSH Agent Forwarding (`--ssh-agent`, `vsock:4058`)**:
  - Added pure-Rust framed RFC draft-miller-ssh-agent host bridge (`crates/krun-vm/src/ssh_agent.rs`) connecting microVMs over private `AF_VSOCK` port `4058` to `$SSH_AUTH_SOCK` (macOS Seatbelt-scoped / Linux Unix socket) or Windows Named Pipe (`\\.\pipe\openssh-ssh-agent` / `SSH_AUTH_SOCK` `\\.\pipe\...` with bounded `ERROR_PIPE_BUSY` retry) so outbound `git`/`ssh` works with zero private keys ever entering the microVM.
  - Enforces fail-closed opcode filtering (allows ONLY `REQUEST_IDENTITIES=11` and `SIGN_REQUEST=13` within `1..=256 KiB`; replies `SSH_AGENT_FAILURE=5` directly on mutating/extension/unknown opcodes without touching the host agent; disconnects oversized frames; bounds concurrency to `16` slots; emits `ssh_agent_filter` events to `KRUN_AUDIT_LOG`).
  - Added kernel mount-namespace isolation in `crates/krun-vm/src/broker.rs` (private `tmpfs` `/run/krun-agent` + bind mount exposed ONLY to `online` jobs that have not opted out via `"sshAgent": false`, while `/run/krun` stays masked `0000` and `offline`/`loopback` jobs physically cannot see the socket), `EnterprisePolicy.allow_ssh_agent` fail-closed lock, and `openssh-client-default` in guest rootfs build scripts.
  - Added live microVM E2E test **`T4-07`** in `tests/e2e/run_e2e.py` covering both Unix (`ssh-agent` + deterministic Ed25519 signing) and Windows (`CreateNamedPipeW` `\\.\pipe\...` + `SSH_AUTH_SOCK` auto-discovery), verified on **all 4 real-hardware Core GA platforms** (`Windows 11 x64 WHP` 37/37 + 9/9 SLO with guest `ssh-add -L`, `macOS Apple Silicon HVF` 35/35 + 9/9 SLO, `Linux x86_64 KVM` 35/35 + 9/9 SLO with guest `ssh-add -L`, `Linux ARM64 KVM` 36/36 + 10/10 SLO).
  - Added 10th TLA+ spec [`specs/tla/SshAgentForwardLifecycle.tla`](specs/tla/SshAgentForwardLifecycle.tla) (`538 / 4,926` states, `11/11` actions, `6/6` mutants `VIOLATION`, `0` escape hatches) and Kani BMC Target 12 (`33/33` harnesses `VERIFIED`, `3/3` mutants `CAUGHT`, `0` escape hatches).

### Fixed
- **Windows WHP & cross-platform reverse preview tail-drain reliability**:
  - Fixed Linux `poll(2)` `POLLHUP` premature-EOF bug and upstream `libkrun` `vsock/unix.rs` `txq`-vs-`SHUT_WR` race in `crates/krun-vm/src/guest.rs` (`relay_core_over_command_channel`), eliminating tail-byte truncation under 8-way concurrent `512 KiB` preview streams on small Windows `afunix.sys` buffers without requiring `krun.dll` rebuilds.
  - Fixed `crates/krun-vm/src/native_windows.rs` (`bridge_unix_and_tcp`) to drain buffered `c_to_u` response bytes cleanly when Windows `afunix.sys` surfaces `WSAECONNRESET` on peer close.
  - Fixed macOS `launch_native_vmm` (`crates/krun-vm/src/native.rs`) to forward `SSH_AUTH_SOCK` and `KRUN_AUDIT_LOG` across `.env_clear()` with exact Seatbelt literal rules, and enabled `private-state.ext4.gz` fallback decompression in `tests/e2e/run_e2e.py` `T6-01`.

## [1.4.0] - 2026-12-13

Linux `aarch64` (ARM64 KVM) Core / Enterprise GA with full 35/35 E2E + 10/10 L7-SLO pass, extreme Linux KVM & cross-platform dataplane performance optimization (unprivileged `MADV_HUGEPAGE`, `smoltcp` NAT spin/ARP/checksum fixes, zero-wakeup FUSE replies, single-thread `poll` reverse preview relay, thin-LTO stripped release profile), Windows ARM64 PE32+ adaptation, and expanded formal verification (`9` TLA+ specs, `31` Kani BMC harnesses) — 100% wire-compatible with `krun.broker.v1`.

### Linux aarch64 (ARM64 KVM) Enterprise GA
- **Promoted Linux `aarch64` (KVM) from Experimental to Core / Enterprise GA**:
  - Verified on live ARM64 Linux KVM (`openKylin Server 3.0`, kernel `7.0.0 aarch64`, EL2 KVM API v12, default unprivileged `THP=madvise`): full `tests/e2e/run_e2e.py --suite all` (**35/35 PASS, 0 FAIL, 10/10 L7-SLO PASS** — cold boot P50 **283.9–323.8 ms**, warm exec **1.00–1.04 ms P50 / 1.27–2.02 ms P99**, 100× multiplex **48.9–53.8 ms**, FUSE **547.1–554.3 / 885.5–996.1 MB/s W/R**, NAT **616.8–750.6 / 638.1–680.4 MB/s DL/UL**, 8-flow NAT **260.0 MB/s**, 8-way preview **297.2 MB/s**, reclaim health **0.50–0.53 ms**), multi-tenant `tests/e2e/run_soak.py --profile quick` (1,091 execs / 36 `SIGKILL` recoveries / flat RSS), `KRUN_POLICY_FILE` fail-closed governance + `0600` redacted `KRUN_AUDIT_LOG`, Rust/Python/TypeScript SDKs, DeepSeek Harness (`@kense-labs/dsh-krun`), E2B Python & TypeScript + local HTTP Gateway live microVM E2E, and standalone `krun-v1.4.0-linux-aarch64.tar.gz` + `krun.sbom.v1` verification.
  - Added native `ubuntu-24.04-arm` CI tests (`.github/workflows/ci.yml`) and `e2e-linux-arm64-kvm` self-hosted hardware E2E + soak workflow (`.github/workflows/hardware-e2e.yml`).
- **Linux KVM Reliability, Observability & Extreme Performance Optimization**:
  - Added unprivileged Linux `MADV_HUGEPAGE` guest RAM hinting (`crates/krun-vm/src/native.rs`) synchronized ahead of `krun_start_enter` via a pre-opened `/proc/self/maps` descriptor (cutting KVM Stage-2 page faults by up to 512× on default `THP=madvise` hosts — 5.8× faster cold boot, 11–24× faster FUSE, 8–17× faster NAT on ARM64 EL2 nested KVM with zero privilege escalation and flat RSS).
  - Eliminated userspace `smoltcp` NAT stalls in `crates/krun-vm/src/net_nat.rs`: gated host TCP `POLLIN` on `smoltcp` send capacity / TX backpressure (eliminating 100% CPU busy-spin during bulk downloads), seeded `smoltcp`'s ARP neighbor cache with `10.0.2.15 -> GUEST_MAC` (eliminating cold-connection ~200 ms SYN-ACK ARP drops), re-polled immediately after Step 5 TX drains and 0 ms `poll_delay()`, 4×-unrolled `fill_ipv4_tcp_checksum`, raised `TCP_BUF_SIZE` & upstream socket buffers to 2 MiB and `MAX_FLOW_READ_PER_TURN` to 256 KiB (also boosting macOS HVF NAT DL to **1,217.8 MB/s**), and raised guest `tcp_rmem`/`tcp_wmem`/`rmem_max`/`wmem_max` in `crates/krun-vm/src/guest.rs`.
  - Replaced `relay_core_over_command_channel` (`crates/krun-vm/src/guest.rs`) with a single-thread non-blocking `poll` full-duplex relay using 64 KiB slab-sized buffers (matching host `bridge_unix_and_tcp` in `native.rs`), eliminating per-connection thread spawns, `SO_RCVTIMEO` shutdown stalls, and `mmap`/`munmap` TLB shootdowns (**85×** faster 8-way preview on ARM64 KVM: `3.5 -> 297.2 MB/s`).
  - Added a zero-wakeup `MSG_DONTWAIT` fast path in `AsyncUnixWriter` (`crates/krun-vm/src/native.rs`) for small FUSE replies (≤ 4 KiB) when the TX queue is drained, stack-coalesced tiny `<= 512 B` FUSE metadata requests (`crates/krun-vm/src/workspace_mount.rs`), raised FUSE `blksize` (`262144`), `max_background` (`64`), `read_ahead_kb` (`4096`), `AF_VSOCK` windows (`4 MiB`), and `AsyncUnixWriter` buffer recycling (`8`) (pushing ARM64 FUSE to **554 / 996 MB/s** and macOS HVF FUSE Write to **1,000.3 MB/s**).
  - Tuned `[profile.release]` (`lto = "thin"`, `strip = "symbols"`) in root `Cargo.toml` (shrinking static `krun-guest` from 2.4 MiB to 1.7 MiB), removed duplicate `/sys/block/vd*` UUID scans and 8 redundant virtual FS mounts during PID 1 boot, added `MS_NOATIME`/`MS_NODIRATIME` to virtiofs/block/overlay mounts, and overlapped `AF_VSOCK` bind/listen with `eth0` bringup.
  - Fixed Linux multi-threaded `libkrun` VMM teardown races in `crates/krun-vm/src/native.rs`: `stop_locked` waits for kernel `exit_files()` to release `root-upper.ext4` / `private_block` `flock` (`wait_ext4_lock_released`), `lock_ext4_exclusive` tolerates transient teardown release with bounded non-blocking retry while refusing concurrent writers, and `wait_stopped` handles Linux `exit_mm()` clearing `/proc/<pid>/cmdline` prior to `EXIT_ZOMBIE`.
  - Upgraded Linux `native-probe --diagnostics` to verify `ioctl(KVM_GET_API_VERSION) == 12` and emit `kvm_api_version`, `page_size_bytes`, and `kernel_release`.
  - Enabled `ring` hardware-accelerated SHA-256 (ARMv8 Crypto / SHA-NI) on Linux glibc hosts (`crates/krun-vm/src/protocol.rs`), added `MS_NODIRATIME`/`MS_NOATIME` on overlayfs mounts, set `TCP_NODELAY` on reverse preview tunnels, and tried 4 MiB `AF_UNIX` socket buffers.
  - Hardened `scripts/setup-libkrun-vm.sh` for Linux ARM64 (fixed chroot apk cache cleanup glob, deterministic `libkrunfw.so.5` selection + firmware license copying, `sudo` `target/` ownership restoration).
- **Windows ARM64 Adaptation & Expanded Formal Verification (`9` TLA+ Specs & `31` Kani BMC Harnesses)**:
  - Extended `native_windows_pe.rs`, `native_windows.rs`, `build-windows-rootfs.py`, and `setup-windows-runtime.ps1` for dual-arch `x86_64`/`aarch64` PE32+ (`0x8664`/`0xAA64`) Authenticode hashing and sealed ARM64 DLL manifests.
  - Added [`specs/tla/WindowsArm64WhpProvision.tla`](specs/tla/WindowsArm64WhpProvision.tla) (1,056 / 2,000 states, 7/7 actions, 5/5 mutants `VIOLATION`) and 2 Kani BMC harnesses in `native_windows_pe.rs` (`pe_layout_parser_wire_safety_x64_and_arm64`, `pe_layout_rejects_cross_arch_and_type_confusion`, 3/3 mutants `CAUGHT`, `0` escape hatches).

## [1.3.0] - 2026-12-12

Full local E2B Sandbox & Code Interpreter compatibility (TypeScript + Python sync/`asyncio`), zero-dependency local E2B HTTP control plane & sandbox gateway, event-driven Linux `inotify` watching, O(1) streaming file reads, live kernel metrics, reusable template builder, and expanded formal verification (`8` TLA+ specs, `29` Kani BMC harnesses) — 100% wire-compatible with `krun.broker.v1`.

### Added
- **E2B Sandbox & Code Interpreter Adapters (`@kense-labs/e2b` / `krun-e2b`)**:
  - Zero-dependency TypeScript (`integrations/e2b/typescript`) and Python 3.9+ sync + `asyncio` (`integrations/e2b/python`) SDKs implementing `Sandbox.create`/`connect`/`list`/`kill`, `setTimeout`, `getInfo`, `getMetrics`, `isRunning`, `getHost(port)`, `files.*` (`read`/`write`/`writeFiles`/`list`/`getInfo`/`exists`/`makeDir`/`rename`/`remove`/`watchDir`), `commands.*` (foreground & background streaming, `sendStdin`, `list`, `connect`, `kill`), real `/dev/ptmx` `pty.*`, and persistent warm Python/JS/Bash `runCode` + `createCodeContext`/`listCodeContexts`/`restartCodeContext`/`removeCodeContext` (**0.6–1.1 ms** warm Python turns across macOS HVF, Windows 11 WHP+EDR, and Linux KVM).
  - True O(1)-memory chunked `files.read(..., format="stream")` over `collectOutput: false` + `onStdout` frames, event-driven Linux kernel `inotify` directory watching (`ctypes` `inotify_init1`, `<2 ms` latency with automatic polling fallback), live `/proc/stat` + `/proc/meminfo` + `statvfs` `getMetrics()`, and reproducible template builder (`scripts/build-e2b-template.py` + `registerTemplate`/`resolveTemplate`/`listTemplates`).
- **Local E2B-Compatible HTTP Control Plane & Sandbox Gateway (`krun-e2b-server`)**:
  - Zero-dependency Node.js HTTP server (`integrations/e2b/typescript/src/server.mjs`, `bin/krun-e2b-server.mjs`, contract `contracts/e2b-gateway.json`) binding strictly to `127.0.0.1`, enforcing constant-time fail-closed `X-API-Key` / per-sandbox `X-Access-Token` auth, atomic `maxSandboxes` slot reservation with failure rollback, and leak-free `close()` draining.
- **Formal Verification (`8` TLA+ Specs & `29` Kani BMC Harnesses)**:
  - Added [`specs/tla/E2bSandboxLifecycle.tla`](specs/tla/E2bSandboxLifecycle.tla) (2,289 / 187,082 states, 13/13 actions, 5/5 mutants `VIOLATION`) and [`specs/tla/E2bGatewayLifecycle.tla`](specs/tla/E2bGatewayLifecycle.tla) (646 / 8,142 states, 12/12 actions, 5/5 mutants `VIOLATION`, 0 deadlocks, 0 escape hatches).
  - Added 4 Kani BMC harnesses in `crates/krun-vm`: `forwardable_guest_port_policy_sound` ($2^{16}$ ports), `port_snooper_frame_state_machine_sound`, `broker_lease_id_validation_sound`, and `guest_mount_and_cache_subdir_validation_sound` (`29/29 VERIFIED`, all planted mutants `CAUGHT`).

## [1.2.0] - 2026-12-12

Linux KVM full-stack performance parity, cross-platform zero-RTT inline FUSE small-file open, and expanded formal verification (`6` TLA+ specs, `25` Kani BMC harnesses) — 100% wire-compatible with `krun.broker.v1`.

### Added & Optimized
- **Linux KVM Cached RO `rootfs.ext4` + Persistent Sparse `root-upper.ext4` Overlay**:
  - `ensure_rootfs_template` builds and caches a read-only `rootfs.ext4` (`mke2fs -O ^has_journal,^resize_inode`, mounted `MS_RDONLY|MS_NOATIME`, `noload` via `virtio-blk`) under the template `flock` with guest `pivot_root` + `MNT_DETACH` — eliminating rootfs `virtiofs` VM exits (`KRUN_VM_ROOT_EXT4=0` opts out cleanly).
  - Persistent Linux VMs allocate a per-VM sparse `root-upper.ext4` (`-J size=4`) guarded by exclusive `LOCK_EX|LOCK_NB` `flock` and pre-stop `Request::Sync` / `libc::sync()` durability: `machine create` drops from **296.8 ms → 18–22 ms** (**13.5–16.5× faster**), warm `broker_exec` P50 drops from **3.19 ms → 1.26 ms** (min **1.11 ms**, P99 **1.93 ms**), 100-job burst drops to **87.7 ms**, and cold `import numpy` drops from **269 ms → 188.7 ms**.
- **Pooled `AsyncUnixWriter` + `writev` Batching & `SO_SNDBUFFORCE`/`SO_RCVBUFFORCE`**:
  - Bounded 4-slot recycled `Vec<u8>` pool + up to 8-frame `write_vectored` batching eliminates 1 MiB glibc `mmap`/`munmap` cross-core TLB shootdowns on Linux (buffered FUSE read **579.5–661.7 MB/s**, 4T 32 MiB read **625.6 MB/s**, 4T 16 MiB RW **55.7 ms**).
  - Linux `tune_unix_stream_buffers` requests `SO_SNDBUFFORCE`/`SO_RCVBUFFORCE` with graceful unprivileged fallback, and `native-probe --diagnostics` reports `rmem_max`, `wmem_max`, `so_buf_force_supported`, `scaling_governor`, `numa_nodes`, and `mke2fs_available`.
- **Adaptive Linux NAT Backpressure & 128 KiB Preview Relay**:
  - `effective_tx_backpressure(link_sndbuf)` clamps `[256 KiB, 2 MiB]` to match host socket buffers, reuses Unix `poll_fds`, adds 100 µs active TX micro-yields (0% idle CPU), tunes 1 MiB upstream TCP buffers + Linux `TCP_QUICKACK`, and bumps reverse-preview relay buffers to 128 KiB: Linux NAT jumps to **1,236.8 MB/s** 1-flow / **1,294.4 MB/s** 8-flow (**3.6–4.8× faster**), macOS NAT reaches **1,384.6 MB/s**, and Linux 8-way preview reaches **177.7 MB/s**.
- **Cross-Platform Zero-RTT `BIN_OP_OPEN_INLINE (0x07)` Small-File Open**:
  - Read-only regular files `<= 64 KiB` return inline in one `open` RPC with zero host FD held (`INLINE_FD_BIT` guest RAM handle): `open+read+close 500` drops from **373.7 → 214.8 ms** on Linux and **3,151 → 2,115.2 ms** on Windows WHP + EDR.
- **Overlapped Linux Ephemeral Preload & 500 µs Readiness Poll**:
  - Ephemeral Linux boots verify & `dlopen` `libkrunfw`/`libkrun` in parallel with `prepare_inner` (preserving full 4-asset SHA-256 verification), cutting DeepSeek Harness cold boot → FUSE 1st cmd from **375.7 → 238.2 ms** P50 (**221.3 ms** min; prewarmed **16.6 ms**) and `T2-01` cold boot to **187.1 ms** min.
- **Formal Verification (`6` TLA+ Specs & `25` Kani BMC Harnesses)**:
  - Added [`specs/tla/RootExt4OverlayLifecycle.tla`](specs/tla/RootExt4OverlayLifecycle.tla) (0 deadlocks, 9/9 actions, 5/5 planted mutants `VIOLATION`) and 4 new Kani harnesses (`bin_open_inline_reply_bounds_and_roundtrip`, `fuse_bin_open_inline_decode_wire_safety`, `fuse_inline_handle_slice_bounds_sound`, `ext4_template_size_calc_sound`) plus extended `nat_tx_wire_backpressure_and_flow_budget_sound`.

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
