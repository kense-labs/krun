<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kense-mark-dark.svg">
  <img src="docs/logo/kense-mark-light.svg" alt="Kense mark for krun" width="96" height="96">
</picture>

# krun

[![Release](https://img.shields.io/badge/release-v1.5.0-0A7E3A.svg)](https://github.com/kense-labs/krun/releases/tag/v1.5.0)
[![CI](https://github.com/kense-labs/krun/actions/workflows/ci.yml/badge.svg)](https://github.com/kense-labs/krun/actions/workflows/ci.yml)
[![Formal Verification](https://github.com/kense-labs/krun/actions/workflows/formal-verify.yml/badge.svg)](https://github.com/kense-labs/krun/actions/workflows/formal-verify.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.88%2B%20(2024)-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20WHP%20%7C%20macOS%20HVF%20%7C%20Linux%20KVM-394DF2.svg)](#architecture)

English · [简体中文](README.zh-CN.md)

[Highlights](#highlights) · [Install](#install) · [Quick Start](#quick-start) · [Architecture](#architecture) · [Performance](#performance) · [Formal Verification](#formal-verification) · [Platform Engineering](#platform-engineering) · [Build & Test](#build-and-test)

**Hardware-isolated Linux microVM sandbox runtime in Rust**, built on [`libkrun`](https://github.com/containers/libkrun) for **Windows WHP**, **macOS Apple Silicon HVF**, and **Linux KVM** — with zero WSL, zero Docker Desktop, and zero virtual network drivers.

## Highlights

- **Native microVMs, zero runtime bloat**: Boots sealed Linux microVMs directly on WHP, HVF, and KVM. No WSL2, no Docker daemon, no background PowerShell, no TAP/TUN drivers, and no Windows Firewall popups.
- **Sub-second cold boot & ~1.2 ms warm execution**: Single-process fused cold boot reaches a FUSE-mounted first command in **153 ms** (macOS) / **221 ms** (Linux) / **376 ms** (Windows+EDR), or **10–34 ms** prewarmed. A 16-slot `cgroup2` warm pool runs fully isolated jobs at **1.0–1.3 ms P50** across all three platforms.
- **High-throughput userspace NAT & workspace FUSE**: Pure-Rust `smoltcp` NAT (`mtu=65000`, **0.66–1.38 GB/s**) with `A`/`AAAA` DNS-rebinding & DoT firewall and automatic `127.0.0.1`/`[::1]` host preview; 1 MiB binary FUSE-over-vsock with zero-RTT `BIN_OP_OPEN_INLINE` and Windows EDR bypass (**up to 2.2 GB/s read, 164× faster `ls`**).
- **Per-job kernel containment**: Every job runs in its own `cgroup2` slice (`cpu`/`memory`/`pids`/OOM), PID/mount/net namespace (`online`, `loopback`, `offline`), unprivileged `uid=2000`, `RLIMIT_FSIZE`, and native `x86_64`/`aarch64` `seccomp-bpf`.
- **AI harness, E2B & scientific computing ready**: Zero-dependency Rust, TypeScript, and Python SDKs, drop-in [E2B Sandbox, Code Interpreter & local HTTP Gateway (`@kense-labs/e2b` / `krun-e2b` / `krun-e2b-server`)](docs/guides/e2b.md) and [DeepSeek Harness (`@kense-labs/dsh-krun`)](docs/guides/deepseek-harness.md) adapters, read-only `/opt/krun/sci` pack (**144–290 GFLOPS** OpenBLAS), and persistent `KrunPythonWorker` (**0.5–1.2 ms** NumPy matmul).
- **Formally verified & enterprise-ready**: **10 TLA+ specs** (`0` deadlocks, `49/49` mutants) + **33 Kani BMC proofs** (`0` escape hatches), fail-closed SSH Agent forwarding (`--ssh-agent`, private keys stay on host), `KRUN_POLICY_FILE`, redacted `KRUN_AUDIT_LOG`, SBOMs, and SLSA Build Provenance.

## Install

Download prebuilt `v1.5.0` archives, `SHA256SUMS.txt`, and `sbom.json` from [GitHub Releases](https://github.com/kense-labs/krun/releases/tag/v1.5.0):

| Platform | Archive | Status |
| --- | --- | --- |
| **Windows x86_64 (WHP)** | `krun-v1.5.0-windows-x86_64.zip` | **Core GA** (real-hardware WHP + EDR: **37/37 E2E + 9/9 SLO**, Win32 Named Pipe SSH Agent + `ssh-add -L` verified) |
| **macOS Apple Silicon (HVF)** | `krun-v1.5.0-darwin-arm64.tar.gz` | **Core GA** (real-hardware HVF + Seatbelt: **35/35 E2E + 9/9 SLO**, SSH Agent verified) |
| **Linux x86_64 (KVM)** | `krun-v1.5.0-linux-x86_64.tar.gz` | **Core GA** (real-hardware KVM: **35/35 E2E + 9/9 SLO**, SSH Agent + `ssh-add -L` verified) |
| **Linux aarch64 (KVM)** | `krun-v1.5.0-linux-aarch64.tar.gz` | **Core GA** (ARM64 KVM: **36/36 E2E + 10/10 SLO**, SSH Agent, soak, SDKs, E2B & dsh verified) |

- **Package manifests**: [`packaging/homebrew/krun.rb`](packaging/homebrew/krun.rb) (Homebrew) · [`packaging/winget/kense-labs.krun.yaml`](packaging/winget/kense-labs.krun.yaml) (WinGet)
- **SDKs & AI harnesses**: Rust (`crates/krun-client`) · TypeScript (`sdks/typescript`) · Python (`sdks/python`) · [E2B guide](docs/guides/e2b.md) · [DeepSeek Harness guide](docs/guides/deepseek-harness.md)
- **Integrity**: `shasum -a 256 -c SHA256SUMS.txt --ignore-missing` · `gh attestation verify <archive> -R kense-labs/krun`

## Quick start

```bash
# 1. Verify host hypervisor & runtime readiness
krun doctor
krun-vm native-probe --diagnostics

# 2. Run an isolated command via the warm broker
krun run --harness echo -- printf 'ok\n'

# 3. Create a microVM with NAT firewall, fail-closed SSH Agent forwarding, read-only pack & sparse cache disk
krun-vm machine create --name sandbox \
  --image /path/to/rootfs.ext4 \
  --net --block-private --ssh-agent \
  --ro-block /path/to/assets.ext4:/opt/krun/assets:ext4 \
  --cache-block /path/to/cache.ext4:/var/lib/krun/caches

# 4. Single-process cold boot + persistent warm broker (4-byte BE JSON frames on stdio)
krun-vm machine broker --name sandbox --start

# 5. Forward a guest loopback port or export a redacted support bundle
krun-vm machine forward --name sandbox --guest-port 8080
krun support-bundle --out /tmp/krun-support.json
```

## Architecture

[![krun core architecture](docs/diagrams/core-architecture.png)](docs/diagrams/svg/core-architecture.svg)

*Click the diagram to open the editable SVG.*

`krun` isolates host orchestration from untrusted Linux execution across a hardware VM boundary and private `vsock` channels (`4050–4056`):

- **Host VMM & bridges (`crates/krun-vm`)**: Lifecycle, bundle sealing, `KRUN_POLICY_FILE` & `KRUN_AUDIT_LOG`, FUSE workspace leases, pure-Rust `smoltcp` NAT + DNS/DoT firewall, and dual-stack `localhost` preview.
- **Guest PID 1 & warm broker (`krun-guest`)**: Single static `musl` binary (`x86_64`/`aarch64`) managing `--ro-block`/`--cache-block` mounts, binary FUSE-over-vsock, PTY/services, and the 16-slot `cgroup2` `clone3` pool.
- **SDKs, control plane & tools**: `crates/krun-client`, `sdks/{typescript,python}`, `integrations/{e2b,deepseek-harness}`, `crates/{tools,runtime,backend-vm,cli,pinned-quic}`.

Docs: [Architecture](docs/architecture.md) · [Protocol Compatibility (`v1`)](docs/protocol-compatibility.md) · [Threat Model](docs/threat-model.md) · [Operations Runbook](docs/operations.md) · [Security Policy](SECURITY.md)

## Performance

Real-hardware measurements with full `cgroup2`, PID/mount/net namespaces, and native `seccomp-bpf` enabled (Windows includes active enterprise EDR; Linux aarch64 measured even inside L2 nested KVM):

| Metric | Windows 11 x64 (WHP) | macOS Apple Silicon (HVF) | Linux x86_64 (KVM) | Linux aarch64 (KVM, L2 Nested) |
| --- | --- | --- | --- | --- |
| Cold boot → 1st cmd (`--ephemeral` / `--start`) | **376.4 ms** min · 383.7 P50 (**34.4 ms** warm) | **130.3–157.6 ms** P50 (**9.8 ms** warm) | **221.3 ms** min · 238.2 P50 (**16.6 ms** warm) | **276.5 ms** min · **283.9–323.8 ms** P50 |
| `machine create` | **70–92 ms** (QCOW2 Overlay) | **46–59 ms** (APFS clonefile) | **18–22 ms** (`root-upper.ext4`) | **7–8 ms** (`root-upper.ext4`) |
| Warm `broker_exec` (100×, full isolation) | **1.18–1.31 ms** P50 (1.54 P99) | **1.04–1.11 ms** P50 (1.68 P99) | **1.26 ms** P50 (1.93 P99 · 1.11 min) | **1.00–1.04 ms** P50 (**1.27–2.02 P99** · 0.78 min) |
| 100-job burst (4×25, 0 errors) | **62.4–64.8 ms** | **46.9–49.6 ms** | **87.7 ms** | **48.9–53.8 ms** |
| Pure-Rust `smoltcp` NAT TCP (DL / UL) | **663.0 / 962.7 MB/s** (`14.5×`) | **1,217.8 / 939–1,385 MB/s** (`7.8×`) | **1,236.8 / 1,294.4 MB/s** (`3.7–4.8×`) | **617–751 / 638–680 MB/s** (64M: **991 / 1,771 MB/s**) |
| FUSE-over-vsock (1 MiB frames, read / write) | **408.9 / 245–255 MB/s** | **1,747–2,246 / 1,000 MB/s** | **580–662 (buf) / 252–375 MB/s** | **886–996 / 547–554 MB/s** (64M R: **1,370 MB/s**) |
| 8-way dual-stack loopback preview (4 MiB) | **118.2–144.0 MB/s** | **470.5–603.3 MB/s** | **177.7–229.2 MB/s** | **297.2 MB/s** (**13.5 ms**) |
| Soak (`500 exec+50 FUSE+50 PTY`) & 20× hard kill | **1.3 s** · FDs 9→9 · 0 rows lost | **0.8–1.0 s** · FDs 10→10 · 0 rows lost | **0.8 s** · FDs 10→10 · 0 rows lost | **0.7 s** · FDs 10→10 · ΔRSS +0.2 MiB · 0 rows lost |

<details>
<summary>Full benchmark table & test hardware</summary>

- **Windows 11 x64 (WHP)**: Intel Xeon w5-2445, `libkrun` + `libkrunfw` Linux `6.18.60 x86_64`, `--net --block-private`, Ubuntu 24.04 (461 MiB core) & Alpine 3.24 + Python 3.14 + Node 24 (256 MiB harness), enterprise EDR active.
- **macOS Apple Silicon (HVF)**: Apple M6, `libkrun 1.19.8` + `libkrunfw 5.6.4` Linux `6.12.115 aarch64`, `--net --block-private`, Alpine 3.24 + Python 3.14 + Node 24.
- **Linux x86_64 (KVM)**: Intel Xeon Gold 5418Y (Ubuntu Linux `6.8.0`, default 208 KiB `rmem_max`/`wmem_max`), `libkrun 1.19.8` + `libkrunfw 5.6.4` Linux `6.12.115 x86_64`, `--net --block-private`, Alpine 3.24 + Python 3.14 + Node 24.
- **Linux aarch64 (KVM, Core GA)**: openKylin Server 3.0 (`7.0.0-2-generic aarch64`, 4 KiB pages, hardware EL2 nested KVM `API v12`, default unprivileged `THP=madvise`), `libkrun 1.19.8` + `libkrunfw 5.6.4` Linux `6.12.115 aarch64`, Alpine 3.24 + Python 3.14 + Node 24 — **35/35 E2E PASS + 10/10 L7-SLO PASS** (even inside L2 nested KVM): cold boot **283.9–323.8 ms** P50 (**276.5 ms** min, `machine start` **237 ms**), warm `broker_exec` **1.00–1.04 ms** P50 (**1.27–2.02 ms** P99 · **0.78 ms** min), 100-job burst **48.9–53.8 ms**, FUSE 10 MiB **547.1–554.3 MB/s** write / **885.5–996.1 MB/s** read (64 MiB read **1,370 MB/s**, 4T 16 MiB **39.9 ms**), `smoltcp` NAT **616.8–750.6 MB/s** DL / **638.1–680.4 MB/s** UL (64 MiB **991 / 1,771 MB/s**, 8-flow **260.0 MB/s**), 8-way dual-stack preview **297.2 MB/s** (**13.5 ms**), `reclaim` `health` **0.50–0.53 ms**, 500-exec soak **0.7 s** (FDs 10→10, ΔRSS +0.2 MiB), multi-tenant `run_soak.py` (1,091 execs / 36 `SIGKILL` recoveries / flat RSS), plus Rust/Python/TS SDKs, DeepSeek Harness, E2B TS/Python & `krun-v1.4.0-linux-aarch64.tar.gz` SBOM verified.

| Additional metric | Windows 11 x64 (WHP) | macOS Apple Silicon (HVF) | Linux x86_64 (KVM) |
| --- | --- | --- | --- |
| `krun doctor` readiness | 212–244 ms | 11–15 ms | 4–19 ms |
| Pre-created cold boot → 1st `broker_exec` (`--start`) | 416–451 ms (512M) · 483–494 ms (2G) | 114–130 ms P50 (104.5 min) | 223.4 ms P50 (187.1 min) · 313 ms (2G+sci) |
| `machine start` / `machine stop` | 451.9 ms / graceful EOF (`rc=0`) | 107–138 ms / 1.0 ms EOF | 203 ms / 95 ms synced stop |
| 16 MiB stdout stream (`collectOutput: false`) | 189.5 ms · ΔRSS +1.9 MiB (`22×` less) | 83.9 ms · ΔRSS +8.1 MiB (`8.9×` less) | 154.5 ms · ΔRSS +3.8 MiB |
| 4-thread FUSE (16 MiB RW) / RO 200-stat warm | 105.5–110.9 ms / 0.29–0.32 ms | 21.6–25.1 ms / 0.13–0.21 ms | 55.7 ms (625.6 MB/s 4T read) / 0.58 ms |
| FUSE `open+read 500` (`BIN_OP_OPEN_INLINE`) | 2,115 ms (under EDR) | — | 214.8 ms (`listdir` 24.3 ms) |
| 8-way dual-stack loopback preview (4 MiB) | 118.2–144.0 MB/s | 470.5–603.3 MB/s | 177.7–229.2 MB/s |
| Concurrent 2-VM isolation / `health` during `reclaim` | 941–945 ms (0 cross-talk) / 0.50–0.71 ms | 321–383 ms (0 cross-talk) / < 1 ms | 446 ms (0 cross-talk) / 0.88–0.91 ms |
| Sparse ext4 reclamation (`reclaim` + `FITRIM`) | 122 MiB → 28 MiB (up to 94% sparse) | — | 96 MiB LRU evicted · `FITRIM = ok` |
| Warm pool / auto loopback preview limits | 16 slots · 32 ports / 128 conns | 16 slots · 32 ports / 128 conns | 16 slots · 32 ports / 128 conns |

</details>

## Formal verification

Core concurrency protocols and untrusted security parsers are machine-checked in CI with **zero escape hatches** (frozen rules: [`verification/bmc-rules.md`](verification/bmc-rules.md)):

- **Design-level model checking (TLA+ / TLC 2.19)**: **10 specs** in `specs/tla/`, `0` deadlocks, `100%` action coverage, **49/49** `able-to-fail` mutants caught.
- **Implementation-level BMC (Rust Kani 0.68 / CBMC 6.11)**: **33/33 harnesses `VERIFIED`** across `krun-vm`, `krun-guest`, and `tools` — including all $2^{128}$ IPv6 egress addresses, all $2^{96}$ `x86_64`/`aarch64` `seccomp-bpf` syscall tuples, dual-arch PE32+ (`0x8664`/`0xAA64`) Authenticode layout parsing, full `u32 x u8` fail-closed SSH Agent opcode filtering, and all $2^{16}$ preview ports.

<details>
<summary>All 10 TLA+ specs & 33 Kani harnesses</summary>

#### TLA+ / TLC concurrent specs

| Spec (`specs/tla/`) | Verified mechanism | States & coverage | Mutants |
| --- | --- | --- | --- |
| [`FuseBulkBarrier.tla`](specs/tla/FuseBulkBarrier.tla) | 4-thread FUSE-over-vsock bulk barrier, TX cleanup & RX wakeup | 172 / 2,660 states · 14/14 actions | 3/3 `VIOLATION` |
| [`BrokerLeaseReclaim.tla`](specs/tla/BrokerLeaseReclaim.tla) | `Arc<MountedLease>` pinning, `.reclaiming` LRU eviction, `broker_cancel`, cgroup slots | 2,454 / 301,932 states · 14/14 actions | 5/5 `VIOLATION` |
| [`DshKrunLifecycle.tla`](specs/tla/DshKrunLifecycle.tla) | `@kense-labs/dsh-krun` single-flight mount dedup, first-cause abort, spill & dispose drain | 5,499 / 126,067 states · 11/11 actions | 5/5 `VIOLATION` |
| [`SciPackOverlayLifecycle.tla`](specs/tla/SciPackOverlayLifecycle.tla) | Immutable `--ro-block` `/opt/krun/sci`, `MS_RDONLY`, per-job `/dev/shm`, BLAS thread caps | 128 / 976 states · 8/8 actions | 5/5 `VIOLATION` |
| [`FuseMetadataConcurrency.tla`](specs/tla/FuseMetadataConcurrency.tla) | Lock-free FUSE RPCs, `meta_epoch`, `readdirplus` `nlookup` bijection, `--inval-pipe` | 6,964 states · 100% actions | 5/5 `VIOLATION` |
| [`RootExt4OverlayLifecycle.tla`](specs/tla/RootExt4OverlayLifecycle.tla) | Linux RO `rootfs.ext4` `flock` build, `root-upper.ext4` `LOCK_EX`, `pivot_root`, `sync()` | 43 states · 9/9 actions | 5/5 `VIOLATION` |
| [`E2bSandboxLifecycle.tla`](specs/tla/E2bSandboxLifecycle.tla) | E2B `timeoutEpoch` stale-timer guard, single-flight code contexts, FIFO eval mutex, teardown & registry | 2,289 / 187,082 states · 13/13 actions | 5/5 `VIOLATION` |
| [`E2bGatewayLifecycle.tla`](specs/tla/E2bGatewayLifecycle.tla) | E2B HTTP gateway fail-closed auth, atomic `maxSandboxes` cap, create rollback & leak-free `close()` | 646 / 8,142 states · 12/12 actions | 5/5 `VIOLATION` |
| [`WindowsArm64WhpProvision.tla`](specs/tla/WindowsArm64WhpProvision.tla) | Windows x64/ARM64 WHP boot-epoch receipt, EL2 firmware probe, sealed DLL digest & PE COFF admission | 1,056 / 2,000 states · 7/7 actions | 5/5 `VIOLATION` |
| [`SshAgentForwardLifecycle.tla`](specs/tla/SshAgentForwardLifecycle.tla) | Cross-platform SSH Agent forwarding (`vsock:4058`), `allow_ssh_agent` policy, read-only LIST/SIGN filter & offline mount-ns isolation | 538 / 4,926 states · 11/11 actions | 6/6 `VIOLATION` |

#### Rust Kani / CBMC bounded model checking (`33/33 VERIFIED`)

| Target | Proof scope | Harnesses & covers |
| --- | --- | --- |
| `net_nat::is_blocked_egress_ipv6` | Full $2^{128}$ IPv6 space (loopback, ULA, link/site-local, IPv4-mapped/NAT64/6to4) | 1 · 9/9 covers |
| `net_nat` RFC 1035 DNS (`build_dns_refused_reply`, `skip_dns_name`, `extract_dns_response_records`) | Wire packets `0..=32` B (`0xC0` pointer loops, truncated `RDLEN`), exact `A` ($2^{32}$) / `AAAA` ($2^{128}$) | 4 · 13/13 covers |
| `net_nat` adaptive TX backpressure & pacing | Unbounded `usize` clamping `[256 KiB, 2 MiB]` & 128 KiB per-flow cap | 1 · 6/6 covers |
| `net_nat` preview port filter & `BrokerPortSnooper` | Full $2^{16}$ TCP ports (`< 1024` & sensitive host/relay ports blocked) + zero-alloc O(1)-skip frame parser | 2 · 11/11 covers |
| `native::compute_root_ext4_size_bytes` | Unbounded `u64` sizing: `[64 MiB, 4 GiB]`, 16 MiB alignment, `>= 64 MiB` headroom | 1 · 3/3 covers |
| `workspace_io` (`tools`) | Base64 roundtrip/decode + binary `STAT`/`OPEN`/`CLOSE`/`OPEN_INLINE` (`<= 64 KiB`) & `LIST` (512 KiB) | 10 · 38/38 covers |
| `workspace_mount` (`krun-guest`) | Binary `LIST`/`OPEN_INLINE` decoders, 64-bit inline slice bounds & inode `nlookup` accounting | 4 · 18/18 covers |
| `broker::build_seccomp_{x86_64,aarch64}_filter` | Full $2^{96}$ `(arch, nr, arg0_lo)` space (`x32`/`CLONE_NEWUSER`/`ptrace`/`bpf`/`io_uring` blocked, sci syscalls allowed) | 2 · 13/13 covers |
| `broker` env & sci thread guards | `[u8; 8]` env `=`/`\0` rejection, colon-path boundaries, `clamp_sci_threads` (`1..=64`) | 2 · 7/7 covers |
| `protocol` lease/mount/cache validators | `validate_broker_lease_id`, `validate_guest_mount_path` (`/mnt/`), `validate_cache_subdir` (`..`/control/`\\`/oversize) | 2 · 15/15 covers |
| `native_windows_pe::parse_pe_layout` | Unbounded `u64` PE32+ (`0x8664`/`0xAA64`) Authenticode offsets, 8 B alignment, cross-arch & EXE/DLL confusion rejection | 2 · 9/9 covers |
| `ssh_agent` (`parse_frame_header`, `classify_client_message`, `validate_ssh_agent_endpoint`) | Full `u32 x u8` fail-closed RFC draft-miller-ssh-agent opcode policy (LIST/SIGN only) + Unix socket & Windows `\\.\pipe\...` endpoint validation | 2 · 7/7 covers |

</details>

## Platform engineering

- **Windows WHP & enterprise EDR**: Authenticode-normalized PE SHA-256 (`native_windows_pe.rs`), parallel overlapped 16 MiB chunk verification, `GetShortPathNameW` + owner-only NTFS DACL `AF_UNIX` sockets (`WSAEventSelect` bridge), `KRS1` `FSCTL_SET_SPARSE` ext4 + `FITRIM`, and handle-relative `GetFileInformationByHandleEx` directory scans bypassing EDR minifilter stalls (**164× faster `ls -la`**).
- **Linux KVM**: Digest-keyed read-only `rootfs.ext4` + persistent sparse `root-upper.ext4` / `tmpfs` `overlayfs` (**0 `virtiofs` rootfs VM exits**), pooled `AsyncUnixWriter` + `writev` (eliminating glibc TLB shootdowns), and `SO_SNDBUFFORCE` + adaptive NAT backpressure (**1.29 GB/s**).
- **Isolation & three network modes**: `online` (pure-Rust `smoltcp` NAT + `A`/`AAAA`/DoT firewall + optional `@<addr-file>` proxy), `loopback` (`/run/krun-loopback-netns`, zero internet, host preview preserved), and `offline` (per-slot isolated netns); full `/dev/ptmx` PTY and managed background services.
- **Cross-platform SSH Agent forwarding (`--ssh-agent`)**: Forwards host `$SSH_AUTH_SOCK` (macOS/Linux) or Windows OpenSSH / 1Password named pipe (`\\.\pipe\openssh-ssh-agent`) over private `vsock:4058` so outbound `git`/`ssh` works without private keys ever entering the microVM; host bridge fail-closes mutating opcodes (`ADD`/`REMOVE`/`LOCK`/`EXTENSION` → `SSH_AGENT_FAILURE`), guest broker bind-mounts `SSH_AUTH_SOCK` only into `online` jobs (kernel mount-ns isolated from `offline`/`loopback`/`sshAgent: false`), and `KRUN_POLICY_FILE` `allow_ssh_agent: false` disables it fail-closed.
- **Enterprise governance**: Fail-closed `KRUN_POLICY_FILE`, secret-redacted `KRUN_AUDIT_LOG` (`krun.audit.v1`), `krun-vm native-probe --diagnostics`, and `krun support-bundle`.

<details>
<summary>Windows & Linux pitfalls solved in detail</summary>

| Platform pitfall | How `krun` solves it |
| --- | --- |
| **WSL2 fragility & AV/HIPS alerts** | Boots directly on native Windows WHP with Authenticode-normalized PE SHA-256 verification and native Win32/WHP probes (`native-probe` / `native-enable-whp`); zero WSL, zero PowerShell. |
| **EDR CLI exit stalls & disk hashing** | Fused single-process `OpenBroker` (`--start`), hardware SHA-256 (`ring` SHA-NI/AVX2/ARMv8), 12-worker `FILE_FLAG_OVERLAPPED` chunk verify, `CREATE_SUSPENDED`, and `timeBeginPeriod(1)`. |
| **Firewall popups & TAP/TUN drivers** | Private `AF_UNIX` + `vsock` channels, userspace NAT, and preview listeners bound strictly to `127.0.0.1` / `[::1]` (privileged & sensitive ports blocked; 32-port / 128-conn cap). |
| **DNS rebinding, SSRF, DoT & raw IP bypasses** | Inspects RFC 1035 `A`/`AAAA` replies in host NAT (rewrites private IPs to `REFUSED`), RSTs TCP-53 & DoT TCP-853 under domain rules, blocks RFC1918/link-local/CGNAT, logs `net-audit.json`. |
| **Windows `AF_UNIX` 108 B cap, ACLs & `afunix.sys` stalls** | Compacts paths via `GetShortPathNameW`, enforces owner-only NTFS DACL (`D:P`), uses `WSA_FLAG_NO_HANDLE_INHERIT`, bridges via `WSAEventSelect` + `Arc<OwnedWinEvent>`, unlinks dead sockets. |
| **Sparse disks vs. `ENOSPC` & shrinking** | `KRS1` sparse ext4 (`FSCTL_SET_SPARSE`, ~6 MiB initial on NTFS), bind-mounted `/tmp` & cache subdirs, lock-guarded `.reclaiming/` LRU eviction → `syncfs` → Linux `FITRIM` ioctl (`0xC0185879`). |
| **FUSE throughput, EDR hooks & cache coherence** | 4-thread full-duplex 1 MiB frames + binary `STAT`/`OPEN`/`CLOSE`/`LIST`/`BIN_OP_OPEN_INLINE` (`<= 64 KiB`), `readdirplus`, `meta_epoch`, `--inval-pipe` flush, `GetFileInformationByHandleEx` EDR bypass, `read_only_files` locks. |
| **`cgroup2`, `seccomp-bpf` & standby clock drift** | 16 persistent `cgroup2` slots + `clone3(CLONE_INTO_CGROUP\|CLONE_PIDFD)`, `max_user_namespaces=0`, `x86_64`/`aarch64` `seccomp-bpf` (`clone3 -> ENOSYS` for glibc/Node 24/NumPy fallback), `clock_sync`. |

</details>

## Build and test

Requires Rust `>= 1.88` (Edition 2024).

```bash
# Unit tests & SDK tests
cargo test --workspace -- --test-threads=4
just sdk-test

# Real-hardware E2E (L1–L7, security, perf SLO, crash durability) & soak
python3 tests/e2e/run_e2e.py --suite all
python3 tests/e2e/run_soak.py --profile quick

# Formal verification (33 Kani harnesses + 10 TLA+/TLC specs)
cargo kani -p krun-vm --bin krun-vm && cargo kani -p tools --lib
cargo kani -p krun-vm --bin krun-guest --harness fuse_   # Linux
for cfg in specs/tla/*.cfg; do java -cp tla2tools.jar tlc2.TLC -config "$cfg" "${cfg%.cfg}.tla"; done

# Release host binaries & static Linux musl guest
cargo build --release -p krun-vm --bin krun-vm -p cli --bin krun
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl -p krun-vm --bin krun-guest
```

**Bundle & image build scripts**:
- **Windows (no WSL)**: `.\scripts\setup-windows-runtime.ps1 -RuntimeDir C:\path\to\runtime -ChunkMiB 16` (uses bundled `rust-lld.exe`), plus `scripts/build-windows-rootfs.py`.
- **macOS / Linux**: `./scripts/setup-libkrun-vm.sh` (`--minimal` or `--sci`; set `KRUN_MACOS_SIGN_IDENTITY` to sign on macOS).
- **Scientific pack (`--ro-block`)**: `scripts/build-sci-pack.py` builds the immutable 640 MiB `/opt/krun/sci` ext4 image (~185 MiB compressed) shared across all platforms.

## License

[MIT](LICENSE)
