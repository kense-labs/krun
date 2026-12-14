<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kense-mark-dark.svg">
  <img src="docs/logo/kense-mark-light.svg" alt="Kense mark for krun" width="96" height="96">
</picture>

# krun

[![Release](https://img.shields.io/badge/release-v2.0.1-0A7E3A.svg)](https://github.com/kense-labs/krun/releases/tag/v2.0.1)
[![CI](https://img.shields.io/badge/CI-4--Platform%20Pure--K-blue.svg)](.github/workflows/ci.yml)
[![Formal Verification](https://img.shields.io/badge/Formal%20Verification-17%20CBMC%20%2B%2013%20TLA%2B-brightgreen.svg)](.github/workflows/formal-verify.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Language](https://img.shields.io/badge/language-100%25%20Pure%20K-7B3FE4.svg)](Makefile)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20ARM64%20%7C%20Linux%20ARM64%20%7C%20Linux%20x86__64%20%7C%20Windows%20x64%2FARM64-394DF2.svg)](#benchmarks--real-hardware-ga-matrix)

English · [简体中文](README.zh-CN.md)

[Why krun](#why-krun) · [Benchmarks](#benchmarks--real-hardware-ga-matrix) · [Quick Start](#install--quick-start) · [Architecture](#architecture) · [Usage Guides](#usage-guides) · [Security & Formal Verification](#security-boundaries--formal-verification) · [Build from Source](#build--test-from-source)

**100% Pure-K, Zero-Hypervisor AI Agent Sandbox, OCI Runtime, and Kubernetes CRI v1 / K3s Container Runtime** for **macOS Apple Silicon**, **Linux ARM64**, **Linux x86_64**, **Windows 11 x64**, and **Windows ARM64** — delivering sub-millisecond warm execution, native multi-process Linux containers (`pgvector/pgvector:pg17`, `redis:7-alpine`), and mathematically proved safety with **zero Docker Desktop, zero WSL, zero KVM/HVF/WHP dependency, and zero third-party gRPC/Protobuf/Rust dependencies**.

---

## Why krun

Modern AI sandboxes, local Kubernetes (`k3s`), and CI runners typically stitch together >120 MB of bloated stacks (Docker Desktop + `containerd` + `runc` + WSL2 + millions of lines of Go/C++/Rust dependencies). **`krun v2.0`** unifies the entire stack in **two tiny, self-contained Pure-K binaries**:

| Dimension | Traditional Stack | `krun v2.0` (100% Pure K) |
| :--- | :--- | :--- |
| **Binary footprint** | `containerd` + `runc` + `dockerd` + CNI (>120 MB) | **`krun` ~905 KB** / **`krun-vm` ~651 KB** (macOS ARM64) |
| **Hardware virtualization** | Requires KVM / HVF / WHP / WSL2 | **Zero HV required** (zero-HV `knix` + native Linux namespaces/overlayfs/cgroup2) |
| **Warm execution latency** | 15–80 ms (`docker exec`) | **0.01–0.39 ms P50** (up to **1,000× faster**) |
| **CRI control plane under pull** | Often stalls or requires multi-daemon stack | **0.29–1.41 ms P99 `Status`** during concurrent `PullImage` (async workers + single-flight dedup) |
| **Protocol stack dependencies** | Third-party gRPC / Protobuf / WebSocket / CNI libs | **Zero** — Pure-K HTTP/2 `h2c`, gRPC, Protobuf v3, RFC 6455 WebSocket `v5.channel.k8s.io`, CNI v1.0.0 |
| **Mathematical assurance** | Best-effort unit tests | **17/17 CBMC proofs (100% cover) + 17/17 mutants + 3-OS ASan/UBSan + 13/13 TLA+/TLC specs** |

---

## Benchmarks & Real-Hardware GA Matrix

All metrics below are freshly measured on **real hardware** via the unified Enterprise GA Gate (`tests/ga_gate.py`, **100.0% E2E PASS, 0 FAIL** across all 4 hardware platforms + Windows ARM64 cross-compile):

| Platform (Real Hardware) | Unified GA Gate | Cold Boot P50 | Warm Exec P50 (P99) | CRI `Status` P99 (during Pull) | 4 MiB Preview | 10 MiB Workspace W / R |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Linux x86_64 Bare-Metal** (`6.8.0` root) | **9/9 PASS** + **9/9 L7-SLO** + 3× 10-gate CRI Chaos + ASan/UBSan | **6.7 ms** (L7: 13.6 ms) | **0.05 ms** (0.07 ms) | **1.41 ms** | **651.2 MB/s** | **2,200.2 / 776.2 MB/s** |
| **Linux ARM64** (`aarch64` root) | **9/9 PASS** + **9/9 L7-SLO** + 10-gate CRI Chaos + ASan/UBSan | **2.5 ms** (L7: 8.1 ms) | **0.01 ms** (0.02 ms) | **0.29–0.46 ms** | **1,977.1 MB/s** | **5,281.5 / 6,625.2 MB/s** |
| **macOS ARM64** (Apple Silicon) | **10/10 PASS** + 17 CBMC + ASan/UBSan + CRI Control Plane | **10.6 ms** | **0.08 ms** (0.20 ms) | **< 1.0 ms** | **2,225.6 MB/s** | **9,673.5 / 1,868.6 MB/s** |
| **Windows 11 x64** (zero WHP / zero WSL) | **10/10 PASS** (incl. TS/Py SDK, DSH, E2B, 20× WAL Chaos) | **152.9 ms** | **0.39 ms** (0.67 ms) | N/A (Unix AF_UNIX CRI) | **477.2 MB/s** | **2,927.0 / 614.4 MB/s** |
| **Windows ARM64** (PE32+) | Cross-compile & Release archive verified (`krun.exe` 1.0 MB) | — | — | — | — | — |

- **Real Multi-Process Linux OCI Workloads**: Verified live with official `pgvector/pgvector:pg17` (SCRAM-SHA-256, 20+ postmaster/worker processes, `/dev/shm`, PVC persistence) + `redis:7-alpine` (`--requirepass`, `--appendonly yes`, `BGSAVE` fork) + cross-Pod IPv4 routing + `k3s --kiri-socket`.
- **Chaos & Leak Durability**: **0 orphans** after `SIGKILL` daemon crash recovery · **20/20** hard-kill SQLite WAL durability · **0 FD leaks** (`3 -> 3` Unix / `142 -> 142` Windows) & **+0.1–0.3 MiB** RSS delta over 500 exec + 50 FUSE + 50 PTY soak · **0** PowerShell / **0** WSL spawns on Windows.
- **High-Throughput Network & Concurrency**: Host/Pod TCP data plane **1,667 / 1,461 MB/s DL/UL** (Linux ARM64) · CRI `h2c` **64** connections × **32** concurrent streams × **256 KiB** payloads.

---

## Install & Quick Start

### Option 1: Download Prebuilt `v2.0.1` Release Binaries (Zero-Config, `knix` Included)

Download the signed, SHA-256 checksummed archive (with `krun`, `krun-vm`, bundled `knix` on all 4 GA platforms, and `krun.sbom.v1`) from [GitHub Releases (`v2.0.1`)](https://github.com/kense-labs/krun/releases/tag/v2.0.1) for `darwin-arm64`, `linux-x86_64`, `linux-aarch64`, `windows-x86_64`, or `windows-aarch64`:

```bash
# Example: macOS Apple Silicon (replace platform for linux-x86_64 / linux-aarch64)
curl -fsSLO https://github.com/kense-labs/krun/releases/download/v2.0.1/krun-v2.0.1-darwin-arm64.tar.gz
tar xzf krun-v2.0.1-darwin-arm64.tar.gz
export PATH="$PWD/krun-v2.0.1-darwin-arm64/bin:$PATH"
```

### Option 2: Run in 30 Seconds

```bash
# 1. Check diagnostics & version
krun version
krun doctor

# 2. Run an isolated command (zero hypervisor)
krun run -- printf 'hello from krun v2.0\n'

# 3. Start a warm ephemeral broker session (used by E2B & DeepSeek Harness)
krun-vm machine broker --name demo --start --ephemeral --inline-workspace-io --net --block-private
```

---

## Architecture

<p align="center">
  <img src="docs/diagrams/core-architecture.png" alt="krun v2.0 Core Architecture" width="960">
</p>

`krun` follows strict **Domain-Driven Design (DDD)** layering in 100% Pure K (see [`docs/architecture.md`](docs/architecture.md) for the full design specification):

- **Dual Execution Backends**:
  - **`LinuxNativeBackend`**: Native Linux `clone`/`unshare` (PID/MOUNT/NET/IPC/UTS/+USER), per-container `overlayfs` CoW + `readonly_rootfs`, `pivot_root`, `veth`/`krun0` bridge with host stale-ARP flush on IP recycle, `cgroup v2` (`memory.max`, `memory.swap.max=0`, `cpu.max`, `pids.max`, atomic `OOMKilled`), `krun-conmon` bounded CRI log rotation + `SIGUSR1` reopen, and `SIGTERM -> SIGKILL` process-group reclamation.
  - **Zero-HV `knix` & OS Sandbox**: Runs real Linux ELF & OCI workloads across macOS, Linux, and Windows with zero KVM/HVF/WHP, layered with macOS Seatbelt (`sandbox_init`), Linux `seccomp-bpf` + `PR_SET_NO_NEW_PRIVS`, and Windows zero-cap AppContainer + Win32 `JobObject` + `CreateRestrictedToken` + ConPTY.

<details>
<summary><strong>DDD Source Tree (7 Domain · 5 Application · 11 Infrastructure)</strong></summary>

```text
cmd/
  krun.k                      # Thin CLI entrypoint (doctor, serve, call, run, oci, cri)
  krun_vm.k                   # Thin VM/Broker entrypoint (machine, broker, wsio, sparse, bundle, oci)
src/
  krun_core.k                 # Module root
  domain/                     # Pure domain layer (zero OS/IO; 17/17 CBMC proofs, 100% cover)
    net_policy.k              # IPv4/IPv6 CIDR egress firewall, network modes, preview port guard
    policy.k                  # Enterprise policy, cross-OS path prefix & FUSE token guards
    protocol.k                # Broker framing, h1 env codec, ELF64 header, handoff FSM, ring buffer
    ssh_agent.k               # Fail-closed SSH Agent opcode allowlist & endpoint validator
    oci.k                     # OCI lifecycle FSM, container ID/digest/image ref, TAR/whiteout & symlink guards
    sci_env.k                 # Scientific computing thread bounds & --ro-block spec parser
    cri.k                     # CRI FSM, Protobuf v3, HTTP/2 h2c + HPACK/Huffman, gRPC, IPAM,
                              # SO_PEERCRED/0660, log rotation, cgroup2, StreamToken, ImageGC & CNI guards
  application/                # Use-case orchestration services
    broker.k                  # krun.broker.v1 pool, PTY, services, SSH proxy, Sci-Pack env, egress relay
    oci_runtime.k             # OCI runtime lifecycle & zero-HV knix container launcher
    cri_gateway.k             # Unified CRI v1 + K3s/Docker Engine state machine, stats, audit & policy
    control_plane.k           # Control server/client (`serve`/`call`), doctor, support-bundle, unified `run`
    wsio.k                    # Dynamic workspace lease server & transport-dir overlap guard
  infrastructure/             # OS ABI, Linux namespaces/cgroup2, wire transports & storage adapters
    abi_gen.k                 # Zero-dep C shims (Seatbelt, seccomp/namespaces/cgroup2/conmon/UDP, AppContainer/NTFS)
    posix.k                   # Cross-platform FFI bindings, arch-aware knix discovery, async pipes & IPC
    linux_container.k         # Native Linux multi-process container backend (overlayfs, pivot_root, cgroup2, PTY)
    cri_net.k                 # Pod netns/veth/bridge + ARP-flush IPAM, TCP/UDP hostPort & CNI v1.0.0 executor
    cri_store.k               # Atomic Sandbox/Container/Exec persistence, crash recovery & orphan reaping
    cri_stream.k              # Pure-K RFC 6455 WebSocket `v5.channel.k8s.io` server (Exec PTY/Attach/PortForward)
    cri_transport.k           # 64-conn × 32-stream h2c gRPC + HTTP/1.1 K3s server, SO_PEERCRED & async worker pool
    machine_store.k           # Machine aggregate persistence & krun.audit.v1 JSONL audit
    bundle_store.k            # Deterministic HMAC/SHA-256 bundle seal & tamper/hardlink/symlink checks
    sparse.k                  # Pure-K RFC 1952/1951 Gzip/DEFLATE sparse & in-memory decompressor
    oci_store.k               # Pure-K OCI Distribution v2 client (TLS/Bearer/Index), TAR/TAR.GZ & whiteouts
```

</details>

---

## Usage Guides

### 1. Kubernetes CRI v1 & K3s Dual-Protocol Gateway (`krun cri`)

Single internal state machine serving standard Kubernetes **CRI v1** (`h2c` gRPC + Protobuf v3 + RFC 6455 WebSocket PTY Streaming + CNI v1.0.0) and optional **K3s/Kiri HTTP/1.1** (`--docker-socket`):

```bash
# Start dual-protocol CRI v1 + K3s/Kiri + WebSocket Streaming + CNI v1.0.0 daemon
sudo krun cri serve \
  --socket /run/krun/cri.sock \
  --docker-socket /run/krun/docker.sock \
  --state-dir /var/lib/krun/cri \
  --cidr 10.88.0.0/16 \
  --socket-mode 0660 \
  --max-log-size 10485760 \
  --max-log-files 5 \
  --cni-conf-dir /etc/cni/net.d \
  --cni-bin-dir /opt/cni/bin

# Inspect status or drive directly with standard Kubernetes crictl
krun cri status --socket /run/krun/cri.sock
crictl --runtime-endpoint unix:///run/krun/cri.sock pull pgvector/pgvector:pg17
crictl --runtime-endpoint unix:///run/krun/cri.sock pull redis:7-alpine
crictl --runtime-endpoint unix:///run/krun/cri.sock stats

# Safely garbage-collect unreferenced images (never prunes in-use or in-flight images)
krun cri gc --state-dir /var/lib/krun/cri

# Run k3s directly on krun (zero Docker / zero OrbStack)
k3s server --kiri-socket /run/krun/docker.sock
```

### 2. Standalone OCI Container Runtime (`krun oci`)

Supports OCI Distribution Spec v2 (HTTP/HTTPS TLS + RFC 6750 Bearer + credential-stripped CDN redirects + `curl -K -` stdin auth + multi-arch Image Index), pure-K `.tar.gz`/`.tar` multi-layer unpacking with PAX/GNU longname, hardlinks, `.wh.*`/`.wh..wh..opq` whiteouts, and cross-OS lifecycle:

```bash
krun oci spec --output config.json -- /bin/app
krun oci pull 127.0.0.1:5000/krun/demo:v1 --layout ./layout
krun oci unpack --layout ./layout --bundle ./bundle
krun oci create app-1 --bundle ./bundle
krun oci start app-1 --net online
krun oci run app-2 --image 127.0.0.1:5000/krun/demo:v1 --net online
```

### 3. AI Agent Sandboxes, Scientific Computing & SSH Agent

- **SDKs & Agent Integrations**: Zero-dependency Python (`sdks/python`) & TypeScript (`sdks/typescript`) `krun-client` SDKs, [E2B Sandbox / Code Interpreter / HTTP Gateway](integrations/e2b/README.md), and [DeepSeek Harness](integrations/deepseek-harness/README.md).
- **Scientific Computing**: Read-only overlay packs (`--ro-block <pack>:/opt/krun/sci`), `MPLBACKEND=Agg`, and clamped `OMP_NUM_THREADS`/`OPENBLAS_NUM_THREADS`.
- **Fail-Closed SSH Agent & Enterprise Governance**: `--ssh-agent` allows only opcodes `11` (list) / `13` (sign) across Unix `AF_UNIX` and Windows Named Pipes (`\\.\pipe\...`), paired with `KRUN_POLICY_FILE`, HMAC-SHA256 bundle sealing (`KRUN_STRICT_BUNDLE=1`), and `krun.audit.v1` JSONL auditing.

---

## Security Boundaries & Formal Verification

Every pure domain invariant and critical concurrent lifecycle protocol is formally proved and verified with planted-mutant falsification:

| Verification Layer | Entrypoint | Proved Scope & Result | Mutants Caught |
| :--- | :--- | :--- | :---: |
| **Pure-K DDD Domain Contracts** | `tests/domain_contracts.k` | All **7/7** DDD domain modules PASS (**6/7** files at **100.0%** line coverage; **92.9%** domain layer; **83.7%** merged across all 10,689 `.k` lines) | — |
| **CBMC Bounded Model Checking** | `tests/cbmc_proof/check.sh` | **17/17 CBMC proofs PASS** (`0` failed, **100.0% cover**): `net_policy`, `ssh_agent`, `enterprise_policy`, `protocol`, `elf64_header`, `handoff_and_ring`, `oci_runtime`, `sci_env`, `cri_fsm`, `cri_protobuf`, `cri_http2_grpc`, `cri_guards_ipam`, `cri_peer_acl`, `cri_log_rotation`, `cri_stream_token`, `cri_singleflight_gc`, `cri_port_proto_and_cni` | **17/17 CAUGHT** |
| **C FFI Memory & UB Sanitizers** | `tests/cbmc_proof/abi_sanitizer_test.c` | **ASan + UBSan PASS** across macOS ARM64, Linux ARM64, and Linux x86_64 | — |
| **TLA+ / TLC Exhaustive Model Checking** | `specs/tla/*.tla` | **13/13 specs PASS** (`0` deadlocks, `0` queue left): `CriPodLifecycle`, `CriAsyncConcurrency` (193,117 states), `KrunZeroHvLifecycle` (317,896 states), `OciContainerLifecycle`, `DshKrunLifecycle`, `SciPackOverlayLifecycle`, `SshAgentForwardLifecycle`, `E2bGatewayLifecycle`, `E2bSandboxLifecycle`, `BrokerLeaseReclaim`, `FuseBulkBarrier`, `FuseMetadataConcurrency`, `RootExt4OverlayLifecycle` | **13/13 CAUGHT** (5 KRun + 3 OCI + 5 CRI Async) |

### Isolation & Platform Boundaries

- **Strong multi-tenant isolation**: Native Linux containers (`LinuxNativeBackend`: namespaces + `overlayfs`/`readonly_rootfs` + `pivot_root` + `cgroup v2` + seccomp-bpf) and zero-HV `knix` Path 1a/1b (Linux `ptrace`+seccomp+`linux_net`, macOS `(deny default)` Seatbelt, Windows zero-cap AppContainer).
- **Host-process fallback (Path 2 & `session_open`)**: Enforces fail-closed Linux `seccomp-bpf` (`offline` blocks `connect`/`sendto`/`sendmsg`/`sendmmsg`), fail-closed macOS Seatbelt (blocks `~/.ssh`/`.aws`/`.gnupg`/`.kube`/`.config/gcloud` reads and writes outside authorized paths), and Windows `JobObject` + `JOBOBJECT_BASIC_UI_RESTRICTIONS` + `CreateRestrictedToken`.
- **Platform notes**: Native Linux multi-process CRI containers require a Linux kernel (on macOS Apple Silicon, `krun cri serve` runs the full control plane/protocol stack locally, while real Linux ELF containers execute on Linux hosts or OrbStack/microVM Linux nodes); Windows Session 0 falls back to pipe sessions; `knix` enforces strict W^X.

---

## Build & Test from Source

Requires the [K compiler (`klang` ≥ v0.5.0)](https://github.com/kense-labs/klang/releases), sibling [`kcli`](https://github.com/kense-labs/kcli) (`../kcli`), and sibling [`knix`](https://github.com/kense-labs/knix) (`../knix`):

```bash
# Build native binaries + cross-compile Windows x64 & ARM64 PE32+ + export Linux C sources
make all test windows-x64 windows-arm64 linux-sources

# Run CBMC formal verification (17 proofs + 17 planted mutants) + C FFI ASan/UBSan
make proof

# Run the unified Cross-Platform Enterprise GA Gate (SDKs + E2B + DSH + CBMC/ASan + C01-C12 + OCI + CRI + T01-T22 + E2E/Chaos/SLO)
make ga-gate
```

## License

[MIT](LICENSE)
