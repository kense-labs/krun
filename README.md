<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kense-mark-dark.svg">
  <img src="docs/logo/kense-mark-light.svg" alt="Kense mark for krun" width="96" height="96">
</picture>

# krun

[![Release](https://img.shields.io/badge/release-v2.0.0-0A7E3A.svg)](CHANGELOG.md)
[![CI](https://img.shields.io/badge/CI-4--Platform%20Pure--K-blue.svg)](.github/workflows/ci.yml)
[![Formal Verification](https://img.shields.io/badge/Formal%20Verification-17%20CBMC%20%2B%2013%20TLA%2B-brightgreen.svg)](.github/workflows/formal-verify.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Language](https://img.shields.io/badge/language-100%25%20Pure%20K-7B3FE4.svg)](Makefile)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20ARM64%20%7C%20Linux%20ARM64%20%7C%20Linux%20x86__64%20%7C%20Windows%20x64%2FARM64-394DF2.svg)](#real-hardware-benchmarks--ga-matrix)

English · [简体中文](README.zh-CN.md)

[Why krun](#why-krun) · [Key Metrics](#key-metrics-at-a-glance) · [Quick Start](#quick-start) · [CRI v1 & K3s Gateway](#cri-v1--k3s-dual-protocol-gateway) · [OCI Runtime](#oci-container-runtime) · [DDD Architecture](#ddd-architecture) · [Real-Hardware Benchmarks](#real-hardware-benchmarks--ga-matrix) · [Formal Verification](#formal-verification) · [Build & Test](#build-and-test)

**100% Pure-K, Zero-Hypervisor AI Agent Sandbox, OCI Runtime, and Kubernetes CRI v1 / K3s Container Runtime** for **macOS Apple Silicon**, **Linux ARM64**, **Linux x86_64**, **Windows 11 x64**, and **Windows ARM64** — delivering sub-millisecond warm execution, native multi-process Linux containers (`pgvector/pgvector:pg17`, `redis:7-alpine`), and mathematically proved safety with **zero Docker Desktop, zero WSL, zero KVM/HVF/WHP dependency, and zero Rust/Go/C++ gRPC/Protobuf libraries**.

---

## Why krun

Modern AI agents, local Kubernetes (`k3s`), and CI sandboxes typically stitch together >120 MB of bloated stacks (Docker Desktop + containerd + runc + WSL2 + gRPC/Protobuf libraries). **`krun v2.0.0`** unifies the entire stack in **two tiny, self-contained Pure-K binaries**:

| Capability | Traditional Stack | `krun v2.0.0` (100% Pure K) |
| :--- | :--- | :--- |
| **Binary footprint** | `containerd` + `runc` + `dockerd` + CNI (>120 MB) | **`krun` ~905 KB** / **`krun-vm` ~651 KB** (macOS ARM64) |
| **Hardware virtualization** | Requires KVM / HVF / WHP / WSL2 | **Zero HV required** (zero-HV `knix` + native Linux namespaces/cgroup2/overlayfs) |
| **Warm execution latency** | 15–80 ms (`docker exec`) | **0.01–0.39 ms P50** (up to **1,000× faster**) |
| **CRI control plane under pull** | Often stalls or requires multi-daemon stack | **0.29–1.41 ms P99 `Status`** during concurrent `PullImage` (async workers + single-flight dedup) |
| **Third-party gRPC/Protobuf/WS** | Millions of lines of Go/C++/Rust deps | **Zero** — Pure-K HTTP/2 `h2c`, gRPC, Protobuf v3, RFC 6455 WebSocket `v5.channel.k8s.io`, CNI v1.0.0 |
| **Mathematical assurance** | Best-effort unit tests | **17/17 CBMC proofs (100% cover) + 17/17 mutants + 3-OS ASan/UBSan + 13/13 TLA+/TLC specs** |

---

## Key Metrics at a Glance

- **Cold Boot P50**: **2.2 ms** (Linux ARM64 `xplat` / **8.1 ms** L7-SLO) · **6.7 ms** (Linux x86_64 `xplat` / **12.9 ms** L7-SLO) · **10.6 ms** (macOS ARM64) · **152.9 ms** (Windows 11 x64, zero WHP / zero WSL / zero PowerShell)
- **Warm Exec P50**: **0.01 ms** (Linux ARM64) · **0.05 ms** (Linux x86_64) · **0.08 ms** (macOS ARM64) · **0.39 ms** (Windows 11 x64)
- **Data Plane Throughput**: Workspace FUSE up to **9,673 MB/s W / 6,625 MB/s R** · `smoltcp` NAT **1,667 / 1,461 MB/s DL/UL** · 4 MiB Reverse Preview **477–2,225 MB/s**
- **CRI v1 Non-Blocking Control Plane**: **64** concurrent `h2c` connections × **32** concurrent streams × **256 KiB** payloads; **P99 = 0.29–1.41 ms** `Status` probes during concurrent `PullImage`
- **Production Multi-Process Linux OCI Workloads**: Native `pgvector/pgvector:pg17` (SCRAM-SHA-256, 20+ postmaster/worker processes, `/dev/shm`, PVC persistence) + `redis:7-alpine` (`--requirepass`, `--appendonly yes`, `BGSAVE` fork) + cross-Pod IPv4 routing + `k3s --kiri-socket` end-to-end verified
- **Chaos & Leak Durability**: **0 orphans** after `SIGKILL` daemon crash recovery · **20/20** hard-kill SQLite WAL durability · **0 FD leaks** (`3 -> 3` Unix / `142 -> 142` Windows) & **+0.1–0.3 MiB** RSS delta over 500 exec + 50 FUSE + 50 PTY soak
- **Verification**: **100.0% E2E Pass Rate (0 FAIL)** across all 4 real hardware platforms · **17/17 CBMC proofs + 17/17 mutants** · **13/13 TLA+ specs (0 deadlocks)** · **6/7 DDD domain files at 100.0% line coverage** (92.9% domain layer, 83.7% merged across all 10,689 `.k` lines)

---

## Core Capabilities

- **Zero-HV Sandbox & Native Linux Container Backends**:
  - **Cross-Platform Zero-HV (`knix`)**: Runs real Linux ELF workloads & OCI containers with zero KVM/HVF/WHP, layered with OS-native fail-closed isolation (macOS Seatbelt `sandbox_init`, Linux `seccomp-bpf` + `PR_SET_NO_NEW_PRIVS`, Windows zero-cap AppContainer + Win32 `JobObject` + `CreateRestrictedToken` + ConPTY).
  - **Linux Native Multi-Process Backend (`LinuxNativeBackend`)**: Unprivileged/root `clone`/`unshare` (PID + MOUNT + NET + IPC + UTS + optional USER), per-container `overlayfs` CoW layers + `readonly_rootfs`, `pivot_root`, `veth`/`krun0` bridge + stale-ARP flush on IP recycle, `cgroup v2` (`memory.max`, `memory.swap.max=0`, `cpu.max`, `pids.max`, atomic `OOMKilled` detection), `krun-conmon` bounded CRI log rotation + `SIGUSR1` reopen, and `SIGTERM -> SIGKILL` process-group reclamation with 0 zombies/orphans.
- **Dual-Protocol CRI v1 + K3s/Docker Gateway (`krun cri serve`)**:
  - **Kubernetes CRI v1 (`runtime.v1.RuntimeService` & `ImageService`)** over Unix Socket (`h2c` HTTP/2 + gRPC + Protobuf v3) passing standard **`crictl`** full lifecycle (`version`, `pull`, `runp`, `create`, `start`, `ps`, `exec`, `logs`, `stats`, `stop`, `rm`, `stopp`, `rmp`).
  - **Pure-K CRI Streaming Server**: RFC 6455 WebSocket (`v5.channel.k8s.io`) with CSPRNG 64-hex single-use TTL tokens (404 anti-replay), interactive PTY `Exec` (channel 4 `TIOCSWINSZ` resize), `Attach`, and `PortForward`.
  - **K3s / Kiri HTTP/1.1 Compatibility (`--docker-socket`)**: Shares the exact same internal state machine so `k3s server --kiri-socket <krun-docker.sock>` runs full multi-Pod workloads without OrbStack or Docker.
  - **Enterprise Networking & Security**: Standard **CNI v1.0.0** plugin executor (`--cni-conf-dir`, `--cni-bin-dir`, `ADD`/`DEL`), TCP & UDP `hostPort` forwarders with protocol-aware conflict checks, default `0660` sockets rejecting `0666` fail-closed, `SO_PEERCRED`/`getpeereid` ACL with `"PeerDenied"` JSONL audit, and safe `krun cri gc` image garbage collection.
- **Full OCI Image & Container Runtime (`krun oci`)**:
  - OCI Distribution Spec v2 remote `pull` (HTTP/HTTPS TLS + RFC 6750 `WWW-Authenticate: Bearer` + credential-stripped CDN redirects + `curl -K -` stdin auth + multi-arch Image Index), pure-K `.tar.gz`/`.tar` unpacker (PAX/GNU longname, hardlinks, `.wh.*`/`.wh..wh..opq` whiteouts, symlink escape & SHA-256 tamper rejection), and cross-OS lifecycle (`spec`/`pull`/`unpack`/`create`/`start -d`/`run`/`state`/`kill`/`delete`/`list`).
- **AI Agent Integrations & Governance Built In**:
  - Single-process ephemeral broker (`--ephemeral --inline-workspace-io`), zero-dependency Python & TypeScript `krun-client` SDKs, [E2B Sandbox / Code Interpreter / HTTP Gateway](integrations/e2b/README.md), [DeepSeek Harness](integrations/deepseek-harness/README.md), Scientific Computing (`--ro-block`, clamped `OMP_NUM_THREADS`/`OPENBLAS_NUM_THREADS`), fail-closed SSH Agent forwarding (only opcodes `11`/`13` across Unix & Windows Named Pipes), `KRUN_POLICY_FILE`, HMAC-SHA256 bundle sealing (`KRUN_STRICT_BUNDLE=1`), and `krun.audit.v1` JSONL auditing.

---

## Quick Start

```bash
# 1. Build Pure-K `krun` and `krun-vm` + run all DDD domain contracts
make all test

# 2. Verify runtime diagnostics
./build/krun version
./build/krun doctor
./build/krun-vm native-probe --diagnostics

# 3. Run an isolated command
./build/krun run -- printf 'hello from krun\n'

# 4. Start a warm ephemeral broker session (E2B & DeepSeek Harness)
./build/krun-vm machine broker --name demo --start --ephemeral --inline-workspace-io --net --block-private
```

---

## CRI v1 & K3s Dual-Protocol Gateway

```bash
# Start dual-protocol CRI v1 (h2c gRPC) + K3s/Kiri HTTP/1.1 + WebSocket Streaming + CNI v1.0.0 daemon
sudo ./build/krun cri serve \
  --socket /run/krun/cri.sock \
  --docker-socket /run/krun/docker.sock \
  --state-dir /var/lib/krun/cri \
  --cidr 10.88.0.0/16 \
  --socket-mode 0660 \
  --max-log-size 10485760 \
  --max-log-files 5 \
  --cni-conf-dir /etc/cni/net.d \
  --cni-bin-dir /opt/cni/bin

# Inspect live CRI runtime status
./build/krun cri status --socket /run/krun/cri.sock

# Use standard Kubernetes crictl directly against krun
crictl --runtime-endpoint unix:///run/krun/cri.sock version
crictl --runtime-endpoint unix:///run/krun/cri.sock pull pgvector/pgvector:pg17
crictl --runtime-endpoint unix:///run/krun/cri.sock pull redis:7-alpine
crictl --runtime-endpoint unix:///run/krun/cri.sock pods
crictl --runtime-endpoint unix:///run/krun/cri.sock stats

# Safely garbage-collect unreferenced images (never removes in-use or in-flight images)
./build/krun cri gc --state-dir /var/lib/krun/cri

# Run k3s directly on krun (zero Docker / zero OrbStack)
k3s server --kiri-socket /run/krun/docker.sock
```

---

## OCI Container Runtime

```bash
# Generate an OCI Runtime Spec v1.0.2 config.json
./build/krun oci spec --output config.json -- /bin/app

# Pull from an OCI Registry v2 endpoint into a SHA-256 verified local OCI Image Layout
./build/krun oci pull 127.0.0.1:5000/krun/demo:v1 --layout ./layout

# Unpack multi-layer .tar.gz/.tar OCI layout (with .wh.* & .wh..wh..opq whiteouts)
./build/krun oci unpack --layout ./layout --bundle ./bundle

# Full cross-OS OCI lifecycle (create / start / state / list / kill / delete)
./build/krun oci create app-1 --bundle ./bundle
./build/krun oci start app-1 --net online
./build/krun oci state app-1
./build/krun oci delete app-1

# One-shot pull/unpack + execute + auto-cleanup
./build/krun oci run app-2 --image 127.0.0.1:5000/krun/demo:v1 --net online
```

---

## DDD Architecture

See [`docs/architecture.md`](docs/architecture.md) for full details.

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
    cri.k                     # CRI Sandbox/Container FSM, Protobuf v3, HTTP/2 h2c + HPACK/Huffman, gRPC,
                              # IPAM, SO_PEERCRED/mode, log rotation, cgroup2, StreamToken, ImageGC & CNI guards
  application/                # Use-case orchestration services
    broker.k                  # krun.broker.v1 pool, PTY, services, SSH proxy, Sci-Pack env, egress relay
    oci_runtime.k             # OCI runtime lifecycle & zero-HV knix container launcher
    cri_gateway.k             # Unified CRI v1 + K3s/Docker Engine state machine, stats, audit & policy
    control_plane.k           # Control server/client (`serve`/`call`), doctor, support-bundle, unified `run`
    wsio.k                    # Dynamic workspace lease server & transport-dir overlap guard
  infrastructure/             # OS ABI, Linux namespaces/cgroup2, wire transports & storage adapters
    abi_gen.k                 # Zero-dep C shims (Seatbelt/CC_SHA256, seccomp/namespaces/cgroup2/conmon/UDP,
                              # AppContainer/BCrypt/JobObject/ConPTY/NTFS sparse)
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

---

## Real-Hardware Benchmarks & GA Matrix

All numbers below are freshly measured on **real hardware** via the unified Enterprise GA Gate (`tests/ga_gate.py`, **100.0% E2E PASS, 0 FAIL** across all 4 hardware platforms + Windows ARM64 cross-compile):

| Platform (Real Hardware) | Unified GA Gate | Cold Boot P50 | Warm Exec P50 (P99) | CRI `Status` P99 (during Pull) | 4 MiB Preview | 10 MiB Workspace W / R |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Linux x86_64 Bare-Metal** (`6.8.0` root) | **9/9 PASS** + **9/9 L7-SLO** + 3× 10-gate CRI Chaos + ASan/UBSan | **6.7 ms** (L7: 13.6 ms) | **0.05 ms** (0.07 ms) | **1.41 ms** | **651.2 MB/s** | **2,200.2 / 776.2 MB/s** |
| **Linux ARM64** (`aarch64` root) | **9/9 PASS** + **9/9 L7-SLO** + 10-gate CRI Chaos + ASan/UBSan | **2.5 ms** (L7: 8.1 ms) | **0.01 ms** (0.02 ms) | **0.29–0.46 ms** | **1,977.1 MB/s** | **5,281.5 / 6,625.2 MB/s** |
| **macOS ARM64** (Apple Silicon) | **10/10 PASS** + 17 CBMC + ASan/UBSan + CRI Control Plane | **10.6 ms** | **0.08 ms** (0.20 ms) | **< 1.0 ms** | **2,225.6 MB/s** | **9,673.5 / 1,868.6 MB/s** |
| **Windows 11 x64** (zero WHP / zero WSL) | **10/10 PASS** (incl. TS/Py SDK, DSH, E2B, 20× WAL Chaos) | **152.9 ms** | **0.39 ms** (0.67 ms) | N/A (Unix AF_UNIX CRI) | **477.2 MB/s** | **2,927.0 / 614.4 MB/s** |
| **Windows ARM64** (PE32+) | Cross-compile verified (`krun.exe` 1.0 MB / `krun-vm.exe` 747 KB) | — | — | — | — | — |

### Isolation Boundaries & Platform Notes

- **Strong multi-tenant Linux containers (`LinuxNativeBackend`)**: Full kernel namespaces (PID/MOUNT/NET/IPC/UTS/+USER), per-container `overlayfs` + `readonly_rootfs`, `pivot_root`, `cgroup v2` memory/CPU/PID hard limits with atomic `OOMKilled` reporting, `PR_SET_NO_NEW_PRIVS`, and seccomp-bpf.
- **Cross-platform zero-HV (`knix` Path 1a/1b & OCI)**: Linux `ptrace`+seccomp+`linux_net`, macOS `(deny default)` Seatbelt, Windows zero-cap AppContainer + JobObject + CreateRestrictedToken.
- **Host-process fallback (Path 2 & `session_open`)**: Enforces fail-closed Linux `seccomp-bpf` (`offline` blocks `connect`/`sendto`/`sendmsg`/`sendmmsg`), fail-closed macOS Seatbelt (blocks `~/.ssh`/`.aws`/`.gnupg`/`.kube`/`.config/gcloud` reads and writes outside authorized paths), and Windows `JobObject` + `JOBOBJECT_BASIC_UI_RESTRICTIONS` + `CreateRestrictedToken`.
- **Known platform boundaries**: Native Linux multi-process CRI containers require a Linux kernel (on macOS Apple Silicon, `krun cri serve` runs the full control plane/protocol stack locally, while real Linux ELF containers execute on Linux hosts or OrbStack/microVM Linux nodes); Windows Session 0 falls back to pipe sessions; `knix` enforces strict W^X.

---

## Formal Verification

Every pure domain invariant and every critical concurrent lifecycle protocol is formally proved with planted-mutant falsification:

| Verification Layer | Entrypoint | Proved Scope & Result | Mutants Caught |
| :--- | :--- | :--- | :---: |
| **Pure-K DDD Domain Contracts** | `tests/domain_contracts.k` | All **7/7** DDD domain modules PASS (**6/7** files at **100.0%** line coverage; **92.9%** domain layer) | — |
| **CBMC Bounded Model Checking** | `tests/cbmc_proof/check.sh` | **17/17 CBMC proofs PASS** (`0` failed, **100.0% cover**): `net_policy`, `ssh_agent`, `enterprise_policy`, `protocol`, `elf64_header`, `handoff_and_ring`, `oci_runtime`, `sci_env`, `cri_fsm`, `cri_protobuf`, `cri_http2_grpc`, `cri_guards_ipam`, `cri_peer_acl`, `cri_log_rotation`, `cri_stream_token`, `cri_singleflight_gc`, `cri_port_proto_and_cni` | **17/17 CAUGHT** |
| **C FFI Memory & UB Sanitizers** | `tests/cbmc_proof/abi_sanitizer_test.c` | **ASan + UBSan PASS** across macOS ARM64, Linux ARM64, and Linux x86_64 | — |
| **TLA+ / TLC Exhaustive Model Checking** | `specs/tla/*.tla` | **13/13 specs PASS** (`0` deadlocks, `0` queue left): `CriPodLifecycle`, `CriAsyncConcurrency` (193,117 states), `KrunZeroHvLifecycle` (317,896 states), `OciContainerLifecycle`, `DshKrunLifecycle`, `SciPackOverlayLifecycle`, `SshAgentForwardLifecycle`, `E2bGatewayLifecycle`, `E2bSandboxLifecycle`, `BrokerLeaseReclaim`, `FuseBulkBarrier`, `FuseMetadataConcurrency`, `RootExt4OverlayLifecycle` | **13/13 CAUGHT** (5 KRun + 3 OCI + 5 CRI Async) |

---

## Build and Test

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
