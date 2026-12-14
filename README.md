<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kense-mark-dark.svg">
  <img src="docs/logo/kense-mark-light.svg" alt="Kense mark for krun" width="96" height="96">
</picture>

# krun

[![Release](https://img.shields.io/badge/release-v2.1.0-0A7E3A.svg)](https://github.com/kense-labs/krun/releases/tag/v2.1.0)
[![CI](https://img.shields.io/badge/CI-4--Platform%20Pure--K-blue.svg)](.github/workflows/ci.yml)
[![Formal Verification](https://img.shields.io/badge/Formal%20Verification-18%20CBMC%20%2B%2015%20TLA%2B-brightgreen.svg)](.github/workflows/formal-verify.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Language](https://img.shields.io/badge/language-100%25%20Pure%20K-7B3FE4.svg)](Makefile)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20ARM64%20%7C%20Linux%20ARM64%20%7C%20Linux%20x86__64%20%7C%20Windows%20x64%2FARM64-394DF2.svg)](#benchmarks--real-hardware-ga-matrix)

English · [简体中文](README.zh-CN.md)

[Why krun](#why-krun) · [Benchmarks](#benchmarks--real-hardware-ga-matrix) · [Quick Start](#install--quick-start) · [Architecture](#architecture) · [Usage Guides](#usage-guides) · [Security & Formal Verification](#security-boundaries--formal-verification) · [Build from Source](#build--test-from-source)

**`krun`** is a **100% Pure-K, zero-hypervisor (`knix`)** AI Agent sandbox, OCI container engine, and Kubernetes CRI v1 / K3s runtime — running standard Linux ELF workloads on **macOS ARM64, Linux ARM64, Linux x86_64, and Windows 11 x64** with **zero Docker Desktop, zero WSL, zero KVM/HVF/WHP dependency, and zero host-execution fallback**, verified end-to-end on real hardware with **18 CBMC proofs + 18 mutants** and **15 TLA+ specs**.

---

## Why krun

| Capability | `krun v2.1` (Pure K + `knix`) | Traditional VM / Docker Desktop |
| :--- | :--- | :--- |
| **Hardware Virtualization** | **None required** (runs inside nested clouds, CI runners, unprivileged desktops) | Requires KVM / HVF / WHP / WSL2 |
| **Execution Boundary** | **100% `knix` Linux ELF mediation** (zero host fallback; identical semantics across OSes) | OS-divergent VM wrappers or host root daemons |
| **Cold Boot & CRI Latency** | **11.9 ms** macOS / **14.4 ms** Linux ARM64 / **26.5 ms** Linux x64 · **0.44 ms** CRI `Status` P99 | 200 ms – 2 s VM boot |
| **Pod Networking** | Unprivileged virtual TCP/UDP Pod routing (`knix --net pod:<route>`) + DNS proxy | Root bridge/iptables/veth or VM NAT stack |
| **Binary Footprint** | **~889 KB** `krun` · **~633 KB** `krun-vm` · **0** Rust/Go/gRPC/Protobuf deps | 50–300+ MB daemon stacks |
| **Formal Assurance** | **18/18 CBMC + 18/18 mutants**, **15/15 TLA+/TLC**, **3-OS ASan/UBSan** | Unit tests only |

---

## Benchmarks & Real-Hardware GA Matrix

Every `v2.1.0` metric below was measured on real hardware across all 4 GA platforms (plus [macOS ARM64 `e537f90` vs `v2.1.0` 100-sample JSONL](benchmarks/knix-macos-arm64.jsonl) showing `krun` shrunk `927 -> 889 KB`, `krun-vm` shrunk `667 -> 633 KB`, warm broker exec `8.27 ms` P50, CLI run `9.91 ms` P50):

| Platform | GA Status | Cold Boot (P50) | Warm / Burst / CRI Latency | Data Plane Throughput | Resource & Soak Hygiene |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **macOS Apple Silicon** (`darwin-arm64`) | **GA (13/13)** | **11.94 ms** | Warm broker **8.27 ms** · 100-burst **180.7 ms** · CRI `Status` P99 **0.44 ms** | 4 MiB Preview **2,206.8 MB/s** | 500-exec soak: FDs `3 -> 3`, RSS Δ **+0.1 MiB** · ASan/UBSan PASS |
| **Linux ARM64** (`linux-aarch64`) | **GA (10/10 + 9/9 SLO)** | **14.4 ms** | Warm exec **4.04 / 8.82 ms** (P50/P99) · 100-multiplex **161.4 ms** | FUSE W/R **3,715 / 4,939 MB/s** · NAT DL/UL **908 / 1,193 MB/s** · 4 MiB Fwd **886.6 MB/s** | Soak: FDs `3 -> 3`, RSS Δ **+0.0 MiB** · ASan/UBSan PASS |
| **Linux x86_64** (`linux-x86_64`, bare-metal Ubuntu 24.04) | **GA (100%)** | **26.5 ms** | Full `C01–C12`, `OCI 6/6`, `CRI v1`, `Pod Net`, `CRI Chaos 9/9`, `T01–T22`, `e2e-full 30/30` | FUSE W/R **975 / 1,175 MB/s** · NAT DL/UL **198 / 267 MB/s** · 4 MiB Fwd **371.1 MB/s** | Soak: FDs `3 -> 3`, RSS Δ **+0.0 MiB** · ASan/UBSan PASS |
| **Windows 11 x64** (`windows-x86_64`, bare-metal) | **GA (100%)** | **143.2 ms** | `doctor` auto-discovery, `sdk-py`, `e2b-py`, `OCI 6/6`, `C01–C12`, `T01–T22`, `smoke 3/3`, `chaos 6/6` | 4 MiB Preview **348.2 MB/s** · 10 MiB WS W/R **2,838 / 647 MB/s** · NTFS Sparse **128 KiB** | 20× Hard-Kill **20/20** · `powershell/wsl Δ=0` · RSS Δ **+0.2 MiB** |
| **Windows ARM64** (`windows-aarch64`) | **PE32+ Release** | — | Cross-compiled `krun.exe` & `krun-vm.exe` with SHA-256 + `krun.sbom.v1` | — | Automated in GitHub Actions Release |

---

## Install & Quick Start

### Option 1: Download Prebuilt `v2.1.0` Release Binaries (Zero-Config, `knix` Included)

Download the signed, SLSA-attested, SHA-256 checksummed archive (with `krun`, `krun-vm`, bundled `knix` on all 4 GA platforms, and `krun.sbom.v1`) from [GitHub Releases (`v2.1.0`)](https://github.com/kense-labs/krun/releases/tag/v2.1.0) for `darwin-arm64`, `linux-x86_64`, `linux-aarch64`, `windows-x86_64`, or `windows-aarch64`:

```bash
# Example: macOS Apple Silicon (replace platform for linux-x86_64 / linux-aarch64)
curl -fsSLO https://github.com/kense-labs/krun/releases/download/v2.1.0/krun-v2.1.0-darwin-arm64.tar.gz
tar xzf krun-v2.1.0-darwin-arm64.tar.gz
export PATH="$PWD/krun-v2.1.0-darwin-arm64/bin:$PATH"
```

### Option 2: Run in 30 Seconds

```bash
# 1. Verify version & zero-config knix discovery
krun version
krun doctor

# 2. Execute a Linux ELF binary inside zero-HV knix (zero host fallback)
krun run -- /bin/echo "hello from krun v2.1"    # on Linux (or pass any Linux ELF on macOS/Windows)

# 3. Start a warm ephemeral broker session (used by E2B, DeepSeek Harness & K/Python/TS SDKs)
krun-vm machine broker --name demo --start --ephemeral --inline-workspace-io --net --block-private
```

---

## Architecture

<p align="center">
  <img src="docs/diagrams/svg/core-architecture.svg" alt="krun v2.1 Core Architecture" width="960">
</p>

`krun` follows strict **Domain-Driven Design (DDD)** layering in 100% Pure K (see [`docs/architecture.md`](docs/architecture.md) for the full design specification):

<details>
<summary><strong>DDD Source Tree (7 Domain · 5 Application · 13 Infrastructure · 3 SDKs)</strong></summary>

```text
cmd/
  krun.k                      # Thin CLI entrypoint (doctor, support-bundle, serve, call, run, oci, cri)
  krun_vm.k                   # Thin VM/Broker entrypoint (machine, broker, wsio, sparse, bundle, oci)
src/
  krun_core.k                 # Module root
  domain/                     # Pure domain layer (zero OS/IO; 18/18 CBMC proofs, 100% cover)
    net_policy.k              # IPv4/IPv6 CIDR egress firewall, network modes, preview port guard
    policy.k                  # Enterprise policy, cross-OS path prefix & FUSE token guards
    protocol.k                # Broker framing, h1 env codec, ELF64 header, handoff FSM, ring buffer
    ssh_agent.k               # Fail-closed SSH Agent opcode allowlist & endpoint validator
    oci.k                     # OCI lifecycle FSM, container ID/digest/image ref, TAR/whiteout & symlink guards
    sci_env.k                 # Scientific computing thread bounds & --ro-block spec parser
    cri.k                     # CRI FSM, Protobuf v3, HTTP/2 h2c + HPACK/Huffman, gRPC, IPAM, DNS proxy guard
  application/                # Use-case orchestration services
    broker.k                  # krun.broker.v1 pool, PTY, services, SSH proxy, Sci-Pack env, egress relay
    oci_runtime.k             # OCI runtime lifecycle & zero-HV knix container launcher
    cri_gateway.k             # Unified CRI v1 + K3s/Docker Engine state machine, stats, audit & policy
    control_plane.k           # Control server/client (`serve`/`call`), doctor, support-bundle, unified `run`
    wsio.k                    # Dynamic workspace lease server & transport-dir overlap guard
  infrastructure/             # OS & protocol adapters (zero host-execution fallback)
    abi_gen.k                 # Cross-OS C ABI generator (macOS, Linux ARM64/x64, Windows x64/ARM64)
    posix.k                   # Cross-platform FFI bindings, sibling/PATH knix discovery, async pipes & IPC
    knix_session.k            # Zero-HV knix supervision, RSS/OOMKill reconciliation & CRI log rotation
    image_tree.k              # Container rootfs snapshot staging & bind/DNSConfig materialization
    network_probe.k           # Embedded ARM64/x86_64 Linux syscall probe for RuntimeReady & NetworkReady
    cri_net.k                 # Virtual Pod TCP/UDP routing (`--net pod:<route>`), port leases & DNS proxy
    cri_store.k               # Atomic Sandbox/Container/Exec persistence, flock locking & orphan reaping
    cri_stream.k              # Pure-K RFC 6455 WebSocket `v5.channel.k8s.io` server (Exec PTY/Attach/PortForward)
    cri_transport.k           # 64-conn × 32-stream h2c gRPC + HTTP/1.1 K3s server, SO_PEERCRED & async worker pool
    machine_store.k           # Machine aggregate persistence & krun.audit.v1 JSONL audit
    bundle_store.k            # Deterministic HMAC/SHA-256 bundle seal & tamper/hardlink/symlink checks
    sparse.k                  # Pure-K RFC 1952/1951 Gzip/DEFLATE sparse & in-memory decompressor
    oci_store.k               # Pure-K OCI Distribution v2 client (TLS/Bearer/Index), TAR/TAR.GZ & whiteouts
sdks/
  k/                          # Native Pure-K client SDK (`krun_client`)
  python/                     # Zero-dependency Python 3.9+ sync & asyncio SDK (`krun-client`)
  typescript/                 # Zero-dependency TypeScript / Node.js SDK (`@kense-labs/krun-client`)
```

</details>

---

## Usage Guides

### 1. Kubernetes CRI v1 & K3s (`krun cri`)

Native Pure-K HTTP/2 (`h2c`) + gRPC + Protobuf v3 + RFC 6455 WebSocket streaming gateway with zero third-party gRPC/Protobuf libraries:

```bash
# Start CRI v1 gateway (optional KRUN_DNS_PROXY for local cluster DNS forwarding)
krun cri serve \
  --socket /tmp/krun-cri.sock \
  --state-dir /tmp/krun-cri-state \
  --cidr 10.88.0.0/16 \
  --socket-mode 0660 \
  --max-log-size 10485760 \
  --max-log-files 5

# Inspect status or drive directly with standard Kubernetes crictl
krun cri status --socket /tmp/krun-cri.sock
crictl --runtime-endpoint unix:///tmp/krun-cri.sock version
crictl --runtime-endpoint unix:///tmp/krun-cri.sock pull alpine:3.20
crictl --runtime-endpoint unix:///tmp/krun-cri.sock stats

# Safely garbage-collect unreferenced images (never prunes in-use or in-flight images)
krun cri gc --state-dir /tmp/krun-cri-state
```

### 2. Standalone OCI Container Runtime (`krun oci`)

Supports OCI Distribution Spec v2 (HTTP/HTTPS TLS + RFC 6750 Bearer + credential-stripped CDN redirects + `curl -K -` stdin auth + multi-arch Image Index), pure-K `.tar.gz`/`.tar` multi-layer unpacking with PAX/GNU longname, hardlinks, `.wh.*`/`.wh..wh..opq` whiteouts, and cross-OS zero-HV `knix` execution:

```bash
krun oci spec --output config.json -- /bin/app
krun oci pull 127.0.0.1:5000/krun/demo:v1 --layout ./layout
krun oci unpack --layout ./layout --bundle ./bundle
krun oci create app-1 --bundle ./bundle
krun oci start app-1 --net online
krun oci run app-2 --image 127.0.0.1:5000/krun/demo:v1 --net online
```

### 3. AI Agent Sandboxes, Scientific Computing & SSH Agent

- **Official SDKs & Agent Integrations**: Native Pure-K (`sdks/k`), zero-dependency Python (`sdks/python`) & TypeScript (`sdks/typescript`) `krun-client` SDKs, [E2B Sandbox / Code Interpreter / HTTP Gateway](integrations/e2b/README.md), and [DeepSeek Harness](integrations/deepseek-harness/README.md).
- **Scientific Computing**: Read-only overlay packs (`--ro-block <pack>:/opt/krun/sci`), `MPLBACKEND=Agg`, and clamped `OMP_NUM_THREADS`/`OPENBLAS_NUM_THREADS`.
- **Fail-Closed SSH Agent & Enterprise Governance**: `--ssh-agent` allows only opcodes `11` (list) / `13` (sign) across Unix `AF_UNIX` and Windows Named Pipes (`\\.\pipe\...`), paired with `KRUN_POLICY_FILE`, HMAC-SHA256 bundle sealing (`KRUN_STRICT_BUNDLE=1`), and `krun.audit.v1` JSONL auditing.

---

## Security Boundaries & Formal Verification

Every pure domain invariant and critical concurrent lifecycle protocol is formally proved and verified with planted-mutant falsification:

| Verification Layer | Entrypoint | Proved Scope & Result | Mutants Caught |
| :--- | :--- | :--- | :---: |
| **Pure-K DDD Domain Contracts** | `tests/domain_contracts.k` | All **7/7** DDD domain modules PASS (`ALL_DDD_DOMAIN_CONTRACTS_PASSED`) | — |
| **CBMC Bounded Model Checking** | `tests/cbmc_proof/check.sh` | **18/18 CBMC proofs PASS** (`0` failed, **100.0% cover**): `net_policy`, `ssh_agent`, `enterprise_policy`, `protocol`, `elf64_header`, `handoff_and_ring`, `oci_runtime`, `sci_env`, `cri_fsm`, `cri_protobuf`, `cri_http2_grpc`, `cri_guards_ipam`, `cri_peer_acl`, `cri_log_rotation`, `cri_stream_token`, `cri_singleflight_gc`, `cri_port_proto_and_cni`, `cross_platform_boundaries` | **18/18 CAUGHT** |
| **C FFI Memory & UB Sanitizers** | `tests/cbmc_proof/abi_sanitizer_test.c` | **ASan + UBSan PASS** across macOS ARM64, Linux ARM64, and Linux x86_64 | — |
| **TLA+ / TLC Pod Net & Leases** | `tests/verify_port_lease.sh` | `PodPortLease.tla` (**3,334** states) + `PodRoute.tla` (**636** states), 0 deadlocks | **5/5 CAUGHT** (3 + 2) |
| **TLA+ / TLC Core Lifecycle Models** | `specs/tla/*.tla` (**15 total**) | **15/15 specs PASS** (`0` deadlocks, `0` queue left): `CriPodLifecycle`, `CriAsyncConcurrency` (193,117 states), `KrunZeroHvLifecycle` (317,896 states), `OciContainerLifecycle`, `PodPortLease`, `PodRoute`, `DshKrunLifecycle`, `SciPackOverlayLifecycle`, `SshAgentForwardLifecycle`, `E2bGatewayLifecycle`, `E2bSandboxLifecycle`, `BrokerLeaseReclaim`, `FuseBulkBarrier`, `FuseMetadataConcurrency`, `RootExt4OverlayLifecycle` | **18/18 CAUGHT** |

### Isolation & Platform Boundaries

- **Zero Host Fallback**: Every `krun run`, `krun-vm broker`, `krun oci`, and `krun cri` workload runs inside `knix`; `RuntimeReady` requires a live guest ELF exit probe, and `NetworkReady` requires verified TCP and UDP delivery between isolated probe endpoints.
- **Exclusive Supervision**: Each CRI gateway exclusively locks its state directory and CRI socket. Gateways launched by `k3s` confirm startup on a private pipe and exit cleanly when their parent disappears.
- **Pod Networking & DNS Scope**: Pod IP routes are scoped to a single gateway instance and loopback listeners stay private to each sandbox. `CRI DNSConfig` populates the container snapshot; setting `KRUN_DNS_PROXY=10.43.0.2:15353` on `krun cri serve` publishes UDP/53 on a virtual IPv4 outside the Pod CIDR forwarded to trusted operator loopback `127.0.0.1:15353`. Cross-host routing, guest DNS over TCP, and Windows CRI supervision remain out of scope for `v2.1`.

---

## Build & Test from Source

Requires the [K compiler (`klang` ≥ v0.5.0)](https://github.com/kense-labs/klang/releases), `zig` (0.14.0), sibling [`kcli`](https://github.com/kense-labs/kcli) (`../kcli`), and sibling [`knix`](https://github.com/kense-labs/knix) (`../knix`):

```bash
# Build native binaries + run domain contracts, probe check, knix/OCI/CRI/Pod-Net E2E
make all test

# Cross-compile Windows x64 & ARM64 PE32+ and export Linux C sources
make windows-x64 windows-arm64 linux-sources

# Run formal verification (18 CBMC proofs + 18 mutants + C FFI ASan/UBSan + TLA+ port/route proofs)
make proof

# Run the unified Cross-Platform Enterprise GA Gate
make ga-gate
```

## License

[MIT](LICENSE)
