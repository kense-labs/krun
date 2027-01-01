<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kense-mark-dark.svg">
  <img src="docs/logo/kense-mark-light.svg" alt="Kense mark for krun" width="96" height="96">
</picture>

# krun

[![Release](https://img.shields.io/badge/release-v2.2.0-0A7E3A.svg)](https://github.com/kense-labs/krun/releases/tag/v2.2.0)
[![CI](https://img.shields.io/badge/CI-4--Platform%20Pure--K-blue.svg)](.github/workflows/ci.yml)
[![Formal Verification](https://img.shields.io/badge/Formal%20Verification-27%20CBMC%20%2B%2021%20TLA%2B-brightgreen.svg)](.github/workflows/formal-verify.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Language](https://img.shields.io/badge/language-100%25%20Pure%20K-7B3FE4.svg)](Makefile)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20ARM64%20%7C%20Linux%20ARM64%20%7C%20Linux%20x86__64%20%7C%20Windows%20x64%2FARM64-394DF2.svg)](#benchmarks--real-hardware-ga-matrix)

English · [简体中文](README.zh-CN.md)

[Why krun](#why-krun) · [Benchmarks](#benchmarks--real-hardware-ga-matrix) · [Quick Start](#install--quick-start) · [Architecture](#architecture) · [Usage Guides](#usage-guides) · [Security & Formal Verification](#security-boundaries--formal-verification) · [Build from Source](#build--test-from-source)

**`krun`** is a **100% Pure-K, zero-hypervisor (`knix`)** AI Agent sandbox, OCI container engine, and Kubernetes CRI v1 / K3s runtime — running standard Linux ELF workloads on **macOS ARM64, Linux ARM64, Linux x86_64, and Windows 11 x64** with **zero Docker Desktop, zero WSL, zero KVM/HVF/WHP dependency, and zero host-execution fallback**, checked with **27 CBMC proofs + 31 mutants**, **21 TLA+ specs + 27+ mutants**, and **native `k verify` contracts**.

---

## Why krun

| Capability | `krun v2.2` (Pure K + `knix`) | Traditional VM / Docker Desktop |
| :--- | :--- | :--- |
| **Hardware Virtualization** | **None required** (runs inside nested clouds, CI runners, unprivileged desktops) | Requires KVM / HVF / WHP / WSL2 |
| **Execution Boundary** | **100% `knix` Linux ELF mediation** (zero host fallback; identical semantics across OSes) | OS-divergent VM wrappers or host root daemons |
| **Cold Boot & Warm Exec** | **2.49 ms** Linux ARM64 / **11.36 ms** macOS / **12.84 ms** Linux x64 cold boot · **1.17–1.87 ms** warm exec · **0.30–0.38 ms** CRI `Status` P99 | 200 ms – 2 s VM boot |
| **Pod Networking** | Unprivileged virtual TCP/UDP Pod routing (`knix --net pod:<route>`) + DNS proxy | Root bridge/iptables/veth or VM NAT stack |
| **Kubernetes Conformance** | Powers pure-K [`k3s`](https://github.com/kense-labs/k3s) passing **462 / 462 (100%)** official Kubernetes v1.37.3 CNCF Conformance (`433` parallel + `29` `[Serial]`) | Requires containerd + runc + rootful Linux CNI |
| **Binary Footprint** | **~904 KB** `krun` · **~686 KB** `krun-vm` · **0** Rust/Go/gRPC/Protobuf deps | 50–300+ MB daemon stacks |
| **Formal Assurance** | **27/27 CBMC + 31/31 mutants**, **21/21 TLA+/TLC + 27+ mutants**, **native `k verify`**, **3-OS ASan/UBSan** | Unit tests only |

---

## Benchmarks & Real-Hardware GA Matrix

Every `v2.2.0` metric below was measured on real hardware/VMs across all 4 GA platforms with the 4-slot `KNIXW1` warm worker pool enabled (macOS ARM64 warm broker exec sped up **7.0×** `8.27 -> 1.17 ms` and 100-job burst **3.0×** `180.7 -> 60.5 ms` vs `v2.1.0`):

| Platform | GA Status | Cold Boot (P50) | Warm Exec / 100-Burst / CRI Latency | Data Plane Throughput | Resource & Soak Hygiene |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **macOS Apple Silicon** (`darwin-arm64`) | **GA (14/14)** | **11.36 ms** | Warm broker **1.174 ms** · 100-burst **60.51 ms** · CRI `Status` P99 **0.35 ms** | 4 MiB Preview **1,413.4 MB/s** · 10 MiB WS W/R **8,584 / 1,949 MB/s** | 500-exec soak: FDs `5 -> 5`, RSS Δ **+0.3 MiB** · ASan/UBSan PASS |
| **Linux x86_64** (`linux-x86_64`, bare-metal Ubuntu 24.04) | **GA (10/10)** | **12.84 ms** | Static ELF **7.65 ms** · `/bin/echo` **11.03 ms** · 100-burst **145.86 ms** · CRI `Status` P99 **0.38 ms** | 10 MiB WS W/R **1,325 / 698 MB/s** · `T01–T22`, `C01–C12`, `OCI 6/6`, `CRI Chaos 9/9` | 500-exec soak: FDs `5 -> 5`, RSS Δ **+0.0 MiB** · 20× Hard-Kill **20/20** |
| **Linux ARM64** (`linux-aarch64`, Ubuntu 26.04) | **GA (7/7)** | **2.49 ms** | Static ELF **1.76 ms** · 67 KB glibc dyn **1.87 ms** · 11 MiB `uutils echo` **15.49 ms** · CRI `Status` P99 **0.30 ms** | 4 MiB Preview **842.5 MB/s** · 10 MiB WS W/R **5,976 / 2,006 MB/s** | 500-exec soak: FDs `5 -> 5`, RSS Δ **+0.1 MiB** · `T01–T22`, `C01–C12`, `CRI Chaos 9/9` |
| **Windows 11 x64** (`windows-x86_64`, bare-metal) | **GA (22/22 + 6/6)** | **142.63 ms** | Warm broker **13.72 ms** · `doctor` auto-discovery, `OCI 6/6`, `T01–T22` | 4 MiB Preview **350.5 MB/s** · 10 MiB WS W/R **2,905 / 622 MB/s** · NTFS Sparse **128 KiB** | AppContainer + Win32 JobObject + ConPTY · `powershell/wsl Δ=0` |
| **Windows ARM64** (`windows-aarch64`) | **PE32+ Release** | — | Cross-compiled `krun.exe` & `krun-vm.exe` (0 K warnings) with SHA-256 + `krun.sbom.v1` | — | Automated in GitHub Actions Release |

---

## Install & Quick Start

### Option 1: Download Prebuilt `v2.2.0` Release Binaries (Zero-Config, `knix` Included)

Download the signed, SLSA-attested, SHA-256 checksummed archive (with `krun`, `krun-vm`, bundled `knix` on all 4 GA platforms, and `krun.sbom.v1`) from [GitHub Releases (`v2.2.0`)](https://github.com/kense-labs/krun/releases/tag/v2.2.0) for `darwin-arm64`, `linux-x86_64`, `linux-aarch64`, `windows-x86_64`, or `windows-aarch64`:

```bash
# Example: macOS Apple Silicon (replace platform for linux-x86_64 / linux-aarch64)
curl -fsSLO https://github.com/kense-labs/krun/releases/download/v2.2.0/krun-v2.2.0-darwin-arm64.tar.gz
tar xzf krun-v2.2.0-darwin-arm64.tar.gz
export PATH="$PWD/krun-v2.2.0-darwin-arm64/bin:$PATH"
```

### Option 2: Run in 30 Seconds

```bash
# 1. Verify version & zero-config knix discovery
krun version
krun doctor

# 2. Execute a Linux ELF binary inside zero-HV knix (zero host fallback)
krun run -- /bin/echo "hello from krun v2.2"    # on Linux (or pass any Linux ELF on macOS/Windows)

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
  domain/                     # Pure domain layer (zero OS/IO; 21/21 CBMC proofs, 100% cover)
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
| **CBMC Bounded Model Checking** | `tests/cbmc_proof/check.sh` | **23/23 CBMC proofs PASS** (`0` failed, **100.0% cover**): `net_policy`, `ssh_agent`, `enterprise_policy`, `protocol`, `elf64_header`, `handoff_and_ring`, `oci_runtime`, `sci_env`, `cri_fsm`, `cri_protobuf`, `cri_http2_grpc`, `cri_guards_ipam`, `cri_peer_acl`, `cri_log_rotation`, `cri_stream_token`, `cri_singleflight_gc`, `cri_port_proto_and_cni`, `cross_platform_boundaries`, `oci_shebang`, `domain_hardening_guards`, `oci_digest_and_bearer`, `lifecycle_invariants`, `dynamic_egress_grant` | **25/25 CAUGHT** |
| **C FFI Memory & UB Sanitizers** | `tests/cbmc_proof/abi_sanitizer_test.c` | **ASan + UBSan PASS** across macOS ARM64, Linux ARM64, and Linux x86_64 | — |
| **TLA+ / TLC CriStreamBuffer** | `tests/verify_port_lease.sh` | 294 states. Checks bounds, readable prefixes and slot reuse with two streams of two bytes each. | **3/3 CAUGHT** |
| **TLA+ / TLC PullLifetime** | `tests/verify_port_lease.sh` | 16 states. A client disconnect preserves shared work. Gateway exit eventually releases the worker and helper under fair polling and reaping. | **4/4 CAUGHT** |
| **TLA+ / TLC Pod Net & Leases** | `tests/verify_port_lease.sh` | `PodPortLease.tla` (**3,334** states) + `PodRoute.tla` (**636** states), 0 deadlocks | **5/5 CAUGHT** (3 + 2) |
| **TLA+ / TLC Core Lifecycle Models** | `specs/tla/*.tla` (**19 total**) | **19/19 specs PASS** (`0` deadlocks, `0` queue left): `BrokerFateSharing`, `CriPodLifecycle`, `CriAsyncConcurrency` (193,117 states), `KrunZeroHvLifecycle` (317,896 states), `OciContainerLifecycle`, `PodPortLease`, `PodRoute`, `PullLifetime`, `DshKrunLifecycle`, `SciPackOverlayLifecycle`, `SshAgentForwardLifecycle`, `E2bGatewayLifecycle`, `E2bSandboxLifecycle`, `BrokerLeaseReclaim`, `FuseBulkBarrier`, `FuseMetadataConcurrency`, `RootExt4OverlayLifecycle`, `KnixWarmPool`, `CriStreamBuffer` | **15/15 CAUGHT** |

### Isolation & Platform Boundaries

- **Zero Host Fallback**: Every `krun run`, `krun-vm broker`, `krun oci`, and `krun cri` workload runs inside `knix`; `RuntimeReady` requires a live guest ELF exit probe, and `NetworkReady` requires verified TCP and UDP delivery between isolated probe endpoints.
- **Exclusive Supervision**: Each CRI gateway exclusively locks its state directory and CRI socket. Gateways launched by `k3s` confirm startup on a private pipe and exit cleanly when their parent disappears.
- **Pod Networking & DNS Scope**: Pod IP routes are scoped to a single gateway instance and loopback listeners stay private to each sandbox. `CRI DNSConfig` populates the container snapshot; setting `KRUN_DNS_PROXY=10.43.0.2:15353` on `krun cri serve` publishes UDP/53 on a virtual IPv4 outside the Pod CIDR forwarded to trusted operator loopback `127.0.0.1:15353`. Cross-host routing, guest DNS over TCP, and Windows CRI supervision remain out of scope for `v2.2`.

---

## Build & Test from Source

Use [K 0.9.6 or later](https://github.com/kense-labs/klang/releases), Zig 0.16.0 and a native C compiler. The first step downloads the locked `kcli` into K's package cache. Subsequent builds work offline. For end-to-end tests, use the same [knix](https://github.com/kense-labs/knix) commit as CI and release builds.

```bash
make deps
make all

# Assumes ../knix is unused. Use a separate checkout if you already have local changes.
git clone https://github.com/kense-labs/knix.git ../knix
git -C ../knix checkout --detach 347b6828337a81492a76d2e83cc8e2d50b6e1c66
(cd ../knix && k install --locked && make build)

# Build native binaries + run domain contracts, probe check, knix/OCI/CRI/Pod-Net E2E
make test

# Cross-compile Windows x64 & ARM64 PE32+ and export Linux C sources
make windows-x64 windows-arm64 linux-sources

# Run formal verification (23 CBMC proofs + 25 mutants + C FFI ASan/UBSan + TLA+ port/route/pool/stream proofs)
make proof

# Run the unified Cross-Platform Enterprise GA Gate
make ga-gate
```

## License

[MIT](LICENSE)
