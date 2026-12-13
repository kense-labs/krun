<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kense-mark-dark.svg">
  <img src="docs/logo/kense-mark-light.svg" alt="Kense mark for krun" width="96" height="96">
</picture>

# krun

[![Version](https://img.shields.io/badge/release-v2.0.0--k-0A7E3A.svg)](CHANGELOG.md)
[![CI](https://img.shields.io/badge/CI-Pure--K%20DDD-blue.svg)](.github/workflows/ci.yml)
[![Formal Verification](https://img.shields.io/badge/Formal%20Verification-CBMC%20%2B%20TLA%2B-brightgreen.svg)](.github/workflows/formal-verify.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Language](https://img.shields.io/badge/language-Pure%20K-7B3FE4.svg)](Makefile)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20ARM64%20%7C%20Linux%20ARM64%20%7C%20Linux%20x86__64%20%7C%20Windows%2011%20x64-394DF2.svg)](#real-hardware-performance)

English · [简体中文](README.zh-CN.md)

[Highlights](#highlights) · [Quick Start](#quick-start) · [OCI Runtime](#oci-container-runtime) · [DDD Architecture](#ddd-architecture) · [Real-Hardware Performance](#real-hardware-performance) · [Formal Verification](#formal-verification) · [Build & Test](#build-and-test)

**Zero-Hypervisor, Pure-K sandbox and OCI container runtime** built on **`knix`** for **macOS Apple Silicon**, **Linux ARM64**, **Linux x86_64**, and **Windows 11 x64** — with **zero KVM / HVF / WHP hardware virtualization dependency**, **zero Docker Desktop**, **zero WSL**, and **zero Rust/Cargo dependencies**.

## Highlights

- **Zero hardware virtualization, ultra-small binaries**: Runs real Linux ELF workloads and OCI containers via zero-HV `knix` combined with OS-native isolation (macOS Seatbelt `sandbox_init`, Linux `seccomp-bpf` + `PR_SET_NO_NEW_PRIVS`, Windows zero-cap AppContainer + Win32 `JobObject` + `CreateRestrictedToken` + ConPTY) on both `broker_exec` and `session_open`. Native binaries compile to **~335 KB (`krun-vm`)** and **~145 KB (`krun`)**, with **Windows ARM64 PE32+** cross-build support.
- **Sub-15 ms cold boot & sub-millisecond warm execution**: Cold boot P50 reaches **2.2 ms** (`xplat`) / **7.9 ms** (L7-SLO, Linux ARM64), **6.7 ms** (`xplat`) / **12.9 ms** (L7-SLO, Linux x86_64), **10.6 ms** (macOS ARM64), and **179.5 ms** (Windows 11 x64, zero WHP); warm execution runs at **0.01–0.48 ms P50**, with zero-fork `guestTools` discovery in `ready` and real kernel `wait4` / `GetProcessTimes` + `JobObject` resource accounting.
- **Full OCI Image & Container Runtime (`krun oci`)**: Supports OCI Distribution Spec v2 remote `pull` (HTTP/HTTPS + RFC 6750 `401 WWW-Authenticate: Bearer` dynamic negotiation + `curl -K -` stdin credentials with zero argv leak + multi-arch OCI Image Index), pure-K `.tar.gz`/`.tar` multi-layer unpacking with `.wh.<name>` and `.wh..wh..opq` whiteouts, fail-closed SHA-256 blob verification, TAR/symlink escape rejection, and full cross-OS container lifecycle (`spec`, `pull`, `unpack`, `create`, `start` incl. `-d`/`--detach` on Linux/macOS/Windows, `run`, `state`, `kill`, `delete`, `list`).
- **DeepSeek Harness, E2B & Scientific Computing built in**: Drop-in single-process ephemeral broker (`--ephemeral --inline-workspace-io`), zero-dependency Python & TypeScript `krun-client` SDKs, [E2B Sandbox / Code Interpreter / HTTP Gateway](integrations/e2b/README.md), [DeepSeek Harness](integrations/deepseek-harness/README.md), and Scientific Computing (`--ro-block <pack>:/opt/krun/sci`, `MPLBACKEND=Agg`, clamped `OMP_NUM_THREADS`/`OPENBLAS_NUM_THREADS`).
- **Cross-platform fail-closed SSH Agent & enterprise governance**: Fail-closed SSH Agent forwarding (`--ssh-agent`, allowing only opcodes `11` list / `13` sign across Unix `AF_UNIX` and Windows named pipes `\\.\pipe\...` with structured audit logs), `KRUN_POLICY_FILE`, `krun.audit.v1` JSONL audit, HMAC-SHA256 signed bundle sealing (`KRUN_BUNDLE_SIGNING_KEY`, constant-time verify, `KRUN_STRICT_BUNDLE=1`), ext4/xfs stale AF_UNIX inode-pinning, and multi-VM collision-free `@<addr-file>` zero-downtime egress proxy hot-swap.
- **Clean DDD architecture, 97.78% 3-OS `.k` coverage & formal verification**: Strict Domain / Application / Infrastructure layering verified by **8 CBMC bounded model checks** (`0` failed, `100%` cover, **8/8 planted mutants caught**), **C FFI ASan + UBSan** across macOS ARM64 / Linux ARM64 / Linux x86_64, and **11 TLA+/TLC specs** (`0` deadlocks, `0` errors), with **100.0% coverage across all 6 DDD domain files**.

## Quick Start

```bash
# 1. Build Pure-K `krun` and `krun-vm`
make all test

# 2. Verify zero-HV readiness
./build/krun doctor
./build/krun-vm native-probe --diagnostics

# 3. Run an isolated command
./build/krun run -- printf 'hello from krun\n'

# 4. Run a warm ephemeral broker session (used by E2B & DeepSeek Harness)
./build/krun-vm machine broker --name demo --start --ephemeral --inline-workspace-io --net --block-private
```

## OCI Container Runtime

```bash
# Generate an OCI Runtime Spec v1.0.2 config.json
./build/krun oci spec --output config.json -- /bin/app

# Pull an OCI image from a Registry v2 endpoint into a verified local OCI Image Layout
./build/krun oci pull 127.0.0.1:5000/krun/demo:v1 --layout ./layout

# Unpack multi-layer .tar.gz/.tar OCI layout (with .wh.* & .wh..wh..opq whiteouts) into a bundle
./build/krun oci unpack --layout ./layout --bundle ./bundle

# Full OCI lifecycle
./build/krun oci create app-1 --bundle ./bundle
./build/krun oci state app-1
./build/krun oci start app-1 --net online
./build/krun oci list
./build/krun oci delete app-1

# One-shot pull/unpack + execute + auto-cleanup
./build/krun oci run app-2 --image 127.0.0.1:5000/krun/demo:v1 --net online
```

## DDD Architecture

See [`docs/architecture.md`](docs/architecture.md) for full details.

```text
cmd/
  krun.k                      # Thin CLI entrypoint (doctor, serve, call, run, oci)
  krun_vm.k                   # Thin VM/Broker entrypoint (machine, broker, wsio, sparse, bundle, oci)
src/
  krun_core.k                 # Module root
  domain/                     # Pure domain logic (zero OS/IO; 100% CBMC-verified)
    net_policy.k              # IPv4/IPv6 egress firewall, network modes, preview port guard
    policy.k                  # Enterprise policy, cross-OS path prefix & FUSE token guards
    protocol.k                # Broker framing, h1 env codec, ELF64 header, handoff FSM, ring buffer
    ssh_agent.k               # Fail-closed SSH Agent opcode allowlist & endpoint validator
    oci.k                     # OCI lifecycle FSM, container ID, digest, image ref, TAR/whiteout & symlink guards
    sci_env.k                 # Scientific computing thread bounds & --ro-block spec parser
  application/                # Use-case orchestration services
    broker.k                  # krun.broker.v1 pool, PTY, services, SSH proxy, Sci-Pack env, egress relay
    oci_runtime.k             # OCI runtime lifecycle & zero-HV knix container launcher
    control_plane.k           # Control server/client (`serve`/`call`), doctor, support-bundle, unified `run`
    wsio.k                    # Dynamic workspace lease server & transport-dir overlap guard
  infrastructure/             # OS ABI, storage, archives, registry & knix adapters
    abi_gen.k                 # Zero-dep C shims (Seatbelt/CC_SHA256, seccomp/libcrypto, AppContainer/BCrypt/NTFS sparse)
    posix.k                   # Cross-platform FFI bindings, arch-aware knix discovery, IPC
    machine_store.k           # Machine aggregate persistence & krun.audit.v1 JSONL audit
    bundle_store.k            # Deterministic SHA-256 bundle seal & tamper/hardlink/symlink checks
    sparse.k                  # Pure-K RFC 1952/1951 Gzip/DEFLATE sparse & in-memory decompressor
    oci_store.k               # Pure-K OCI Distribution v2 client, TAR/TAR.GZ unpacker, whiteout & state store
```

## Real-Hardware Performance & GA Gate Matrix

Measured on real hardware across all 4 target platforms via the unified Enterprise GA gate (`tests/ga_gate.py`, **247 / 247 E2E PASS = 100.0%, 0 FAIL**; 3-OS merged `.k` source-line coverage **97.78% [4,795/4,904]**, 6/6 DDD domain files **100.0%**):

| Platform (Real Hardware) | Unified GA Gate | Total E2E | Cold Boot P50 | Warm Exec P50 (P99) | 4 MiB Preview | 10 MiB Workspace W / R |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Linux x86_64** (`6.8.0`) | **7/7 PASS** + **9/9 L7-SLO** + ASan/UBSan | **75/75 (100%)** | **6.7 ms** (L7: 12.9 ms) | **0.05 ms** (0.07 ms) | **651.2 MB/s** | **2,200.2 / 776.2 MB/s** |
| **Linux ARM64** (`aarch64`) | **7/7 PASS** + **9/9 L7-SLO** + ASan/UBSan | **75/75 (100%)** | **2.2 ms** (L7: 7.9 ms) | **0.01 ms** (0.02 ms) | **1,977.1 MB/s** | **5,216.6 / 2,050.4 MB/s** |
| **macOS ARM64** (Apple Silicon) | **8/8 PASS** + CBMC + ASan/UBSan | **48/48 (100%)** | **10.6 ms** | **0.08 ms** (0.20 ms) | **2,225.6 MB/s** | **9,673.5 / 1,868.6 MB/s** |
| **Windows 11 x64** (zero WHP) | **10/10 PASS** (incl. TS/DSH/E2B) | **49/49 (100%)** | **179.5 ms** | **0.48 ms** (0.69 ms) | **702.7 MB/s** | **2,854.1 / 647.0 MB/s** |

### Zero-HV Isolation Boundaries

- **Strong multi-tenant isolation**: Executed via **`knix` Path 1a / OCI** (Linux `ptrace`+seccomp+`linux_net`, macOS `(deny default)` Seatbelt, Windows zero-capability AppContainer) and **Linux Path 1b** (dynamic ELF inside `knix` with strict W^X).
- **Host-process fallback (Path 2 & `session_open`)**: Enforces fail-closed Linux `seccomp-bpf` (`offline` blocks `connect`/`sendto`/`sendmsg`/`sendmmsg`), fail-closed macOS Seatbelt (denies `~/.ssh`/`.aws`/`.gnupg`/`.kube`/`.config/gcloud` reads, denies host writes outside authorized paths, enforces `offline`/`loopback`/DoT-853), and Windows `JobObject` + `JOBOBJECT_BASIC_UI_RESTRICTIONS` + `CreateRestrictedToken`. For untrusted multi-tenant workloads on macOS/Windows, run ELF/OCI containers via `knix` rather than native host binaries.
- **Known platform constraints**: Windows OCI rootfs directories mount read-only; Windows Session 0 (non-interactive SSH/services) uses pipe sessions instead of ConPTY; `knix` enforces strict W^X (workloads requiring RWX JIT pages are rejected).

## Formal Verification

| Suite | Entrypoint | Verified Result | Planted Mutants |
| :--- | :--- | :--- | :---: |
| **Pure-K Domain Contracts** | `tests/domain_contracts.k` | All 6 DDD domain modules PASS | — |
| **CBMC + C FFI ASan/UBSan** | `tests/cbmc_proof/check.sh` | **8/8 CBMC proofs PASS** (`0` failed, **100.0% cover**) + `abi_sanitizer_test` **ASan/UBSan PASS** (macOS ARM64, Linux ARM64, Linux x86_64) | **8/8 CAUGHT** |
| **TLA+ / TLC Model Checking** | `specs/tla/*.tla` | **11/11 specs PASS** (`0` deadlocks, `0` queue left) — `KrunZeroHvLifecycle` (317,896 states), `OciContainerLifecycle`, `DshKrunLifecycle`, `SciPackOverlayLifecycle`, `SshAgentForwardLifecycle`, `E2bGatewayLifecycle`, `E2bSandboxLifecycle`, `BrokerLeaseReclaim`, `FuseBulkBarrier`, `FuseMetadataConcurrency`, `RootExt4OverlayLifecycle` | **8/8 CAUGHT** (5 KRun + 3 OCI) |

## Build and Test

```bash
# Build native binaries + cross-compile Windows x64 & ARM64 PE32+ + export Linux C sources
make all test windows-x64 windows-arm64 linux-sources

# Run CBMC formal verification (8 proofs + 8 planted mutants) + C FFI ASan/UBSan
make proof

# Run the unified Cross-Platform Enterprise GA Gate (SDKs + E2B + DSH + CBMC/ASan + C01-C12 + OCI + T01-T22 + E2E/Chaos/SLO)
make ga-gate
```

## License

[MIT](LICENSE)
