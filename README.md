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

- **Zero hardware virtualization, ultra-small binaries**: Runs real Linux ELF workloads and OCI containers via zero-HV `knix` combined with OS-native isolation (macOS Seatbelt `sandbox_init`, Linux `seccomp-bpf`, Windows zero-cap AppContainer + Win32 `JobObject` + ConPTY). Native binaries compile to **~335 KB (`krun-vm`)** and **~145 KB (`krun`)**.
- **Sub-15 ms cold boot & sub-millisecond warm execution**: Cold boot P50 reaches **3.3 ms** (Linux ARM64) / **8.8 ms** (Linux x86_64) / **10.5 ms** (macOS ARM64) / **119.7 ms** (Windows 11 x64, zero WHP); warm execution runs at **0.01–0.43 ms P50**.
- **Full OCI Image & Container Runtime (`krun oci`)**: Supports OCI Distribution Spec v2 remote `pull` (HTTP/HTTPS + Bearer token auth + multi-arch OCI Image Index), pure-K `.tar.gz`/`.tar` multi-layer unpacking with `.wh.<name>` and `.wh..wh..opq` whiteouts, fail-closed SHA-256 blob verification, TAR/symlink escape rejection, and full container lifecycle (`spec`, `pull`, `unpack`, `create`, `start`, `run`, `state`, `kill`, `delete`, `list`).
- **DeepSeek Harness, E2B & Scientific Computing built in**: Drop-in single-process ephemeral broker (`--ephemeral --inline-workspace-io`), zero-dependency Python & TypeScript `krun-client` SDKs, [E2B Sandbox / Code Interpreter / HTTP Gateway](integrations/e2b/README.md) (`11.5 ms` sync sandbox boot, `4.69 ms` warm `run_code`), [DeepSeek Harness](integrations/deepseek-harness/README.md), and Scientific Computing (`--ro-block <pack>:/opt/krun/sci`, `MPLBACKEND=Agg`, clamped `OMP_NUM_THREADS`/`OPENBLAS_NUM_THREADS`).
- **Cross-platform fail-closed SSH Agent & enterprise governance**: Fail-closed SSH Agent forwarding (`--ssh-agent`, allowing only opcodes `11` list / `13` sign across Unix `AF_UNIX` and Windows named pipes `\\.\pipe\...` with structured audit logs), `KRUN_POLICY_FILE`, `krun.audit.v1` JSONL audit, hardlink/tamper/symlink bundle sealing, and `@<addr-file>` zero-downtime egress proxy hot-swap.
- **Clean DDD architecture & formal verification**: Strict Domain / Application / Infrastructure layering verified by **8 CBMC bounded model checks** (`0 / 936+` failed, `100%` cover, **8/8 planted mutants caught**) and **11 TLA+/TLC specs** (`0` deadlocks, `0` errors).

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

## Real-Hardware Performance

Measured on real hardware across all 4 target platforms (`tests/cross_platform_e2e.py` + `tests/oci_e2e.py`):

| Platform | Core + SSH + Sci + E2B/DSH E2E | OCI E2E | Cold Boot P50 | Warm Exec P50 (P99) | 4 MiB Preview | 10 MiB Workspace W / R |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **macOS ARM64** (Apple Silicon) | **21/21 PASS** | **6/6 PASS** | **10.46 ms** | **0.172 ms** (3.857 ms) | **2,202.6 MB/s** | **8,820.0 / 2,267.7 MB/s** |
| **Linux ARM64** (`aarch64`) | **22/22 PASS** (+ E2B Live **2/2**) | **6/6 PASS** | **3.33 ms** | **0.125 ms** (0.328 ms) | **526.0 MB/s** | **2,173.4 / 1,033.3 MB/s** |
| **Linux x86_64** (`x86_64`) | **22/22 PASS** | **6/6 PASS** | **8.80 ms** | **0.319 ms** (0.525 ms) | **569.0 MB/s** | **1,274.5 / 627.1 MB/s** |
| **Windows 11 x64** (zero WHP) | **22/22 PASS** | **6/6 PASS** | **119.68 ms** | **0.434 ms** (0.719 ms) | **500.6 MB/s** | **2,939.3 / 646.0 MB/s** |

## Formal Verification

| Suite | Entrypoint | Verified Result | Planted Mutants |
| :--- | :--- | :--- | :---: |
| **Pure-K Domain Contracts** | `tests/domain_contracts.k` | All 6 DDD domain modules PASS | — |
| **CBMC Bounded Model Checking** | `tests/cbmc_proof/check.sh` | **8/8 proofs PASS** (`0` failed, **100.0% cover**) — net firewall, SSH agent, enterprise policy, protocol/h1, ELF64 header, handoff/ring, OCI runtime/image ref, Sci-Pack env | **8/8 CAUGHT** |
| **TLA+ / TLC Model Checking** | `specs/tla/*.tla` | **11/11 specs PASS** (`0` deadlocks, `0` queue left) — `KrunZeroHvLifecycle` (317,896 states), `OciContainerLifecycle`, `DshKrunLifecycle`, `SciPackOverlayLifecycle`, `SshAgentForwardLifecycle`, `E2bGatewayLifecycle`, `E2bSandboxLifecycle`, `BrokerLeaseReclaim`, `FuseBulkBarrier`, `FuseMetadataConcurrency`, `RootExt4OverlayLifecycle` | **8/8 CAUGHT** (5 KRun + 3 OCI) |

## Build and Test

```bash
# Build native binaries + cross-compile Windows x64 + export Linux C sources
make all test windows-x64 linux-sources

# Run CBMC formal verification (8 proofs + 8 planted mutants)
make proof

# Run OCI E2E (including local OCI Registry v2 pull & run --image)
python3 tests/oci_e2e.py --krun build/krun --knix /path/to/knix

# Run full cross-platform E2E (Core + SSH + Sci + E2B/DSH)
python3 tests/cross_platform_e2e.py --krun build/krun --krun-vm build/krun-vm --knix /path/to/knix

# Run SDK, DeepSeek Harness & E2B test suites
PYTHONPATH=sdks/python python3 -m unittest discover -s sdks/python/tests -v
node --test sdks/typescript/test/sdk.test.mjs
node --test integrations/deepseek-harness/test/plugin.test.mjs
PYTHONPATH=integrations/e2b/python:sdks/python python3 -m unittest discover -s integrations/e2b/python/tests -v
node --test integrations/e2b/typescript/test/unit.test.mjs integrations/e2b/typescript/test/gateway.test.mjs
```

## License

[MIT](LICENSE)
