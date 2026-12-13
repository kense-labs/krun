# krun v2.0 Pure-K DDD Architecture

`krun` is structured strictly along Domain-Driven Design (DDD) boundaries in Pure K, backed by the zero-hardware-virtualization `knix` execution engine.

## Layer Boundaries

1. **Domain Layer (`src/domain/`) — Pure, Deterministic, CBMC-Verified**
   - Zero `os`, `net`, or `infrastructure` imports.
   - Contains value objects, policy evaluators, parsers, and finite state machines:
     - `net_policy.k`: IPv4/IPv6 CIDR egress firewall, network mode parser, preview port security guard.
     - `policy.k`: Enterprise policy flags/verdicts, cross-platform host mount prefix matching, lease/machine name & FUSE token validation.
     - `protocol.k`: `krun.broker.v1` frame length bounds, `h1` hex-env codec, static ELF64 header validator, control-plane handoff FSM, service-log ring buffer accounting.
     - `ssh_agent.k`: Fail-closed SSH Agent opcode allowlist (`11` list, `13` sign) and Unix/Windows endpoint validation.
     - `oci.k`: OCI container lifecycle FSM (`Creating -> Created -> Running -> Stopped -> Deleted`), container ID / OCI version / SHA-256 digest / image ref validators, TAR path & whiteout (`.wh.*`, `.wh..wh..opq`) classifier, symlink rootfs escape check, mount destination guard.
     - `sci_env.k`: Scientific computing thread clamping (`[1, 64]`) and `--ro-block` spec parser.
   - Every zero-alloc invariant is extracted directly from K-generated C and verified by CBMC (`tests/cbmc_proof/check.sh`, 8/8 proofs + 8/8 planted mutants).

2. **Application Layer (`src/application/`) — Use-Case Orchestration**
   - `broker.k`: Warm `krun.broker.v1` pool, ephemeral single-process boot (`--ephemeral --inline-workspace-io`), PTY sessions, managed services (256 KiB ring buffer), dynamic workspace mounts, fail-closed SSH Agent proxy & audit, scientific computing env/overlay injection, and `127.0.0.1:4056` `@<addr-file>` egress relay.
   - `oci_runtime.k`: Full OCI runtime commands (`spec`, `pull`, `unpack`, `create`, `start`, `run`, `state`, `kill`, `delete`, `list`) executing container rootfs/ELFs through zero-HV `knix`.
   - `control_plane.k`: `serve`/`call` JSON-RPC daemon, `doctor`, `support-bundle`, and unified `krun run`.
   - `wsio.k`: Dynamic workspace lease server (`native-workspace-io`) with transport-directory overlap guard and Unix `(dev, inode)` socket pinning.

3. **Infrastructure Layer (`src/infrastructure/`) — OS ABI, Storage, Wire Formats**
   - `abi_gen.k` & `posix.k`: Zero-dependency C shims for macOS (Seatbelt + `CC_SHA256`), Linux (`seccomp-bpf` + dynamic `libcrypto` HW SHA-256 with inline C fallback), and Windows (zero-cap AppContainer + `BCryptHash` + `JobObject` + ConPTY + NTFS `FSCTL_SET_SPARSE`), plus arch-aware `knix` binary discovery.
   - `machine_store.k` & `bundle_store.k`: Atomic `machine.json` persistence, `krun.audit.v1` JSONL audit trail, deterministic bundle sealing & 1-byte tamper / hardlink / symlink escape verification.
   - `sparse.k`: Pure-K RFC 1952/1951 Gzip/DEFLATE streaming sparse unpacker & in-memory decompressor.
   - `oci_store.k`: Pure-K OCI Distribution Spec v2 Registry pull client (loopback HTTP/1.1 + HTTPS/Bearer + multi-arch Image Index + fail-closed SHA-256 blob verification), POSIX ustar/PAX TAR + `.tar.gz` extractor, whiteout engine, and OCI `config.json`/`state.json` persistence.

4. **CLI Entrypoints (`cmd/`)**
   - `cmd/krun.k` and `cmd/krun_vm.k` are thin CLI dispatchers delegating all logic to `src/application/` and `src/infrastructure/`.
