# krun v2.2 Pure-K DDD Architecture

krun owns workload lifecycle. knix executes Linux guest code on every host platform.

## Layer Boundaries

1. **Domain Layer (`src/domain/`) — Pure, Deterministic, CBMC-Verified**
   - Zero `os`, `net`, or `infrastructure` imports.
   - Contains value objects, policy evaluators, wire codecs, and finite state machines:
     - `net_policy.k`: IPv4/IPv6 CIDR egress firewall, network mode parser, preview port security guard.
     - `policy.k`: Enterprise policy flags/verdicts, cross-platform host mount prefix matching, lease/machine name & FUSE token validation.
     - `protocol.k`: `krun.broker.v1` frame length bounds, `h1` hex-env codec, static ELF64 header validator, control-plane handoff FSM, service-log ring buffer accounting.
     - `ssh_agent.k`: Fail-closed SSH Agent opcode allowlist (`11` list, `13` sign) and Unix/Windows endpoint validation.
     - `oci.k`: OCI container lifecycle FSM (`Creating -> Created -> Running -> Stopped -> Deleted`), container ID / OCI version / SHA-256 digest / image ref validators, TAR path & whiteout (`.wh.*`, `.wh..wh..opq`) classifier, symlink rootfs escape check, mount destination guard.
     - `sci_env.k`: Scientific computing thread clamping (`[1, 64]`) and `--ro-block` spec parser.
     - cri.k owns lifecycle rules. sdks/k/wire.k implements protobuf and HTTP/2 framing.
   - Every pure invariant is extracted directly from K-generated C and verified by CBMC (`tests/cbmc_proof/check.sh`: **23/23 proofs, 100% cover, 25/25 planted mutants caught**).

2. **Application Layer (`src/application/`) — Use-Case Orchestration**
   - `broker.k`: Warm `krun.broker.v1` pool, ephemeral single-process boot (`--ephemeral --inline-workspace-io`), PTY sessions, managed services (256 KiB ring buffer), dynamic workspace mounts, fail-closed SSH Agent proxy & audit, scientific computing env/overlay injection, and `127.0.0.1:4056` `@<addr-file>` egress relay.
   - `oci_runtime.k`: Full OCI runtime commands (`spec`, `pull`, `unpack`, `create`, `start`, `run`, `state`, `kill`, `delete`, `list`) executing container rootfs/ELFs through `knix` on Linux and macOS.
   - cri_gateway.k implements CRI v1 RuntimeService and ImageService.
   - `control_plane.k`: `serve`/`call` JSON-RPC daemon, `doctor`, `support-bundle`, and unified `krun run`.
   - `wsio.k`: Dynamic workspace lease server (`native-workspace-io`) with transport-directory overlap guard and Unix `(dev, inode)` socket pinning.

3. **Infrastructure Layer (`src/infrastructure/`) — OS ABI, Kernel Isolation, Wire Transports & Storage**
   - `abi_gen.k` (+ Pure-K `abi_unix.k` & `abi_windows.k`) and `posix.k` expose OS primitives.
   - knix_session.k manages private snapshots, guest startup, logs and completion.
   - cri_net.k manages local Pod routes keyed by network, IP and sandbox generation. Public listeners accept cross-Pod traffic within the instance. Loopback listeners stay private.
   - cri_store.k persists sandbox and container records and processes exit files.
   - `cri_stream.k`: Pure-K RFC 6455 WebSocket `v5.channel.k8s.io` server (SHA-1/Base64 handshake, CSPRNG single-use TTL tokens, PTY `Exec` + `TIOCSWINSZ` resize, `Attach`, `PortForward`).
   - `machine_store.k` & `bundle_store.k`: Atomic `machine.json` persistence, `krun.audit.v1` JSONL audit trail, deterministic HMAC/SHA-256 bundle sealing & tamper/hardlink/symlink escape verification.
   - `sparse.k`: Pure-K RFC 1952/1951 Gzip/DEFLATE streaming sparse unpacker & in-memory decompressor.
   - `oci_store.k`: Pure-K OCI Distribution Spec v2 Registry pull client (TLS/Bearer/credential-stripped redirects/multi-arch Image Index/SHA-256 verification), POSIX ustar/PAX/GNU TAR + `.tar.gz` extractor, hardlinks, whiteout engine, and OCI `config.json`/`state.json` persistence.

4. **Inbound Adapters Layer (`src/adapters/`) — Protocol Transport Entrypoints**
   - `cri_transport.k`: Pure-K HTTP/2 (`h2c`) gRPC transport, `SO_PEERCRED`/`getpeereid` local peer checks, async worker orchestration, and `KRUN_DNS_PROXY` startup delegating cleanly to `application.cri_gateway` (zero cross-layer exceptions in `tests/architecture.py`).

5. **CLI Entrypoints (`cmd/`)**
   - `cmd/krun.k` and `cmd/krun_vm.k` are thin CLI dispatchers delegating all logic to `src/application/` and `src/infrastructure/`.
