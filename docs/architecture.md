# krun v2.0 Pure-K DDD Architecture

`krun` is structured strictly along Domain-Driven Design (DDD) boundaries in 100% Pure K, uniting a cross-platform zero-hardware-virtualization execution engine (`knix`) with a native Linux multi-process container backend (`LinuxNativeBackend`) and a dual-protocol Kubernetes CRI v1 + K3s/Kiri gateway.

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
     - `cri.k`: CRI PodSandbox/Container FSM, Pure-K Protobuf v3 wire codec, HTTP/2 `h2c` + HPACK/Huffman + gRPC framing, Pod IPAM CIDR bounds, `SO_PEERCRED`/socket-mode (`0600..0660`) ACL, bounded log rotation, `cgroup v2` resource limits, constant-time single-use stream token validation, safe `ImageGC` refcount guards, TCP/UDP port-conflict checks, and CNI plugin name confinement.
   - Every pure invariant is extracted directly from K-generated C and verified by CBMC (`tests/cbmc_proof/check.sh`: **17/17 proofs, 100% cover, 17/17 planted mutants caught**).

2. **Application Layer (`src/application/`) — Use-Case Orchestration**
   - `broker.k`: Warm `krun.broker.v1` pool, ephemeral single-process boot (`--ephemeral --inline-workspace-io`), PTY sessions, managed services (256 KiB ring buffer), dynamic workspace mounts, fail-closed SSH Agent proxy & audit, scientific computing env/overlay injection, and `127.0.0.1:4056` `@<addr-file>` egress relay.
   - `oci_runtime.k`: Full OCI runtime commands (`spec`, `pull`, `unpack`, `create`, `start`, `run`, `state`, `kill`, `delete`, `list`) executing container rootfs/ELFs through zero-HV `knix` or native Linux containers.
   - `cri_gateway.k`: Unified dual-protocol Kubernetes CRI v1 (`RuntimeService` & `ImageService`) + K3s/Docker Engine HTTP/1.1 state machine, cgroup2 telemetry (`ContainerStats`/`PodSandboxStats`), enterprise policy enforcement, and `krun.audit.v1` auditing.
   - `control_plane.k`: `serve`/`call` JSON-RPC daemon, `doctor`, `support-bundle`, and unified `krun run`.
   - `wsio.k`: Dynamic workspace lease server (`native-workspace-io`) with transport-directory overlap guard and Unix `(dev, inode)` socket pinning.

3. **Infrastructure Layer (`src/infrastructure/`) — OS ABI, Kernel Isolation, Wire Transports & Storage**
   - `abi_gen.k` & `posix.k`: Zero-dependency C shims for macOS (Seatbelt + `CC_SHA256` + `getpeereid`), Linux (`seccomp-bpf` + `clone`/`unshare` namespaces + `overlayfs` + `pivot_root` + `cgroup v2` + `krun-conmon` bounded log rotation + `SO_PEERCRED` + TCP/UDP proxies + dynamic `libcrypto` HW SHA-256), and Windows (zero-cap AppContainer + `BCryptHash` + `JobObject` + ConPTY + NTFS `FSCTL_SET_SPARSE`), plus arch-aware `knix` discovery and non-blocking async fork pipes.
   - `linux_container.k`: Native Linux multi-process container backend (`overlayfs`, `readonly_rootfs`, `/dev/shm`, `cgroup v2` limits + `OOMKilled` detection, PTY `exec`).
   - `cri_net.k`: Pod netns/`veth`/`krun0` bridge with stale-ARP flush on IP recycle, IPAM, TCP/UDP `hostPort` forwarders, and standard **CNI v1.0.0** (`ADD`/`DEL`) plugin executor.
   - `cri_store.k`: Atomic Sandbox/Container/Exec persistence, `krun-conmon` atomic exit-file reconciliation, crash recovery, and orphan cleanup.
   - `cri_stream.k`: Pure-K RFC 6455 WebSocket `v5.channel.k8s.io` server (SHA-1/Base64 handshake, CSPRNG single-use TTL tokens, PTY `Exec` + `TIOCSWINSZ` resize, `Attach`, `PortForward`).
   - `cri_transport.k`: 64-connection × 32-stream `h2c` gRPC + HTTP/1.1 K3s server, `SO_PEERCRED` ACL, async worker pool with single-flight `PullImage` dedup, and graceful `os::is_cancelled()` `SIGTERM`/`SIGINT` shutdown.
   - `machine_store.k` & `bundle_store.k`: Atomic `machine.json` persistence, `krun.audit.v1` JSONL audit trail, deterministic HMAC/SHA-256 bundle sealing & tamper/hardlink/symlink escape verification.
   - `sparse.k`: Pure-K RFC 1952/1951 Gzip/DEFLATE streaming sparse unpacker & in-memory decompressor.
   - `oci_store.k`: Pure-K OCI Distribution Spec v2 Registry pull client (TLS/Bearer/credential-stripped redirects/multi-arch Image Index/SHA-256 verification), POSIX ustar/PAX/GNU TAR + `.tar.gz` extractor, hardlinks, whiteout engine, and OCI `config.json`/`state.json` persistence.

4. **CLI Entrypoints (`cmd/`)**
   - `cmd/krun.k` and `cmd/krun_vm.k` are thin CLI dispatchers delegating all logic to `src/application/` and `src/infrastructure/`.
