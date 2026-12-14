# krun Threat Model & Security Boundaries

This document defines the exact trust boundaries, assumed adversary capabilities, enforced defenses, and explicit non-goals for `krun` `v2.0.x` (100% Pure-K zero-HV runtime + native Linux multi-process container backend + CRI v1 / K3s dual-protocol gateway).

## 1. Adversary Model

`krun` assumes **untrusted, potentially malicious code running inside**:
- Native Linux containers launched by `LinuxNativeBackend` (`krun cri serve` / `krun oci`), or
- Cross-platform zero-HV `knix` sandboxes & `krun-vm` broker job slots (`broker_exec` / `session_open` / `service_start`).

The adversary may attempt to:
- Read, overwrite, or symlink/path-traverse out of mounted host workspace directories or OCI/CRI bind mounts (`/etc`, `/root`, `~/.ssh`, `..` traversal, hardlink/symlink attacks).
- Access private host loopback/LAN/cloud-metadata services (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`, IPv4-mapped IPv6) via direct TCP/UDP, DNS rebinding, or DoT (port 853).
- Exhaust host memory, CPU, PIDs, open file descriptors, or log disk space (fork bombs, OOM bombs, unbounded stdout log floods, concurrent RPC storms).
- Exploit malformed wire frames (Protobuf v3 varint/depth/size bombs, HTTP/2 `h2c` / gRPC compressed or oversized frames, HPACK Huffman/dynamic table abuse, TAR/gzip bombs, replay of CRI streaming tokens).
- Connect to `cri.sock` / `docker.sock` / control sockets from an unauthorized local UID/GID, or tamper with sealed runtime bundles on a multi-user host.

## 2. Trust Boundaries & Enforced Controls

| Boundary | Mechanism | Enforcement & Verification |
| :--- | :--- | :--- |
| **Linux Container Isolation (`LinuxNativeBackend`)** | `clone`/`unshare` (PID, MOUNT, NET, IPC, UTS, optional USER), per-container `overlayfs` CoW + `readonly_rootfs`, `pivot_root`, `cgroup v2` (`memory.max`, `memory.swap.max=0`, `cpu.max`, `pids.max`, `cgroup.kill`), `PR_SET_NO_NEW_PRIVS`, `seccomp-bpf` | Enforced before `execve` via `sync_p2c` barrier; `krun-conmon` atomically publishes `exit_file` (`rename`) + cgroup2 `oom_kill` reporting; `SIGTERM -> SIGKILL` process-group reclamation leaves 0 orphans (`GA-CRI-06`, `GA-CRI-09`). |
| **Cross-Platform Zero-HV Isolation (`knix` + OS Sandbox)** | `knix` Path 1a/1b (Linux `ptrace`+seccomp+`linux_net` + strict W^X, macOS `(deny default)` Seatbelt, Windows zero-cap AppContainer); Path 2 / `session_open` fallback enforces macOS Seatbelt (denies `~/.ssh`/`.aws`/`.gnupg`/`.kube`/`.config/gcloud` & host writes outside authorized paths), Linux `seccomp-bpf` (`offline` blocks `connect`/`sendto`/`sendmsg`/`sendmmsg`), Windows `JobObject` + `JOBOBJECT_BASIC_UI_RESTRICTIONS` + `CreateRestrictedToken` | Verified by `C01–C12`, `T01–T22`, `T3-01`–`T3-05`, and `e2e-chaos` across all 4 real hardware platforms. |
| **CRI Control Plane & Socket ACL** | Default `0660` Unix sockets, fail-closed `--socket-mode` rejecting all `o+rwx`/execute bits (`0666` rejected), `SO_PEERCRED` (Linux) / `getpeereid` (macOS) peer UID/GID verification, `"PeerDenied"` `krun.audit.v1` JSONL logging | Formally proved by CBMC `proof_cri_peer_acl` (+ mutant `m13`) and verified live by `GA-CRI-01` & `GA-CRI-02`. |
| **CRI Streaming & Log Disk Bounds** | CSPRNG 64-hex single-use TTL tokens (constant-time compare, 404 anti-replay) for RFC 6455 WebSocket `v5.channel.k8s.io`; `krun-conmon` bounded CRI log rotation (`--max-log-size`, `--max-log-files`) + `SIGUSR1` `ReopenContainerLog` | Proved by CBMC `proof_cri_stream_token` (`m15`) & `proof_cri_log_rotation` (`m14`); verified live by `GA-CRI-05` & `GA-CRI-07`. |
| **OCI Supply Chain & Bundle Integrity** | Per-blob SHA-256 verification on `oci pull`/`unpack`, credential-stripped 302/307 CDN redirects, `curl -K -` stdin auth (0 argv leak), TAR `..`/symlink escape rejection; deterministic `bundle.json` SHA-256 + optional HMAC-SHA256 signing (`KRUN_BUNDLE_SIGNING_KEY`, `KRUN_STRICT_BUNDLE=1`) | Proved by CBMC `proof_oci_runtime` (`m6`, `m8`); verified live by `OCI-01`–`OCI-06`, `C03`, `C09`, `C12`. |
| **SSH Agent & Enterprise Governance** | Fail-closed SSH Agent proxy allowing ONLY opcodes `11` (list) and `13` (sign) across Unix `AF_UNIX` & Windows Named Pipes (`\\.\pipe\...`); `KRUN_POLICY_FILE` ceilings; redacted `krun.audit.v1` JSONL audit | Proved by CBMC `proof_ssh_agent` (`m2`) & `proof_enterprise_policy` (`m3`); verified by `T4-07`, `T13`, `C04`, `C07`. |
| **Protocol & Concurrency Safety** | Pure-K Protobuf v3 / HTTP/2 `h2c` / gRPC / IPAM / CNI / ImageGC guards; 17/17 CBMC proofs (100% cover) + 17/17 planted mutants + 3-OS C FFI ASan/UBSan + 13/13 TLA+/TLC specs (`0` deadlocks) | Gated continuously in `.github/workflows/formal-verify.yml` and `.github/workflows/release.yml`. |

## 3. Explicit Non-Goals & Residual Risks

- **Compromised Host OS / Local Root / Administrator**: A malicious process running as `root` or host Administrator has full access to host memory, runtime files, and container processes.
- **Shared-Kernel Boundaries vs. Hardware VMs**: `krun v2.0` intentionally eliminates hardware hypervisor dependencies (zero KVM/HVF/WHP). On Linux, `LinuxNativeBackend` relies on kernel namespaces, `cgroup v2`, and `seccomp-bpf` (strong OS-level isolation, not a separate guest kernel). For untrusted multi-tenant workloads on macOS/Windows, execute Linux ELF/OCI containers via `knix` rather than native host binaries.
- **CPU Side-Channels**: Process/namespace/sandbox isolation does not mitigate Spectre/Meltdown/cache-timing attacks beyond host OS and CPU microcode mitigations.
- **Covert Exfiltration over Allowed Domains**: If `--egress-allow-domains` permits an attacker-controlled or shared SaaS domain, combine it with an authenticated L7 `--egress-proxy-endpoint`.
