# krun Threat Model & Security Boundaries

This document describes threats to guest workloads, host resources and CRI state.

## 1. Adversary Model

`krun` assumes **untrusted, potentially malicious code running inside**:
- Linux ELF guests supervised through knix, including CRI and OCI workloads.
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
| **CRI Pod Isolation & Virtual Networking** | Per-container rootfs snapshots + exclusive `flock` state dir/socket locking + single-gateway `knix --net pod:<route>` virtual TCP/UDP routing and private per-Pod loopback isolation; cross-host routing and Windows CRI supervision remain out of scope | Verified by `cri_gateway_e2e.py`, `pod_network_e2e.py`, `cri_soak_chaos.py`, and TLA+ (`CriPodLifecycle`, `PodPortLease`, `PodRoute`). |
| **Cross-Platform Zero-HV Isolation (`knix` + OS Sandbox)** | 100% `knix` execution with zero host fallback across all surfaces (`krun run`, `krun-vm broker`, `krun oci`, `krun cri`): Linux `ptrace`+`seccomp` (with `AUDIT_ARCH` check)+`linux_net`+strict W^X; macOS `knix` `(deny default)` Seatbelt (with optional `KNIX_DARWIN_EGRESS_PROXY_PORT` strict L7 proxy lock) + AArch64 SFI (`validate_and_patch_segment` CBMC-proved) and fail-closed `krun` Seatbelt overflow guard; Windows zero-cap AppContainer + Win32 `JobObject` + `CreateRestrictedToken` | Verified by `knix_execution_e2e.py`, `security_escape_e2e.py`, `knix_contract_gate.py`, `C01–C13`, `T01–T22`, and `e2e-chaos`. |
| **CRI Control Plane & Socket ACL** | Default `0660` Unix sockets, fail-closed `--socket-mode` rejecting all `o+rwx`/execute bits (`0666` rejected), `SO_PEERCRED` (Linux) / `getpeereid` (macOS) peer UID/GID verification, `"PeerDenied"` `krun.audit.v1` JSONL logging | Formally proved by CBMC `proof_cri_peer_acl` (+ mutant `m13`) and verified live by `GA-CRI-01` & `GA-CRI-02`. |
| **CRI Streaming & Log Disk Bounds** | CSPRNG 64-hex single-use TTL tokens (constant-time compare, 404 anti-replay) for RFC 6455 WebSocket `v5.channel.k8s.io`; `krun-conmon` bounded CRI log rotation (`--max-log-size`, `--max-log-files`) + `SIGUSR1` `ReopenContainerLog` | Proved by CBMC `proof_cri_stream_token` (`m15`) & `proof_cri_log_rotation` (`m14`); verified live by `GA-CRI-05` & `GA-CRI-07`. |
| **OCI Supply Chain & Bundle Integrity** | Per-blob SHA-256 verification on `oci pull`/`unpack`, credential-stripped 302/307 CDN redirects, `curl -K -` stdin auth (0 argv leak), TAR `..`/symlink escape rejection; deterministic `bundle.json` SHA-256 + optional HMAC-SHA256 signing (`KRUN_BUNDLE_SIGNING_KEY`, `KRUN_STRICT_BUNDLE=1`) | Proved by CBMC `proof_oci_runtime` (`m6`, `m8`); verified live by `OCI-01`–`OCI-06`, `C03`, `C09`, `C12`. |
| **SSH Agent & Enterprise Governance** | Fail-closed SSH Agent proxy allowing ONLY opcodes `11` (list) and `13` (sign) across Unix `AF_UNIX` & Windows Named Pipes (`\\.\pipe\...`); `KRUN_POLICY_FILE` ceilings; redacted `krun.audit.v1` JSONL audit | Proved by CBMC `proof_ssh_agent` (`m2`) & `proof_enterprise_policy` (`m3`); verified by `T4-07`, `T13`, `C04`, `C07`. |
| **Protocol & Concurrency Safety** | Pure-K Protobuf v3 / HTTP/2 `h2c` (4 MiB per-frame cap) / gRPC (16 MiB message cap) / IPAM / ImageGC / Lifecycle / Dynamic Egress guards; **25/25 CBMC proofs (100% cover) + 29/29 planted mutants + 50k ASan/UBSan fuzzing + C FFI ASan/UBSan + 20/20 TLA+/TLC specs (`0` deadlocks) + 27/27 TLA+ mutants + OCI TLA+ trace refinement** | Gated continuously in `.github/workflows/formal-verify.yml` and `.github/workflows/ci.yml`. |

## 3. Explicit Non-Goals & Residual Risks

- **Compromised Host OS / Local Root / Administrator**: A malicious process running as `root` or host Administrator has full access to host memory, runtime files, and container processes.
- **macOS Darwin `Online` Direct-Egress Trade-off**: Because `knix` runs AArch64 guests in-process on macOS, `(deny default)` Seatbelt is the kernel MAC boundary. In `--net offline` and `--net loopback` modes, isolation is strictly kernel-enforced. In `--net online` mode without an external L7 proxy, `NetPolicy` runs in-process; for untrusted workloads requiring kernel-enforced private-IP/egress policy on macOS, pin an out-of-process proxy via `KNIX_DARWIN_EGRESS_PROXY_PORT` (set automatically by `krun` broker when `--egress-proxy` is configured) and route SSH Agent through `krun`'s separate proxy process.
- knix shares host resources. Treat the runtime socket and mounted directories as privileged.
- **CPU Side-Channels**: Process/namespace/sandbox isolation does not mitigate Spectre/Meltdown/cache-timing attacks beyond host OS and CPU microcode mitigations.
- **Covert Exfiltration over Allowed Domains**: If `--egress-allow-domains` permits an attacker-controlled or shared SaaS domain, combine it with an authenticated L7 `--egress-proxy-endpoint`.
