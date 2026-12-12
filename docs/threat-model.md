# krun Threat Model & Security Boundaries

This document defines the exact trust boundaries, assumed adversary capabilities, enforced defenses, and explicit non-goals for `krun` `v1.0.0`.

## 1. Adversary Model

`krun` assumes **untrusted, potentially malicious code running inside the Linux guest microVM** (`uid=2000` unprivileged job slots under `krun-guest` warm execution pool, or arbitrary binaries executed via `broker_exec` / `session_open` / `service_start`).

The guest adversary may attempt to:
- Read, overwrite, or symlink-escape out of mounted host workspace directories (`FUSE-over-vsock` / `virtio-fs`).
- Access private host loopback/LAN/cloud-metadata services (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`, IPv4-mapped IPv6) via direct TCP/UDP or DNS rebinding.
- Exhaust host memory, CPU, PIDs, open file descriptors, or disk space (fork bombs, memory bombs, sparse-disk write amplification, slowloris NAT flows).
- Exploit malformed wire packets (DNS compression loops, truncated/oversized FUSE frames, integer overflows in framing/offset arithmetic).
- Tamper with host runtime binaries, firmware, rootfs images, or local IPC sockets from another local user account on a multi-user host.

## 2. Trust Boundaries & Enforced Controls

| Boundary | Mechanism | Enforcement & Verification |
| :--- | :--- | :--- |
| **Hardware Isolation** | `libkrun` microVM over Windows WHP, macOS HVF, or Linux KVM | Separate Linux kernel per VM; zero shared host kernel namespace. |
| **Runtime Supply Chain** | Sealed `bundle.json` SHA-256 verification before `dlopen` / VM entry | 12-worker parallel chunked SHA-256 on Windows (`rootfs.ext4`, Authenticode-normalized PE digests, hardlink `nNumberOfLinks > 1` rejection); Unix `canonicalize()` escape checks. Verified by E2E `T1-01`/`T1-02`. |
| **Per-Job Isolation** | `cgroup v2` (`memory.max`, `pids.max`, `cpu.max`) + `CLONE_NEWNET` + `CLONE_NEWPID` + `RLIMIT_FSIZE` + `PR_SET_NO_NEW_PRIVS` + `uid=2000` + BPF `seccomp` + read-only bind mounts | Enforced per job slot inside `krun-guest`; deterministic cgroup subtree teardown (`cgroup.kill`) prevents orphan processes. Verified by E2E `T2-02`–`T2-04`, `T3-01`–`T3-04`. |
| **Host Workspace Boundary** | Dynamic `FUSE-over-vsock` leases (`256-bit` per-lease token, `PathSandbox`, symlink escape rejection, per-file read-only locks) | Token-scoped host `native-workspace-io` daemon; `FuseBulkBarrier.tla` (TLC) + 7 Kani BMC proofs on framing & path/offset safety. Verified by E2E `T3-02`–`T3-04`. |
| **Network Egress Boundary** | Host pure-Rust `smoltcp` NAT + DNS firewall (`--block-private`, `--egress-allow-domains`, `--egress-deny-domains`, anti-DNS-rebinding `A`+`AAAA`) | Default `offline` (`CLONE_NEWNET` per job); `online` jobs traverse host-side NAT firewall; 5 Kani BMC proofs on CIDR/DNS/IPv6-mapped filtering. Verified by E2E `T4-01`–`T4-06`. |
| **Local Host IPC Boundary** | Owner-only local sockets | Unix: `umask(0o077)`, `0o700` dirs, atomic `bind(tmp) -> chmod(0600) -> rename`, `(dev, ino, ctime)` pinning (`T6-02`). Windows: protected NTFS DACL (`D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)`), blocking inherited `Users`/`Everyone` ACEs. |
| **Enterprise Governance** | `KRUN_POLICY_FILE` fail-closed policy ceilings + `KRUN_AUDIT_LOG` redacted JSONL | Enforced at `machine create`, `start`, `broker`, and `boot` against tampered `machine.json`; automatic redaction of token/secret/password/Authorization fields. |
| **Host Process Integrity** | Zero `powershell.exe` / `wsl.exe` / `cmd.exe` spawns | Native Win32/Unix APIs only; verified by E2E `T7-01` (`0` shell/WSL processes). |

## 3. Explicit Non-Goals & Residual Risks

- **Compromised Host OS / Host Admin / Local Root**: A malicious process running as the same host user (or Administrator/`root`) has full access to host memory, runtime files, and VM processes.
- **CPU Side-Channels**: Standard microVM isolation does not mitigate Spectre/Meltdown/cache-timing attacks beyond host OS/hypervisor microcode mitigations.
- **Upstream Hypervisor/Kernel CVEs**: `libkrun` (`v1.19.8`) and `libkrunfw` (`v5.6.4`) are pinned by SHA-256; timely updates track upstream advisories.
- **Covert Exfiltration over Allowed Domains**: If `--egress-allow-domains` permits a domain the attacker controls (or a shared SaaS endpoint), `krun` cannot inspect TLS payload semantics; combine `--egress-allow-domains` with an authenticated `--egress-proxy-endpoint` when L7 inspection is required.
