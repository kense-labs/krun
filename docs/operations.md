# krun Operations Runbook

Production deployment, CRI v1 / K3s operation, enterprise policy hardening, monitoring, troubleshooting, and disaster recovery for `krun` `v2.0.x`.

## 1. Host Prerequisites & Preflight Verification

`krun v2.0` requires **zero hardware virtualization** (no KVM, HVF, WHP, Docker Desktop, or WSL). Before scheduling workloads on a host, run:

```bash
krun version
krun doctor
krun-vm native-probe --diagnostics
```

| Platform | Execution Backend | Verification Condition |
| :--- | :--- | :--- |
| **Linux x86_64 & ARM64** (`GA`) | `LinuxNativeBackend` (CRI/OCI) + zero-HV `knix` | `ready == true`, `knix_bin` resolved; for `krun cri serve`, root (or CAP_SYS_ADMIN/CAP_NET_ADMIN), `overlayfs`, `cgroup v2`, and `iproute2` |
| **macOS Apple Silicon** (`GA`) | Zero-HV `knix` + macOS Seatbelt (`sandbox_init`) | `ready == true`, `knix_bin` resolved (`krun cri serve` runs full control plane/protocol stack locally) |
| **Windows 11 x64** (`GA`) | Zero-HV `knix` + AppContainer / Win32 `JobObject` / ConPTY | `ready == true`, `knix_bin` resolved; zero WHP, zero WSL, zero PowerShell |

## 2. Running the CRI v1 & K3s Dual-Protocol Daemon (`krun cri serve`)

```bash
sudo krun cri serve \
  --socket /run/krun/cri.sock \
  --docker-socket /run/krun/docker.sock \
  --state-dir /var/lib/krun/cri \
  --cidr 10.88.0.0/16 \
  --socket-mode 0660 \
  --max-log-size 10485760 \
  --max-log-files 5 \
  --cni-conf-dir /etc/cni/net.d \
  --cni-bin-dir /opt/cni/bin
```

- **Socket Access Control**: Sockets default to mode `0660` (`--socket-mode 0666` is rejected fail-closed). Peer credentials are verified on every connection via `SO_PEERCRED` / `getpeereid`; unauthorized peers are logged as `"PeerDenied"` in `<state-dir>/audit.jsonl`.
- **CNI Networking**: If a valid `.conf`/`.conflist` exists in `--cni-conf-dir`, `krun` invokes standard CNI v1.0.0 (`ADD`/`DEL`) plugins from `--cni-bin-dir` (with automatic `/usr/lib/cni` fallback on Debian/Ubuntu). Otherwise `krun` manages the built-in `krun0` bridge, IPAM (`--cidr`), stale-ARP cleanup on IP recycle, and TCP/UDP `hostPort` forwarders.
- **Log Rotation & Reopen**: `krun-conmon` enforces strict bounded CRI log rotation (`max_log_size * (max_log_files + 1)` ceiling) and supports `ReopenContainerLog` (`SIGUSR1`).
- **Graceful Shutdown & Crash Recovery**: Send `SIGTERM` or `SIGINT` for clean socket/connection teardown (`os::is_cancelled()`). After an unclean crash (`SIGKILL`), restarting `krun cri serve` automatically reconciles persisted state, reclaims orphaned containers/processes, and releases leaked IPAM/port leases.
- **Image Garbage Collection**: Periodically prune unreferenced images safely:
  ```bash
  krun cri gc --state-dir /var/lib/krun/cri
  ```

## 3. Enterprise Policy Lock (`KRUN_POLICY_FILE`) & Audit Logging (`KRUN_AUDIT_LOG`)

Set `KRUN_POLICY_FILE` to an administrator-owned JSON policy file to enforce **fail-closed** host ceilings:

```json
{
  "max_memory_mib": 2048,
  "max_cpus": 4,
  "allow_online_network": true,
  "allow_ssh_agent": true,
  "require_block_private": true,
  "required_egress_allow_domains": ["*.github.com", "pypi.org", "registry.npmjs.org"],
  "denied_host_mount_prefixes": ["/etc", "/root", "/Users/admin/.ssh"]
}
```

- Missing, unreadable, or malformed JSON (including unknown fields) fails closed.
- Set `KRUN_AUDIT_LOG=/var/log/krun/audit.jsonl` (created `0600` on Unix) to record redacted `krun.audit.v1` JSONL events (`token`, `secret`, `password`, `authorization`, `api_key`, `credential`, `private_key` replaced with `"[REDACTED]"`).
- Enable signed bundle enforcement with `KRUN_BUNDLE_SIGNING_KEY` and `KRUN_STRICT_BUNDLE=1`.

## 4. Capacity Planning, Warm Pools & Support Bundles

- **Warm Execution Pool (`machine broker`)**: Keep one warm broker per agent/workspace pool; `broker_exec` executes in **0.01–0.39 ms P50**. Always supply `timeoutMs`, `memoryMaxBytes`, `pidsMax`, and `maxFileSizeBytes` for untrusted jobs.
- **Support Diagnostics**: Collect a single redacted diagnostic bundle for incident triage:
  ```bash
  krun support-bundle --out /tmp/krun-support.json
  ```

## 5. Pre-Production Verification Gate

Validate any new host kernel or runtime release with the unified Enterprise GA gate:

```bash
make all test
make proof      # 17 CBMC proofs + 17 planted mutants + C FFI ASan/UBSan
make ga-gate    # SDKs + E2B + DSH + C01-C12 + OCI + CRI + T01-T22 + E2E/Chaos/SLO
```
