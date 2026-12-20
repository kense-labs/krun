# krun Operations Runbook

Production deployment, CRI v1 / K3s operation, enterprise policy hardening, monitoring, troubleshooting, and disaster recovery for `krun` `v2.2.x`.

## 1. Host Prerequisites & Preflight Verification

`krun v2.0` requires **zero hardware virtualization** (no KVM, HVF, WHP, Docker Desktop, or WSL). Before scheduling workloads on a host, run:

```bash
krun version
krun doctor
krun-vm native-probe --diagnostics
```

| Platform | Execution Backend | Verification Condition |
| :--- | :--- | :--- |
| Linux x86_64 and ARM64 | knix | Verify guest execution and both CRI readiness conditions |
| **macOS Apple Silicon** (`GA`) | Zero-HV `knix` + macOS Seatbelt (`sandbox_init`) | `ready == true`, `knix_bin` resolved (`krun cri serve` runs full control plane/protocol stack locally) |
| **Windows 11 x64** (`GA`) | Zero-HV `knix` + AppContainer / Win32 `JobObject` / ConPTY | `ready == true`, `knix_bin` resolved; zero WHP, zero WSL, zero PowerShell |

## 2. Running the CRI v1 Daemon (`krun cri serve`)

```bash
sudo krun cri serve \
  --socket /run/krun/cri.sock \
  --state-dir /var/lib/krun/cri \
  --cidr 10.88.0.0/16 \
  --socket-mode 0660 \
  --max-log-size 10485760 \
  --max-log-files 5
```

- **Socket Access Control**: Sockets default to mode `0660` (`--socket-mode 0666` is rejected fail-closed). Peer credentials are verified on every connection via `SO_PEERCRED` / `getpeereid`; unauthorized peers are logged as `"PeerDenied"` in `<state-dir>/audit.jsonl`.
- **Pod Virtual Networking & DNS**: Local single-gateway Pod-to-Pod TCP/UDP routing is enforced via `knix --net pod:<route>` with per-Pod private loopback isolation; optional `KRUN_DNS_PROXY=<virtual-ip>:<host-port>` forwards virtual UDP/53 to a trusted host loopback DNS server. Cross-host Pod routing, CNI plugins, guest TCP DNS, and Windows CRI supervision remain out of scope for `v2.2.x`.
- knix_session.k writes and rotates CRI logs.
- Restart validates persistent records. A missing parent or corrupt container blocks recovery until ownership is established.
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

- **Warm Execution Pool (`machine broker`)**: Keep one warm broker per agent/workspace pool (4-slot `KNIXW1` warm worker pool, up to 16 concurrent jobs/sessions/services per broker; `broker_exec` executes in **1.17–1.87 ms P50** on macOS/Linux ARM64). Always supply `timeoutMs`, `memoryMaxBytes`, `pidsMax`, and `maxFileSizeBytes` for untrusted jobs. Note: on macOS and Windows, `broker_exec` requires Linux ELF guest binaries (no host-binary fallback); Linux hosts can execute both static ELFs and host dynamic ELFs/scripts via read-only `/lib`/`/usr`/`/bin`/`/etc` mounts.
- **Support Diagnostics**: Collect a single redacted diagnostic bundle for incident triage:
  ```bash
  krun support-bundle --out /tmp/krun-support.json
  ```

## 5. Pre-Production Verification Gate

Validate any new host kernel or runtime release with the unified Enterprise GA gate:

```bash
make all test
make proof      # 23 CBMC proofs + 25 planted mutants + C FFI ASan/UBSan + TLA+ mutants
make ga-gate    # SDKs + E2B + DSH + C01-C12 + OCI + CRI + T01-T22 + E2E/Chaos/SLO
```
