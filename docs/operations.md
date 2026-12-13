# krun Operations Runbook

Production deployment, enterprise policy hardening, monitoring, troubleshooting, and disaster recovery for `krun` `v1.0.0`.

## 1. Host Prerequisites & Preflight Verification

Before scheduling workloads on a host, run the native preflight diagnostics:

```bash
krun doctor
krun-vm native-probe --diagnostics
krun-vm native-probe
```

| Platform | Required Hypervisor | Verification Condition |
| :--- | :--- | :--- |
| **Windows 11 x64** (`GA`) | Windows Hypervisor Platform (`WHP`) | `whp.state == "ready"` (enable with `krun-vm native-enable-whp` if disabled) |
| **macOS Apple Silicon** (`GA`) | Hypervisor.framework (`HVF`) | `hypervisor.ready == true` (`kern.hv_support == 1`) + `com.apple.security.hypervisor` entitlement |
| **Linux x86_64 & aarch64** (`GA`) | Kernel-based Virtual Machine (`KVM`) | `hypervisor.ready == true`, `kvm_api_version == 12` (`/dev/kvm` R/W by service user in `kvm` group, `mke2fs_available == true`, `page_size_bytes` verified) |

## 2. Enterprise Policy Lock (`KRUN_POLICY_FILE`)

Set `KRUN_POLICY_FILE` to an administrator-owned JSON policy file to enforce **fail-closed** host ceilings at `machine create`, `machine start`, `machine broker`, and `boot`:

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

- Missing, unreadable, or malformed JSON (including unknown fields) fails closed and refuses VM creation/boot.
- `machine.json` is re-validated against `KRUN_POLICY_FILE` on `start`, `broker`, and `boot` to prevent offline config tampering.

## 3. Structured Redacted Audit Logging (`KRUN_AUDIT_LOG`)

Set `KRUN_AUDIT_LOG=/var/log/krun/audit.jsonl` (or a private directory on Windows) to append structured `krun.audit.v1` JSONL records for every `machine_create`, `machine_start`, `machine_stop`, `machine_delete`, `broker_open`, `ssh_agent_filter`, and `policy_denied` event.

- Sensitive fields (`token`, `secret`, `password`, `authorization`, `api_key`, `credential`, `private_key`) are automatically replaced with `"[REDACTED]"`.
- On Unix, new log files are created with mode `0600`.
- For network-level DNS/TCP egress counters, attach `--net --block-private` and collect per-machine NAT audit files.

## 4. Capacity Planning & Resource Reclamation

- **Warm Execution Pool (`machine broker`)**: Keep one long-lived microVM per tenant/workspace pool; reuse `broker_exec` (~1.2–2.0 ms P50) instead of spawning a new VM per tool call.
- **Per-Job Guardrails**: Always supply `timeoutMs`, `memoryMaxBytes`, `pidsMax`, `cpuQuotaPercent`, and `maxFileSizeBytes` on untrusted `broker_exec` jobs.
- **Asynchronous Disk & Cache Reclamation**: Call broker `reclaim` (`dropCaches: true, gcDisk: true, fstrim: true, maxCacheBytes: <quota>`) periodically; `reclaim` runs asynchronously on a background worker thread so concurrent `health` and `broker_exec` calls never stall.
- **Idle Footprint**: Idle VMs consume ~0.0% host CPU via event-driven polling (`poll`/`WSAPoll`) and dynamic sparse-file punching (`FSCTL_SET_ZERO_DATA` on Windows NTFS / `FITRIM` on Linux ext4).

## 5. Upgrades & Atomic Bundle Sealing

Never mutate `rootfs.ext4`, `rootfs.tar.gz`, `krun.dll`, `libkrun.dylib`, or `libkrun.so` underneath a running VM:

1. Build or unpack the new runtime into a staging directory.
2. Seal the bundle deterministically:
   ```bash
   krun-vm bundle seal --dir /path/to/new-runtime
   ```
3. Verify the new bundle offline:
   ```bash
   KRUN_VM_RUNTIME_DIR=/path/to/new-runtime krun-vm native-probe
   ```
4. Point new VMs at the new `KRUN_VM_RUNTIME_DIR` and drain/delete VMs running on the previous bundle directory.

## 6. Crash Recovery & Support Bundles

- **Unclean VM Exit / Hard Kill**: `krun-vm` detects stale PIDs (and Windows process creation timestamps), cleans up orphaned sockets, and replays ext4 journal + SQLite WAL cleanly on restart.
- **Support Diagnostics**: Collect a single redacted diagnostic bundle for incident triage:
  ```bash
  krun support-bundle --out /tmp/krun-support.json
  ```
  All `KRUN_*` environment variables containing secret/token/key/password substrings are automatically redacted.

## 7. Multi-Tenant Soak Verification

Validate host stability before onboarding a new kernel/hypervisor build:

```bash
python3 tests/e2e/run_e2e.py --suite all
python3 tests/e2e/run_soak.py --profile quick   # 15s smoke soak
python3 tests/e2e/run_soak.py --profile 24h     # 24h continuous multi-VM soak + kill chaos
```
