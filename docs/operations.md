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

Check both readiness flags with `sudo krun cri status --socket /run/krun/cri.sock`.
Keep `start-cri.sh` beside the k3s installers. They pass `KNIX_BIN` to the gateway
as `KRUN_KNIX_BIN` and stop the installation if a healthy gateway already owns
the socket. Leave active sockets in place. The gateway checks ownership and
reclaims abandoned sockets under its locks.

- **Socket Access Control**: Sockets default to mode `0660` (`--socket-mode 0666` is rejected fail-closed). Peer credentials are verified on every connection via `SO_PEERCRED` / `getpeereid`; unauthorized peers are logged as `"PeerDenied"` in `<state-dir>/audit.jsonl`.
- **Pod Virtual Networking & DNS**: Local single-gateway Pod-to-Pod TCP/UDP routing is enforced via `knix --net pod:<route>` with per-Pod private loopback isolation; optional `KRUN_DNS_PROXY=<virtual-ip>:<host-port>` forwards virtual UDP/53 to a trusted host loopback DNS server. Cross-host Pod routing, CNI plugins, guest TCP DNS, and Windows CRI supervision remain out of scope for `v2.2.x`.
- knix_session.k writes and rotates CRI logs.
- Restart validates persistent records. A missing parent or corrupt container blocks recovery until ownership is established.
- **Image Garbage Collection**: Periodically prune unreferenced images safely:
  ```bash
  krun cri gc --state-dir /var/lib/krun/cri
  ```

### Recovering a missing Pod record after a concurrent Create and Remove

If startup reports `cannot establish container ownership`, record the container
and Pod IDs. A missing or unreadable Pod record alone does not establish that
a container is unused. Do not run GC or delete snapshots during diagnosis.

1. Pause scheduling and stop all writers to this state directory, including
   the gateway and its workers. Preserve a complete offline backup.
2. Check `containers_meta/<cid>.json`, its `sandbox_id`, the corresponding
   `sandboxes/<sid>.json`, and `audit.jsonl`. An older gateway could log
   `RemovePodSandbox` for that SID followed by `CreateContainer` for that CID.
   Confirm the parent was intentionally removed, the child never launched,
   and no guest or supervisor still owns its files. Check runtime state as
   well as launch records. Missing PID files alone are insufficient.
3. Only for a confirmed late creation, move the single metadata file into a
   fresh quarantine directory outside the inventory on the same filesystem.
   Retain the original filename, snapshot, logs and backup. For ambiguous
   ownership, unreadable records or evidence of execution, leave the inventory
   intact and reconcile it with a known consistent backup before proceeding.
4. Restart the upgraded gateway and verify both readiness conditions and the
   status of unrelated Pods and containers before resuming scheduling.
   Retain the quarantine for reconciliation. To undo the move, stop writers
   first and never overwrite a new record.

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
- **Session input**. On Linux, send `session_stdin` frames followed by `session_stdin_eof` for a non-PTY session. Continue reading output until `session_exit`. A PTY shares input and output and does not support this half-close. The pinned macOS backend accepts file input for `broker_exec`. Its non-PTY sessions support output only and reject live writes.
- **Support Diagnostics**: Collect a single redacted diagnostic bundle for incident triage:
  ```bash
  krun support-bundle --out /tmp/krun-support.json
  ```

## 5. Pre-Production Verification Gate

Validate any new host kernel or runtime release with the unified Enterprise GA gate:

```bash
make deps       # Populate the locked K cache before offline generation
make all test
make proof      # 27 CBMC proofs + 31 planted mutants + C FFI ASan/UBSan + TLA+ mutants
make ga-gate    # SDKs + E2B + DSH + C01-C12 + OCI + CRI + T01-T22 + E2E/Chaos/SLO
```

For targeted regression checks on Linux, set `KNIX` to the pinned backend
executable and run `make test-runtime-regressions test-sdk-regressions`.
The SDK checks need Node.js 20 or newer, npm, pip, setuptools 68 or newer
and wheel. They install local packages in temporary directories.

Run `KRUN_KNIX_BIN="$KNIX" python3 tests/snapshot_gate.py "$PWD/build/krun"`
to check live guest memory across checkpoint, resume and fork. Exit 77
means the evidence is incomplete and blocks snapshot acceptance. A startup
or protocol test alone cannot establish that guest memory was restored.

`scripts/proof_bundle.py` records unexecuted suites as `NOT_RUN` and exits
with a nonzero status. Version 2 bundles bind fresh results to the commit,
source files and toolchain. Use `--run-proofs` to collect the suites and
`--verify PATH` to check the resulting bundle against the current build.

## 6. Resource ownership and lifetime

- Choose an unused machine name for `machine create` or `machine broker --ephemeral`.
  Both reject existing names. Use a regular broker to open an existing machine.
- Give `oci unpack` a new or empty destination. It leaves a nonempty bundle
  intact and reports an error. Publish into a fresh directory before switching consumers.
- On Linux the CRI supervisor passes `--no-timeout` for run and restore.
  Manage long-running services through the pod lifecycle and set workload
  deadlines in the orchestrator when needed.
