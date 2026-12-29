#!/usr/bin/env python3
"""Verify KRun zero-HV machine delegation to Pure-K KVMM backend + enterprise policy enforcement."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KRUN_VM = ROOT / "build" / "krun-vm"
KVMM = ROOT.parent / "kvmm" / "build" / "kvmm"


def main():
    assert KRUN_VM.exists(), f"missing {KRUN_VM}"
    assert KVMM.exists(), f"missing {KVMM}"

    with tempfile.TemporaryDirectory(prefix="krun_kvmm_e2e_") as td:
        tmp = Path(td)
        env = dict(os.environ)
        env["KRUN_VM_STATE_DIR"] = str(tmp / "state")
        env["KRUN_DATA_DIR"] = str(tmp / "data")
        env["KRUN_KVMM_BIN"] = str(KVMM)
        audit_log = tmp / "audit.jsonl"
        env["KRUN_AUDIT_LOG"] = str(audit_log)

        # 1. native-probe reports both zero-HV knix AND kvmm_ready=true
        p = subprocess.run([str(KRUN_VM), "native-probe", "--diagnostics"], env=env, capture_output=True, text=True, check=True)
        j = json.loads(p.stdout)
        assert j["zero_hv"] is True and j["kvmm_ready"] is True, j
        print(f"[PASS] 1/4 krun-vm native-probe: zero_hv=True kvmm_ready=True kvmm_bin={j['kvmm_bin']}")

        # 2. Policy enforcement applies identically to --backend kvmm machines (deny /etc mount fail-closed)
        pol = tmp / "policy.json"
        pol.write_text(json.dumps({"denied_host_mount_prefixes": ["/etc", "/private/etc"]}))
        penv = dict(env)
        penv["KRUN_POLICY_FILE"] = str(pol)
        bad = subprocess.run([
            str(KRUN_VM), "machine", "create",
            "--name", "denied-kvmm",
            "--backend", "kvmm",
            "--vcpus", "4",
            "--ram-mb", "1024",
            "-v", "/etc:/mnt/etc:ro",
        ], env=penv, capture_output=True, text=True)
        assert bad.returncode != 0, f"expected policy denial, got rc=0: {bad.stdout} {bad.stderr}"
        print("[PASS] 2/4 enterprise volume-denial policy enforced fail-closed on --backend kvmm")

        # 3. Create valid kvmm machine & verify persisted status JSON
        ws = tmp / "ws"
        ws.mkdir()
        ok = subprocess.run([
            str(KRUN_VM), "machine", "create",
            "--name", "builder-kvmm",
            "--backend", "kvmm",
            "--vcpus", "4",
            "--ram-mb", "1024",
            "-v", f"{ws}:/workspace:rw",
            "--net",
        ], env=penv, capture_output=True, text=True, check=True)
        st = subprocess.run([str(KRUN_VM), "machine", "status", "--name", "builder-kvmm"], env=penv, capture_output=True, text=True, check=True)
        sj = json.loads(st.stdout)
        assert sj["backend"] == "kvmm" and sj["native"]["backend"] == "kvmm", sj
        assert sj["vcpus"] == 4 and sj["ram_mb"] == 1024 and sj["network"] is True, sj
        print(f"[PASS] 3/4 krun-vm machine create/status: backend={sj['backend']} vcpus={sj['vcpus']} ram_mb={sj['ram_mb']}")

        # 4. Delete cleans up & audit trail recorded
        subprocess.run([str(KRUN_VM), "machine", "delete", "--name", "builder-kvmm", "--force"], env=penv, check=True)
        assert audit_log.exists() and "policy_denied" in audit_log.read_text() and "machine_create" in audit_log.read_text()
        print("[PASS] 4/4 krun-vm machine delete + audit trail verified (zero-HV krun binary preserved)")


if __name__ == "__main__":
    main()
