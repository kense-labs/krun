#!/usr/bin/env python3
r"""Unified Cross-Platform Enterprise GA Gate for Pure-K KRun + Zero-HV Knix.

Re-incorporates and enforces ALL historical Windows, macOS, and Linux engineering
adaptation fixes, performance SLOs, security boundaries, and formal proofs:
  - DDD domain contracts & CBMC (27 proofs + 31 mutants) + C FFI ASan/UBSan (Unix)
  - TLA+ / TLC concurrency & crash-recovery verification (21 specs + 31 mutants)
  - Cross-repo `krun` <-> `knix` Contract Gate, Live Security Escape Red-Team Suite & OCI TLA+ Trace Refinement
  - CRI v1 + RuntimeService + 10-gate Enterprise CRI Chaos/Soak Suite
  - SDKs & Integrations (Python SDK, E2B Python incl. Win ProactorEventLoop, TS SDK,
    DeepSeek Harness plugin, E2B TS + Gateway)
  - Comprehensive Enterprise GA Matrix C01-C12:
      * macOS: fail-closed Seatbelt (blocks ~/.ssh/.aws/.gnupg/.kube & host HOME writes),
        session_open sandbox, wait4 metrics, >108B/CJK AF_UNIX, zero-fork guestTools
      * Linux: knix O_NONBLOCK+ppoll timeout, MALLOC_ARENA_MAX=2, W^X, dynamic ELF routing,
        seccomp-bpf (x86_64/aarch64 + offline connect/sendto/sendmsg/sendmmsg),
        ext4/xfs .stale AF_UNIX inode-pinning, concurrent ephemeral egress relay, zero-fork guestTools
      * Windows: NTFS FILE_ATTRIBUTE_SPARSE_FILE holes, full-duplex 2-thread machine forward,
        JobObject + UI restrictions + CreateRestrictedToken, GetProcessTimes/JobObject metrics,
        Windows OCI --detach, Win32 \\.\pipe\ SSH agent validation, zero-fork guestTools
      * Cross-OS: HMAC-SHA256 bundle signing + KRUN_STRICT_BUNDLE=1, RFC 6750 WWW-Authenticate
        + curl -K - stdin auth (0 argv leak), honest per-OS ready capabilities
  - OCI Runtime & Registry v2 Suite (OCI-01..OCI-06)
  - Cross-Platform Parity Suite (T01..T22)
  - Production E2E & Chaos / L7-SLO Suite (Linux full+SLO+chaos; macOS/Windows smoke+chaos incl. T6-04/T6-05)
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IS_WIN = sys.platform == "win32"


def find_default_bins() -> tuple[str, str, str]:
    if IS_WIN:
        krun = ROOT / "build" / "windows-x64" / "krun.exe"
        krun_vm = ROOT / "build" / "windows-x64" / "krun-vm.exe"
        knix = ROOT.parent / "knix" / "build" / "windows-x64" / "knix.exe"
    else:
        krun = ROOT / "build" / "krun"
        krun_vm = ROOT / "build" / "krun-vm"
        build = ROOT.parent / "knix" / "build"
        knix = build / "knix"
        if sys.platform == "linux" and not knix.is_file():
            arch = platform.machine().lower()
            sub = "linux-arm64" if arch in ("arm64", "aarch64") else "linux-x86_64"
            knix = build / sub / "knix"
    return str(krun), str(krun_vm), os.environ.get("KRUN_KNIX_BIN") or str(knix)


def run_step(name: str, argv: list[str], env: dict[str, str] | None = None, cwd: Path = ROOT) -> dict:
    t0 = time.monotonic()
    print(f"\n=== [GA-GATE] {name} ===", flush=True)
    proc = subprocess.run(argv, cwd=str(cwd), env=env)
    dt_ms = round((time.monotonic() - t0) * 1000.0, 1)
    ok = proc.returncode == 0
    print(f"=== [GA-GATE] {name}: {'PASS' if ok else f'FAIL (rc={proc.returncode})'} ({dt_ms}ms) ===", flush=True)
    return {"name": name, "ok": ok, "rc": proc.returncode, "ms": dt_ms}


def main() -> int:
    def_krun, def_krun_vm, def_knix = find_default_bins()
    ap = argparse.ArgumentParser(description="Unified Cross-Platform Enterprise GA Gate")
    ap.add_argument("--krun", default=def_krun)
    ap.add_argument("--krun-vm", default=def_krun_vm)
    ap.add_argument("--knix", default=def_knix)
    ap.add_argument("--guest-elf", default="")
    ap.add_argument("--skip-cbmc", action="store_true")
    ap.add_argument("--skip-sdks", action="store_true")
    ap.add_argument("--report", default="", help="Optional JSON path to write GA_GATE_SUMMARY")
    args = ap.parse_args()

    # Every child runs from ROOT, even when the caller supplied relative paths.
    args.krun = str(Path(args.krun).absolute())
    args.krun_vm = str(Path(args.krun_vm).absolute())
    args.knix = str(Path(args.knix).absolute())
    env = os.environ.copy()
    env["KRUN_KNIX_BIN"] = args.knix
    sys.path.insert(0, str(ROOT / "scripts"))
    from proof_bundle import controller_paths, inputs, required_gates, sha256_file

    def fingerprints():
        paths = {"krun": Path(args.krun), "krun-vm": Path(args.krun_vm),
                 **controller_paths(args.knix)}
        return {key: sha256_file(path) for key, path in paths.items()}

    if args.report:
        binding = inputs()
        started = time.time_ns()
        binaries = fingerprints()
    results: list[dict] = []

    def gate(name: str, argv: list[str], extra_env: dict[str, str] | None = None) -> bool:
        e = env.copy()
        if extra_env:
            e.update(extra_env)
        r = run_step(name, argv, env=e)
        results.append(r)
        return r["ok"]

    # 1. SDKs & Integrations (Python SDK, E2B Python, TS SDK, DeepSeek Harness, E2B TS + Gateway)
    if not args.skip_sdks:
        py_sdk_env = {"PYTHONPATH": str(ROOT / "sdks" / "python")}
        gate("sdk-python", [sys.executable, "-m", "unittest", "discover", "-s", "sdks/python/tests", "-v"], py_sdk_env)
        e2b_py_env = {"PYTHONPATH": os.pathsep.join([str(ROOT / "integrations" / "e2b" / "python"), str(ROOT / "sdks" / "python")])}
        gate("e2b-python", [sys.executable, "-m", "unittest", "discover", "-s", "integrations/e2b/python/tests", "-p", "test_e2b_unit.py", "-v"], e2b_py_env)
        if sys.platform == "linux":
            gate("e2b-python-rollback", [sys.executable, "tests/e2b_rollback.py", args.krun_vm])
        if shutil.which("node"):
            if sys.platform == "linux":
                gate("e2b-ts-rollback", ["node", "tests/e2b_rollback.mjs", args.krun_vm])
            gate("sdk-ts", ["node", "--test", "sdks/typescript/test/sdk.test.mjs"])
            gate("deepseek-harness", ["node", "--test", "integrations/deepseek-harness/test/plugin.test.mjs"])
            gate("e2b-ts-gateway", ["node", "--test", "integrations/e2b/typescript/test/unit.test.mjs", "integrations/e2b/typescript/test/gateway.test.mjs"])

    # 2. Formal Verification (CBMC 27 proofs + 31 mutants) + C FFI ASan/UBSan (Unix)
    if not args.skip_cbmc and not IS_WIN and (shutil.which("cbmc") or os.environ.get("CBMC") or list(Path.home().glob(".kani/*/bin/cbmc"))):
        gate("cbmc-and-c-ffi-asan-ubsan", ["bash", "tests/cbmc_proof/check.sh"])

    # 2b. Cross-repo Contract Gate, Live Security Escape Suite & OCI TLA+ Trace Refinement
    gate("knix-contract-gate", [sys.executable, "tests/knix_contract_gate.py", "--knix", args.knix])
    gate("security-escape-e2e", [sys.executable, "tests/security_escape_e2e.py", "--krun", args.krun, "--krun-vm", args.krun_vm, "--knix", args.knix])
    if not IS_WIN:
        gate("tla-trace-refinement", [sys.executable, "tests/tla_trace_check.py", "--krun", args.krun, "--knix", args.knix])

    # 3. Comprehensive Enterprise GA Matrix (C01-C12)
    comp_cmd = [sys.executable, "tests/comprehensive_e2e.py", "--krun", args.krun, "--krun-vm", args.krun_vm, "--knix", args.knix]
    if args.guest_elf:
        comp_cmd += ["--guest-elf", args.guest_elf]
    gate("comprehensive-c01-c12", comp_cmd)

    # 4. OCI Runtime & Registry v2 (OCI-01..OCI-06) + CRI v1 / RuntimeService
    gate("oci-runtime-v2", [sys.executable, "tests/oci_e2e.py", "--krun", args.krun, "--knix", args.knix])
    if not IS_WIN:
        gate("cri-v1-gateway", [sys.executable, "tests/cri_gateway_e2e.py", "--krun", args.krun])
        gate("cri-pod-network", [sys.executable, "tests/pod_network_e2e.py", "--krun", args.krun])
        gate("cri-enterprise-ga-chaos", [sys.executable, "tests/cri_soak_chaos.py", "--krun", args.krun])
        gate("cri-spdy-snapshot-sdk", [sys.executable, "tests/cri_spdy_snapshot_e2e.py", "--krun", args.krun, "--krun-vm", args.krun_vm, "--knix", args.knix])

    # 5. Cross-Platform Parity (T01..T22)
    gate("cross-platform-t01-t22", [sys.executable, "tests/cross_platform_e2e.py", "--krun", args.krun, "--krun-vm", args.krun_vm, "--knix", args.knix])

    # 6. Production E2E, L7-SLO & Chaos Gates
    if sys.platform.startswith("linux"):
        gate("e2e-full-l7-slo", [sys.executable, "tests/e2e/run_e2e.py", "--krun-vm", args.krun_vm, "--krun-cli", args.krun, "--suite", "full"])
        gate("e2e-chaos", [sys.executable, "tests/e2e/run_e2e.py", "--krun-vm", args.krun_vm, "--krun-cli", args.krun, "--suite", "chaos"])
    else:
        gate("e2e-smoke", [sys.executable, "tests/e2e/run_e2e.py", "--krun-vm", args.krun_vm, "--krun-cli", args.krun, "--suite", "smoke"])
        gate("e2e-chaos", [sys.executable, "tests/e2e/run_e2e.py", "--krun-vm", args.krun_vm, "--krun-cli", args.krun, "--suite", "chaos"])

    passed = sum(1 for r in results if r["ok"])
    missing = required_gates(sys.platform) - {r["name"] for r in results}
    partial = args.skip_cbmc or args.skip_sdks
    summary = {
        "missing": sorted(missing),
        "full_run": not partial and not missing,
        "platform": f"{sys.platform}-{platform.machine().lower()}",
        "passed": passed,
        "total": len(results),
        "passed_gates": passed,
        "total_gates": len(results),
        "gates": results,
    }
    if args.report:
        summary.update(inputs=binding, binaries=binaries, started_ns=started, finished_ns=time.time_ns(),
                       full_run=summary["full_run"] and binding == inputs() and binaries == fingerprints())
        rp = Path(args.report)
        rp.parent.mkdir(parents=True, exist_ok=True)
        rp.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"\nGA_GATE_SUMMARY:{json.dumps(summary)}", flush=True)
    return 0 if passed == len(results) and (partial or summary["full_run"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
