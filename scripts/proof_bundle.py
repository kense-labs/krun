#!/usr/bin/env python3
"""Generate and verify a tamper-evident proof bundle for krun.

Binds:
  - Git commit & tree state
  - Toolchain versions & K compiler SHA-256
  - Production Pure-K source manifest SHA-256 (src/**/*.k, cmd/*.k)
  - Production compiled C & binary artifacts (build/krun, build/krun-vm, krun.c, krun_vm.c, posix-abi.c)
  - Formal verification & fuzzing evidence (CBMC 27 proofs + 31 mutants + ASan/UBSan FFI,
    TLA+ 21 specs + 31 negative mutants, 50k ASan/UBSan fuzz, optional GA Gate summary)
  - Canonical top-level bundle_sha256 digest
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 16)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def canonical_json(obj: dict) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def source_manifest(root: Path) -> tuple[dict[str, str], str]:
    files: dict[str, str] = {}
    for pat in ("*.k", "k.lock", "k.kcl", "src/**/*.k", "cmd/*.k", "sdks/k/*.k",
                "tests/cbmc_proof/*", "tests/fuzz/*", "tests/verify*.sh", "specs/tla/*.tla",
                "specs/tla/*.cfg", "tests/ga_gate.py", "scripts/proof_bundle.py"):
        for p in sorted(root.glob(pat)):
            if p.is_file():
                rel = p.relative_to(root).as_posix()
                files[rel] = sha256_file(p)
    digest = sha256_bytes(canonical_json(files))
    return files, digest


def git_info(root: Path) -> dict:
    def run_git(*args: str) -> str:
        r = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)
        return r.stdout.strip() if r.returncode == 0 else ""

    status = run_git("status", "--porcelain")
    return {
        "commit": run_git("rev-parse", "HEAD"),
        "branch": run_git("rev-parse", "--abbrev-ref", "HEAD"),
        "dirty": bool(status),
    }


def find_k_compiler() -> Path | None:
    env_k = os.environ.get("K")
    if env_k and Path(env_k).is_file():
        return Path(env_k).resolve()
    which_k = shutil.which("k")
    if which_k:
        return Path(which_k).resolve()
    local_k = Path.home() / ".local" / "bin" / "k"
    return local_k.resolve() if local_k.is_file() else None


def find_cbmc() -> str:
    env_c = os.environ.get("CBMC")
    if env_c:
        return env_c
    w = shutil.which("cbmc")
    if w:
        return w
    kani = sorted((Path.home() / ".kani").glob("*/bin/cbmc"))
    return str(kani[-1]) if kani else "cbmc"


def cmd_version(argv: list[str]) -> str:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=10)
        out = (r.stdout or r.stderr).strip().splitlines()
        return out[0] if out else ""
    except Exception:
        return ""


def inputs() -> dict:
    k = find_k_compiler()
    return {
        "commit": git_info(ROOT)["commit"],
        "source_manifest_sha256": source_manifest(ROOT)[1],
        "k_sha256": sha256_file(k) if k else "",
    }


def commands(iterations: int) -> dict:
    return {
        "cbmc": ["bash", "tests/cbmc_proof/check.sh"],
        "tla": ["bash", "tests/verify_all_tla.sh"],
        "fuzz": ["bash", "tests/fuzz/run_regression.sh", str(iterations)],
    }


def complete(name: str, output: str, iterations: int) -> bool:
    """Check individual results as well as the suite's final sentinel."""
    if name == "cbmc":
        script = (ROOT / "tests/cbmc_proof/check.sh").read_text()
        expected = set(re.findall(r"^verify (\w+) ", script, re.M)) | {"prod_krun_vm_security_guards"}
        proved = set(re.findall(r"^krun-cbmc/(\w+) \*\* 0 of \d+ failed ", output, re.M))
        covered = set(re.findall(r"^krun-cbmc/(\w+) .* covered \(100.0%\)", output, re.M))
        caught = set(re.findall(r"^krun-cbmc/mutant-m(\d+) .*: CAUGHT ", output, re.M))
        return (len(expected) == 27 and expected == proved == covered
                and caught == {str(n) for n in range(1, 32)}
                and "ALL_27_KRUN_CBMC_PROOFS_AND_31_MUTANTS_PASSED" in output.splitlines()
                and "ABI_FFI_ASAN_UBSAN_PASSED" in output.splitlines())
    if name == "tla":
        specs = {p.stem for p in (ROOT / "specs/tla").glob("*.tla")}
        passed = set(re.findall(r"^krun-tla \[\d+\] (\w+): PASS .*0 states left on queue", output, re.M))
        script = (ROOT / "tests/verify_all_tla.sh").read_text()
        mutants = {f"{model}/{case}" for model, case in
                   re.findall(r"^mutate_and_expect_fail (\w+) (\w+)", script, re.M)}
        legacy = (ROOT / "tests/verify_port_lease.sh").read_text()
        cases = {case for row in re.findall(r"^for \w+ in (.+); do", legacy, re.M) for case in row.split()}
        return (len(specs) >= 21 and specs == passed and len(mutants) + len(cases) == 31
                and mutants == set(re.findall(r"^krun-tla/mutant-(\S+): CAUGHT ", output, re.M))
                and cases == set(re.findall(r"^Detected .*?mutation for (\w+)$", output, re.M))
                and f"ALL_{len(specs)}_KRUN_TLA_SPECS_AND_31_MUTANTS_PASSED" in output.splitlines())
    return (name == "fuzz" and iterations > 0 and
            f"KRUN_FUZZ_REGRESSION_PASSED ({iterations} iterations, ASan+UBSan)" in output.splitlines())


def run_suite(name, command, binding, iterations, env):
    started = time.time_ns()
    proc = subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, errors="replace")
    finished = time.time_ns()
    ok = proc.returncode == 0 and inputs() == binding and complete(name, proc.stdout, iterations)
    return {
        "status": "PASS" if ok else "FAIL", "command": command, "inputs": binding,
        "started_ns": started, "finished_ns": finished, "returncode": proc.returncode,
        "output": proc.stdout,
    }


def required_gates(system):
    required = {"sdk-python", "e2b-python", "sdk-ts", "deepseek-harness", "e2b-ts-gateway",
                "knix-contract-gate", "security-escape-e2e", "comprehensive-c01-c12",
                "oci-runtime-v2", "cross-platform-t01-t22", "e2e-chaos",
                "e2e-full-l7-slo" if system == "linux" else "e2e-smoke"}
    if system == "linux":
        required.update({"e2b-python-rollback", "e2b-ts-rollback"})
    if system != "win32":
        required.update({"cbmc-and-c-ffi-asan-ubsan", "tla-trace-refinement", "cri-v1-gateway",
                         "cri-pod-network", "cri-enterprise-ga-chaos", "cri-spdy-snapshot-sdk"})
    return required


def controller_paths(knix):
    paths = {"knix": Path(knix)}
    if sys.platform == "linux":
        # Linux worker_path uses /proc/self/exe, including when launched via a symlink.
        paths["knix-bootstrap"] = Path(knix).resolve(strict=True).with_name("knix-bootstrap")
    return paths


def valid_ga(report, binding, artifacts):
    required = {"krun", "krun-vm", "knix"}
    if sys.platform == "linux":
        required.add("knix-bootstrap")
    gates = report.get("gates", [])
    return (required <= artifacts.keys()
            and report.get("inputs") == binding and report.get("full_run") is True
            and 0 < report.get("started_ns", 0) <= report.get("finished_ns", 0) <= time.time_ns()
            and all(report.get("binaries", {}).get(key) == artifacts[key]["sha256"]
                    and re.fullmatch("[0-9a-f]{64}", artifacts[key]["sha256"]) is not None
                    for key in required)
            and report.get("platform") == f"{sys.platform}-{platform.machine().lower()}"
            and required_gates(sys.platform) <= {gate["name"] for gate in gates}
            and len(gates) == report.get("total") == report.get("passed")
            and len({gate["name"] for gate in gates}) == len(gates)
            and all(gate["ok"] is True and type(gate["rc"]) is int and gate["rc"] == 0 for gate in gates))


def valid_proofs(doc, binding):
    proofs = doc["proofs"]
    iterations = doc["fuzz_iterations"]
    if not all(binding.values()) or not isinstance(iterations, int) or iterations <= 0:
        return False
    for name, command in commands(iterations).items():
        row = proofs.get(name, {})
        if not (row.get("status") == "PASS" and row.get("inputs") == binding
                and row.get("command") == command and row.get("returncode") == 0
                and 0 < row["started_ns"] <= row["finished_ns"] <= time.time_ns()
                and complete(name, row["output"], iterations)):
            print(f"FAIL: missing or invalid {name} evidence", file=sys.stderr)
            return False
    return proofs.get("ga_gate") is None or valid_ga(proofs["ga_gate"], binding, doc["artifacts"])


def artifacts_in(build_dir, knix=None):
    result = {}
    for rel in ("krun", "krun-vm", "krun.c", "krun_vm.c", "posix-abi.c"):
        path = build_dir / rel
        if path.is_file():
            result[rel] = {"sha256": sha256_file(path), "bytes": path.stat().st_size}
    if not {"krun", "krun-vm"} <= result.keys():
        raise ValueError(f"missing production binaries in {build_dir}")
    if knix is not None:
        for name, path in controller_paths(knix).items():
            result[name] = {"sha256": sha256_file(path), "bytes": path.stat().st_size}
    return result


def controller(args, has_ga):
    if not has_ga:
        return None
    return Path(args.knix) if args.knix else ROOT.parent / "knix" / "build" / "knix"


def generate_bundle(args: argparse.Namespace) -> int:
    build_dir = (ROOT / args.build_dir).resolve()
    out_path = Path(args.out).resolve()
    binding = inputs()
    knix = controller(args, bool(args.ga_report))
    artifacts = artifacts_in(build_dir, knix)
    proofs = {name: {"status": "NOT_RUN"} for name in commands(args.fuzz_iters)}
    if args.run_proofs:
        if not all(binding.values()) or args.fuzz_iters < 1:
            raise ValueError("commit, compiler and a positive iteration count are required")
        # Each invocation gets an empty proof directory. No previous logs are consumed.
        with tempfile.TemporaryDirectory(dir=build_dir) as tmp:
            env = dict(os.environ, K=str(find_k_compiler()), CBMC=find_cbmc(), KRUN_CBMC_OUT=tmp)
            for name, command in commands(args.fuzz_iters).items():
                proofs[name] = run_suite(name, command, binding, args.fuzz_iters, env)
    proofs["ga_gate"] = json.loads(Path(args.ga_report).read_text()) if args.ga_report else None
    if args.ga_report and not isinstance(proofs["ga_gate"], dict):
        raise ValueError("explicit GA report must contain a gate summary")
    if inputs() != binding or artifacts_in(build_dir, knix) != artifacts:
        raise ValueError("build inputs changed during collection")
    payload = {
        "schema": "krun.proof-bundle.v2",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "git": git_info(ROOT),
        "host": {"os": platform.system().lower(), "arch": platform.machine().lower()},
        "toolchain": {
            "k_version": cmd_version([str(find_k_compiler()), "--version"]) if binding["k_sha256"] else "",
            "k_sha256": binding["k_sha256"],
            "cbmc_version": cmd_version([find_cbmc(), "--version"]),
        },
        "source_manifest_sha256": binding["source_manifest_sha256"],
        "artifacts": artifacts, "proofs": proofs, "fuzz_iterations": args.fuzz_iters,
    }
    payload["bundle_sha256"] = sha256_bytes(canonical_json(payload))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"[PROOF-BUNDLE] {out_path}", *(f"{name}={proofs[name]['status']}" for name in commands(args.fuzz_iters)))
    return 0 if valid_proofs(payload, binding) else 1


def verify_bundle(args: argparse.Namespace) -> int:
    doc = json.loads(Path(args.verify).read_text(encoding="utf-8"))
    digest = doc.pop("bundle_sha256", "")
    if doc.get("schema") != "krun.proof-bundle.v2" or digest != sha256_bytes(canonical_json(doc)):
        raise ValueError("wrong schema or bundle digest")
    binding = inputs()
    if doc["git"]["commit"] != binding["commit"] or doc["toolchain"]["k_sha256"] != binding["k_sha256"]:
        raise ValueError("git commit or compiler changed")
    if not args.allow_dirty and (doc["git"]["dirty"] or git_info(ROOT)["dirty"]):
        raise ValueError("dirty working tree (use --allow-dirty for pre-commit verification)")
    if doc["source_manifest_sha256"] != binding["source_manifest_sha256"]:
        raise ValueError("source or proof inputs changed")
    knix = controller(args, doc["proofs"].get("ga_gate") is not None)
    if doc["artifacts"] != artifacts_in((ROOT / args.build_dir).resolve(), knix):
        raise ValueError("missing or changed build artifacts")
    if not valid_proofs(doc, binding):
        raise ValueError("incomplete proof evidence")
    print(f"[PROOF-BUNDLE] VERIFIED {digest}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--build-dir", default="build")
    ap.add_argument("--out", default=str(ROOT / "build" / "proof_bundle.json"))
    ap.add_argument("--verify", default="", help="Verify an existing proof_bundle.json")
    ap.add_argument("--run-proofs", action="store_true", help="Execute CBMC, TLA+, and fuzz suites before bundling")
    ap.add_argument("--fuzz-iters", type=int, default=50000)
    ap.add_argument("--ga-report", default="")
    ap.add_argument("--knix", default=os.environ.get("KRUN_KNIX_BIN"),
                    help="Knix executable used by the GA suite, also required on verification if nondefault")
    ap.add_argument("--allow-dirty", action="store_true")
    args = ap.parse_args()
    try:
        return verify_bundle(args) if args.verify else generate_bundle(args)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
