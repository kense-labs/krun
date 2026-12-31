"""Regression fixtures for the evidence consumers. No suite is certified by these tests."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import proof_bundle as bundle
from snapshot_gate import (IncompleteSnapshot, checkpoint_result, snapshot_command,
                           read_guest)


class Coverage(unittest.TestCase):
    def test_missing_node_does_not_certify_full_run(self):
        import ga_gate
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            binary = Path(tmp) / "bin"
            binary.write_bytes(b"fixture")
            binary.with_name("knix-bootstrap").write_bytes(b"worker")
            args = ["ga_gate.py", "--report", str(report), "--krun", str(binary),
                    "--krun-vm", str(binary), "--knix", str(binary)]
            with patch.object(sys, "argv", args), patch.object(bundle, "inputs", return_value={}), \
                    patch.object(ga_gate.shutil, "which", return_value=None), \
                    patch.object(ga_gate, "run_step", side_effect=lambda name, *a, **kw:
                                 dict(name=name, ok=True, rc=0)), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(ga_gate.main(), 1)
            summary = json.loads(report.read_text())
            self.assertFalse(summary["full_run"])
            self.assertIn("sdk-ts", summary["missing"])
            self.assertEqual(summary["binaries"]["knix"], bundle.sha256_file(binary))

    def test_full_report_requires_each_platform_gate(self):
        binaries = dict(krun="a"*64, knix="b"*64)
        binaries["krun-vm"] = "c"*64
        binaries["knix-bootstrap"] = "e"*64
        artifacts = {name: dict(sha256=value) for name, value in binaries.items()}
        for system in ("linux", "win32", "darwin"):
            with patch.object(sys, "platform", system):
                names = bundle.required_gates(system)
                self.assertIn("sdk-ts", names)
                self.assertEqual({"e2b-python-rollback", "e2b-ts-rollback"} <= names, system == "linux")
                self.assertEqual("cbmc-and-c-ffi-asan-ubsan" in names, system != "win32")
                for omit in [None, *names]:
                    gates = [dict(name=n, ok=True, rc=0) for n in names if n != omit]
                    report = dict(inputs={}, full_run=True, started_ns=1, finished_ns=2,
                                  platform=f"{system}-{bundle.platform.machine().lower()}",
                                  binaries=binaries, gates=gates, passed=len(gates), total=len(gates))
                    self.assertEqual(bundle.valid_ga(report, {}, artifacts), omit is None)
                    if omit is None:
                        old = dict(report, binaries={k:v for k,v in binaries.items() if k != "knix-bootstrap"})
                        self.assertEqual(bundle.valid_ga(old, {}, artifacts), system != "linux")
                        changed = dict(artifacts, knix=dict(sha256="d"*64))
                        self.assertFalse(bundle.valid_ga(report, {}, changed))

    def test_linux_worker_follows_controller_and_is_rehashed(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(sys, "platform", "linux"):
            root = Path(tmp)
            runtime = root / "runtime"
            runtime.mkdir()
            for path in (root/"krun", root/"krun-vm", root/"knix-bootstrap", runtime/"knix"):
                path.write_bytes(b"fixture")
            link = root / "knix"
            link.symlink_to(runtime / "knix")
            worker = runtime / "knix-bootstrap"
            with self.assertRaises(FileNotFoundError):
                bundle.artifacts_in(root, link)
            worker.write_bytes(b"worker")
            recorded = bundle.artifacts_in(root, link)
            self.assertEqual(recorded["knix-bootstrap"]["sha256"], bundle.sha256_file(worker))
            worker.write_bytes(b"change")
            self.assertNotEqual(recorded, bundle.artifacts_in(root, link))

    def test_controller_is_rehashed_on_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("krun", "krun-vm", "knix", "knix-bootstrap"):
                (root / name).write_bytes(name.encode())
            knix = root / "knix"
            recorded = bundle.artifacts_in(root, knix)
            self.assertEqual(recorded["knix"]["sha256"], bundle.sha256_file(knix))
            self.assertNotIn("knix", bundle.artifacts_in(root))
            knix.write_bytes(b"swap")
            self.assertNotEqual(recorded, bundle.artifacts_in(root, knix))
            knix.unlink()
            with self.assertRaises(FileNotFoundError):
                bundle.artifacts_in(root, knix)


class SnapshotGate(unittest.TestCase):
    def test_artifacts_and_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "checkpoint.ksnap"
            for status in (9, 12):
                with self.assertRaises(IncompleteSnapshot):
                    checkpoint_result(status, path)
            with self.assertRaises(RuntimeError):
                checkpoint_result(13, path)
            with self.assertRaises(FileNotFoundError):
                checkpoint_result(0, path)
            for raw in (b"KSNP0001", b"KNIXSNAP", b"KNIXSNAP\1" + bytes(87)):
                path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    checkpoint_result(0, path)
            payload = b"fixture"
            header = b"KNIXSNAP\1" + bytes(47) + struct.pack("<Q", len(payload))
            path.write_bytes(header + hashlib.sha256(payload).digest() + payload)
            checkpoint_result(0, path)
            path.write_bytes(path.read_bytes()[:-1] + b"X")
            with self.assertRaises(ValueError):
                checkpoint_result(0, path)
            path.write_bytes(b"SNAP_STATE a1 3\n")
            self.assertEqual(read_guest(path, previous=(b"a1", 1)), (b"a1", 3))
            for prev in [(b"a1", 4), (b"b2", 1)]:
                with self.assertRaises(RuntimeError):
                    read_guest(path, previous=prev)

    def test_require_exact_outcomes(self):
        with patch("snapshot_gate.subprocess.run") as run:
            for action in ("create", "pause", "resume", "fork"):
                run.return_value = subprocess.CompletedProcess([], 1, "", "timed out")
                with self.assertRaises(RuntimeError):
                    snapshot_command("krun", ".", action)
            with self.assertRaises(RuntimeError):
                snapshot_command("krun", ".", "fork", invalid_name=True)
            run.return_value = subprocess.CompletedProcess([], 1, "", "invalid fork name")
            snapshot_command("krun", ".", "fork", invalid_name=True)


def fixture_output():
    # Simulate the programs' output in memory only. Never write fixtures to a production proof directory.
    cbmc = (ROOT / "tests/cbmc_proof/check.sh").read_text()
    proofs = re.findall(r"^verify (\w+) ", cbmc, re.M) + ["prod_krun_vm_security_guards"]
    lines = []
    for proof in proofs:
        lines.extend([f"krun-cbmc/{proof} ** 0 of 1 failed (1 iterations)",
                      f"krun-cbmc/{proof} ** 1 of 1 covered (100.0%)"])
    lines += [f"krun-cbmc/mutant-m{i} (test): CAUGHT (VERIFICATION FAILED)" for i in range(1, 32)]
    lines += ["ALL_27_KRUN_CBMC_PROOFS_AND_31_MUTANTS_PASSED", "ABI_FFI_ASAN_UBSAN_PASSED"]
    specs = list((ROOT / "specs/tla").glob("*.tla"))
    tla = [f"krun-tla [{i}] {s.stem}: PASS (0 states left on queue)" for i, s in enumerate(specs, 1)]
    script = (ROOT / "tests/verify_all_tla.sh").read_text()
    for model, case in re.findall(r"^mutate_and_expect_fail (\w+) (\w+)", script, re.M):
        tla.append(f"krun-tla/mutant-{model}/{case}: CAUGHT (test)")
    legacy = (ROOT / "tests/verify_port_lease.sh").read_text()
    for row in re.findall(r"^for \w+ in (.+); do", legacy, re.M):
        tla.extend(f"Detected mutation for {case}" for case in row.split())
    tla.append(f"ALL_{len(specs)}_KRUN_TLA_SPECS_AND_31_MUTANTS_PASSED")
    return {"cbmc": "\n".join(lines), "tla": "\n".join(tla),
            "fuzz": "KRUN_FUZZ_REGRESSION_PASSED (50000 iterations, ASan+UBSan)"}


class ProofGate(unittest.TestCase):
    def test_empty_stale_partial_and_complete(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stderr(io.StringIO()), \
                contextlib.redirect_stdout(io.StringIO()), patch.object(bundle, "find_k_compiler", return_value=Path(sys.executable)):
            root = Path(tmp)
            for name in ("krun", "krun-vm"):
                (root / name).write_bytes(b"sample")
            out = root / "bundle.json"
            args = ["bundle", "--build-dir", tmp, "--out", str(out), "--allow-dirty"]
            with patch.object(sys, "argv", args):
                self.assertEqual(bundle.main(), 1)
                doc = json.loads(out.read_bytes())
                for gate in bundle.commands(50000):
                    self.assertEqual(doc["proofs"][gate]["status"], "NOT_RUN")
                old = root / "cbmc-proof"
                old.mkdir()
                (old / "proof_stale.log").write_text("VERIFICATION SUCCESSFUL")
                self.assertEqual(bundle.main(), 1)
            controller = root / "knix"
            controller.write_bytes(b"controller")
            report = root / "report.json"
            report.write_text("null")
            invalid = args + ["--ga-report", str(report), "--knix", str(controller)]
            out.unlink()
            with patch.object(sys, "argv", invalid):
                self.assertEqual(bundle.main(), 1)
                self.assertFalse(out.exists())
            logs = fixture_output()
            commands = bundle.commands(50000)
            real_run = subprocess.run
            def mock_run(command, **opts):
                for name, argv in commands.items():
                    if command == argv:
                        self.assertFalse(list(Path(opts["env"]["KRUN_CBMC_OUT"]).iterdir()))
                        return subprocess.CompletedProcess(argv, 0, logs[name])
                return real_run(command, **opts)
            with patch.object(sys, "argv", args + ["--run-proofs"]), patch.object(subprocess, "run", mock_run):
                self.assertEqual(bundle.main(), 0)
            with patch.object(sys, "argv", args + ["--verify", str(out)]):
                self.assertEqual(bundle.main(), 0)
                data = out.read_bytes()
                for change in ("commit", "k_sha256", "source_manifest_sha256", "missing", "failed", "incomplete", "ga"):
                    doc = json.loads(data)
                    row = doc["proofs"]["cbmc"]
                    if change == "missing":
                        del doc["proofs"]["tla"]
                    elif change == "failed":
                        row["returncode"] = 1
                    elif change == "incomplete":
                        row["output"] = "\n".join(row["output"].splitlines()[1:])
                    elif change == "ga":
                        doc["proofs"]["ga_gate"] = {"total": 1, "passed": 1}
                    else:
                        row["inputs"][change] = "stale"
                    del doc["bundle_sha256"]
                    doc["bundle_sha256"] = bundle.sha256_bytes(bundle.canonical_json(doc))
                    out.write_text(json.dumps(doc))
                    self.assertEqual(bundle.main(), 1, change)


if __name__ == "__main__":
    unittest.main()
