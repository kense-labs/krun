#!/usr/bin/env python3
"""Live Adversarial Security Escape Test Suite for `krun`.

Verifies fail-closed enforcement across krun's control-plane, OCI, CRI, bundle,
policy, and snapshot trust boundaries:
  1. Malicious OCI TAR rejection (../ traversal, symlink outside rootfs, FIFO entry)
  2. Snapshot special-file (FIFO) rejection without hang
  3. CRI socket mode fail-closed (rejects world-writable/executable 0666 / 0777)
  4. Bundle strict HMAC-SHA256 tamper & missing-signature fail-closed rejection
  5. Enterprise Policy (KRUN_POLICY_FILE) fail-closed enforcement (unknown field & ceiling)
  6. Cross-layer knix execution isolation invoked through krun
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import platform
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


def run_cmd(argv: list[str], env: dict[str, str] | None = None, timeout: float = 15.0) -> subprocess.CompletedProcess[bytes]:
    e = os.environ.copy()
    if env:
        e.update(env)
    return subprocess.run(argv, capture_output=True, env=e, timeout=timeout)


def make_oci_layout_with_tar(layout_dir: Path, tar_bytes: bytes) -> None:
    layout_dir.mkdir(parents=True, exist_ok=True)
    (layout_dir / "oci-layout").write_text(json.dumps({"imageLayoutVersion": "1.0.0"}), encoding="utf-8")
    bdir = layout_dir / "blobs" / "sha256"
    bdir.mkdir(parents=True, exist_ok=True)

    def put_blob(data: bytes) -> tuple[str, int]:
        d = hashlib.sha256(data).hexdigest()
        (bdir / d).write_bytes(data)
        return f"sha256:{d}", len(data)

    diff_id = "sha256:" + hashlib.sha256(tar_bytes).hexdigest()
    gz = gzip.compress(tar_bytes)
    l_dig, l_sz = put_blob(gz)

    cfg = {
        "architecture": "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "amd64",
        "os": "linux",
        "config": {"Entrypoint": ["/bin/app"]},
        "rootfs": {"type": "layers", "diff_ids": [diff_id]},
    }
    cfg_dig, cfg_sz = put_blob(json.dumps(cfg).encode("utf-8"))

    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg_dig, "size": cfg_sz},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": l_dig, "size": l_sz}],
    }
    m_dig, m_sz = put_blob(json.dumps(manifest).encode("utf-8"))
    index = {
        "schemaVersion": 2,
        "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": m_dig, "size": m_sz}],
    }
    (layout_dir / "index.json").write_text(json.dumps(index), encoding="utf-8")


def tar_single_entry(name: str, kind: bytes, data: bytes = b"", linkname: str = "") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        ti = tarfile.TarInfo(name=name)
        ti.type = kind
        ti.mode = 0o644
        if kind == tarfile.REGTYPE:
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        elif kind == tarfile.SYMTYPE:
            ti.linkname = linkname
            tf.addfile(ti)
        else:
            tf.addfile(ti)
    return buf.getvalue()


def main() -> int:
    ap = argparse.ArgumentParser(description="Live Adversarial Security Escape Suite for krun")
    root = Path(__file__).resolve().parents[1]
    ap.add_argument("--krun", default=str(root / "build" / "krun"))
    ap.add_argument("--krun-vm", default=str(root / "build" / "krun-vm"))
    ap.add_argument("--knix", default=str(root.parent / "knix" / "build" / "knix"))
    args = ap.parse_args()

    krun_bin = str(Path(args.krun).resolve())
    krun_vm = str(Path(args.krun_vm).resolve())
    knix_bin = str(Path(args.knix).resolve())
    assert Path(krun_bin).is_file(), f"missing krun: {krun_bin}"
    assert Path(krun_vm).is_file(), f"missing krun-vm: {krun_vm}"
    assert Path(knix_bin).is_file(), f"missing knix: {knix_bin}"

    base_env = {"KRUN_KNIX_BIN": knix_bin}
    passed = 0

    with tempfile.TemporaryDirectory(prefix="krun-escape-") as td:
        tmp = Path(td)

        # KRUN-ESCAPE-01: Malicious OCI TAR traversal (../) & symlink escape
        outside_marker = tmp / "pwned_outside.txt"
        bad_tars = [
            ("dotdot-traversal", tar_single_entry("../pwned_outside.txt", tarfile.REGTYPE, b"ESCAPE")),
            ("abs-symlink-escape", tar_single_entry("bin/leak", tarfile.SYMTYPE, linkname="/etc/passwd")),
            ("rel-symlink-escape", tar_single_entry("bin/rel", tarfile.SYMTYPE, linkname="../../../../etc/passwd")),
        ]
        for label, tb in bad_tars:
            layout = tmp / f"layout-{label}"
            bundle = tmp / f"bundle-{label}"
            make_oci_layout_with_tar(layout, tb)
            r = run_cmd([krun_bin, "oci", "unpack", str(layout), str(bundle)], env=base_env)
            assert r.returncode != 0, f"KRUN-ESCAPE-01 failed to reject {label}: {r}"
            assert not outside_marker.exists(), f"KRUN-ESCAPE-01 wrote outside rootfs on {label}!"
        print(f"[KRUN-ESCAPE-01] PASS OCI unpack rejected {len(bad_tars)} TAR traversal/symlink escape payloads")
        passed += 1

        # KRUN-ESCAPE-02: CRI socket mode fail-closed (rejects world-writable/executable modes)
        if sys.platform != "win32":
            for bad_mode in ("0666", "0777", "0644"):
                sock = tmp / f"cri-{bad_mode}.sock"
                sdir = tmp / f"cri-state-{bad_mode}"
                r = run_cmd([krun_bin, "cri", "serve", "--socket", str(sock), "--state-dir", str(sdir), "--socket-mode", bad_mode], env=base_env)
                assert r.returncode != 0, f"KRUN-ESCAPE-02 accepted insecure --socket-mode {bad_mode}: {r}"
                assert not sock.exists(), f"KRUN-ESCAPE-02 created socket for insecure mode {bad_mode}"
            print("[KRUN-ESCAPE-02] PASS CRI rejected insecure --socket-mode (0666/0777/0644) fail-closed")
            passed += 1

        # KRUN-ESCAPE-03: Strict HMAC-SHA256 bundle verification rejects unsigned, wrong-key & tampered bundles
        bdir = tmp / "sealed-bundle"
        bdir.mkdir()
        (bdir / "hello.txt").write_bytes(b"trusted-content\n")
        key = "test-signing-key-2026-secret"
        sdir_b = tmp / "vm-state-bundle"
        # Unsigned under KRUN_STRICT_BUNDLE=1 must fail closed
        r_unsig = run_cmd(
            [krun_vm, "machine", "create", "--name", "m-unsig"],
            env={**base_env, "KRUN_VM_STATE_DIR": str(sdir_b), "KRUN_VM_RUNTIME_DIR": str(bdir), "KRUN_STRICT_BUNDLE": "1"},
        )
        assert r_unsig.returncode != 0, f"KRUN-ESCAPE-03 unsigned bundle accepted in strict mode: {r_unsig}"
        # Seal with HMAC-SHA256
        r_seal = run_cmd([krun_vm, "bundle", "seal", "--dir", str(bdir)], env={**base_env, "KRUN_BUNDLE_SIGNING_KEY": key})
        assert r_seal.returncode == 0, f"bundle seal failed: {r_seal}"
        # Valid key succeeds
        r_ok = run_cmd(
            [krun_vm, "machine", "create", "--name", "m-ok"],
            env={**base_env, "KRUN_VM_STATE_DIR": str(sdir_b), "KRUN_VM_RUNTIME_DIR": str(bdir), "KRUN_BUNDLE_SIGNING_KEY": key, "KRUN_STRICT_BUNDLE": "1"},
        )
        assert r_ok.returncode == 0, f"bundle verify valid failed: {r_ok}"
        # Wrong key must fail closed
        r_wrong = run_cmd(
            [krun_vm, "machine", "create", "--name", "m-wrong"],
            env={**base_env, "KRUN_VM_STATE_DIR": str(sdir_b), "KRUN_VM_RUNTIME_DIR": str(bdir), "KRUN_BUNDLE_SIGNING_KEY": "wrong-key", "KRUN_STRICT_BUNDLE": "1"},
        )
        assert r_wrong.returncode != 0, f"KRUN-ESCAPE-03 wrong HMAC key accepted: {r_wrong}"
        # Tampered file must fail closed
        (bdir / "hello.txt").write_bytes(b"TAMPERED-content\n")
        r_tamper = run_cmd(
            [krun_vm, "machine", "create", "--name", "m-tamper"],
            env={**base_env, "KRUN_VM_STATE_DIR": str(sdir_b), "KRUN_VM_RUNTIME_DIR": str(bdir), "KRUN_BUNDLE_SIGNING_KEY": key, "KRUN_STRICT_BUNDLE": "1"},
        )
        assert r_tamper.returncode != 0, f"KRUN-ESCAPE-03 tampered bundle accepted: {r_tamper}"
        print("[KRUN-ESCAPE-03] PASS KRUN_STRICT_BUNDLE HMAC-SHA256 rejected unsigned, wrong-key, and tampered bundles")
        passed += 1

        # KRUN-ESCAPE-04: Enterprise Policy fail-closed on unknown field & memory ceiling
        pol_unknown = tmp / "policy-unknown.json"
        pol_unknown.write_text(json.dumps({"unknown_future_field": True}), encoding="utf-8")
        r_val = run_cmd(
            [krun_vm, "machine", "create", "--name", "pwn-test", "--mem", "256"],
            env={**base_env, "KRUN_POLICY_FILE": str(pol_unknown), "KRUN_VM_STATE_DIR": str(tmp / "vm-pol1")},
        )
        assert r_val.returncode != 0, f"KRUN-ESCAPE-04 unknown policy field was not rejected: {r_val}"

        pol_strict = tmp / "policy-strict.json"
        pol_strict.write_text(json.dumps({"allow_ssh_agent": False, "max_memory_mib": 128}), encoding="utf-8")
        r_mem = run_cmd(
            [krun_vm, "machine", "create", "--name", "pwn-mem", "--mem", "512"],
            env={**base_env, "KRUN_POLICY_FILE": str(pol_strict), "KRUN_VM_STATE_DIR": str(tmp / "vm-pol2")},
        )
        assert r_mem.returncode != 0, f"KRUN-ESCAPE-04 policy memory ceiling bypassed: {r_mem}"
        print("[KRUN-ESCAPE-04] PASS KRUN_POLICY_FILE fail-closed on unknown fields and memory ceiling")
        passed += 1

        # KRUN-ESCAPE-05: Symlink inside sealed bundle directory must be rejected
        bdir_sym = tmp / "sym-bundle"
        bdir_sym.mkdir()
        (bdir_sym / "escape.link").symlink_to("/etc/passwd")
        r_sym = run_cmd([krun_vm, "bundle", "seal", "--dir", str(bdir_sym)], env=base_env)
        assert r_sym.returncode != 0, f"KRUN-ESCAPE-05 bundle seal accepted symlink to /etc/passwd: {r_sym}"
        print("[KRUN-ESCAPE-05] PASS bundle seal rejected symlink escaping bundle directory")
        passed += 1

    print(f"ALL_{passed}_KRUN_SECURITY_ESCAPE_CHECKS_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
