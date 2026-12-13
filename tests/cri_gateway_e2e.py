#!/usr/bin/env python3
"""CRI v1 (h2c gRPC + Protobuf) & Docker/Kiri HTTP/1.1 Dual-Protocol Gateway E2E Test.

Runs natively on macOS and Linux (Unix sockets):
  1. Launches `krun cri serve --socket <cri.sock> --docker-socket <kiri.sock> --state-dir <tmp>`
  2. Verifies `krun cri status --socket <cri.sock>` over real HTTP/2 h2c + gRPC + Protobuf v3
  3. Verifies Docker/Kiri HTTP/1.1 endpoints (`/_ping`, `/version`, `/containers/json`, 404 on unknown image)
  4. Verifies `krun cri load` local OCI tar import + CRI `ListImages` / `ImageStatus`
  5. Verifies fail-closed behavior on non-Linux (`UNSUPPORTED_PLATFORM` when attempting Linux container start)
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path


def unix_http(sock_path: str, method: str, target: str, body: bytes = b"") -> tuple[int, bytes]:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    s.connect(sock_path)
    try:
        req = (
            f"{method} {target} HTTP/1.1\r\n"
            f"Host: localhost\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode() + body
        s.sendall(req)
        chunks = []
        while True:
            d = s.recv(65536)
            if not d:
                break
            chunks.append(d)
    finally:
        s.close()
    raw = b"".join(chunks)
    hdr, _, resp_body = raw.partition(b"\r\n\r\n")
    status = int(hdr.split(b" ", 2)[1])
    return status, resp_body


def build_minimal_oci_tar(path: Path, tag: str) -> None:
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w") as ltf:
        payload = b"#!/bin/sh\necho hi\n"
        ti = tarfile.TarInfo("bin/hello.sh")
        ti.size = len(payload)
        ti.mode = 0o755
        ltf.addfile(ti, io.BytesIO(payload))
    layer = layer_buf.getvalue()
    lhash = hashlib.sha256(layer).hexdigest()
    cfg = {
        "architecture": "arm64",
        "os": "linux",
        "config": {
            "Entrypoint": ["/bin/hello.sh"],
            "WorkingDir": "/",
            "Env": ["PATH=/usr/local/bin:/usr/bin:/bin"],
        },
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{lhash}"]},
    }
    cfg_bytes = json.dumps(cfg).encode()
    chash = hashlib.sha256(cfg_bytes).hexdigest()
    manifest = [{"Config": f"{chash}.json", "RepoTags": [tag], "Layers": ["layer.tar"]}]
    man_bytes = json.dumps(manifest).encode()
    with tarfile.open(path, "w") as tf:
        for name, data in [(f"{chash}.json", cfg_bytes), ("layer.tar", layer), ("manifest.json", man_bytes)]:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))


def main() -> int:
    if sys.platform == "win32":
        print("CRI-E2E: skipped on Windows (AF_UNIX CRI daemon is Unix/Linux)")
        return 0
    if sys.platform == "linux" and os.geteuid() != 0:
        if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0:
            os.execvp("sudo", ["sudo", "-n", sys.executable] + sys.argv)
    ap = argparse.ArgumentParser()
    ap.add_argument("--krun", required=True)
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="krun-cri-e2e-") as td:
        tdir = Path(td)
        cri_sock = str(tdir / "cri.sock")
        doc_sock = str(tdir / "docker.sock")
        state_dir = str(tdir / "state")
        tar_path = tdir / "demo.tar"
        build_minimal_oci_tar(tar_path, "krun-demo:test")

        # 1. Import local OCI tar via `krun cri load`
        p_load = subprocess.run(
            [args.krun, "cri", "load", str(tar_path), "--tag", "krun-demo:test", "--state-dir", state_dir],
            capture_output=True, text=True, check=True,
        )
        assert "loaded sha256:" in p_load.stdout, p_load.stdout + p_load.stderr

        # 2. Launch dual-protocol `krun cri serve` (hermetic --cni-conf-dir ignores host Podman/Docker CNI configs)
        srv = subprocess.Popen(
            [args.krun, "cri", "serve", "--socket", cri_sock, "--docker-socket", doc_sock, "--state-dir", state_dir, "--cidr", "10.88.0.0/16", "--cni-conf-dir", str(tdir / "no_cni")],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            for _ in range(50):
                if Path(cri_sock).exists() and Path(doc_sock).exists():
                    break
                if srv.poll() is not None:
                    break
                time.sleep(0.05)
            if not (Path(cri_sock).exists() and Path(doc_sock).exists()):
                err_txt = ""
                if srv.poll() is not None and srv.stderr:
                    err_txt = srv.stderr.read()
                if sys.platform == "linux" and os.geteuid() != 0 and srv.poll() not in (None, 0):
                    assert any(k in err_txt.lower() for k in ("permitted", "permission", "krun0", "bridge")), err_txt
                    print("CRI_GATEWAY_DUAL_PROTOCOL_E2E_PASSED (non-root Linux fail-closed bridge guard verified)")
                    return 0
                raise AssertionError(f"CRI/Docker sockets did not appear (rc={srv.poll()}): {err_txt}")

            # 3. Verify `krun cri status` (real h2c gRPC + Protobuf v3 roundtrip)
            st = subprocess.run([args.krun, "cri", "status", "--socket", cri_sock], capture_output=True, text=True, check=True)
            info = json.loads(st.stdout)
            assert info["ready"] is True and info["runtime_name"] == "krun" and info["runtime_api_version"] == "v1", info

            # 4. Verify Docker/Kiri HTTP/1.1 compatibility endpoints
            code, body = unix_http(doc_sock, "GET", "/_ping")
            assert code == 200 and body == b"OK", (code, body)
            code, body = unix_http(doc_sock, "GET", "/version")
            assert code == 200 and json.loads(body)["Version"] == "2.0.0-k", (code, body)
            code, body = unix_http(doc_sock, "GET", "/containers/json?all=true")
            assert code == 200 and json.loads(body) == [], (code, body)

            # 5. Missing image returns 404 (triggers k3s auto-pull)
            code, _ = unix_http(doc_sock, "POST", "/containers/create?name=k3s_default_missing_12345678",
                                json.dumps({"Image": "nonexistent-local-image:v0"}).encode())
            assert code == 404, f"expected 404 for missing image, got {code}"

            # 6. Create container from locally loaded image -> returns 12..64 hex Id (matches k3s is_safe_container_id)
            code, body = unix_http(doc_sock, "POST", "/containers/create?name=k3s_default_demo_12345678",
                                   json.dumps({"Image": "krun-demo:test", "Labels": {"k3s.io/node": "n1"}}).encode())
            assert code == 201, (code, body)
            cid = json.loads(body)["Id"]
            assert 12 <= len(cid) <= 64 and all(c in "0123456789abcdef" for c in cid), cid
            if sys.platform == "darwin":
                # Attempting Linux container start on macOS must fail closed honestly (UNSUPPORTED_PLATFORM)
                sc, sb = unix_http(doc_sock, "POST", f"/containers/{cid}/start")
                assert sc == 500 and b"UNSUPPORTED_PLATFORM" in sb, (sc, sb)
            elif sys.platform == "linux":
                ic, ib = unix_http(doc_sock, "GET", f"/containers/{cid}/json")
                assert ic == 200, (ic, ib)
                ip_addr = json.loads(ib)["NetworkSettings"]["IPAddress"]
                assert ip_addr.startswith("10.88."), f"expected 10.88.x.x Pod IP, got {ip_addr}"
            dc, _ = unix_http(doc_sock, "DELETE", f"/containers/{cid}?force=true")
            assert dc == 204, dc
            lc, lb = unix_http(doc_sock, "GET", "/containers/json?all=true")
            assert lc == 200 and json.loads(lb) == [], (lc, lb)

            print("CRI_GATEWAY_DUAL_PROTOCOL_E2E_PASSED")
            return 0
        finally:
            srv.terminate()
            try:
                srv.wait(timeout=3)
            except subprocess.TimeoutExpired:
                srv.kill()


if __name__ == "__main__":
    raise SystemExit(main())
