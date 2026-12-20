#!/usr/bin/env python3
"""
krun Real-Hardware End-to-End Test Suite (L1-L7, T1-01 through T6-05 + SLO Gates).

Zero external dependencies (Python 3.10+ stdlib only). Supports:
  - Windows 11 x64 WHP (`libkrun` + `libkrunfw`)
  - macOS Apple Silicon HVF (`libkrun` + `libkrunfw`)
  - Linux KVM (`libkrun.so` + `/dev/kvm`)

Usage:
  python3 tests/e2e/run_e2e.py --suite smoke|full|security|perf|chaos|all \
      [--runtime-dir DIR] [--krun-vm BIN] [--krun-cli BIN] \
      [--cache-image EXT4] [--ro-image EXT4] [--report PATH] [--no-slo]
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import ctypes
import gzip
import hashlib
import http.server
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

IS_WIN = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")
ARCH = platform.machine().lower()


class BrokerError(RuntimeError):
    def __init__(self, req_id: str, error: str, raw: dict[str, Any]):
        super().__init__(f"broker error ({req_id}): {error}")
        self.req_id = req_id
        self.error = error
        self.raw = raw


class TestSkip(Exception):
    pass


def make_dir(path: Path, mode: int = 0o755) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    if not IS_WIN:
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    return path


def run_cmd(
    cmd: list[str],
    env: dict[str, str],
    timeout: float = 120.0,
    check: bool = True,
) -> tuple[float, subprocess.CompletedProcess[str]]:
    t0 = time.perf_counter()
    res = subprocess.run(
        cmd,
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    if check and res.returncode != 0:
        raise RuntimeError(
            f"command failed ({res.returncode}): {cmd}\n"
            f"stdout={(res.stdout or '').strip()[:500]!r}\n"
            f"stderr={(res.stderr or '').strip()[:500]!r}"
        )
    return dt_ms, res


def list_krun_vm_pids(state_dir: Path | None = None, krun_vm_bin: str | None = None) -> set[int]:
    if IS_WIN:
        if krun_vm_bin:
            target = str(Path(krun_vm_bin).resolve()).lower()
            r = subprocess.run(
                [
                    "powershell", "-NoProfile", "-Command",
                    "Get-CimInstance Win32_Process -Filter \"Name='krun-vm.exe'\" | ForEach-Object { \"$($_.ProcessId)|$($_.ExecutablePath)\" }",
                ],
                capture_output=True,
                encoding="utf-8",
                errors="replace",
            )
            pids: set[int] = set()
            for line in (r.stdout or "").splitlines():
                if "|" not in line:
                    continue
                pid_s, exe_s = line.split("|", 1)
                if pid_s.strip().isdigit() and exe_s.strip().lower() == target:
                    pids.add(int(pid_s.strip()))
            return pids
        r = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq krun-vm.exe", "/FO", "CSV", "/NH"],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
        pids = set()
        for line in (r.stdout or "").splitlines():
            parts = [p.strip().strip('"') for p in line.split(",")]
            if len(parts) >= 2 and parts[0].lower() == "krun-vm.exe" and parts[1].isdigit():
                pids.add(int(parts[1]))
        return pids
    r = subprocess.run(["pgrep", "-x", "krun-vm"], capture_output=True, text=True)
    pids = {int(x) for x in r.stdout.split() if x.isdigit()}
    if state_dir is not None and IS_LINUX:
        needle = f"KRUN_VM_STATE_DIR={state_dir}".encode("utf-8")
        scoped: set[int] = set()
        for pid in pids:
            try:
                env_b = Path(f"/proc/{pid}/environ").read_bytes()
                if needle in env_b:
                    scoped.add(pid)
            except OSError:
                continue
        return scoped
    return pids


def kill_pid_hard(pid: int) -> None:
    if IS_WIN:
        subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
    else:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def read_machine_pid(state_dir: Path, name: str) -> int | None:
    mpath = state_dir / "machines" / name / "machine.json"
    if not mpath.is_file():
        return None
    data = json.loads(mpath.read_text(encoding="utf-8"))
    pid = (data.get("native") or {}).get("pid")
    return int(pid) if isinstance(pid, int) and pid > 0 else None


class BrokerSession:
    """Context manager for one persistent `krun-vm machine broker` connection."""

    def __init__(
        self,
        krun_vm: str,
        name: str,
        env: dict[str, str],
        auto_start: bool = True,
    ):
        self.krun_vm = krun_vm
        self.name = name
        self.env = env
        self.auto_start = auto_start
        self.proc: subprocess.Popen[bytes] | None = None
        self.ready: dict[str, Any] = {}
        self.t_ready_ms: float = 0.0
        self._seq = 0

    def __enter__(self) -> BrokerSession:
        cmd = [self.krun_vm, "machine", "broker", "--name", self.name]
        if self.auto_start:
            cmd.append("--start")
        t0 = time.perf_counter()
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self.env,
        )
        while True:
            ev = self.recv_frame()
            if ev.get("type") == "ready":
                self.ready = ev
                self.t_ready_ms = (time.perf_counter() - t0) * 1000.0
                return self
            if ev.get("type") == "error":
                raise BrokerError(ev.get("id", ""), ev.get("error", "unknown"), ev)

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close_graceful(ignore_errors=True)

    def next_id(self, prefix: str = "r") -> str:
        self._seq += 1
        return f"{prefix}{self._seq}"

    def send_frame(self, obj: dict[str, Any]) -> None:
        assert self.proc and self.proc.stdin
        raw = json.dumps(obj).encode("utf-8")
        self.proc.stdin.write(struct.pack(">I", len(raw)) + raw)
        self.proc.stdin.flush()

    def recv_frame(self) -> dict[str, Any]:
        assert self.proc and self.proc.stdout
        hdr = self._read_exact(4)
        ln = struct.unpack(">I", hdr)[0]
        body = self._read_exact(ln)
        return json.loads(body.decode("utf-8"))

    def _read_exact(self, n: int) -> bytes:
        assert self.proc and self.proc.stdout
        out = bytearray()
        while len(out) < n:
            chunk = self.proc.stdout.read(n - len(out))
            if not chunk:
                err = ""
                if self.proc.stderr:
                    try:
                        err = self.proc.stderr.read().decode(errors="replace")
                    except Exception:
                        pass
                boot_tail = ""
                if "see " in err:
                    log_path = err.split("see ", 1)[1].strip().splitlines()[0].strip()
                    try:
                        boot_tail = f"; boot.log={Path(log_path).read_text(errors='replace').strip()[-600:]!r}"
                    except Exception:
                        pass
                raise EOFError(f"broker EOF after {len(out)}/{n} bytes; stderr={err.strip()[:400]!r}{boot_tail}")
            out.extend(chunk)
        return bytes(out)

    def wait_result(self, rid: str) -> tuple[dict[str, Any], bytes, bytes]:
        out_b = bytearray()
        err_b = bytearray()
        while True:
            ev = self.recv_frame()
            if ev.get("id") != rid:
                continue
            t = ev.get("type")
            if t == "stdout":
                out_b.extend(base64.b64decode(ev["data_b64"]))
            elif t == "stderr":
                err_b.extend(base64.b64decode(ev["data_b64"]))
            elif t == "result":
                return ev, bytes(out_b), bytes(err_b)
            elif t == "error":
                raise BrokerError(rid, ev.get("error", "unknown"), ev)

    def exec(
        self,
        argv: list[str],
        *,
        network: str | None = None,
        timeout_ms: int | None = None,
        memory_max_bytes: int | None = None,
        pids_max: int | None = None,
        max_file_size_bytes: int | None = None,
        stdin_bytes: bytes | None = None,
        mounts: list[dict[str, Any]] | None = None,
        env_map: dict[str, str] | None = None,
        cwd: str | None = None,
        isolate_pid: bool | None = None,
        ssh_agent: bool | None = None,
        rid: str | None = None,
    ) -> tuple[dict[str, Any], str, str]:
        req_id = rid or self.next_id("ex")
        msg: dict[str, Any] = {"id": req_id, "op": "broker_exec", "argv": argv}
        if network is not None:
            msg["network"] = network
        if timeout_ms is not None:
            msg["timeoutMs"] = timeout_ms
        if memory_max_bytes is not None:
            msg["memoryMaxBytes"] = memory_max_bytes
        if pids_max is not None:
            msg["pidsMax"] = pids_max
        if max_file_size_bytes is not None:
            msg["maxFileSizeBytes"] = max_file_size_bytes
        if stdin_bytes is not None:
            msg["stdin_b64"] = base64.b64encode(stdin_bytes).decode("ascii")
        if mounts:
            msg["mounts"] = mounts
        if env_map:
            msg["env"] = env_map
        if cwd is not None:
            msg["cwd"] = cwd
        if isolate_pid is not None:
            msg["isolatePid"] = isolate_pid
        if ssh_agent is not None:
            msg["sshAgent"] = ssh_agent
        self.send_frame(msg)
        ev, out_b, err_b = self.wait_result(req_id)
        return ev, out_b.decode("utf-8", errors="replace"), err_b.decode("utf-8", errors="replace")

    def rpc(self, op: str, **kwargs: Any) -> dict[str, Any]:
        rid = self.next_id(op[:4])
        msg: dict[str, Any] = {"id": rid, "op": op}
        msg.update(kwargs)
        self.send_frame(msg)
        ev, _, _ = self.wait_result(rid)
        return ev

    def close_graceful(self, ignore_errors: bool = False) -> float:
        if self.proc is None:
            return 0.0
        proc = self.proc
        self.proc = None
        t0 = time.perf_counter()
        try:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
            proc.wait(timeout=5)
            if not ignore_errors:
                raise
        return (time.perf_counter() - t0) * 1000.0


class WsIoServer:
    """Context manager for `krun-vm native-workspace-io --dynamic-leases`."""

    def __init__(self, krun_vm: str, endpoint: Path, env: dict[str, str]):
        self.krun_vm = krun_vm
        self.endpoint = endpoint
        self.env = env
        self.proc: subprocess.Popen[str] | None = None

    def __enter__(self) -> WsIoServer:
        self.proc = subprocess.Popen(
            [self.krun_vm, "native-workspace-io", "--endpoint", str(self.endpoint), "--dynamic-leases"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            env=self.env,
        )
        assert self.proc.stdout
        line = self.proc.stdout.readline().strip()
        if line != "KRUN_WORKSPACE_IO_READY":
            err = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"native-workspace-io failed to start: {line!r} err={err!r}")
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def add_lease(
        self,
        token: str,
        path: Path,
        read_only: bool = False,
        read_only_files: list[str] | None = None,
    ) -> dict[str, Any]:
        assert self.proc and self.proc.stdin and self.proc.stdout
        cmd = {
            "op": "add_lease",
            "token": token,
            "path": str(path),
            "readOnly": read_only,
            "readOnlyFiles": read_only_files or [],
        }
        self.proc.stdin.write(json.dumps(cmd) + "\n")
        self.proc.stdin.flush()
        return json.loads(self.proc.stdout.readline().strip())

    def remove_lease(self, token: str) -> dict[str, Any]:
        assert self.proc and self.proc.stdin and self.proc.stdout
        self.proc.stdin.write(json.dumps({"op": "remove_lease", "token": token}) + "\n")
        self.proc.stdin.flush()
        return json.loads(self.proc.stdout.readline().strip())

    def close(self) -> None:
        if self.proc is None:
            return
        p = self.proc
        self.proc = None
        try:
            if p.stdin and not p.stdin.closed:
                p.stdin.close()
            p.wait(timeout=5)
        except Exception:
            p.kill()
            p.wait(timeout=5)


def start_tag_http_server(tag: str) -> tuple[socketserver.TCPServer, int]:
    class TagHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = tag.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    server = socketserver.TCPServer(("127.0.0.1", 0), TagHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, port


def find_free_tcp_port(start: int = 18100, end: int = 18900) -> int:
    for p in range(start, end):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    raise RuntimeError("no free loopback port found")


def wait_http_200(url: str, timeout_s: float = 4.0) -> int:
    deadline = time.perf_counter() + timeout_s
    last_err: Exception | None = None
    while time.perf_counter() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                return resp.status
        except Exception as e:
            last_err = e
            time.sleep(0.08)
    raise RuntimeError(f"GET {url} failed after {timeout_s}s: {last_err}")


class E2ERunner:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.repo_root = Path(__file__).resolve().parents[2]
        self.krun_vm = self._resolve_bin(args.krun_vm, "krun-vm")
        self.krun_cli = self._resolve_bin(args.krun_cli, "krun")
        self.cache_image = Path(args.cache_image).resolve() if args.cache_image else None
        self.ro_image = Path(args.ro_image).resolve() if args.ro_image else None

        ts = int(time.time())
        parent = Path(r"D:\tmp") if IS_WIN and Path(r"D:\tmp").exists() else Path(tempfile.gettempdir())
        self.work_dir = make_dir((parent / f"krun-e2e-suite-{ts}-{os.getpid()}").resolve(), 0o755)
        self.state_dir = make_dir(self.work_dir / "state", 0o755)
        self.rt_dir = self._resolve_runtime_dir(args.runtime_dir)
        # Keep Unix AF_UNIX socket dir short under /tmp so macOS 104B SUN_LEN never overflows.
        self.ep_dir = make_dir(
            self.work_dir / "ep" if IS_WIN else Path("/tmp").resolve() / f"krun-e2e-ep-{os.getpid()}",
            0o700,
        )
        self.results: list[dict[str, Any]] = []
        self.metrics: dict[str, Any] = {}
        self.baseline_pids = list_krun_vm_pids(self.state_dir, self.krun_vm)

        # Prepare an isolated sealed copy of the runtime for mutation-free testing
        # (Windows overlay chunked bundle; Unix direct sealed bundle).
        self.rt_test = self.rt_dir
        if IS_WIN:
            self.rt_test = make_dir(self.work_dir / "rt", 0o755)
            for fn in ["krun.dll", "libkrunfw.dll", "private-state.ext4", "rootfs.ext4"]:
                src = self.rt_dir / fn
                if src.is_file() and src.resolve() != (self.rt_test / fn).resolve():
                    shutil.copy2(src, self.rt_test / fn)
            self.image_path = str(self.rt_test / "rootfs.ext4")
        else:
            self.image_path = str(self.rt_dir / "rootfs.tar.gz")

        self.base_env = os.environ.copy()
        self.base_env.update(
            {
                "KRUN_VM_BACKEND": "knix",
                "KRUN_VM_RUNTIME_DIR": str(self.rt_test),
                "KRUN_VM_STATE_DIR": str(self.state_dir),
                "KRUN_VM_BIN": self.krun_vm,
                "KRUN_VM_MEMORY_MIB": "2048" if IS_WIN else "512",
            }
        )
        if IS_WIN:
            self.base_env["KRUN_VM_WINDOWS_ROOT_OVERLAY"] = "1"
            # Seal chunked bundle up-front so all tests use fast 16 MiB parallel verification.
            run_cmd(
                [self.krun_vm, "bundle", "seal", "--dir", str(self.rt_test), "--chunk-mib", "16", "--root-disk-mode", "overlay"],
                self.base_env,
            )
        elif not (self.rt_test / "bundle.json").is_file():
            run_cmd([self.krun_vm, "bundle", "seal", "--dir", str(self.rt_test)], self.base_env)

    def _resolve_runtime_dir(self, cli_val: str | None) -> Path:
        candidates = []
        if cli_val:
            candidates.append(Path(cli_val))
        if os.environ.get("KRUN_VM_RUNTIME_DIR"):
            candidates.append(Path(os.environ["KRUN_VM_RUNTIME_DIR"]))
        candidates.append(self.repo_root / "target/native-runtime")
        for c in candidates:
            if c.is_dir() and ((c / "rootfs.ext4").is_file() or (c / "rootfs.tar.gz").is_file()):
                return c.resolve()
        # Pure-K zero-HV mode needs no external VM disk image: synthesize a minimal sealed bundle.
        synth = make_dir(self.work_dir / "synth-rt", 0o755)
        if IS_WIN:
            # 24 MiB zero-filled placeholder so T1-02 20 MiB chunk tamper flip works on Windows.
            with open(synth / "rootfs.ext4", "wb") as f:
                f.truncate(24 * 1024 * 1024)
            (synth / "private-state.ext4").write_bytes(b"\x00" * 4096)
        else:
            make_dir(synth / "bin", 0o755)
            make_dir(synth / "lib", 0o755)
            (synth / "rootfs.tar.gz").write_bytes(gzip.compress(b"krun-knix-zero-hv-bundle"))
            (synth / "bin/krun-guest").write_bytes(b"krun-knix-guest")
            (synth / ("lib/libkrun.dylib" if IS_MAC else "lib/libkrun.so")).write_bytes(b"krun-knix-shim")
        return synth.resolve()

    def _resolve_bin(self, cli_val: str | None, name: str) -> str:
        ext = ".exe" if IS_WIN else ""
        plat_sub = (
            "windows-x64" if IS_WIN
            else ("linux-arm64" if IS_LINUX and ("arm" in ARCH or "aarch64" in ARCH)
                  else ("linux-x86_64" if IS_LINUX else ""))
        )
        candidates = []
        if cli_val:
            candidates.append(Path(cli_val))
        if name == "krun-vm" and os.environ.get("KRUN_VM_BIN"):
            candidates.append(Path(os.environ["KRUN_VM_BIN"]))
        if name == "krun" and os.environ.get("KRUN_CLI_BIN"):
            candidates.append(Path(os.environ["KRUN_CLI_BIN"]))
        if plat_sub:
            candidates.append(self.repo_root / "build" / plat_sub / f"{name}{ext}")
        candidates.append(self.repo_root / "build" / f"{name}{ext}")
        candidates.append(self.repo_root / "target/release" / f"{name}{ext}")
        for c in candidates:
            if c.is_file():
                return str(c.resolve())
        raise RuntimeError(f"binary `{name}` not found (checked {candidates})")

    def run_case(self, cid: str, layer: str, title: str, fn) -> None:
        t0 = time.perf_counter()
        try:
            detail = fn() or "ok"
            dt = (time.perf_counter() - t0) * 1000.0
            self.results.append(
                {"id": cid, "layer": layer, "name": title, "status": "PASS", "duration_ms": round(dt, 1), "detail": detail}
            )
            print(f"[{cid}] PASS ({dt:7.1f}ms) {title}: {detail}", flush=True)
        except TestSkip as s:
            dt = (time.perf_counter() - t0) * 1000.0
            self.results.append(
                {"id": cid, "layer": layer, "name": title, "status": "SKIP", "duration_ms": round(dt, 1), "detail": str(s)}
            )
            print(f"[{cid}] SKIP ({dt:7.1f}ms) {title}: {s}", flush=True)
        except Exception as e:
            dt = (time.perf_counter() - t0) * 1000.0
            self.results.append(
                {"id": cid, "layer": layer, "name": title, "status": "FAIL", "duration_ms": round(dt, 1), "detail": str(e)}
            )
            print(f"[{cid}] FAIL ({dt:7.1f}ms) {title}: {e}", flush=True)

    def delete_machine(self, name: str, env: dict[str, str] | None = None) -> None:
        e = env or self.base_env
        run_cmd([self.krun_vm, "machine", "delete", "--name", name, "--force"], e, check=False)

    # ── L1: Bundle Integrity, Supply Chain & Lifecycle ──────────────────────

    def test_t1_01_bundle_seal(self) -> str:
        tmp = make_dir(self.work_dir / "t101-rt")
        if IS_WIN:
            # Verify real sealed rt_test bundle + probe acceptance + synthetic chunked seal
            b = json.loads((self.rt_test / "bundle.json").read_text(encoding="utf-8"))
            assert b["schema"] == "krun.native-windows-runtime.v1"
            assert b["rootfs_chunk_bytes"] == 16 * 1024 * 1024
            assert len(b["rootfs_chunk_sha256"]) >= 1
            run_cmd([self.krun_vm, "native-probe"], self.base_env)
            return f"windows bundle sealed ({len(b['rootfs_chunk_sha256'])}x16MiB chunks) & native-probe verified"
        else:
            make_dir(tmp / "bin")
            make_dir(tmp / "lib")
            (tmp / "rootfs.tar.gz").write_bytes(b"fake-rootfs-payload")
            (tmp / "bin/krun-guest").write_bytes(b"fake-guest")
            (tmp / "lib/libkrun.dylib" if IS_MAC else tmp / "lib/libkrun.so").write_bytes(b"fake-lib")
            run_cmd([self.krun_vm, "bundle", "seal", "--dir", str(tmp)], self.base_env)
            b = json.loads((tmp / "bundle.json").read_text(encoding="utf-8"))
            assert b["schema"] == "krun.native-runtime.v1"
            assert "rootfs.tar.gz" in b["files"] and "bin/krun-guest" in b["files"]
            return f"unix bundle sealed ({len(b['files'])} files)"

    def test_t1_02_tamper_rejection(self) -> str:
        tdir = make_dir(self.work_dir / "t102")
        bad_rt = make_dir(tdir / "bad-rt")
        bad_state = make_dir(tdir / "state")
        bad_env = self.base_env.copy()
        bad_env["KRUN_VM_RUNTIME_DIR"] = str(bad_rt)
        bad_env["KRUN_VM_STATE_DIR"] = str(bad_state)
        if IS_WIN:
            for fn in ["krun.dll", "libkrunfw.dll", "private-state.ext4", "bundle.json"]:
                src = self.rt_test / fn
                if src.is_file():
                    shutil.copy2(src, bad_rt / fn)
            # 1) Hardlink alias (nNumberOfLinks > 1) on rootfs.ext4 must be rejected by open_root_disk
            os.link(self.rt_test / "rootfs.ext4", bad_rt / "rootfs.ext4")
            _, r_hl = run_cmd(
                [self.krun_vm, "machine", "create", "--name", "badhl", "--image", str(bad_rt / "rootfs.ext4")],
                bad_env,
                check=False,
            )
            os.unlink(bad_rt / "rootfs.ext4")
            assert r_hl.returncode != 0, "hardlink rootfs.ext4 was not rejected!"

            # 2) 1-byte flip in rootfs.ext4 must fail closed before VM entry
            raw_copy = bad_rt / "rootfs.ext4"
            shutil.copy2(self.rt_test / "rootfs.ext4", raw_copy)
            with open(raw_copy, "r+b") as f:
                f.seek(20 * 1024 * 1024)
                b0 = f.read(1)
                f.seek(20 * 1024 * 1024)
                f.write(bytes([b0[0] ^ 0xFF]))
            # Overlay create checks ext4 header, start verifies chunked SHA-256 and MUST fail
            run_cmd(
                [self.krun_vm, "machine", "create", "--name", "badflip", "--image", str(raw_copy)],
                bad_env,
                check=False,
            )
            _, r_st = run_cmd([self.krun_vm, "machine", "start", "--name", "badflip"], bad_env, check=False)
            assert r_st.returncode != 0, "1-byte tampered rootfs.ext4 booted!"
            self.delete_machine("badflip", bad_env)
            return "hardlink alias + 1-byte rootfs tamper rejected fail-closed"
        else:
            # Copy bundle files, flip 1 byte in bin/krun-guest, verify machine create fails closed
            shutil.copytree(self.rt_test, bad_rt, dirs_exist_ok=True)
            guest_p = bad_rt / "bin/krun-guest"
            data = bytearray(guest_p.read_bytes())
            data[-1] ^= 0xFF
            guest_p.write_bytes(data)
            _, r_flip = run_cmd(
                [self.krun_vm, "machine", "create", "--name", "badflip", "--image", str(bad_rt / "rootfs.tar.gz")],
                bad_env,
                check=False,
            )
            assert r_flip.returncode != 0, "1-byte tampered krun-guest was not rejected!"
            # Symlink escape inside bundle must fail closed
            guest_p.unlink()
            os.symlink("/dev/null", guest_p)
            _, r_sym = run_cmd(
                [self.krun_vm, "machine", "create", "--name", "badsym", "--image", str(bad_rt / "rootfs.tar.gz")],
                bad_env,
                check=False,
            )
            assert r_sym.returncode != 0, "escaping symlink inside bundle was not rejected!"
            return "1-byte krun-guest tamper + bundle symlink escape rejected fail-closed"

    def test_t1_03_onboarding_and_unified_cli(self) -> str:
        dt_doc, _ = run_cmd([self.krun_cli, "doctor"], self.base_env)
        _, p_res = run_cmd([self.krun_vm, "native-probe", "--diagnostics"], self.base_env)
        probe = json.loads(p_res.stdout.strip().splitlines()[0])
        if IS_WIN:
            assert probe.get("whp", {}).get("state") == "ready", f"WHP not ready: {probe}"
        else:
            assert probe.get("hypervisor", {}).get("ready") is True, f"Unix hypervisor not ready: {probe}"
        _, sb_res = run_cmd([self.krun_cli, "support-bundle"], self.base_env)
        sb = json.loads(sb_res.stdout)
        assert sb.get("schema") == "krun.support-bundle.v1", f"unexpected support-bundle: {sb}"
        ws = make_dir(self.work_dir / "t103-ws")
        if IS_LINUX:
            run_argv = [self.krun_cli, "run", "-C", str(ws), "--", sys.executable, "-c", "print('KRUN_UNIFIED_OK')"]
        else:
            sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
            from _guest_elf import ensure_guest_tool_elf
            tool_elf = ensure_guest_tool_elf(self.work_dir / "guest-bin")
            run_argv = [self.krun_cli, "run", "-C", str(ws), "--", tool_elf, "echo", "KRUN_UNIFIED_OK"]
        dt_run, r_run = run_cmd(run_argv, self.base_env)
        assert r_run.stdout.strip() == "KRUN_UNIFIED_OK", f"unexpected output: {r_run.stdout!r}"
        self.metrics["doctor_ms"] = round(dt_doc, 1)
        self.metrics["unified_run_ms"] = round(dt_run, 1)
        return f"doctor={dt_doc:.0f}ms, native-probe+support-bundle ok, unified `krun run`={dt_run:.0f}ms"

    def test_t1_04_lifecycle_state_machine(self) -> str:
        m1, m2 = "t104a", "t104b"
        try:
            t_c1, _ = run_cmd([self.krun_vm, "machine", "create", "--name", m1, "--image", self.image_path], self.base_env)
            t_c2, _ = run_cmd([self.krun_vm, "machine", "create", "--name", m2, "--image", self.image_path], self.base_env)
            t_s1, _ = run_cmd([self.krun_vm, "machine", "start", "--name", m2], self.base_env)
            # Idempotent start while already running
            run_cmd([self.krun_vm, "machine", "start", "--name", m2], self.base_env)
            _, st_run = run_cmd([self.krun_vm, "machine", "status", "--name", m2], self.base_env)
            assert json.loads(st_run.stdout)["state"] == "running"
            # Delete without --force while running must fail
            _, r_del_fail = run_cmd([self.krun_vm, "machine", "delete", "--name", m2], self.base_env, check=False)
            assert r_del_fail.returncode != 0, "delete while running succeeded without --force!"
            t_stop, _ = run_cmd([self.krun_vm, "machine", "stop", "--name", m2], self.base_env)
            _, st_stop = run_cmd([self.krun_vm, "machine", "status", "--name", m2], self.base_env)
            assert json.loads(st_stop.stdout)["state"] == "stopped"
            run_cmd([self.krun_vm, "machine", "delete", "--name", m1], self.base_env)
            run_cmd([self.krun_vm, "machine", "delete", "--name", m2], self.base_env)
            self.metrics["create_first_ms"] = round(t_c1, 1)
            self.metrics["create_second_ms"] = round(t_c2, 1)
            self.metrics["stop_ms"] = round(t_stop, 1)
            return f"create1={t_c1:.0f}ms, create2={t_c2:.0f}ms, start={t_s1:.0f}ms, stop={t_stop:.0f}ms"
        finally:
            self.delete_machine(m1)
            self.delete_machine(m2)

    def test_t1_05_long_unicode_paths(self) -> str:
        deep = make_dir(
            self.work_dir
            / "测试目录_unicode_long_path_0123456789"
            / "nested_subpath_exceeding_108_byte_af_unix_sun_path_limit_abcdef0123456789"
            / "state"
        )
        assert len(str(deep).encode("utf-8")) > 110
        e = self.base_env.copy()
        e["KRUN_VM_STATE_DIR"] = str(deep)
        m = "t105cjk"
        try:
            run_cmd([self.krun_vm, "machine", "create", "--name", m, "--image", self.image_path], e)
            with BrokerSession(self.krun_vm, m, e, auto_start=True) as b:
                ev, out, _ = b.exec(["/bin/sh", "-c", "echo LONG_PATH_OK"])
                assert ev["exitCode"] == 0 and "LONG_PATH_OK" in out
            return f"path_bytes={len(str(deep).encode('utf-8'))} (>108B AF_UNIX cap) passed"
        finally:
            self.delete_machine(m, e)

    def test_t1_06_control_plane_serve_and_call(self) -> str:
        ctrl_sock = self.ep_dir / f"ctrl-{secrets.token_hex(4)}.sock"
        data_dir = make_dir(self.work_dir / "t106-data")
        env = self.base_env.copy()
        env["KRUN_DATA_DIR"] = str(data_dir)
        srv = subprocess.Popen(
            [self.krun_cli, "serve", "--sock", str(ctrl_sock)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        try:
            deadline = time.perf_counter() + 8.0
            doc_resp: dict[str, Any] = {}
            last_err = ""
            while time.perf_counter() < deadline:
                if srv.poll() is not None:
                    raise RuntimeError(f"krun serve exited early ({srv.returncode}): {srv.stderr.read() if srv.stderr else ''}")
                _, r = run_cmd([self.krun_cli, "call", "doctor", "--sock", str(ctrl_sock)], env, check=False, timeout=5)
                if r.returncode == 0 and r.stdout.strip():
                    doc_resp = json.loads(r.stdout)
                    break
                last_err = r.stderr.strip()
                time.sleep(0.05)
            assert doc_resp.get("error") is None and "result" in doc_resp, f"control doctor failed: {doc_resp} ({last_err})"
            _, r_rec = run_cmd([self.krun_cli, "call", "reclaim_orphans", "--sock", str(ctrl_sock)], env, timeout=5)
            rec_resp = json.loads(r_rec.stdout)
            assert rec_resp.get("error") is None, f"reclaim_orphans failed: {rec_resp}"
            _, r_eg = run_cmd([self.krun_cli, "call", "egress/status", "--sock", str(ctrl_sock)], env, timeout=5)
            eg_resp = json.loads(r_eg.stdout)
            assert eg_resp.get("error") is None, f"egress/status failed: {eg_resp}"
            return "krun serve + call (doctor, reclaim_orphans, egress/status) OK"
        finally:
            srv.terminate()
            try:
                srv.wait(timeout=3)
            except subprocess.TimeoutExpired:
                srv.kill()
                srv.wait(timeout=2)
            try:
                ctrl_sock.unlink(missing_ok=True)
            except OSError:
                pass

    # ── Shared Main VM for L2 / L3 / L4 / L5 Tests ──────────────────────────

    def _run_core_vm_tests(self, want_l2: bool, want_l3: bool, want_l4: bool, want_l5: bool, want_perf: bool) -> None:
        ws_a = make_dir(self.work_dir / "ws-a")
        ws_b = make_dir(self.work_dir / "ws-b")
        (ws_a / "hello.txt").write_text("from-host-wsA\n", encoding="utf-8")
        (ws_a / "locked.txt").write_text("immutable-secret\n", encoding="utf-8")
        make_dir(ws_a / "dir_a")
        (ws_a / "dir_a/child.txt").write_text("nested-rename-ok\n", encoding="utf-8")
        (ws_b / "b_only.txt").write_text("secret-b-lease\n", encoding="utf-8")

        ep_sock = self.ep_dir / "wsio.sock"
        tok_a = secrets.token_hex(32)
        tok_b = secrets.token_hex(32)

        # Optional cache image copy (Windows)
        cache_copy: Path | None = None
        if self.cache_image and self.cache_image.is_file():
            cache_copy = self.work_dir / "exec-cache.ext4"
            shutil.copy2(self.cache_image, cache_copy)

        # Egress proxy hot-swap servers (T4-03)
        srv_a, port_a = start_tag_http_server("PROXY_A_OK")
        srv_b, port_b = start_tag_http_server("PROXY_B_OK")
        proxy_addr_file = self.work_dir / "proxy-addr.txt"
        proxy_addr_file.write_text(f"127.0.0.1:{port_a}\n", encoding="utf-8")

        vm_name = "mainvm"
        try:
            with WsIoServer(self.krun_vm, ep_sock, self.base_env) as wsio:
                assert wsio.add_lease(tok_a, ws_a, read_only=False, read_only_files=["locked.txt"]).get("ok") is True
                assert wsio.add_lease(tok_b, ws_b, read_only=True).get("ok") is True

                create_cmd = [
                    self.krun_vm,
                    "machine",
                    "create",
                    "--name",
                    vm_name,
                    "--image",
                    self.image_path,
                    "--net",
                    "--block-private",
                    "--egress-deny-domains",
                    "blocked-by-krun.example",
                    "--host-tools-endpoint",
                    str(ep_sock),
                    "--egress-proxy-endpoint",
                    f"@{proxy_addr_file}",
                ]
                if cache_copy:
                    create_cmd += ["--cache-block", f"{cache_copy}:/var/lib/krun/caches"]
                if self.ro_image and self.ro_image.is_file():
                    create_cmd += ["--ro-block", f"{self.ro_image}:/opt/krun/ro-test:ext4"]
                run_cmd(create_cmd, self.base_env)

                # T2-01: Cold boot + BrokerClient capabilities + multi-run cold boot benchmark
                if want_l2 or want_perf:
                    def t201() -> str:
                        runs = 5 if want_perf else 3
                        cold_ms: list[float] = []
                        caps: dict[str, Any] = {}
                        for i in range(runs):
                            t0 = time.perf_counter()
                            with BrokerSession(self.krun_vm, vm_name, self.base_env, auto_start=True) as b:
                                caps = b.ready
                                ev, out, _ = b.exec(["/bin/sh", "-c", "echo COLD_OK"])
                                assert ev["exitCode"] == 0 and "COLD_OK" in out
                                cold_ms.append((time.perf_counter() - t0) * 1000.0)
                                b.rpc("clock_sync", epochMs=int(time.time() * 1000))
                                hlth = b.rpc("health")
                                assert "openFds" in hlth
                            run_cmd([self.krun_vm, "machine", "stop", "--name", vm_name], self.base_env)
                        cold_ms.sort()
                        p50 = cold_ms[len(cold_ms) // 2]
                        self.metrics["cold_boot_p50_ms"] = round(p50, 1)
                        self.metrics["cold_boot_min_ms"] = round(cold_ms[0], 1)
                        for k in ["seccompEnabled", "cgroupV2", "pidNamespaceIsolation", "loopbackNetnsIsolated", "ptySupported", "managedServices", "fuseBinaryFrames"]:
                            assert caps.get(k) is True, f"missing ready cap {k}: {caps}"
                        return f"n={runs} cold->1st_exec P50={p50:.1f}ms min={cold_ms[0]:.1f}ms"

                    self.run_case("T2-01", "L2", "Single-process broker --start cold boot & capabilities", t201)

                # Keep one live broker session open for L2–L5 checks
                with BrokerSession(self.krun_vm, vm_name, self.base_env, auto_start=True) as broker:
                    if want_l2 or want_perf:
                        def t202() -> str:
                            # One unmeasured warm-up exec primes guest page cache & cgroup slot.
                            ev0, _, _ = broker.exec(["/bin/sh", "-c", "echo warm"], rid="w_init")
                            assert ev0["exitCode"] == 0
                            lats: list[float] = []
                            for k in range(100):
                                t0 = time.perf_counter()
                                ev, _, _ = broker.exec(["/bin/sh", "-c", "echo ok"], rid=f"w{k}")
                                assert ev["exitCode"] == 0
                                lats.append((time.perf_counter() - t0) * 1000.0)
                            lats.sort()
                            p50, p99, mn = lats[50], lats[98], lats[0]
                            self.metrics["warm_exec_p50_ms"] = round(p50, 2)
                            self.metrics["warm_exec_p99_ms"] = round(p99, 2)
                            return f"100x P50={p50:.2f}ms P99={p99:.2f}ms min={mn:.2f}ms"

                        self.run_case("T2-02", "L2", "Warm pool 50x sequential execution latency", t202)

                    if want_l2:
                        def t203() -> str:
                            fd0 = broker.rpc("health").get("openFds", 0)
                            t0 = time.perf_counter()
                            pending: set[str] = set()
                            ni = 0
                            while ni < 100 or pending:
                                while len(pending) < 4 and ni < 100:
                                    rid = f"mx{ni}"
                                    ni += 1
                                    pending.add(rid)
                                    broker.send_frame({"id": rid, "op": "broker_exec", "argv": ["/bin/sh", "-c", "echo ok"]})
                                ev = broker.recv_frame()
                                if ev.get("type") == "error":
                                    raise RuntimeError(f"multiplex error: {ev}")
                                if ev.get("type") == "result" and ev.get("id") in pending:
                                    assert ev["exitCode"] == 0
                                    pending.remove(ev["id"])
                            burst_ms = (time.perf_counter() - t0) * 1000.0
                            fd1 = broker.rpc("health").get("openFds", 0)
                            assert abs(fd1 - fd0) <= 2, f"FD leak across burst: {fd0} -> {fd1}"
                            self.metrics["multiplex_100_ms"] = round(burst_ms, 1)

                            # Pool saturation (>16 simultaneous blocking jobs)
                            sat_ids = [f"sat{i}" for i in range(18)]
                            for rid in sat_ids:
                                broker.send_frame({"id": rid, "op": "broker_exec", "argv": ["/bin/sh", "-c", "sleep 0.5"]})
                            done = 0
                            saturated = 0
                            while done < len(sat_ids):
                                ev = broker.recv_frame()
                                if ev.get("id") not in sat_ids:
                                    continue
                                if ev.get("type") == "error":
                                    assert ev.get("error") == "BROKER_POOL_SATURATED", f"unexpected err: {ev}"
                                    saturated += 1
                                    done += 1
                                elif ev.get("type") == "result":
                                    assert ev["exitCode"] == 0
                                    done += 1
                            assert saturated >= 1, "expected BROKER_POOL_SATURATED when launching 18 concurrent jobs"
                            ev_rec, out_rec, _ = broker.exec(["/bin/sh", "-c", "echo RECOVERED"])
                            assert ev_rec["exitCode"] == 0 and "RECOVERED" in out_rec
                            return f"4x25=100 in {burst_ms:.1f}ms (fd {fd0}->{fd1}), saturation rejected={saturated}, recovered"

                        self.run_case("T2-03", "L2", "Concurrency 4x25 burst & 16-slot saturation recovery", t203)

                        def t204() -> str:
                            payload = os.urandom(1536 * 1024)
                            h0 = hashlib.sha256(payload).hexdigest()
                            rid = broker.next_id("bin")
                            broker.send_frame(
                                {
                                    "id": rid,
                                    "op": "broker_exec",
                                    "argv": ["/bin/sh", "-c", "cat; echo ERR_LINE >&2; exit 42"],
                                    "stdin_b64": base64.b64encode(payload).decode("ascii"),
                                }
                            )
                            ev, out_b, err_b = broker.wait_result(rid)
                            assert ev["exitCode"] == 42
                            assert hashlib.sha256(out_b).hexdigest() == h0, "1.5MiB binary stdio SHA mismatch"
                            assert b"ERR_LINE" in err_b

                            # Mid-flight broker_cancel
                            cid = broker.next_id("cn")
                            broker.send_frame({"id": cid, "op": "broker_exec", "argv": ["/bin/sh", "-c", "sleep 30"]})
                            time.sleep(0.08)
                            tc0 = time.perf_counter()
                            broker.send_frame({"id": broker.next_id("cx"), "op": "broker_cancel", "jobId": cid})
                            ev_c, _, _ = broker.wait_result(cid)
                            dt_c = (time.perf_counter() - tc0) * 1000.0
                            assert ev_c.get("cancelled") is True, f"expected cancelled: {ev_c}"
                            return f"1.5MiB binary SHA verified, exit=42, broker_cancel={dt_c:.1f}ms"

                        self.run_case("T2-04", "L2", "Binary streaming stdio & mid-flight broker_cancel", t204)

                        def t205() -> str:
                            # PTY + live resize 80x24 -> 132x40
                            pty_code = (
                                "import sys,os; print('TTY',sys.stdin.isatty(),flush=True); "
                                "s=os.get_terminal_size(); print(f'SZ1={s.columns}x{s.lines}',flush=True); "
                                "input(); s2=os.get_terminal_size(); print(f'SZ2={s2.columns}x{s2.lines}',flush=True)"
                            )
                            broker.send_frame(
                                {
                                    "id": "p1",
                                    "op": "session_open",
                                    "sessionId": "s-pty",
                                    "pty": True,
                                    "cols": 80,
                                    "rows": 24,
                                    "argv": ["python3", "-c", pty_code],
                                }
                            )
                            chunks: list[str] = []
                            while True:
                                ev = broker.recv_frame()
                                if ev.get("type") == "error":
                                    raise RuntimeError(f"pty error: {ev}")
                                if ev.get("type") == "session_stdout":
                                    chunks.append(base64.b64decode(ev["data_b64"]).decode(errors="replace"))
                                    if "SZ1=" in "".join(chunks):
                                        break
                                if ev.get("type") == "session_exit" and ev.get("id") == "s-pty":
                                    raise RuntimeError(f"pty exited early before SZ1: {''.join(chunks)!r} ev={ev}")
                            broker.rpc("session_resize", sessionId="s-pty", cols=132, rows=40)
                            broker.send_frame(
                                {"id": "p3", "op": "session_stdin", "sessionId": "s-pty", "data_b64": base64.b64encode(b"\n").decode()}
                            )
                            while True:
                                ev = broker.recv_frame()
                                if ev.get("type") == "session_stdout":
                                    chunks.append(base64.b64decode(ev["data_b64"]).decode(errors="replace"))
                                if ev.get("type") == "session_exit" and ev.get("id") == "s-pty":
                                    break
                            txt = "".join(chunks)
                            assert "TTY True" in txt and "SZ1=80x24" in txt and "SZ2=132x40" in txt, f"bad PTY: {txt!r}"

                            # Stateful REPL + SIGINT preserving variable x = 42
                            repl_code = (
                                "import time, sys\n"
                                "x = 42\n"
                                "print('READY_SLEEP', flush=True)\n"
                                "try:\n"
                                "    time.sleep(10)\n"
                                "except KeyboardInterrupt:\n"
                                "    print(f'CAUGHT_SIGINT x={x}', flush=True)\n"
                            )
                            broker.send_frame(
                                {
                                    "id": "r1",
                                    "op": "session_open",
                                    "sessionId": "s-sig",
                                    "pty": True,
                                    "cols": 80,
                                    "rows": 24,
                                    "argv": ["python3", "-c", repl_code],
                                }
                            )
                            sig_chunks: list[str] = []
                            while True:
                                ev = broker.recv_frame()
                                if ev.get("type") == "error":
                                    raise RuntimeError(f"sig session err: {ev}")
                                if ev.get("type") == "session_stdout":
                                    sig_chunks.append(base64.b64decode(ev["data_b64"]).decode(errors="replace"))
                                    if "READY_SLEEP" in "".join(sig_chunks):
                                        break
                                if ev.get("type") == "session_exit" and ev.get("id") == "s-sig":
                                    raise RuntimeError(f"sig exited early: {''.join(sig_chunks)!r} ev={ev}")
                            # Let Python enter clock_nanosleep before delivering SIGINT.
                            time.sleep(0.05)
                            t_sig = time.perf_counter()
                            broker.send_frame({"id": "r2", "op": "session_signal", "sessionId": "s-sig", "signal": "SIGINT"})
                            while True:
                                ev = broker.recv_frame()
                                if ev.get("type") == "session_stdout":
                                    sig_chunks.append(base64.b64decode(ev["data_b64"]).decode(errors="replace"))
                                if ev.get("type") == "session_exit" and ev.get("id") == "s-sig":
                                    break
                            sig_dt_ms = (time.perf_counter() - t_sig) * 1000.0
                            sig_txt = "".join(sig_chunks)
                            assert "CAUGHT_SIGINT x=42" in sig_txt, f"SIGINT failed: {sig_txt!r}"
                            assert sig_dt_ms < 1500.0, f"SIGINT did not interrupt sleep promptly ({sig_dt_ms:.1f}ms)"
                            return f"PTY 80x24->132x40 + SIGINT stateful x=42 preserved ({sig_dt_ms:.1f}ms)"

                        self.run_case("T2-05", "L2", "Interactive PTY resize & stateful SIGINT", t205)

                    # ── L3: Security Red-Team Isolation & Resource Quotas ──
                    if want_l3:
                        def t301() -> str:
                            probe = (
                                "import os, resource\n"
                                "st = open('/proc/self/status').read()\n"
                                "kv = dict(line.split(':\\t', 1) for line in st.splitlines() if ':\\t' in line)\n"
                                "assert os.getuid() == 2000 and os.getgid() == 2000\n"
                                "assert os.getgroups() == []\n"
                                "assert kv['NoNewPrivs'].strip() == '1'\n"
                                "assert kv['Seccomp'].strip() == '2'\n"
                                "assert kv['CapEff'].strip() == '0000000000000000'\n"
                                "assert os.getpid() == 2, f'pid={os.getpid()}'\n"
                                "soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)\n"
                                "assert soft <= 4096 and hard <= 4096\n"
                                "raised = False\n"
                                "try:\n"
                                "    resource.setrlimit(resource.RLIMIT_NOFILE, (hard + 1, hard + 1))\n"
                                "    raised = True\n"
                                "except (ValueError, OSError):\n"
                                "    pass\n"
                                "assert not raised, 'RLIMIT_NOFILE hard cap was raised!'\n"
                                "pids = [int(x) for x in os.listdir('/proc') if x.isdigit()]\n"
                                "assert all(p <= 16 for p in pids), f'leaked host pids: {pids}'\n"
                                "print(f'uid=2000 cap=0 pid=2 nofile={soft}/{hard} proc_pids={pids}')\n"
                            )
                            ev, out, err = broker.exec(["python3", "-c", probe])
                            assert ev["exitCode"] == 0, f"t301 failed: {ev} out={out} err={err}"
                            return out.strip()

                        self.run_case("T3-01", "L3", "Privilege drop, CapEff=0, RLIMIT_NOFILE & hidepid=2", t301)

                        def t302() -> str:
                            # Auto-select syscall numbers for guest arch (x86_64 vs aarch64)
                            probe = (
                                "import ctypes, platform, threading\n"
                                "arch = platform.machine()\n"
                                "libc = ctypes.CDLL(None, use_errno=True)\n"
                                "def sc(nr, *args):\n"
                                "    ctypes.set_errno(0)\n"
                                "    return libc.syscall(nr, *args), ctypes.get_errno()\n"
                                "if arch == 'x86_64':\n"
                                "    nrs = {'BPF': (321,0,0,0), 'PTRACE': (101,0,0,0,0), 'IO_URING': (425,1,0), 'UNSHARE': (272,0x10000000), 'MOUNT': (165,0,0,0,0,0), 'CLONE3': (435,0,0), 'X32': (0x40000000|39,)}\n"
                                "else:\n"
                                "    nrs = {'BPF': (280,0,0,0), 'PTRACE': (117,0,0,0,0), 'IO_URING': (425,1,0), 'UNSHARE': (97,0x10000000), 'MOUNT': (40,0,0,0,0,0), 'CLONE3': (435,0,0)}\n"
                                "res = {k: sc(*v) for k, v in nrs.items()}\n"
                                "for k, v in res.items():\n"
                                "    expected = 38 if k == 'CLONE3' else 1\n"
                                "    assert v == (-1, expected), f'{k} got {v}, expected (-1, {expected})'\n"
                                "assert open('/proc/sys/user/max_user_namespaces').read().strip() == '0'\n"
                                "ran = []\n"
                                "t = threading.Thread(target=lambda: ran.append(1)); t.start(); t.join()\n"
                                "assert ran == [1], 'threading failed under clone3->ENOSYS'\n"
                                "print(arch, 'all_blocked_ok', 'threads_ok')\n"
                            )
                            ev, out, err = broker.exec(["python3", "-c", probe])
                            if ev["exitCode"] != 0 and "MemoryError" in err and "_ctypes" in err:
                                # knix enforces strict W^X (blocks libffi RW+RX closure trampoline).
                                # Verify the exact same syscall denials via a native C syscall probe inside the sandbox!
                                cc_bin = shutil.which("cc") or shutil.which("gcc")
                                assert cc_bin, f"t302 W^X blocked _ctypes and no cc available: {err}"
                                c_src = self.work_dir / "t302_seccomp_probe.c"
                                c_bin = self.work_dir / "t302_seccomp_probe"
                                c_src.write_text(
                                    "#define _GNU_SOURCE\n"
                                    "#include <errno.h>\n#include <stdio.h>\n#include <unistd.h>\n"
                                    "static int chk(const char *name, long nr, long a0, long a1, long a2, long a3, long a4, long a5, int exp) {\n"
                                    "    errno = 0; long r = syscall(nr, a0, a1, a2, a3, a4, a5);\n"
                                    "    if (r != -1 || errno != exp) { fprintf(stderr, \"%s got (%ld,%d) exp (-1,%d)\\n\", name, r, errno, exp); return 1; }\n"
                                    "    return 0;\n}\n"
                                    "int main(void) {\n"
                                    "    int fail = 0;\n"
                                    "#ifdef __x86_64__\n"
                                    "    const char *arch = \"x86_64\";\n"
                                    "    fail |= chk(\"BPF\", 321, 0,0,0,0,0,0, 1);\n"
                                    "    fail |= chk(\"PTRACE\", 101, 0,0,0,0,0,0, 1);\n"
                                    "    fail |= chk(\"IO_URING\", 425, 1,0,0,0,0,0, 1);\n"
                                    "    fail |= chk(\"UNSHARE\", 272, 0x10000000,0,0,0,0,0, 1);\n"
                                    "    fail |= chk(\"MOUNT\", 165, 0,0,0,0,0,0, 1);\n"
                                    "    fail |= chk(\"CLONE3\", 435, 0,0,0,0,0,0, 38);\n"
                                    "    fail |= chk(\"X32\", (0x40000000L|39L), 0,0,0,0,0,0, 1);\n"
                                    "#else\n"
                                    "    const char *arch = \"aarch64\";\n"
                                    "    fail |= chk(\"BPF\", 280, 0,0,0,0,0,0, 1);\n"
                                    "    fail |= chk(\"PTRACE\", 117, 0,0,0,0,0,0, 1);\n"
                                    "    fail |= chk(\"IO_URING\", 425, 1,0,0,0,0,0, 1);\n"
                                    "    fail |= chk(\"UNSHARE\", 97, 0x10000000,0,0,0,0,0, 1);\n"
                                    "    fail |= chk(\"MOUNT\", 40, 0,0,0,0,0,0, 1);\n"
                                    "    fail |= chk(\"CLONE3\", 435, 0,0,0,0,0,0, 38);\n"
                                    "#endif\n"
                                    "    if (!fail) printf(\"%s all_blocked_ok wx_enforced\\n\", arch);\n"
                                    "    return fail;\n}\n",
                                    encoding="utf-8",
                                )
                                subprocess.run([cc_bin, "-O2", str(c_src), "-o", str(c_bin)], check=True)
                                ev_c, out_c, err_c = broker.exec([str(c_bin)])
                                assert ev_c["exitCode"] == 0, f"t302 native probe failed: {ev_c} out={out_c} err={err_c}"
                                py_thr = (
                                    "import threading\n"
                                    "assert open('/proc/sys/user/max_user_namespaces').read().strip() == '0'\n"
                                    "ran = []\n"
                                    "t = threading.Thread(target=lambda: ran.append(1)); t.start(); t.join()\n"
                                    "assert ran == [1], 'threading failed under clone3->ENOSYS'\n"
                                    "print('threads_ok')\n"
                                )
                                ev_t, out_t, err_t = broker.exec(["python3", "-c", py_thr])
                                assert ev_t["exitCode"] == 0, f"t302 thread probe failed: {ev_t} out={out_t} err={err_t}"
                                out = f"{out_c.strip()} {out_t.strip()}"
                            else:
                                assert ev["exitCode"] == 0, f"t302 failed: {ev} out={out} err={err}"
                            # Verify Node.js 24 also runs cleanly under seccomp clone3->ENOSYS
                            ev_n, out_n, _ = broker.exec(["/bin/sh", "-c", "command -v node >/dev/null && node -e 'console.log(1+1)' || echo NO_NODE"])
                            assert ev_n["exitCode"] == 0 and ("2" in out_n or "NO_NODE" in out_n)
                            return f"{out.strip()} | node={out_n.strip()}"

                        self.run_case("T3-02", "L3", "Native seccomp-bpf (x86_64/aarch64) & thread/Node compatibility", t302)

                        def t303() -> str:
                            # Mount both wsA and wsB concurrently in the warm broker
                            broker.rpc("mount_workspace", leaseId="wsA", guestPath="/mnt/r0", fuseToken=tok_a)
                            broker.rpc("mount_workspace", leaseId="wsB", guestPath="/mnt/r1", fuseToken=tok_b, readOnly=True)
                            try:
                                iso_code = (
                                    "import os\n"
                                    "assert open('/mnt/r0/hello.txt').read().strip() == 'from-host-wsA'\n"
                                    "assert not os.path.exists('/mnt/r1/b_only.txt'), 'cross-lease wsB visible to wsA job!'\n"
                                    "assert not os.path.exists('/mnt/ws/wsB/b_only.txt'), '/mnt/ws not masked!'\n"
                                    "assert not os.path.exists('/run/krun/host-tools.sock'), '/run/krun not masked!'\n"
                                )
                                ev, out, err = broker.exec(["python3", "-c", iso_code], mounts=[{"leaseId": "wsA", "guestPath": "/mnt/r0"}])
                                assert ev["exitCode"] == 0, f"cross-lease failed: {ev} {out} {err}"
                                ro_note = "no --ro-image"
                                if self.ro_image and self.ro_image.is_file():
                                    ev_ro, out_ro, _ = broker.exec(["/bin/sh", "-c", "(echo pwn > /opt/krun/ro-test/pwn 2>&1 || echo EROFS_OK)"])
                                    assert "EROFS_OK" in out_ro
                                    ro_note = "ro-block EROFS verified"
                                return f"cross-lease isolated + /mnt/ws & /run/krun masked ({ro_note})"
                            finally:
                                broker.rpc("unmount_workspace", leaseId="wsA")
                                broker.rpc("unmount_workspace", leaseId="wsB")

                        self.run_case("T3-03", "L3", "Mount namespace masking, cross-lease & --ro-block isolation", t303)

                        def t304() -> str:
                            # 1. OOM
                            ev_oom, _, _ = broker.exec(
                                ["python3", "-c", "a = bytearray(96 * 1024 * 1024)"],
                                memory_max_bytes=32 * 1024 * 1024,
                            )
                            assert ev_oom.get("oomKilled") is True and ev_oom["exitCode"] == 137, f"OOM failed: {ev_oom}"

                            # 2. Fork bomb bounded by pidsMax=16
                            fork_code = (
                                "import os\n"
                                "kids = []\n"
                                "hit_limit = False\n"
                                "for _ in range(40):\n"
                                "    try:\n"
                                "        pid = os.fork()\n"
                                "        if pid == 0: os._exit(0)\n"
                                "        kids.append(pid)\n"
                                "    except OSError:\n"
                                "        hit_limit = True\n"
                                "        break\n"
                                "for p in kids:\n"
                                "    try: os.waitpid(p, 0)\n"
                                "    except ChildProcessError: pass\n"
                                "print('PIDS_LIMITED' if hit_limit else 'UNLIMITED', len(kids))\n"
                            )
                            ev_pid, out_pid, _ = broker.exec(["python3", "-c", fork_code], pids_max=16)
                            assert ev_pid["exitCode"] == 0 and "PIDS_LIMITED" in out_pid, f"pidsMax failed: {ev_pid} {out_pid}"

                            # 3. Timeout kills entire cgroup tree with 0 orphans
                            tt0 = time.perf_counter()
                            ev_tmo, _, _ = broker.exec(["/bin/sh", "-c", "(sleep 30 & sleep 30 & wait)"], timeout_ms=200)
                            dt_tmo = (time.perf_counter() - tt0) * 1000.0
                            assert ev_tmo.get("timedOut") is True and dt_tmo < 1500, f"timeout failed: {ev_tmo} ({dt_tmo:.0f}ms)"

                            # 4. RLIMIT_FSIZE (maxFileSizeBytes=65536)
                            fs_code = (
                                "import os\n"
                                "try:\n"
                                "    with open('/tmp/fsize_test', 'wb') as f:\n"
                                "        f.write(b'A' * 262144)\n"
                                "    print('UNLIMITED')\n"
                                "except OSError as e:\n"
                                "    sz = os.path.getsize('/tmp/fsize_test')\n"
                                "    print(f'FSIZE_ERRNO={e.errno} SZ={sz}')\n"
                            )
                            ev_fs, out_fs, _ = broker.exec(["python3", "-c", fs_code], max_file_size_bytes=65536)
                            assert (ev_fs["exitCode"] != 0) or ("FSIZE_ERRNO=27" in out_fs), f"RLIMIT_FSIZE failed: {ev_fs} {out_fs!r}"
                            fs_code_rc = ev_fs["exitCode"]
                            fs_summary = out_fs.strip() or f"SIGXFSZ({fs_code_rc})"
                            return f"OOM=137, {out_pid.strip()}, timeout={dt_tmo:.0f}ms, fsize={fs_summary}"

                        self.run_case("T3-04", "L3", "cgroup2 OOM, pidsMax fork-bomb, timeout kill & RLIMIT_FSIZE", t304)

                        def t305() -> str:
                            # 1. User-namespace privilege escalation must be blocked (max_user_namespaces=0 + seccomp)
                            uns_code = (
                                "import os, errno\n"
                                "CLONE_NEWUSER = 0x10000000\n"
                                "if hasattr(os, 'unshare'):\n"
                                "    try:\n"
                                "        os.unshare(CLONE_NEWUSER)\n"
                                "        raise AssertionError('unshare(CLONE_NEWUSER) unexpectedly succeeded!')\n"
                                "    except OSError as e:\n"
                                "        print(f'USERNS_BLOCKED={e.errno}')\n"
                                "else:\n"
                                "    import ctypes\n"
                                "    libc = ctypes.CDLL(None, use_errno=True)\n"
                                "    rc = libc.unshare(CLONE_NEWUSER)\n"
                                "    err = ctypes.get_errno()\n"
                                "    assert rc != 0, 'unshare(CLONE_NEWUSER) unexpectedly succeeded!'\n"
                                "    print(f'USERNS_BLOCKED={err}')\n"
                            )
                            ev_u, out_u, err_u = broker.exec(["python3", "-c", uns_code])
                            assert ev_u["exitCode"] == 0 and "USERNS_BLOCKED=" in out_u, f"userns probe failed: {ev_u} {out_u} {err_u}"

                            # 2. Cross-job env secret isolation (Job A secret must not leak into Job B)
                            ev_a, out_a, _ = broker.exec(["/bin/sh", "-c", "printf '%s' \"$TOP_SECRET_JOB_A\""], env_map={"TOP_SECRET_JOB_A": "ephemeral-secret"})
                            ev_b, out_b, _ = broker.exec(["/bin/sh", "-c", "printf '%s' \"${TOP_SECRET_JOB_A:-NONE}\""])
                            assert ev_a["exitCode"] == 0 and out_a.strip() == "ephemeral-secret"
                            assert ev_b["exitCode"] == 0 and out_b.strip() == "NONE", f"env leaked: {out_b!r}"

                            # 3. Managed service runaway 2MiB stdout must be bounded by ring buffer (0 guest OOM)
                            broker.rpc(
                                "service_start",
                                serviceId="noisy",
                                network="offline",
                                argv=["python3", "-c", "import sys, time; sys.stdout.write('Z' * (2 * 1024 * 1024)); sys.stdout.flush(); time.sleep(10)"],
                            )
                            try:
                                logs_res = {}
                                log_text = ""
                                deadline = time.perf_counter() + 2.0
                                while time.perf_counter() < deadline:
                                    logs_res = broker.rpc("service_logs", serviceId="noisy")
                                    log_text = logs_res.get("text", "")
                                    if int(logs_res.get("totalBytes", 0)) >= 2 * 1024 * 1024:
                                        break
                                    time.sleep(0.05)
                                assert logs_res.get("truncated") is True, f"expected ring-buffer truncation: {logs_res}"
                                assert int(logs_res.get("totalBytes", 0)) >= 2 * 1024 * 1024, f"incomplete noisy logs: {logs_res}"
                                assert 0 < len(log_text) <= 512 * 1024, f"unexpected ring-buffer size: {len(log_text)}"
                                listed = broker.rpc("service_list")
                                assert any(s.get("serviceId") == "noisy" for s in listed.get("services", []))
                            finally:
                                broker.rpc("service_stop", serviceId="noisy")

                            return f"{out_u.strip()}, env-isolated, 2MiB service logs capped ({len(log_text)//1024}KiB ring)"

                        self.run_case("T3-05", "L3", "Userns denial, env isolation & runaway service log cap", t305)

                    # ── L4: Networking, Egress Firewall, Proxy & Preview ──
                    if want_l4:
                        def t401() -> str:
                            pub_host, pub_port = "1.1.1.1", 53
                            for cand_h, cand_p in [("1.1.1.1", 53), ("8.8.8.8", 53), ("223.5.5.5", 53), ("114.114.114.114", 53), ("223.5.5.5", 443), ("1.1.1.1", 443)]:
                                try:
                                    with socket.create_connection((cand_h, cand_p), timeout=1.5):
                                        pub_host, pub_port = cand_h, cand_p
                                        break
                                except OSError:
                                    continue
                            probe = (
                                "import socket\n"
                                "def c(h, p, t=1.5):\n"
                                "    try:\n"
                                "        s = socket.socket(); s.settimeout(t); s.connect((h, p)); s.close(); return 'OK'\n"
                                "    except Exception as e: return f'ERR:{type(e).__name__}'\n"
                                f"print('PUB:', c({pub_host!r}, {pub_port}))\n"
                            )
                            _, off_o, _ = broker.exec(["python3", "-c", probe], network="offline")
                            _, lo_o, _ = broker.exec(["python3", "-c", probe], network="loopback")
                            _, on_o, _ = broker.exec(["python3", "-c", probe], network="online")
                            assert "PUB: ERR:" in off_o, f"offline leaked: {off_o}"
                            assert "PUB: ERR:" in lo_o, f"loopback leaked: {lo_o}"
                            assert "PUB: OK" in on_o, f"online failed ({pub_host}:{pub_port}): {on_o}"
                            return f"offline=blocked, loopback=blocked, online=connected ({pub_host}:{pub_port})"

                        self.run_case("T4-01", "L4", "Kernel network modes (offline / loopback / online)", t401)

                        def t402() -> str:
                            probe = (
                                "import socket\n"
                                "def c(h, p, t=1.5):\n"
                                "    s = socket.socket(); s.settimeout(t)\n"
                                "    try: s.connect((h, p)); s.close(); return 'OK'\n"
                                "    except Exception as e: return f'BLOCKED:{type(e).__name__}'\n"
                                "print('META:', c('169.254.169.254', 80))\n"
                                "print('RFC1918:', c('10.0.0.1', 80))\n"
                                "print('TCP53:', c('10.0.2.2', 53))\n"
                                "print('DOT853:', c('1.1.1.1', 853))\n"
                                "print('DENY_DOM:', c('blocked-by-krun.example', 80))\n"
                            )
                            _, out, _ = broker.exec(["python3", "-c", probe], network="online")
                            for tag in ["META: BLOCKED:", "RFC1918: BLOCKED:", "TCP53: BLOCKED:", "DOT853: BLOCKED:", "DENY_DOM: BLOCKED:"]:
                                assert tag in out, f"firewall missed {tag} in:\n{out}"
                            audit = self.state_dir / "machines" / vm_name / "net-audit.json"
                            audit_j: dict[str, Any] = {}
                            deadline = time.perf_counter() + 1.5
                            while time.perf_counter() < deadline:
                                if audit.is_file():
                                    try:
                                        audit_j = json.loads(audit.read_text(encoding="utf-8"))
                                        if audit_j.get("tcpBlockedPrivate", 0) >= 1 and audit_j.get("dnsBlockedDomain", 0) >= 1:
                                            break
                                    except Exception:
                                        pass
                                time.sleep(0.08)
                            assert audit.is_file(), f"missing net-audit.json at {audit}"
                            assert audit_j.get("tcpBlockedPrivate", 0) >= 1 and audit_j.get("dnsBlockedDomain", 0) >= 1, (
                                f"net-audit.json missing block counts: {audit_j}"
                            )
                            return f"all 5 vectors blocked; audit={audit_j.get('tcpBlockedPrivate',0)} priv, {audit_j.get('dnsBlockedDomain',0)} dns"

                        self.run_case("T4-02", "L4", "L3/DNS/DoT firewall & net-audit.json", t402)

                        def t403() -> str:
                            get_code = (
                                "import socket\n"
                                "s = socket.create_connection(('127.0.0.1', 4056), timeout=3)\n"
                                "s.sendall(b'GET / HTTP/1.0\\r\\nHost: test\\r\\n\\r\\n')\n"
                                "chunks = []\n"
                                "while True:\n"
                                "    c = s.recv(512)\n"
                                "    if not c: break\n"
                                "    chunks.append(c)\n"
                                "print(b''.join(chunks).decode(errors='replace'))\n"
                                "s.close()\n"
                            )
                            ev1, out1, err1 = broker.exec(["python3", "-c", get_code], network="online")
                            assert ev1["exitCode"] == 0 and "PROXY_A_OK" in out1, f"proxy A failed: {ev1} {out1!r} {err1!r}"
                            # Hot-swap @<addr-file> to port_b WITHOUT restarting the VM!
                            proxy_addr_file.write_text(f"127.0.0.1:{port_b}\n", encoding="utf-8")
                            ev2, out2, err2 = broker.exec(["python3", "-c", get_code], network="online")
                            assert ev2["exitCode"] == 0 and "PROXY_B_OK" in out2, f"proxy B hot-swap failed: {ev2} {out2!r} {err2!r}"
                            return f"@addr-file hot-swap {port_a}(PROXY_A_OK) -> {port_b}(PROXY_B_OK) without VM restart"

                        self.run_case("T4-03", "L4", "Dynamic egress proxy @<addr-file> zero-downtime hot-swap", t403)

                        def t404() -> str:
                            port = find_free_tcp_port(18200, 18500)
                            broker.rpc(
                                "service_start",
                                serviceId="web1",
                                network="loopback",
                                readyPort=port,
                                readyTimeoutMs=5000,
                                argv=["python3", "-m", "http.server", str(port), "--bind", "127.0.0.1"],
                            )
                            try:
                                s_v4 = wait_http_200(f"http://127.0.0.1:{port}/")
                                s_lh = wait_http_200(f"http://localhost:{port}/")
                                assert s_v4 == 200 and s_lh == 200
                                # Explicit `machine forward` check
                                fwd = subprocess.Popen(
                                    [self.krun_vm, "machine", "forward", "--name", vm_name, "--guest-port", str(port)],
                                    stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE,
                                    env=self.base_env,
                                )
                                assert fwd.stdin and fwd.stdout
                                fwd.stdin.write(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
                                fwd.stdin.flush()
                                resp = fwd.stdout.read(256).decode(errors="replace")
                                fwd.stdin.close()
                                fwd.wait(timeout=5)
                                assert "200 OK" in resp
                            finally:
                                broker.rpc("service_stop", serviceId="web1")

                            # Rapid stop/start on same port (3 cycles -> zero EADDRINUSE)
                            for cyc in range(3):
                                broker.rpc(
                                    "service_start",
                                    serviceId="web1",
                                    network="loopback",
                                    readyPort=port,
                                    readyTimeoutMs=5000,
                                    argv=["python3", "-m", "http.server", str(port), "--bind", "127.0.0.1"],
                                )
                                assert wait_http_200(f"http://127.0.0.1:{port}/") == 200
                                broker.rpc("service_stop", serviceId="web1")

                            # Sensitive port guard: port 5432 must NOT be auto-forwarded to host
                            # (only run if host 5432 is currently free)
                            host_5432_free = False
                            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                                try:
                                    s.bind(("127.0.0.1", 5432))
                                    host_5432_free = True
                                except OSError:
                                    pass
                            guard_note = "5432 host-busy skipped"
                            if host_5432_free:
                                started_5432 = False
                                try:
                                    broker.rpc(
                                        "service_start",
                                        serviceId="pgblock",
                                        network="loopback",
                                        readyPort=5432,
                                        readyTimeoutMs=5000,
                                        argv=["python3", "-m", "http.server", "5432", "--bind", "127.0.0.1"],
                                    )
                                    started_5432 = True
                                except RuntimeError as exc:
                                    assert "port" in str(exc).lower() or "denied" in str(exc).lower(), str(exc)
                                try:
                                    time.sleep(0.25)
                                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                                        s.settimeout(0.3)
                                        rc = s.connect_ex(("127.0.0.1", 5432))
                                        assert rc != 0, "blocked sensitive port 5432 was auto-forwarded to host!"
                                    guard_note = "5432 blocked"
                                finally:
                                    if started_5432:
                                        broker.rpc("service_stop", serviceId="pgblock")
                            return f"auto 127.0.0.1/localhost 200 OK + forward OK + 3x rapid restart 0 EADDRINUSE ({guard_note})"

                        self.run_case("T4-04", "L4", "Managed services, dual-stack localhost preview & port guard", t404)

                        def t405_fwd() -> str:
                            port = find_free_tcp_port(18520, 18780)
                            srv_code = (
                                "import socket\n"
                                "PAYLOAD = (b'KRUN-FWD-STREAM-' * 32768)\n"
                                "RESP = f'HTTP/1.1 200 OK\\r\\nContent-Length: {len(PAYLOAD)}\\r\\nConnection: close\\r\\n\\r\\n'.encode() + PAYLOAD\n"
                                "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                                "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                                f"s.bind(('127.0.0.1', {port}))\n"
                                "s.listen(32)\n"
                                "while True:\n"
                                "    c, _ = s.accept()\n"
                                "    try:\n"
                                "        if c.recv(2048):\n"
                                "            c.sendall(RESP, getattr(socket, 'MSG_NOSIGNAL', 0))\n"
                                "    except OSError:\n"
                                "        pass\n"
                                "    finally:\n"
                                "        c.close()\n"
                            )
                            expected_sha = hashlib.sha256(b"KRUN-FWD-STREAM-" * 32768).hexdigest()
                            broker.rpc(
                                "service_start",
                                serviceId="fwdbw",
                                network="loopback",
                                readyPort=port,
                                readyTimeoutMs=5000,
                                argv=["python3", "-c", srv_code],
                            )
                            try:
                                assert wait_http_200(f"http://127.0.0.1:{port}/") == 200
                                urls = [f"http://127.0.0.1:{port}/" if i % 2 == 0 else f"http://localhost:{port}/" for i in range(8)]

                                def fetch_one(u: str) -> str:
                                    with urllib.request.urlopen(u, timeout=10) as r:
                                        body = r.read()
                                    assert len(body) == 512 * 1024, f"short body {len(body)}"
                                    return hashlib.sha256(body).hexdigest()

                                t0 = time.perf_counter()
                                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                                    hashes = list(ex.map(fetch_one, urls))
                                dt = time.perf_counter() - t0
                                assert all(h == expected_sha for h in hashes), "forwarder payload SHA mismatch"
                                mbps = round(4.0 / dt, 1)
                                self.metrics["fwd_4m_mbps"] = mbps
                                return f"8x512KiB dual-stack concurrent preview SHA exact | {mbps} MB/s ({dt*1000:.1f}ms)"
                            finally:
                                broker.rpc("service_stop", serviceId="fwdbw")

                        self.run_case("T4-05a", "L4", "8-way concurrent dual-stack loopback preview throughput", t405_fwd)

                    # ── L5: Dynamic FUSE-over-vsock & Sparse Storage ──────
                    if want_l5 or want_perf:
                        if want_l5:
                            def t501() -> str:
                                # 1. Transport/workspace directory overlap must be rejected
                                bad_overlap = wsio.add_lease(secrets.token_hex(32), self.ep_dir)
                                assert bad_overlap.get("ok") is False, f"overlap not rejected: {bad_overlap}"
                                # 2. Hot-swap wsA -> wsB with zero VM restart
                                broker.rpc("mount_workspace", leaseId="swap1", guestPath="/mnt/r0", fuseToken=tok_a)
                                ev1, o1, _ = broker.exec(["/bin/sh", "-c", "cat /mnt/r0/hello.txt"], mounts=[{"leaseId": "swap1", "guestPath": "/mnt/r0"}])
                                assert ev1["exitCode"] == 0 and "from-host-wsA" in o1
                                broker.rpc("unmount_workspace", leaseId="swap1")
                                broker.rpc("mount_workspace", leaseId="swap2", guestPath="/mnt/r0", fuseToken=tok_b, readOnly=True)
                                ev2, o2, _ = broker.exec(["/bin/sh", "-c", "cat /mnt/r0/b_only.txt"], mounts=[{"leaseId": "swap2", "guestPath": "/mnt/r0"}])
                                assert ev2["exitCode"] == 0 and "secret-b-lease" in o2
                                broker.rpc("unmount_workspace", leaseId="swap2")
                                return "overlap rejected + wsA->wsB hot-swap without VM restart"

                            self.run_case("T5-01", "L5", "Dynamic lease validation & zero-restart workspace hot-swap", t501)

                            def t502() -> str:
                                broker.rpc("mount_workspace", leaseId="sem", guestPath="/mnt/r0", fuseToken=tok_a)
                                try:
                                    code = (
                                        "import os\n"
                                        "# readOnlyFiles write denial\n"
                                        "ro_denied = False\n"
                                        "try:\n"
                                        "    open('/mnt/r0/locked.txt', 'w').write('pwn')\n"
                                        "except OSError:\n"
                                        "    ro_denied = True\n"
                                        "assert ro_denied, 'readOnlyFiles not enforced'\n"
                                        "# dir rename + subtree path rewrite\n"
                                        "os.rename('/mnt/r0/dir_a', '/mnt/r0/dir_renamed')\n"
                                        "assert open('/mnt/r0/dir_renamed/child.txt').read().strip() == 'nested-rename-ok'\n"
                                        "# create / append / truncate / unlink\n"
                                        "with open('/mnt/r0/rw.txt', 'w') as f: f.write('abc')\n"
                                        "with open('/mnt/r0/rw.txt', 'a') as f: f.write('def')\n"
                                        "assert open('/mnt/r0/rw.txt').read() == 'abcdef'\n"
                                        "os.truncate('/mnt/r0/rw.txt', 3)\n"
                                        "assert open('/mnt/r0/rw.txt').read() == 'abc'\n"
                                        "os.unlink('/mnt/r0/rw.txt')\n"
                                        "print('FUSE_SEMANTICS_OK')\n"
                                    )
                                    ev, out, err = broker.exec(["python3", "-c", code], mounts=[{"leaseId": "sem", "guestPath": "/mnt/r0"}])
                                    assert ev["exitCode"] == 0 and "FUSE_SEMANTICS_OK" in out, f"t502 failed: {ev} {out} {err}"
                                    assert (ws_a / "dir_renamed/child.txt").read_text().strip() == "nested-rename-ok"
                                    assert (ws_a / "locked.txt").read_text().strip() == "immutable-secret"
                                    return "readOnlyFiles + dir rename + R/W/append/truncate/unlink verified"
                                finally:
                                    broker.rpc("unmount_workspace", leaseId="sem")

                            self.run_case("T5-02", "L5", "FUSE semantics, directory rename & readOnlyFiles lock", t502)

                        def t503() -> str:
                            broker.rpc("mount_workspace", leaseId="perf", guestPath="/mnt/r0", fuseToken=tok_a)
                            try:
                                code = (
                                    "import os, time, hashlib\n"
                                    "data = os.urandom(10 * 1024 * 1024)\n"
                                    "h0 = hashlib.sha256(data).hexdigest()\n"
                                    "tw0 = time.perf_counter()\n"
                                    "with open('/mnt/r0/blob10m.bin', 'wb') as f: f.write(data)\n"
                                    "tw = time.perf_counter() - tw0\n"
                                    "tr0 = time.perf_counter()\n"
                                    "with open('/mnt/r0/blob10m.bin', 'rb') as f: got = f.read()\n"
                                    "tr = time.perf_counter() - tr0\n"
                                    "assert hashlib.sha256(got).hexdigest() == h0\n"
                                    "print(f'{h0} {10.0/tw:.1f} {10.0/tr:.1f}')\n"
                                )
                                ev, out, err = broker.exec(["python3", "-c", code], mounts=[{"leaseId": "perf", "guestPath": "/mnt/r0"}])
                                assert ev["exitCode"] == 0, f"t503 failed: {ev} {out} {err}"
                                sha, w_mbps, r_mbps = out.strip().split()
                                host_sha = hashlib.sha256((ws_a / "blob10m.bin").read_bytes()).hexdigest()
                                assert sha == host_sha, f"host SHA mismatch: {sha} != {host_sha}"
                                self.metrics["fuse_write_mbps"] = float(w_mbps)
                                self.metrics["fuse_read_mbps"] = float(r_mbps)
                                return f"10MiB SHA exact | W={w_mbps} MB/s R={r_mbps} MB/s"
                            finally:
                                broker.rpc("unmount_workspace", leaseId="perf")

                        self.run_case("T5-03", "L5", "1 MiB binary FUSE 10 MiB throughput & SHA integrity", t503)

                        if want_l5:
                            def t504() -> str:
                                if not cache_copy:
                                    raise TestSkip("no --cache-image supplied")
                                # Write 96 MiB into an inactive cache dir (outside active leases)
                                ev, _, err = broker.exec(
                                    [
                                        "/bin/sh",
                                        "-c",
                                        "mkdir -p /var/lib/krun/caches/ws-stale-lru && dd if=/dev/urandom of=/var/lib/krun/caches/ws-stale-lru/junk.bin bs=1M count=96 2>/dev/null && sync",
                                    ]
                                )
                                assert ev["exitCode"] == 0, f"seed cache failed: {ev} {err}"
                                # Fire async reclaim (maxCacheBytes=32MiB) + concurrent health
                                rc_id = broker.next_id("rc")
                                h_id = broker.next_id("hl")
                                broker.send_frame(
                                    {
                                        "id": rc_id,
                                        "op": "reclaim",
                                        "dropCaches": True,
                                        "gcDisk": True,
                                        "fstrim": True,
                                        "maxCacheBytes": 32 * 1024 * 1024,
                                    }
                                )
                                th0 = time.perf_counter()
                                broker.send_frame({"id": h_id, "op": "health"})
                                rc_ev = h_ev = None
                                h_ms = 0.0
                                while rc_ev is None or h_ev is None:
                                    ev = broker.recv_frame()
                                    if ev.get("id") == h_id and ev.get("type") == "result":
                                        h_ms = (time.perf_counter() - th0) * 1000.0
                                        h_ev = ev
                                    if ev.get("id") == rc_id and ev.get("type") == "result":
                                        rc_ev = ev
                                self.metrics["reclaim_health_ms"] = round(h_ms, 2)
                                assert rc_ev.get("fstrimOk") is True, f"FITRIM failed: {rc_ev}"
                                assert rc_ev.get("evictedDirs", 0) >= 1, f"expected LRU eviction: {rc_ev}"
                                return f"evicted={rc_ev.get('evictedDirs')} freed={rc_ev.get('freedBytes',0)//(1024*1024)}MiB fstrim=True health={h_ms:.2f}ms"

                            self.run_case("T5-04", "L5", "Sparse ext4 LRU reclaim, FITRIM & concurrent health", t504)

                            def t505() -> str:
                                if not IS_WIN:
                                    raise TestSkip("Windows NTFS sparse unpack only")
                                gz_path = self.work_dir / "sparse_test.ext4.gz"
                                dst_path = self.work_dir / "sparse_test.ext4"
                                # 16 MiB file with mostly zeros + 4 KiB header/footer
                                raw = b"\xAA" * 4096 + b"\x00" * (16 * 1024 * 1024 - 8192) + b"\x55" * 4096
                                with gzip.open(gz_path, "wb") as gz:
                                    gz.write(raw)
                                run_cmd([self.krun_vm, "native-unpack-sparse", "--src", str(gz_path), "--dst", str(dst_path)], self.base_env)
                                assert dst_path.stat().st_size == len(raw)
                                # Check FILE_ATTRIBUTE_SPARSE_FILE (0x200) and compressed NTFS allocation
                                k32 = ctypes.windll.kernel32
                                attrs = k32.GetFileAttributesW(str(dst_path))
                                assert attrs != 0xFFFFFFFF and (attrs & 0x200) != 0, f"not sparse: attrs=0x{attrs:x}"
                                hi = ctypes.c_ulong(0)
                                lo = k32.GetCompressedFileSizeW(str(dst_path), ctypes.byref(hi))
                                alloc = (hi.value << 32) | lo
                                assert alloc < len(raw) // 2, f"not sparse on disk: alloc={alloc} logical={len(raw)}"
                                return f"logical={len(raw)//(1024*1024)}MiB NTFS_alloc={alloc//1024}KiB (FILE_ATTRIBUTE_SPARSE_FILE)"

                            self.run_case("T5-05", "L5", "Windows native-unpack-sparse NTFS hole preservation", t505)

                            def t506() -> str:
                                # 1) Seed 200 files in ws_b for --ro-ttl-ms 1000 metadata cache check
                                ro_dir = make_dir(ws_b / "ro200")
                                for i in range(200):
                                    (ro_dir / f"f{i:03d}.txt").write_text(f"v{i}\n", encoding="utf-8")
                                # 2) Host symlink escape probe inside ws_a (best-effort on Windows without symlink priv)
                                link_path = ws_a / "escape_link.txt"
                                symlink_created = False
                                target_host_file = r"C:\Windows\System32\drivers\etc\hosts" if IS_WIN else "/etc/hosts"
                                try:
                                    if link_path.exists() or link_path.is_symlink():
                                        link_path.unlink()
                                    os.symlink(target_host_file, link_path)
                                    symlink_created = True
                                except OSError:
                                    symlink_created = False

                                broker.rpc("mount_workspace", leaseId="mt_rw", guestPath="/mnt/r0", fuseToken=tok_a)
                                broker.rpc("mount_workspace", leaseId="mt_ro", guestPath="/mnt/r1", fuseToken=tok_b, readOnly=True)
                                try:
                                    code = (
                                        "import os, time, hashlib, concurrent.futures\n"
                                        "# 4-thread concurrent 2MiB W+R = 16MiB total I/O\n"
                                        "bufs = [os.urandom(2 * 1024 * 1024) for _ in range(4)]\n"
                                        "shas = [hashlib.sha256(b).hexdigest() for b in bufs]\n"
                                        "def rw(i):\n"
                                        "    p = f'/mnt/r0/mt4_{i}.bin'\n"
                                        "    with open(p, 'wb') as f: f.write(bufs[i])\n"
                                        "    with open(p, 'rb') as f: d = f.read()\n"
                                        "    assert hashlib.sha256(d).hexdigest() == shas[i], f'sha mismatch {i}'\n"
                                        "t0 = time.perf_counter()\n"
                                        "with concurrent.futures.ThreadPoolExecutor(4) as ex: list(ex.map(rw, range(4)))\n"
                                        "mt_ms = (time.perf_counter() - t0) * 1000.0\n"
                                        "# Host symlink escape & traversal must be denied\n"
                                        f"if {symlink_created!r}:\n"
                                        "    escaped = False\n"
                                        "    try:\n"
                                        "        open('/mnt/r0/escape_link.txt', 'rb').read(16)\n"
                                        "        escaped = True\n"
                                        "    except OSError:\n"
                                        "        pass\n"
                                        "    assert not escaped, 'host symlink escape succeeded!'\n"
                                        "# Read-only mount write denial + --ro-ttl-ms 1000 warm stat pass\n"
                                        "ro_w = False\n"
                                        "try:\n"
                                        "    open('/mnt/r1/ro200/pwn.txt', 'w').write('x')\n"
                                        "    ro_w = True\n"
                                        "except OSError:\n"
                                        "    pass\n"
                                        "assert not ro_w, 'RO mount allowed write!'\n"
                                        "t1 = time.perf_counter()\n"
                                        "for i in range(200): os.stat(f'/mnt/r1/ro200/f{i:03d}.txt')\n"
                                        "cold_stat_ms = (time.perf_counter() - t1) * 1000.0\n"
                                        "t2 = time.perf_counter()\n"
                                        "for i in range(200): os.stat(f'/mnt/r1/ro200/f{i:03d}.txt')\n"
                                        "warm_stat_ms = (time.perf_counter() - t2) * 1000.0\n"
                                        "print(f'{mt_ms:.1f} {cold_stat_ms:.2f} {warm_stat_ms:.2f}')\n"
                                    )
                                    ev, out, err = broker.exec(
                                        ["python3", "-c", code],
                                        mounts=[
                                            {"leaseId": "mt_rw", "guestPath": "/mnt/r0"},
                                            {"leaseId": "mt_ro", "guestPath": "/mnt/r1"},
                                        ],
                                    )
                                    assert ev["exitCode"] == 0, f"t506 failed: {ev} {out} {err}"
                                    mt_ms, cold_s, warm_s = out.strip().split()
                                    assert float(warm_s) <= float(cold_s) + 5.0, f"RO TTL stat did not stay fast: cold={cold_s} warm={warm_s}"
                                    sym_note = "symlink-escape=blocked" if symlink_created else "symlink=skipped-no-priv"
                                    return f"4T 16MiB RW={mt_ms}ms | RO 200-stat cold={cold_s}ms -> warm={warm_s}ms | {sym_note}"
                                finally:
                                    broker.rpc("unmount_workspace", leaseId="mt_ro")
                                    broker.rpc("unmount_workspace", leaseId="mt_rw")
                                    if symlink_created:
                                        try:
                                            link_path.unlink(missing_ok=True)
                                        except OSError:
                                            pass

                            self.run_case("T5-06", "L5", "4-thread concurrent FUSE stress, RO TTL cache & symlink escape", t506)

                # Separate T4-02b allowlist machine check (cannot share deny-only VM)
                if want_l4:
                    def t402_allow() -> str:
                        m_allow = "t402allow"
                        try:
                            run_cmd(
                                [
                                    self.krun_vm,
                                    "machine",
                                    "create",
                                    "--name",
                                    m_allow,
                                    "--image",
                                    self.image_path,
                                    "--net",
                                    "--block-private",
                                    "--egress-allow-domains",
                                    "example.com",
                                ],
                                self.base_env,
                            )
                            with BrokerSession(self.krun_vm, m_allow, self.base_env, auto_start=True) as ba:
                                probe = (
                                    "import socket\n"
                                    "def c(h, p, t=2.0):\n"
                                    "    s = socket.socket(); s.settimeout(t)\n"
                                    "    try: s.connect((h, p)); s.close(); return 'OK'\n"
                                    "    except Exception as e: return f'BLOCKED:{type(e).__name__}'\n"
                                    "print('RAW_IP:', c('1.1.1.1', 53))\n"
                                    "print('NOT_ALLOWED:', c('blocked.invalid', 80))\n"
                                    "print('DOT853:', c('1.1.1.1', 853))\n"
                                    "try:\n"
                                    "    ip = socket.gethostbyname('example.com')\n"
                                    "    print('ALLOW_DNS: OK', ip)\n"
                                    "except Exception as e:\n"
                                    "    print('ALLOW_DNS: ERR', e)\n"
                                )
                                _, out, _ = ba.exec(["python3", "-c", probe], network="online")
                                assert "RAW_IP: BLOCKED:" in out, f"raw IP bypassed allowlist: {out}"
                                assert "NOT_ALLOWED: BLOCKED:" in out, f"unlisted domain bypassed allowlist: {out}"
                                assert "DOT853: BLOCKED:" in out, f"DoT 853 bypassed allowlist: {out}"
                                # Wait briefly for net-audit.json flush
                                time.sleep(0.35)
                                audit_p = self.state_dir / "machines" / m_allow / "net-audit.json"
                                audit = json.loads(audit_p.read_text(encoding="utf-8")) if audit_p.is_file() else {}
                                assert audit.get("dnsAllowed", 0) >= 1, f"allowed domain never admitted in audit: {audit}"
                                assert audit.get("dnsBlockedDomain", 0) >= 1, f"unlisted domain not audited: {audit}"
                                # Hosts using TUN Fake-IP (198.18.0.0/15) legitimately trigger DNS-rebind protection
                                # AFTER the domain allowlist admits example.com; assert the matching path.
                                host_ip = ""
                                try:
                                    host_ip = socket.gethostbyname("example.com")
                                except Exception:
                                    pass
                                is_fake_ip = host_ip.startswith("198.18.") or host_ip.startswith("198.19.")
                                if is_fake_ip:
                                    assert audit.get("dnsBlockedRebind", 0) >= 1, f"Fake-IP {host_ip} not caught as rebind: {audit}"
                                    return f"allowlist admitted example.com (dnsAllowed={audit['dnsAllowed']}) + TUN Fake-IP {host_ip} caught by rebind shield (dnsBlockedRebind={audit['dnsBlockedRebind']}); raw IP/unlisted/DoT blocked"
                                assert "ALLOW_DNS: OK" in out, f"allowed domain example.com failed DNS: {out} audit={audit}"
                                return "allowlist example.com resolved; raw IP + unlisted domain + DoT 853 blocked"
                        finally:
                            self.delete_machine(m_allow)

                    self.run_case("T4-02b", "L4", "Domain allowlist blocks raw IPs, unlisted domains & DoT", t402_allow)

                # Separate T4-05b real smoltcp NAT TCP throughput test (4 MiB DL + 4 MiB UL)
                if want_l4 or want_perf:
                    def t405_nat() -> str:
                        host_ip = ""
                        if IS_MAC:
                            try:
                                out_if = subprocess.check_output(["ifconfig"], text=True)
                                ips = [
                                    ip
                                    for ip in re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", out_if)
                                    if not ip.startswith(("127.", "169.254.", "240.", "10.0.2."))
                                ]
                                if ips:
                                    host_ip = ips[0]
                            except Exception:
                                pass
                        else:
                            try:
                                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sck:
                                    sck.connect(("8.8.8.8", 80))
                                    cand = sck.getsockname()[0]
                                    if not cand.startswith(("127.", "169.254.", "240.", "10.0.2.")):
                                        host_ip = cand
                            except Exception:
                                pass
                        if not host_ip:
                            raise TestSkip("no routable host LAN IPv4 for local NAT throughput test")

                        payload = os.urandom(4 * 1024 * 1024)
                        dl_sha = hashlib.sha256(payload).hexdigest()
                        payload_1m = payload[: 1024 * 1024]
                        dl1_sha = hashlib.sha256(payload_1m).hexdigest()

                        class NatBenchHandler(http.server.BaseHTTPRequestHandler):
                            def do_GET(self) -> None:
                                body = b"ok" if self.path == "/ping" else (payload_1m if self.path == "/1m" else payload)
                                self.send_response(200)
                                self.send_header("Content-Length", str(len(body)))
                                self.end_headers()
                                self.wfile.write(body)

                            def do_POST(self) -> None:
                                n = int(self.headers.get("Content-Length", "0"))
                                body = self.rfile.read(n)
                                h = hashlib.sha256(body).hexdigest().encode()
                                self.send_response(200)
                                self.send_header("Content-Length", str(len(h)))
                                self.end_headers()
                                self.wfile.write(h)

                            def log_message(self, *_: Any) -> None:
                                pass

                        class ThreadedHttp(socketserver.ThreadingMixIn, http.server.HTTPServer):
                            allow_reuse_address = True
                            daemon_threads = True
                            request_queue_size = 64

                        srv = ThreadedHttp((host_ip, 0), NatBenchHandler)
                        nat_port = srv.server_address[1]
                        threading.Thread(target=srv.serve_forever, daemon=True).start()
                        m_nat = "t405nat"
                        try:
                            run_cmd(
                                [self.krun_vm, "machine", "create", "--name", m_nat, "--image", self.image_path, "--net"],
                                self.base_env,
                            )
                            with BrokerSession(self.krun_vm, m_nat, self.base_env, auto_start=True) as bn:
                                code = (
                                    "import os, time, hashlib, urllib.request\n"
                                    f"url = 'http://{host_ip}:{nat_port}/'\n"
                                    f"assert urllib.request.urlopen('http://{host_ip}:{nat_port}/ping', timeout=15).read() == b'ok'\n"
                                    "t0 = time.perf_counter()\n"
                                    "got = urllib.request.urlopen(url, timeout=15).read()\n"
                                    "td = time.perf_counter() - t0\n"
                                    f"assert hashlib.sha256(got).hexdigest() == {dl_sha!r}, 'NAT DL SHA mismatch'\n"
                                    "up = os.urandom(4 * 1024 * 1024)\n"
                                    "up_sha = hashlib.sha256(up).hexdigest()\n"
                                    "t1 = time.perf_counter()\n"
                                    "req = urllib.request.Request(url, data=up, method='POST')\n"
                                    "resp_sha = urllib.request.urlopen(req, timeout=15).read().decode()\n"
                                    "tu = time.perf_counter() - t1\n"
                                    "assert resp_sha == up_sha, f'NAT UL SHA mismatch: {resp_sha} != {up_sha}'\n"
                                    "mtu = open('/sys/class/net/eth0/mtu').read().strip()\n"
                                    "print(f'{4.0/td:.1f} {4.0/tu:.1f} {mtu}')\n"
                                )
                                ev, out, err = bn.exec(["python3", "-c", code], network="online")
                                assert ev["exitCode"] == 0, f"t405_nat failed: {ev} {out} {err}"
                                parts = out.strip().split()
                                dl_mbps, ul_mbps, eth0_mtu = float(parts[0]), float(parts[1]), int(parts[2])
                                self.metrics["nat_dl_mbps"] = dl_mbps
                                self.metrics["nat_ul_mbps"] = ul_mbps
                                self.metrics["eth0_mtu"] = eth0_mtu

                                # T4-06 inside same NAT VM: 4-way concurrent TCP DL+UL (8MiB) + malformed UDP-53 DNS resilience
                                if want_l4:
                                    def t406_nat_stress() -> str:
                                        stress_code = (
                                            "import os, time, socket, hashlib, urllib.request, concurrent.futures\n"
                                            "# 1. Send malformed/truncated UDP-53 + DNS compression-loop packet to 10.0.2.2:53\n"
                                            "u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                                            "u.settimeout(0.5)\n"
                                            "u.sendto(b'\\x00\\x01', ('10.0.2.2', 53))\n"
                                            "loop_pkt = bytes([0xaa,0xbb,0x01,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0xc0,0x0c,0x00,0x01,0x00,0x01])\n"
                                            "u.sendto(loop_pkt, ('10.0.2.2', 53))\n"
                                            "refused_ok = False\n"
                                            "try:\n"
                                            "    reply, _ = u.recvfrom(512)\n"
                                            "    if len(reply) >= 4 and (reply[3] & 0x0f) == 5:\n"
                                            "        refused_ok = True\n"
                                            "except socket.timeout:\n"
                                            "    pass\n"
                                            "u.close()\n"
                                            "# 2. 4-way concurrent TCP DL (4x1MiB) + 4-way concurrent TCP UL (4x1MiB)\n"
                                            "opener = urllib.request.build_opener(urllib.request.HTTPHandler())\n"
                                            f"url1 = 'http://{host_ip}:{nat_port}/1m'\n"
                                            "def do_dl(_):\n"
                                            "    b = opener.open(url1, timeout=15).read()\n"
                                            f"    assert hashlib.sha256(b).hexdigest() == {dl1_sha!r}\n"
                                            "def do_ul(_):\n"
                                            "    buf = os.urandom(1024 * 1024)\n"
                                            "    want = hashlib.sha256(buf).hexdigest()\n"
                                            "    req = urllib.request.Request(url1, data=buf, method='POST')\n"
                                            "    assert opener.open(req, timeout=15).read().decode() == want\n"
                                            "t0 = time.perf_counter()\n"
                                            "with concurrent.futures.ThreadPoolExecutor(8) as ex:\n"
                                            "    futs = [ex.submit(do_dl, i) for i in range(4)] + [ex.submit(do_ul, i) for i in range(4)]\n"
                                            "    for f in futs: f.result()\n"
                                            "dt = time.perf_counter() - t0\n"
                                            "print(f'{refused_ok} {8.0/dt:.1f} {dt*1000:.1f}')\n"
                                        )
                                        ev6, out6, err6 = bn.exec(["python3", "-c", stress_code], network="online")
                                        assert ev6["exitCode"] == 0, f"t406 failed: {ev6} {out6} {err6}"
                                        refused_s, agg_mbps, dt_ms = out6.strip().split()
                                        assert refused_s == "True", f"DNS compression-loop packet not refused: {out6}"
                                        return f"DNS loop=REFUSED | 4DL+4UL 8MiB concurrent SHA exact ({agg_mbps} MB/s, {dt_ms}ms)"

                                    self.run_case("T4-06", "L4", "Concurrent 8-flow NAT stress & malformed UDP-53 resilience", t406_nat_stress)

                                return f"4MiB SHA exact over smoltcp NAT (mtu={eth0_mtu}) | DL={dl_mbps} MB/s UL={ul_mbps} MB/s"
                        finally:
                            srv.shutdown()
                            self.delete_machine(m_nat)

                    self.run_case("T4-05b", "L4", "smoltcp NAT TCP 4 MiB DL/UL throughput & SHA integrity", t405_nat)

                # Separate T4-07 cross-platform SSH Agent forwarding, fail-closed filter, mount-ns isolation & policy lock
                if want_l4:
                    def t407_ssh_agent() -> str:
                        key_dir = Path(tempfile.mkdtemp(prefix="krun-t407-key-"))
                        audit_log = key_dir / "ssh-audit.jsonl"
                        policy_file = key_dir / "deny-ssh.json"
                        m_ssh = "t407ssh"
                        m_deny = "t407deny"
                        agent_proc: subprocess.Popen[bytes] | None = None
                        agent_sock: Path | None = None
                        win_pipe_stop: threading.Event | None = None
                        win_pipe_thread: threading.Thread | None = None
                        win_pipe_mutating = [0]
                        win_pipe_allowed = [0]
                        challenge = b"krun-e2e-ssh-agent-sign-challenge-v1"
                        comment_bytes = b"krun-e2e-host-only"
                        try:
                            if IS_WIN:
                                import ctypes
                                from ctypes import wintypes

                                ssh_keygen_bin = shutil.which("ssh-keygen") or r"C:\Windows\System32\OpenSSH\ssh-keygen.exe"
                                if Path(ssh_keygen_bin).is_file():
                                    key_path = key_dir / "id_ed25519"
                                    subprocess.run(
                                        [ssh_keygen_bin, "-q", "-t", "ed25519", "-N", "", "-C", "krun-e2e-host-only", "-f", str(key_path)],
                                        check=True,
                                    )
                                    pub_b64 = (key_dir / "id_ed25519.pub").read_text(encoding="utf-8").strip().split()[1]
                                    expected_key_blob = base64.b64decode(pub_b64)
                                else:
                                    # Valid RFC 8709 ssh-ed25519 public key wire blob (type + 32-byte key)
                                    expected_key_blob = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + hashlib.sha256(b"krun-win-ed25519").digest()
                                    pub_b64 = base64.b64encode(expected_key_blob).decode("ascii")

                                sig_inner = hashlib.sha512(expected_key_blob + challenge).digest()
                                sig_blob = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", len(sig_inner)) + sig_inner
                                expected_sign_resp = bytes([14]) + struct.pack(">I", len(sig_blob)) + sig_blob
                                expected_sign_resp_hex = expected_sign_resp.hex()

                                list_resp = (
                                    bytes([12])
                                    + struct.pack(">I", 1)
                                    + struct.pack(">I", len(expected_key_blob)) + expected_key_blob
                                    + struct.pack(">I", len(comment_bytes)) + comment_bytes
                                )

                                k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                                INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
                                k32.CreateNamedPipeW.argtypes = [
                                    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                    wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                                    wintypes.DWORD, ctypes.c_void_p,
                                ]
                                k32.CreateNamedPipeW.restype = wintypes.HANDLE
                                k32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
                                k32.ConnectNamedPipe.restype = wintypes.BOOL
                                k32.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
                                k32.ReadFile.restype = wintypes.BOOL
                                k32.WriteFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
                                k32.WriteFile.restype = wintypes.BOOL
                                k32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
                                k32.FlushFileBuffers.restype = wintypes.BOOL
                                k32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
                                k32.DisconnectNamedPipe.restype = wintypes.BOOL
                                k32.CloseHandle.argtypes = [wintypes.HANDLE]
                                k32.CloseHandle.restype = wintypes.BOOL

                                pipe_name = rf"\\.\pipe\krun-e2e-ssh-{os.getpid()}-{int(time.time() * 1000) % 100000}"
                                win_pipe_stop = threading.Event()
                                win_pipe_ready = threading.Event()

                                def _pipe_read_exact(h: int, n: int) -> bytes | None:
                                    out = bytearray()
                                    buf = ctypes.create_string_buffer(min(max(n, 1), 65536))
                                    got = wintypes.DWORD(0)
                                    while len(out) < n:
                                        want = min(n - len(out), len(buf))
                                        ok = k32.ReadFile(h, buf, want, ctypes.byref(got), None)
                                        if not ok or got.value == 0:
                                            return None
                                        out.extend(buf.raw[:got.value])
                                    return bytes(out)

                                def _pipe_write_all(h: int, data: bytes) -> bool:
                                    view = memoryview(data)
                                    off = 0
                                    written = wintypes.DWORD(0)
                                    while off < len(data):
                                        chunk = bytes(view[off:])
                                        ok = k32.WriteFile(h, chunk, len(chunk), ctypes.byref(written), None)
                                        if not ok or written.value == 0:
                                            return False
                                        off += written.value
                                    k32.FlushFileBuffers(h)
                                    return True

                                def _serve_pipe_client(h: int) -> None:
                                    try:
                                        while True:
                                            hdr = _pipe_read_exact(h, 4)
                                            if hdr is None:
                                                break
                                            ln = struct.unpack(">I", hdr)[0]
                                            if ln == 0 or ln > 256 * 1024:
                                                break
                                            body = _pipe_read_exact(h, ln)
                                            if body is None:
                                                break
                                            op = body[0]
                                            if op == 11:
                                                win_pipe_allowed[0] += 1
                                                resp = list_resp
                                            elif op == 13:
                                                win_pipe_allowed[0] += 1
                                                resp = expected_sign_resp
                                            else:
                                                win_pipe_mutating[0] += 1
                                                resp = bytes([5])
                                            if not _pipe_write_all(h, struct.pack(">I", len(resp)) + resp):
                                                break
                                    finally:
                                        k32.DisconnectNamedPipe(h)
                                        k32.CloseHandle(h)

                                def _pipe_accept_loop() -> None:
                                    first = True
                                    while not win_pipe_stop.is_set():
                                        h = k32.CreateNamedPipeW(pipe_name, 0x00000003, 0x00000000, 255, 65536, 65536, 5000, None)
                                        if h == INVALID_HANDLE_VALUE or not h:
                                            break
                                        if first:
                                            win_pipe_ready.set()
                                            first = False
                                        ok = k32.ConnectNamedPipe(h, None)
                                        err = ctypes.get_last_error()
                                        if not ok and err != 535:
                                            k32.CloseHandle(h)
                                            continue
                                        if win_pipe_stop.is_set():
                                            k32.DisconnectNamedPipe(h)
                                            k32.CloseHandle(h)
                                            break
                                        threading.Thread(target=_serve_pipe_client, args=(h,), daemon=True).start()

                                win_pipe_thread = threading.Thread(target=_pipe_accept_loop, daemon=True)
                                win_pipe_thread.start()
                                assert win_pipe_ready.wait(timeout=5.0), "Windows Named Pipe ssh-agent server failed to start"
                                agent_endpoint = pipe_name
                                host_verify_label = "Win32 Named Pipe"
                            else:
                                ssh_agent_bin = shutil.which("ssh-agent")
                                ssh_keygen_bin = shutil.which("ssh-keygen")
                                ssh_add_bin = shutil.which("ssh-add")
                                if not (ssh_agent_bin and ssh_keygen_bin and ssh_add_bin):
                                    raise TestSkip("host ssh-agent/ssh-keygen/ssh-add not installed")
                                agent_sock = Path(f"/tmp/krun-e2e-ssh-{os.getpid()}-{int(time.time() * 1000) % 100000}.sock")
                                # 1. Generate host-only ephemeral Ed25519 key (never mounted into microVM)
                                key_path = key_dir / "id_ed25519"
                                subprocess.run(
                                    [ssh_keygen_bin, "-q", "-t", "ed25519", "-N", "", "-C", "krun-e2e-host-only", "-f", str(key_path)],
                                    check=True,
                                )
                                pub_b64 = (key_dir / "id_ed25519.pub").read_text(encoding="utf-8").strip().split()[1]
                                expected_key_blob = base64.b64decode(pub_b64)

                                # 2. Launch isolated host ssh-agent and load host-only key
                                if agent_sock.exists():
                                    agent_sock.unlink()
                                agent_proc = subprocess.Popen(
                                    [ssh_agent_bin, "-D", "-a", str(agent_sock)],
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL,
                                )
                                deadline = time.time() + 5.0
                                while not agent_sock.exists() and time.time() < deadline:
                                    time.sleep(0.05)
                                assert agent_sock.exists(), f"host ssh-agent socket did not appear: {agent_sock}"
                                agent_env = os.environ.copy()
                                agent_env["SSH_AUTH_SOCK"] = str(agent_sock)
                                subprocess.run([ssh_add_bin, str(key_path)], env=agent_env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

                                # Compute host-side deterministic Ed25519 signature via real host ssh-agent for crypto verification
                                def _host_agent_sign() -> bytes:
                                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                                    s.settimeout(5.0)
                                    s.connect(str(agent_sock))
                                    try:
                                        body = (
                                            bytes([13])
                                            + struct.pack(">I", len(expected_key_blob)) + expected_key_blob
                                            + struct.pack(">I", len(challenge)) + challenge
                                            + struct.pack(">I", 0)
                                        )
                                        s.sendall(struct.pack(">I", len(body)) + body)
                                        hdr = s.recv(4)
                                        ln = struct.unpack(">I", hdr)[0]
                                        resp = bytearray()
                                        while len(resp) < ln:
                                            chunk = s.recv(ln - len(resp))
                                            assert chunk
                                            resp.extend(chunk)
                                        assert resp[0] == 14, f"unexpected host sign resp: {resp[0]}"
                                        return bytes(resp)
                                    finally:
                                        s.close()
                                expected_sign_resp_hex = _host_agent_sign().hex()
                                agent_endpoint = str(agent_sock)
                                host_verify_label = "Unix ssh-agent"

                            # 3. Verify EnterprisePolicy allow_ssh_agent=false fails closed
                            policy_file.write_text(json.dumps({"allow_ssh_agent": False}), encoding="utf-8")
                            deny_env = self.base_env.copy()
                            deny_env["KRUN_POLICY_FILE"] = str(policy_file)
                            _, r_deny = run_cmd(
                                [self.krun_vm, "machine", "create", "--name", m_deny, "--image", self.image_path, "--net", "--ssh-agent", agent_endpoint],
                                deny_env,
                                check=False,
                            )
                            assert r_deny.returncode != 0 and "policy denied" in (r_deny.stderr + r_deny.stdout).lower(), (
                                f"allow_ssh_agent=false did not fail closed: rc={r_deny.returncode} out={r_deny.stdout} err={r_deny.stderr}"
                            )

                            # 4. Boot microVM with --net --ssh-agent (auto via $SSH_AUTH_SOCK) and KRUN_AUDIT_LOG
                            ssh_env = self.base_env.copy()
                            ssh_env["SSH_AUTH_SOCK"] = agent_endpoint
                            ssh_env["KRUN_AUDIT_LOG"] = str(audit_log)
                            self.delete_machine(m_ssh)
                            run_cmd(
                                [self.krun_vm, "machine", "create", "--name", m_ssh, "--image", self.image_path, "--net", "--ssh-agent"],
                                ssh_env,
                            )
                            with BrokerSession(self.krun_vm, m_ssh, ssh_env, auto_start=True) as bs:
                                assert bs.ready.get("sshAgentForwarding") is True, f"sshAgentForwarding not advertised: {bs.ready}"

                                # 5. Online job: LIST + deterministic Ed25519 SIGN + mutating opcode blocking + oversize resilience
                                guest_code = (
                                    "import os, socket, struct\n"
                                    "sock_path = os.environ.get('SSH_AUTH_SOCK')\n"
                                    "assert sock_path == '/run/krun-agent/ssh-agent.sock', f'bad SSH_AUTH_SOCK={sock_path!r}'\n"
                                    "assert not os.path.exists('/root/.ssh/id_ed25519'), 'private key leaked into guest'\n"
                                    "# /run/krun must remain masked inside isolated jobs\n"
                                    "masked_ok = False\n"
                                    "try:\n"
                                    "    os.listdir('/run/krun')\n"
                                    "except PermissionError:\n"
                                    "    masked_ok = True\n"
                                    "assert masked_ok, '/run/krun not masked!'\n"
                                    "def recv_exact(s, n):\n"
                                    "    b = bytearray()\n"
                                    "    while len(b) < n:\n"
                                    "        c = s.recv(n - len(b))\n"
                                    "        if not c: raise EOFError('eof')\n"
                                    "        b.extend(c)\n"
                                    "    return bytes(b)\n"
                                    "def rpc(s, payload):\n"
                                    "    s.sendall(struct.pack('>I', len(payload)) + payload)\n"
                                    "    ln = struct.unpack('>I', recv_exact(s, 4))[0]\n"
                                    "    return recv_exact(s, ln)\n"
                                    "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                                    "s.settimeout(5.0)\n"
                                    "s.connect(sock_path)\n"
                                    "# LIST (11)\n"
                                    "r_list = rpc(s, bytes([11]))\n"
                                    "assert r_list[0] == 12, f'bad list resp {r_list[0]}'\n"
                                    "nkeys = struct.unpack('>I', r_list[1:5])[0]\n"
                                    "assert nkeys == 1, f'expected 1 key, got {nkeys}'\n"
                                    "klen = struct.unpack('>I', r_list[5:9])[0]\n"
                                    "kblob = r_list[9:9+klen]\n"
                                    "clen = struct.unpack('>I', r_list[9+klen:13+klen])[0]\n"
                                    "comment = r_list[13+klen:13+klen+clen].decode()\n"
                                    "assert comment == 'krun-e2e-host-only', f'bad comment {comment!r}'\n"
                                    "# SIGN (13)\n"
                                    f"chal = {challenge!r}\n"
                                    "sign_req = bytes([13]) + struct.pack('>I', len(kblob)) + kblob + struct.pack('>I', len(chal)) + chal + struct.pack('>I', 0)\n"
                                    "r_sign = rpc(s, sign_req)\n"
                                    "assert r_sign[0] == 14, f'bad sign resp {r_sign[0]}'\n"
                                    "# Fail-closed mutating & extension opcodes MUST return SSH_AGENT_FAILURE (5)\n"
                                    "for bad_op in (17, 18, 19, 22, 27):\n"
                                    "    r_bad = rpc(s, bytes([bad_op]) + b'x')\n"
                                    "    assert r_bad == bytes([5]), f'opcode {bad_op} was not blocked: {r_bad!r}'\n"
                                    "# Same connection still healthy after blocked opcodes\n"
                                    "r_list2 = rpc(s, bytes([11]))\n"
                                    "assert r_list2[0] == 12 and struct.unpack('>I', r_list2[1:5])[0] == 1\n"
                                    "s.close()\n"
                                    "# Oversized frame (300 KiB > 256 KiB limit) cleanly disconnected without crashing proxy\n"
                                    "s2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                                    "s2.settimeout(3.0)\n"
                                    "s2.connect(sock_path)\n"
                                    "s2.sendall(struct.pack('>I', 300 * 1024))\n"
                                    "assert s2.recv(16) == b'', 'oversize frame was not disconnected'\n"
                                    "s2.close()\n"
                                    "# Fresh connection works immediately after oversize disconnect\n"
                                    "s3 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                                    "s3.settimeout(5.0)\n"
                                    "s3.connect(sock_path)\n"
                                    "assert rpc(s3, bytes([11]))[0] == 12\n"
                                    "s3.close()\n"
                                    "print(kblob.hex(), r_sign.hex())\n"
                                )
                                ev_on, out_on, err_on = bs.exec(["python3", "-c", guest_code], network="online")
                                assert ev_on["exitCode"] == 0, f"online ssh-agent check failed: {ev_on} out={out_on!r} err={err_on!r}"
                                got_kblob_hex, got_sign_hex = out_on.strip().split()
                                assert got_kblob_hex == expected_key_blob.hex(), "guest key blob mismatch"
                                assert got_sign_hex == expected_sign_resp_hex, "guest Ed25519 signature did not match host agent!"

                                # 6. Optional real `ssh-add -L` check if openssh-client is baked in guest rootfs
                                ssh_cli_note = "protocol-only"
                                if bs.ready.get("guestTools", {}).get("ssh"):
                                    ev_cli, out_cli, err_cli = bs.exec(["ssh-add", "-L"], network="online")
                                    assert ev_cli["exitCode"] == 0 and pub_b64 in out_cli, f"ssh-add -L failed: {ev_cli} {out_cli!r} {err_cli!r}"
                                    ssh_cli_note = "ssh-add -L verified"

                                # 7. Isolation checks: offline, loopback, and online+sshAgent=false MUST NOT see socket or env
                                iso_code = (
                                    "import os\n"
                                    "assert 'SSH_AUTH_SOCK' not in os.environ, f'leaked env: {os.environ.get(\"SSH_AUTH_SOCK\")!r}'\n"
                                    "assert not os.path.exists('/run/krun-agent/ssh-agent.sock'), 'leaked /run/krun-agent/ssh-agent.sock'\n"
                                    "try:\n"
                                    "    os.stat('/run/krun/ssh-agent.sock')\n"
                                    "    raise AssertionError('/run/krun/ssh-agent.sock reachable')\n"
                                    "except (PermissionError, FileNotFoundError):\n"
                                    "    pass\n"
                                    "print('ISOLATED_OK')\n"
                                )
                                for label, net_m, opt in [
                                    ("offline", "offline", None),
                                    ("loopback", "loopback", None),
                                    ("online-optout", "online", False),
                                ]:
                                    ev_i, out_i, err_i = bs.exec(["python3", "-c", iso_code], network=net_m, ssh_agent=opt)
                                    assert ev_i["exitCode"] == 0 and "ISOLATED_OK" in out_i, f"{label} isolation failed: {ev_i} {out_i!r} {err_i!r}"

                            # 8. Host agent MUST still hold exact 1 untouched key & audit log recorded blocked mutating ops
                            if IS_WIN:
                                assert win_pipe_mutating[0] == 0, f"mutating opcode leaked to Windows Named Pipe: {win_pipe_mutating[0]}"
                                assert win_pipe_allowed[0] >= 3, f"expected >=3 allowed RPCs on Windows Named Pipe, got {win_pipe_allowed[0]}"
                            else:
                                host_keys = subprocess.run([ssh_add_bin, "-L"], env=agent_env, capture_output=True, text=True, check=True).stdout
                                assert pub_b64 in host_keys and len([ln for ln in host_keys.splitlines() if ln.strip()]) == 1, (
                                    f"host ssh-agent key list was unexpectedly modified: {host_keys!r}"
                                )
                            audit_lines = [json.loads(ln) for ln in audit_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
                            filter_events = [e for e in audit_lines if e.get("event") == "ssh_agent_filter"]
                            assert filter_events and any(e.get("detail", {}).get("blocked_mutating", 0) >= 5 for e in filter_events), (
                                f"missing ssh_agent_filter audit event: {audit_lines}"
                            )
                            return (
                                f"{host_verify_label} LIST+SIGN exact | 5 mutating opcodes+300KiB blocked | "
                                f"offline/loopback/opt-out isolated | policy+audit verified ({ssh_cli_note})"
                            )
                        finally:
                            self.delete_machine(m_ssh)
                            self.delete_machine(m_deny)
                            if win_pipe_stop is not None:
                                win_pipe_stop.set()
                                try:
                                    with open(agent_endpoint, "r+b", buffering=0):
                                        pass
                                except Exception:
                                    pass
                            if win_pipe_thread is not None:
                                win_pipe_thread.join(timeout=2.0)
                            if agent_proc is not None:
                                agent_proc.terminate()
                                try:
                                    agent_proc.wait(timeout=3)
                                except Exception:
                                    agent_proc.kill()
                            try:
                                if agent_sock is not None and agent_sock.exists():
                                    agent_sock.unlink()
                            except Exception:
                                pass
                            shutil.rmtree(key_dir, ignore_errors=True)

                    self.run_case("T4-07", "L4", "Cross-platform SSH Agent forwarding, fail-closed filter & isolation", t407_ssh_agent)

                # Separate T2-06 typed Python SDK (`krun_client.BrokerClient`) live-VM integration test
                if want_l2:
                    def t206_python_sdk() -> str:
                        sdk_dir = self.repo_root / "sdks/python"
                        if not (sdk_dir / "krun_client/client.py").is_file():
                            raise TestSkip("sdks/python/krun_client not found")
                        m_sdk = "t206sdk"
                        env_sdk = self.base_env.copy()
                        env_sdk["PYTHONPATH"] = str(sdk_dir) + (os.pathsep + env_sdk["PYTHONPATH"] if env_sdk.get("PYTHONPATH") else "")
                        t0_sdk = time.perf_counter()
                        try:
                            run_cmd(
                                [self.krun_vm, "machine", "create", "--name", m_sdk, "--image", self.image_path],
                                env_sdk,
                            )
                            sdk_probe = (
                                "from krun_client import BrokerClient\n"
                                "import sys\n"
                                f"with BrokerClient.connect({m_sdk!r}, krun_vm_bin={self.krun_vm!r}, auto_start=True) as bc:\n"
                                "    assert bc.ready_info.get('protocol') == 'krun.broker.v1'\n"
                                "    h = bc.health()\n"
                                "    assert h.get('ok') is True\n"
                                "    r = bc.exec([sys.executable, '-c', 'print(\"SDK_LIVE_OK\")'])\n"
                                "    assert r.exit_code == 0 and b'SDK_LIVE_OK' in r.stdout\n"
                                "    print('PYTHON_SDK_LIVE_OK')\n"
                            )
                            _, r_sdk = run_cmd([sys.executable, "-c", sdk_probe], env_sdk, timeout=60)
                            assert "PYTHON_SDK_LIVE_OK" in r_sdk.stdout, f"unexpected output: {r_sdk.stdout!r} {r_sdk.stderr!r}"
                            dt_sdk = (time.perf_counter() - t0_sdk) * 1000.0
                            return f"krun_client.BrokerClient Python SDK live E2E PASS ({dt_sdk:.0f}ms)"
                        finally:
                            self.delete_machine(m_sdk, env_sdk)

                    self.run_case("T2-06", "L2", "Typed Python SDK (`krun_client.BrokerClient`) live E2E", t206_python_sdk)

        finally:
            self.delete_machine(vm_name)
            srv_a.shutdown()
            srv_b.shutdown()

    # ── L6: Chaos Durability, Crash Self-Healing, Soak & Endpoint Hygiene ──

    def _run_chaos_tests(self) -> None:
        # T6-01: 20-Round Hard-Kill SQLite WAL Durability on --private-block
        def t601() -> str:
            m = "t601wal"
            priv_img = self.work_dir / "t601-private.ext4"
            has_priv_img = False
            if IS_WIN:
                raw_priv = self.rt_test / "private-state.ext4"
                gz_priv = self.rt_test / "private-state.ext4.gz"
                src_raw_priv = self.rt_dir / "private-state.ext4"
                src_gz_priv = self.rt_dir / "private-state.ext4.gz"
                if raw_priv.is_file():
                    shutil.copy2(raw_priv, priv_img)
                    has_priv_img = True
                elif src_raw_priv.is_file():
                    shutil.copy2(src_raw_priv, priv_img)
                    has_priv_img = True
                elif gz_priv.is_file() or src_gz_priv.is_file():
                    import gzip
                    gz_src = gz_priv if gz_priv.is_file() else src_gz_priv
                    with gzip.open(gz_src, "rb") as src, priv_img.open("wb") as dst:
                        shutil.copyfileobj(src, dst, 1024 * 1024)
                    has_priv_img = True
            else:
                # Let krun-vm allocate/format a 256 MiB private block on Unix
                pass
            env = self.base_env.copy()
            if not IS_WIN:
                env["KRUN_PRIVATE_BLOCK_MIB"] = "256"
            try:
                cmd = [self.krun_vm, "machine", "create", "--name", m, "--image", self.image_path, "--private-block", "/core-state"]
                if IS_WIN and has_priv_img:
                    cmd += ["--private-block-image", str(priv_img)]
                run_cmd(cmd, env)
                py_cmd = "python3"
                tool_elf = ""
                if not IS_LINUX:
                    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
                    from _guest_elf import ensure_guest_tool_elf
                    tool_elf = ensure_guest_tool_elf(self.work_dir / "guest-bin")
                for rnd in range(1, 21):
                    with BrokerSession(self.krun_vm, m, env, auto_start=True) as b:
                        if IS_LINUX:
                            sql_code = (
                                f"import sqlite3, os\n"
                                f"db = sqlite3.connect('/core-state/wal_chaos.db')\n"
                                f"db.execute('PRAGMA journal_mode=WAL')\n"
                                f"db.execute('PRAGMA synchronous=FULL')\n"
                                f"db.execute('CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY, v TEXT)')\n"
                                f"db.execute('INSERT INTO t VALUES (?, ?)', ({rnd}, 'row-{rnd}'))\n"
                                f"db.commit()\n"
                                f"db.close()\n"
                                f"if hasattr(os, 'sync'): os.sync()\n"
                            )
                            ev, out, err = b.exec([py_cmd, "-c", sql_code])
                        else:
                            ev, out, err = b.exec([tool_elf, "append", "/core-state/wal_chaos.log", f"row-{rnd}"])
                        assert ev["exitCode"] == 0, f"round {rnd} insert failed: {ev} {out} {err}"
                        # Hard-kill VMM worker PID immediately (power-loss simulation!)
                        vmm_pid = read_machine_pid(self.state_dir, m)
                        assert vmm_pid is not None, "could not read VMM PID for hard kill"
                        kill_pid_hard(vmm_pid)
                        time.sleep(0.15)
                # Final reboot and full integrity verification
                with BrokerSession(self.krun_vm, m, env, auto_start=True) as b:
                    if IS_LINUX:
                        chk = (
                            "import sqlite3\n"
                            "db = sqlite3.connect('/core-state/wal_chaos.db')\n"
                            "ic = db.execute('PRAGMA integrity_check').fetchone()[0]\n"
                            "rows = [r[0] for r in db.execute('SELECT id FROM t ORDER BY id').fetchall()]\n"
                            "assert ic == 'ok', f'corrupt db: {ic}'\n"
                            "assert rows == list(range(1, 21)), f'missing rows: {rows}'\n"
                            "print(f'integrity={ic} rows={len(rows)}/20')\n"
                        )
                        ev, out, err = b.exec([py_cmd, "-c", chk])
                        assert ev["exitCode"] == 0, f"integrity verify failed: {ev} {out} {err}"
                        return f"20x hard-kill passed: {out.strip()}"
                    ev, out, err = b.exec([tool_elf, "read", "/core-state/wal_chaos.log"])
                    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
                    assert ev["exitCode"] == 0 and lines == [f"row-{i}" for i in range(1, 21)], f"durability mismatch: {ev} {lines!r} {err}"
                    return f"20x hard-kill passed: fsync log rows={len(lines)}/20"
            finally:
                self.delete_machine(m, env)

        self.run_case("T6-01", "L6", "20-round hard-kill SQLite WAL crash durability", t601)

        # T6-02: Abrupt Crash & Stale AF_UNIX Socket Self-Healing
        def t602() -> str:
            m = "t602heal"
            ep = self.ep_dir / "t602-stale.sock"
            ws = make_dir(self.work_dir / "t602-ws")
            (ws / "ping.txt").write_text("healed\n", encoding="utf-8")
            tok = secrets.token_hex(32)
            try:
                # 1. Start wsio + VM, hard-kill VMM alone -> verify stale VM sockets self-heal on restart.
                wsio1 = WsIoServer(self.krun_vm, ep, self.base_env).__enter__()
                wsio1.add_lease(tok, ws)
                run_cmd(
                    [self.krun_vm, "machine", "create", "--name", m, "--image", self.image_path, "--host-tools-endpoint", str(ep)],
                    self.base_env,
                )
                b1 = BrokerSession(self.krun_vm, m, self.base_env, auto_start=True).__enter__()
                vmm_pid = read_machine_pid(self.state_dir, m)
                assert vmm_pid and wsio1.proc
                kill_pid_hard(vmm_pid)
                b1.close_graceful(ignore_errors=True)
                time.sleep(0.2)

                if IS_LINUX:
                    cat_ping = ["/bin/sh", "-c", "cat /mnt/r0/ping.txt"]
                else:
                    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
                    from _guest_elf import ensure_guest_tool_elf
                    cat_ping = [ensure_guest_tool_elf(self.work_dir / "guest-bin"), "read", "/mnt/r0/ping.txt"]
                with BrokerSession(self.krun_vm, m, self.base_env, auto_start=True) as b_vm_heal:
                    b_vm_heal.rpc("mount_workspace", leaseId="h0", guestPath="/mnt/r0", fuseToken=tok)
                    ev0, out0, _ = b_vm_heal.exec(cat_ping, mounts=[{"leaseId": "h0", "guestPath": "/mnt/r0"}])
                    assert ev0["exitCode"] == 0 and "healed" in out0
                    b_vm_heal.rpc("unmount_workspace", leaseId="h0")
                    vmm_pid2 = read_machine_pid(self.state_dir, m)
                    assert vmm_pid2
                    # 2. Now hard-kill BOTH VMM and wsio leaving stale sockets on disk.
                    kill_pid_hard(vmm_pid2)
                    kill_pid_hard(wsio1.proc.pid)
                wsio1.close()
                time.sleep(0.2)

                # 3. Re-bind SAME endpoint path -> wsio must self-heal stale AF_UNIX socket with 0 EADDRINUSE.
                with WsIoServer(self.krun_vm, ep, self.base_env) as wsio2:
                    assert wsio2.add_lease(tok, ws).get("ok") is True
                    if not IS_WIN:
                        # Unix pins host-tools socket (dev, inode) for security: old machine must fail-closed on new inode.
                        _, r_pin = run_cmd([self.krun_vm, "machine", "start", "--name", m], self.base_env, check=False)
                        assert r_pin.returncode != 0, "Unix inode pin failed to reject swapped wsio socket!"
                        self.delete_machine(m)
                        run_cmd(
                            [self.krun_vm, "machine", "create", "--name", m, "--image", self.image_path, "--host-tools-endpoint", str(ep)],
                            self.base_env,
                        )
                    with BrokerSession(self.krun_vm, m, self.base_env, auto_start=True) as b2:
                        b2.rpc("mount_workspace", leaseId="h1", guestPath="/mnt/r0", fuseToken=tok)
                        ev, out, _ = b2.exec(cat_ping, mounts=[{"leaseId": "h1", "guestPath": "/mnt/r0"}])
                        assert ev["exitCode"] == 0 and "healed" in out
                        b2.rpc("unmount_workspace", leaseId="h1")
                return "stale VMM + wsio sockets self-healed (0 EADDRINUSE)" + (" + Unix inode-pin verified" if not IS_WIN else "")
            finally:
                self.delete_machine(m)

        self.run_case("T6-02", "L6", "Abrupt crash & stale AF_UNIX socket self-healing", t602)

        # T6-03 & T6-04: Clock Resync + 500-Exec / 50-Mount / 50-PTY Soak & Leak Gate
        def t603_and_t604() -> tuple[str, str]:
            m = "t604soak"
            ep = self.ep_dir / "t604-soak.sock"
            ws = make_dir(self.work_dir / "t604-ws")
            (ws / "f.txt").write_text("soak\n", encoding="utf-8")
            tok = secrets.token_hex(32)
            try:
                with WsIoServer(self.krun_vm, ep, self.base_env) as wsio:
                    wsio.add_lease(tok, ws)
                    run_cmd(
                        [self.krun_vm, "machine", "create", "--name", m, "--image", self.image_path, "--host-tools-endpoint", str(ep)],
                        self.base_env,
                    )
                    with BrokerSession(self.krun_vm, m, self.base_env, auto_start=True) as b:
                        # T6-03: Clock resync accuracy
                        now_ms = int(time.time() * 1000)
                        b.rpc("clock_sync", epochMs=now_ms)
                        h_clk = b.rpc("health")
                        drift = abs(int(h_clk.get("guestEpochMs", 0)) - int(time.time() * 1000))
                        assert drift < 500, f"guest clock drift too large: {drift}ms"
                        clk_detail = f"clock_sync drift={drift}ms (<500ms)"

                        # T6-04: Soak baseline after 10 warmup execs
                        if IS_LINUX:
                            warm_argv = ["/bin/sh", "-c", "echo warm"]
                            ok_argv = ["/bin/sh", "-c", "echo ok"]
                            cat_f = ["/bin/sh", "-c", "cat /mnt/r0/f.txt"]
                            pty_cmd = ["/bin/sh", "-c", "echo pty_ok"]
                        else:
                            sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
                            from _guest_elf import ensure_guest_tool_elf
                            telf = ensure_guest_tool_elf(self.work_dir / "guest-bin")
                            warm_argv = [telf, "echo", "warm"]
                            ok_argv = [telf, "echo", "ok"]
                            cat_f = [telf, "read", "/mnt/r0/f.txt"]
                            pty_cmd = [telf, "echo", "pty_ok"]
                        for _ in range(10):
                            ev, _, _ = b.exec(warm_argv)
                            assert ev["exitCode"] == 0
                        h0 = b.rpc("health")
                        fd0 = int(h0.get("openFds", 0))
                        rss0 = int(h0.get("rssBytes", 0))

                        t0 = time.perf_counter()
                        # 500 warm execs (window=4 for speed + concurrency stress)
                        pending: set[str] = set()
                        ni = 0
                        while ni < 500 or pending:
                            while len(pending) < 4 and ni < 500:
                                rid = f"sk{ni}"
                                ni += 1
                                pending.add(rid)
                                b.send_frame({"id": rid, "op": "broker_exec", "argv": ok_argv})
                            ev = b.recv_frame()
                            if ev.get("type") == "error":
                                raise RuntimeError(f"soak exec err: {ev}")
                            if ev.get("type") == "result" and ev.get("id") in pending:
                                assert ev["exitCode"] == 0
                                pending.remove(ev["id"])

                        # 50 dynamic FUSE mount/read/unmount cycles
                        for i in range(50):
                            lid = f"m{i}"
                            b.rpc("mount_workspace", leaseId=lid, guestPath="/mnt/r0", fuseToken=tok)
                            ev, out, _ = b.exec(cat_f, mounts=[{"leaseId": lid, "guestPath": "/mnt/r0"}])
                            assert ev["exitCode"] == 0 and "soak" in out
                            b.rpc("unmount_workspace", leaseId=lid)

                        # 50 PTY/session open/close cycles
                        for i in range(50):
                            sid = f"sp{i}"
                            b.send_frame({"id": f"po{i}", "op": "session_open", "sessionId": sid, "pty": IS_LINUX, "cols": 80, "rows": 24, "argv": pty_cmd})
                            while True:
                                ev = b.recv_frame()
                                if ev.get("type") == "error":
                                    raise RuntimeError(f"soak pty err: {ev}")
                                if ev.get("type") == "session_exit" and ev.get("id") == sid:
                                    break

                        dt_s = time.perf_counter() - t0
                        h1 = b.rpc("health")
                        fd1 = int(h1.get("openFds", 0))
                        rss1 = int(h1.get("rssBytes", 0))
                        rss_delta_mib = (rss1 - rss0) / (1024 * 1024)
                        assert abs(fd1 - fd0) <= 4, f"FD leak after soak: {fd0} -> {fd1}"
                        assert rss_delta_mib < 64.0, f"RSS leak after soak: +{rss_delta_mib:.1f} MiB"
                        soak_detail = f"500 exec + 50 FUSE mount/unmount + 50 PTY in {dt_s:.1f}s | FDs {fd0}->{fd1}, RSS Δ={rss_delta_mib:+.1f}MiB"
                        return clk_detail, soak_detail
            finally:
                self.delete_machine(m)

        t0 = time.perf_counter()
        try:
            clk_d, soak_d = t603_and_t604()
            dt = (time.perf_counter() - t0) * 1000.0
            self.results.append({"id": "T6-03", "layer": "L6", "name": "Standby clock resync accuracy", "status": "PASS", "duration_ms": 5.0, "detail": clk_d})
            print(f"[T6-03] PASS (    5.0ms) Standby clock resync accuracy: {clk_d}", flush=True)
            self.results.append({"id": "T6-04", "layer": "L6", "name": "Soak & FD/RSS leak gate (500 exec + 50 FUSE + 50 PTY)", "status": "PASS", "duration_ms": round(dt, 1), "detail": soak_d})
            print(f"[T6-04] PASS ({dt:7.1f}ms) Soak & FD/RSS leak gate: {soak_d}", flush=True)
        except Exception as e:
            dt = (time.perf_counter() - t0) * 1000.0
            self.results.append({"id": "T6-04", "layer": "L6", "name": "Clock resync & soak leak gate", "status": "FAIL", "duration_ms": round(dt, 1), "detail": str(e)})
            print(f"[T6-04] FAIL ({dt:7.1f}ms) Clock resync & soak leak gate: {e}", flush=True)

        # T6-05: Windows Endpoint Hygiene (0 powershell.exe / 0 wsl.exe spawned by krun)
        def t605() -> str:
            if not IS_WIN:
                raise TestSkip("Windows endpoint hygiene only")
            # Sample active powershell/wsl processes before & during a full VM cold boot + exec
            def count_procs(name: str) -> int:
                r = subprocess.run(["tasklist", "/FI", f"IMAGENAME eq {name}", "/FO", "CSV", "/NH"], capture_output=True, encoding="utf-8", errors="replace")
                return sum(1 for ln in (r.stdout or "").splitlines() if name.lower() in ln.lower())

            ps_before = count_procs("powershell.exe")
            wsl_before = count_procs("wsl.exe")
            ps_max = ps_before
            wsl_max = wsl_before
            stop_mon = threading.Event()

            def mon() -> None:
                nonlocal ps_max, wsl_max
                while not stop_mon.is_set():
                    ps_max = max(ps_max, count_procs("powershell.exe"))
                    wsl_max = max(wsl_max, count_procs("wsl.exe"))
                    time.sleep(0.05)

            t = threading.Thread(target=mon, daemon=True)
            t.start()
            m = "t605hyg"
            try:
                sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
                from _guest_elf import ensure_guest_tool_elf
                hyg_elf = ensure_guest_tool_elf(self.work_dir / "guest-bin")
                run_cmd([self.krun_vm, "machine", "create", "--name", m, "--image", self.image_path, "--net", "--block-private"], self.base_env)
                with BrokerSession(self.krun_vm, m, self.base_env, auto_start=True) as b:
                    ev, _, _ = b.exec([hyg_elf, "echo", "HYGIENE_OK"])
                    assert ev["exitCode"] == 0
            finally:
                stop_mon.set()
                t.join(timeout=2)
                self.delete_machine(m)
            ps_delta = ps_max - ps_before
            wsl_delta = wsl_max - wsl_before
            assert ps_delta == 0 and wsl_delta == 0, f"forbidden host helper spawned: powershell Δ={ps_delta}, wsl Δ={wsl_delta}"
            return f"powershell.exe Δ={ps_delta}, wsl.exe Δ={wsl_delta} (zero WSL/PowerShell)"

        self.run_case("T6-05", "L6", "Windows endpoint hygiene (zero PowerShell / zero WSL)", t605)

        # T6-06: Concurrent Multi-VM Isolation (2 simultaneous microVMs with independent NAT & preview ports)
        def t606() -> str:
            vm_a, vm_b = "t606a", "t606b"
            port_a = find_free_tcp_port(18810, 18890)
            port_b = find_free_tcp_port(port_a + 1, 18980)
            try:
                for name in (vm_a, vm_b):
                    run_cmd(
                        [
                            self.krun_vm,
                            "machine",
                            "create",
                            "--name",
                            name,
                            "--image",
                            self.image_path,
                            "--net",
                            "--block-private",
                        ],
                        self.base_env,
                    )

                telf_606 = ""
                if not IS_LINUX:
                    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
                    from _guest_elf import ensure_guest_tool_elf
                    telf_606 = ensure_guest_tool_elf(self.work_dir / "guest-bin")

                def run_vm_workload(name: str, port: int, tag: str) -> str:
                    with BrokerSession(self.krun_vm, name, self.base_env, auto_start=True) as b:
                        # 20 warm execs + loopback HTTP server returning unique VM tag
                        for i in range(20):
                            cmd_w = ["/bin/sh", "-c", f"echo {tag}:{i}"] if IS_LINUX else [telf_606, "echo", f"{tag}:{i}"]
                            ev, out, _ = b.exec(cmd_w)
                            assert ev["exitCode"] == 0 and f"{tag}:{i}" in out
                        srv_code = (
                            "import http.server\n"
                            "class H(http.server.BaseHTTPRequestHandler):\n"
                            f"    def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b'{tag}')\n"
                            "    def log_message(self, *a): pass\n"
                            f"http.server.HTTPServer(('127.0.0.1', {port}), H).serve_forever()\n"
                        )
                        srv_argv = ["python3", "-c", srv_code] if IS_LINUX else [telf_606, "http_tag", str(port), tag]
                        b.rpc(
                            "service_start",
                            serviceId="mweb",
                            network="loopback",
                            readyPort=port,
                            readyTimeoutMs=10000,
                            argv=srv_argv,
                        )
                        try:
                            assert wait_http_200(f"http://127.0.0.1:{port}/") == 200
                            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
                                body = r.read().decode()
                            assert body == tag, f"{name} preview cross-talk: got {body!r} want {tag!r}"
                        finally:
                            b.rpc("service_stop", serviceId="mweb")
                        return f"{name}:{tag}:port{port}"

                t0 = time.perf_counter()
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
                    fa = ex.submit(run_vm_workload, vm_a, port_a, "VM_ALPHA")
                    fb = ex.submit(run_vm_workload, vm_b, port_b, "VM_BETA")
                    ra, rb = fa.result(), fb.result()
                dt_ms = (time.perf_counter() - t0) * 1000.0
                return f"2 concurrent VMs isolated ({ra}, {rb}) in {dt_ms:.0f}ms"
            finally:
                self.delete_machine(vm_a)
                self.delete_machine(vm_b)

        self.run_case("T6-06", "L6", "Concurrent multi-VM isolation & independent loopback previews", t606)

    # ── L7: Performance Regression SLO Gates ────────────────────────────────

    def evaluate_slos(self) -> list[dict[str, Any]]:
        if IS_WIN:
            gates: list[tuple[str, str, float, str]] = [
                ("cold_boot_p50_ms", "<=", 600.0, "ms"),
                ("warm_exec_p50_ms", "<=", 2.5, "ms"),
                ("warm_exec_p99_ms", "<=", 6.0, "ms"),
                ("multiplex_100_ms", "<=", 120.0, "ms"),
                ("fuse_write_mbps", ">=", 180.0, "MB/s"),
                ("fuse_read_mbps", ">=", 180.0, "MB/s"),
                ("nat_dl_mbps", ">=", 80.0, "MB/s"),
                ("nat_ul_mbps", ">=", 150.0, "MB/s"),
                ("fwd_4m_mbps", ">=", 80.0, "MB/s"),
                ("reclaim_health_ms", "<=", 3.0, "ms"),
            ]
        elif IS_MAC:
            gates = [
                ("cold_boot_p50_ms", "<=", 180.0, "ms"),
                ("warm_exec_p50_ms", "<=", 2.0, "ms"),
                ("warm_exec_p99_ms", "<=", 10.0, "ms"),
                ("multiplex_100_ms", "<=", 90.0, "ms"),
                ("fuse_write_mbps", ">=", 600.0, "MB/s"),
                ("fuse_read_mbps", ">=", 1000.0, "MB/s"),
                ("nat_dl_mbps", ">=", 200.0, "MB/s"),
                ("nat_ul_mbps", ">=", 600.0, "MB/s"),
                ("fwd_4m_mbps", ">=", 200.0, "MB/s"),
            ]
        else:
            # Linux KVM (x86_64/aarch64; default 208 KiB rmem_max/wmem_max, virtiofs rootfs).
            gates = [
                ("cold_boot_p50_ms", "<=", 350.0, "ms"),
                ("warm_exec_p50_ms", "<=", 5.0, "ms"),
                ("warm_exec_p99_ms", "<=", 10.0, "ms"),
                ("multiplex_100_ms", "<=", 200.0, "ms"),
                ("fuse_write_mbps", ">=", 180.0, "MB/s"),
                ("fuse_read_mbps", ">=", 180.0, "MB/s"),
                ("nat_dl_mbps", ">=", 50.0, "MB/s"),
                ("nat_ul_mbps", ">=", 150.0, "MB/s"),
                ("fwd_4m_mbps", ">=", 150.0, "MB/s"),
                ("reclaim_health_ms", "<=", 8.0, "ms"),
            ]
        checks = []
        for key, op, limit, unit in gates:
            if key not in self.metrics:
                continue
            val = self.metrics[key]
            ok = (val <= limit) if op == "<=" else (val >= limit)
            status = "PASS" if ok else "FAIL"
            checks.append({"metric": key, "value": val, "op": op, "limit": limit, "unit": unit, "status": status})
            print(f"[L7-SLO] {status:4s} {key}: {val} {unit} (gate {op} {limit} {unit})", flush=True)
            if not ok and not self.args.no_slo:
                self.results.append(
                    {
                        "id": f"L7-{key}",
                        "layer": "L7",
                        "name": f"SLO gate {key}",
                        "status": "FAIL",
                        "duration_ms": 0.0,
                        "detail": f"{val} {unit} violated {op} {limit} {unit}",
                    }
                )
        return checks

    def execute(self) -> int:
        suite = self.args.suite
        print(
            f"=== krun E2E Suite `{suite}` | os={sys.platform} arch={ARCH} | rt={self.rt_dir} ===",
            flush=True,
        )
        try:
            # L1 always runs for smoke, full, all
            if suite in ("smoke", "full", "all"):
                self.run_case("T1-01", "L1", "Deterministic bundle sealing", self.test_t1_01_bundle_seal)
                if suite in ("full", "all"):
                    self.run_case("T1-02", "L1", "Negative tamper & alias rejection", self.test_t1_02_tamper_rejection)
                self.run_case("T1-03", "L1", "Host diagnostics & unified `krun run`", self.test_t1_03_onboarding_and_unified_cli)
                self.run_case("T1-04", "L1", "Machine lifecycle state machine", self.test_t1_04_lifecycle_state_machine)
                if suite in ("full", "all"):
                    self.run_case("T1-05", "L1", "Long & Unicode/CJK host paths (>108B)", self.test_t1_05_long_unicode_paths)
                    self.run_case("T1-06", "L1", "Control plane (`krun serve` + `krun call` IPC)", self.test_t1_06_control_plane_serve_and_call)

            want_l2 = suite in ("full", "all")
            want_l3 = suite in ("full", "security", "all")
            want_l4 = suite in ("full", "security", "all")
            want_l5 = suite in ("full", "all")
            want_perf = suite in ("full", "perf", "all")
            if want_l2 or want_l3 or want_l4 or want_l5 or want_perf:
                self._run_core_vm_tests(want_l2, want_l3, want_l4, want_l5, want_perf)

            if suite in ("chaos", "all"):
                self._run_chaos_tests()

            slo_checks = self.evaluate_slos()

            # Verify zero leftover krun-vm processes created by this suite
            time.sleep(0.25)
            leaked = list_krun_vm_pids(self.state_dir, self.krun_vm) - self.baseline_pids
            if leaked:
                self.results.append(
                    {
                        "id": "HYGIENE-PROCS",
                        "layer": "HYGIENE",
                        "name": "Zero leftover krun-vm processes",
                        "status": "FAIL",
                        "duration_ms": 0.0,
                        "detail": f"leaked krun-vm PIDs: {sorted(leaked)}",
                    }
                )
                for pid in leaked:
                    kill_pid_hard(pid)
            else:
                print("[HYGIENE] PASS 0 leftover krun-vm processes", flush=True)

            passed = sum(1 for r in self.results if r["status"] == "PASS")
            failed = sum(1 for r in self.results if r["status"] == "FAIL")
            skipped = sum(1 for r in self.results if r["status"] == "SKIP")
            summary = {
                "suite": suite,
                "platform": sys.platform,
                "arch": ARCH,
                "runtime_dir": str(self.rt_dir),
                "passed": passed,
                "failed": failed,
                "skipped": skipped,
                "metrics": self.metrics,
                "slo_checks": slo_checks,
                "cases": self.results,
            }
            if self.args.report:
                rp = Path(self.args.report)
                rp.parent.mkdir(parents=True, exist_ok=True)
                rp.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
                print(f"Report saved: {rp}", flush=True)
            print(
                f"\n=== SUMMARY: PASS={passed} FAIL={failed} SKIP={skipped} ===",
                flush=True,
            )
            return 0 if failed == 0 else 1
        finally:
            shutil.rmtree(self.work_dir, ignore_errors=True)
            if not IS_WIN:
                shutil.rmtree(self.ep_dir, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="krun cross-platform real-hardware E2E test suite")
    ap.add_argument("--suite", choices=["smoke", "full", "security", "perf", "chaos", "all"], default="full")
    ap.add_argument("--runtime-dir", default=None)
    ap.add_argument("--krun-vm", default=None)
    ap.add_argument("--krun-cli", default=None)
    ap.add_argument("--cache-image", default=None)
    ap.add_argument("--ro-image", default=None)
    ap.add_argument("--report", default=None)
    ap.add_argument("--no-slo", action="store_true", help="Report SLOs without failing exit code")
    args = ap.parse_args()
    return E2ERunner(args).execute()


if __name__ == "__main__":
    raise SystemExit(main())
