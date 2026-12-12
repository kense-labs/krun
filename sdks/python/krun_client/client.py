"""Synchronous client for `krun-vm machine broker` (`krun.broker.v1`) and `native-workspace-io`."""

from __future__ import annotations

import base64
import json
import os
import struct
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Callable, Mapping, Sequence

MAX_BROKER_FRAME_BYTES = 16 * 1024 * 1024


class BrokerError(RuntimeError):
    def __init__(self, request_id: str, code: str, raw: Mapping[str, Any] | None = None):
        super().__init__(f"broker error ({request_id}): {code}")
        self.request_id = request_id
        self.code = code
        self.raw = dict(raw or {})


@dataclass
class ExecOutput:
    exit_code: int
    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    cancelled: bool = False
    oom_killed: bool = False
    memory_peak_bytes: int | None = None
    cpu_time_ms: int | None = None
    pids_peak: int | None = None


@dataclass
class SessionOutput:
    exit_code: int = 0
    stdout: bytes = b""
    stderr: bytes = b""


def encode_frame(obj: Mapping[str, Any]) -> bytes:
    payload = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if not payload or len(payload) > MAX_BROKER_FRAME_BYTES:
        raise ValueError(f"invalid broker frame length: {len(payload)}")
    return struct.pack(">I", len(payload)) + payload


def _read_exact(stream: BinaryIO, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = stream.read(n - len(out))
        if not chunk:
            raise EOFError(f"broker EOF after {len(out)}/{n} bytes")
        out.extend(chunk)
    return bytes(out)


def decode_frame_from_stream(stream: BinaryIO) -> dict[str, Any]:
    ln = struct.unpack(">I", _read_exact(stream, 4))[0]
    if ln == 0 or ln > MAX_BROKER_FRAME_BYTES:
        raise ValueError(f"invalid incoming broker frame length: {ln}")
    return json.loads(_read_exact(stream, ln).decode("utf-8"))


class BrokerClient:
    """Persistent synchronous client for `krun-vm machine broker --name <vm> [--start]`."""

    def __init__(
        self,
        proc: subprocess.Popen[bytes],
        ready_info: dict[str, Any],
    ) -> None:
        self._proc: subprocess.Popen[bytes] | None = proc
        self.ready_info = ready_info
        self._seq = 0

    @classmethod
    def connect(
        cls,
        machine_name: str,
        *,
        krun_vm_bin: str | Path = "krun-vm",
        auto_start: bool = True,
        env: Mapping[str, str] | None = None,
    ) -> BrokerClient:
        cmd = [str(krun_vm_bin), "machine", "broker", "--name", machine_name]
        if auto_start:
            cmd.append("--start")
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(env) if env is not None else os.environ.copy(),
        )
        assert proc.stdout is not None
        try:
            while True:
                ev = decode_frame_from_stream(proc.stdout)
                if ev.get("type") == "ready":
                    return cls(proc, ev)
                if ev.get("type") == "error":
                    raise BrokerError(str(ev.get("id", "")), str(ev.get("error", "unknown")), ev)
        except Exception:
            err_tail = ""
            if proc.stderr:
                try:
                    err_tail = proc.stderr.read().decode("utf-8", errors="replace").strip()[:400]
                except Exception:
                    pass
            proc.kill()
            proc.wait(timeout=5)
            if err_tail:
                raise RuntimeError(f"broker failed before ready: {err_tail}") from None
            raise

    def __enter__(self) -> BrokerClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.shutdown()

    def _next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq}"

    def _send(self, obj: Mapping[str, Any]) -> None:
        if not self._proc or not self._proc.stdin or self._proc.stdin.closed:
            raise RuntimeError("broker stdin already closed")
        self._proc.stdin.write(encode_frame(obj))
        self._proc.stdin.flush()

    def _recv(self) -> dict[str, Any]:
        if not self._proc or not self._proc.stdout:
            raise RuntimeError("broker stdout closed")
        return decode_frame_from_stream(self._proc.stdout)

    def _rpc(self, op: str, **extra: Any) -> dict[str, Any]:
        rid = self._next_id(op[:5])
        req: dict[str, Any] = {"id": rid, "op": op}
        req.update({k: v for k, v in extra.items() if v is not None})
        self._send(req)
        while True:
            ev = self._recv()
            if ev.get("id") != rid:
                continue
            if ev.get("type") == "result":
                return ev
            if ev.get("type") == "error":
                raise BrokerError(rid, str(ev.get("error", "broker error")), ev)

    def exec(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        network: str | None = None,
        timeout_ms: int | None = None,
        memory_max_bytes: int | None = None,
        pids_max: int | None = None,
        cpu_quota_percent: int | None = None,
        max_file_size_bytes: int | None = None,
        isolate_pid: bool | None = None,
        stdin: bytes | str | None = None,
        mounts: Sequence[Mapping[str, Any]] | None = None,
        on_stdout: Callable[[bytes], None] | None = None,
        on_stderr: Callable[[bytes], None] | None = None,
    ) -> ExecOutput:
        if not argv:
            raise ValueError("broker_exec requires non-empty argv")
        rid = self._next_id("exec")
        req: dict[str, Any] = {"id": rid, "op": "broker_exec", "argv": list(argv)}
        if cwd is not None:
            req["cwd"] = cwd
        if env:
            req["env"] = dict(env)
        if network is not None:
            req["network"] = network
        if timeout_ms is not None:
            req["timeoutMs"] = timeout_ms
        if memory_max_bytes is not None:
            req["memoryMaxBytes"] = memory_max_bytes
        if pids_max is not None:
            req["pidsMax"] = pids_max
        if cpu_quota_percent is not None:
            req["cpuQuotaPercent"] = cpu_quota_percent
        if max_file_size_bytes is not None:
            req["maxFileSizeBytes"] = max_file_size_bytes
        if isolate_pid is not None:
            req["isolatePid"] = isolate_pid
        if stdin is not None:
            raw = stdin.encode("utf-8") if isinstance(stdin, str) else stdin
            req["stdin_b64"] = base64.b64encode(raw).decode("ascii")
        if mounts:
            req["mounts"] = [dict(m) for m in mounts]

        self._send(req)
        out_b = bytearray()
        err_b = bytearray()
        while True:
            ev = self._recv()
            if ev.get("id") != rid:
                continue
            t = ev.get("type")
            if t == "stdout":
                chunk = base64.b64decode(ev["data_b64"])
                out_b.extend(chunk)
                if on_stdout:
                    on_stdout(chunk)
            elif t == "stderr":
                chunk = base64.b64decode(ev["data_b64"])
                err_b.extend(chunk)
                if on_stderr:
                    on_stderr(chunk)
            elif t == "result":
                return ExecOutput(
                    exit_code=int(ev.get("exitCode", 1)),
                    stdout=bytes(out_b),
                    stderr=bytes(err_b),
                    timed_out=bool(ev.get("timedOut", False)),
                    cancelled=bool(ev.get("cancelled", False)),
                    oom_killed=bool(ev.get("oomKilled", False)),
                    memory_peak_bytes=ev.get("memoryPeakBytes"),
                    cpu_time_ms=ev.get("cpuTimeMs"),
                    pids_peak=ev.get("pidsPeak"),
                )
            elif t == "error":
                raise BrokerError(rid, str(ev.get("error", "broker error")), ev)

    def cancel(self, job_id: str) -> None:
        self._send({"id": self._next_id("can"), "op": "broker_cancel", "jobId": job_id})

    def session_open(
        self,
        session_id: str,
        argv: Sequence[str],
        *,
        pty: bool = False,
        cols: int | None = None,
        rows: int | None = None,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        network: str | None = None,
        mounts: Sequence[Mapping[str, Any]] | None = None,
    ) -> None:
        req: dict[str, Any] = {
            "id": self._next_id("sopen"),
            "op": "session_open",
            "sessionId": session_id,
            "argv": list(argv),
            "pty": pty,
        }
        if cols is not None:
            req["cols"] = cols
        if rows is not None:
            req["rows"] = rows
        if cwd is not None:
            req["cwd"] = cwd
        if env:
            req["env"] = dict(env)
        if network is not None:
            req["network"] = network
        if mounts:
            req["mounts"] = [dict(m) for m in mounts]
        self._send(req)

    def session_stdin(self, session_id: str, data: bytes | str) -> None:
        raw = data.encode("utf-8") if isinstance(data, str) else data
        self._send({
            "id": self._next_id("sin"),
            "op": "session_stdin",
            "sessionId": session_id,
            "data_b64": base64.b64encode(raw).decode("ascii"),
        })

    def session_resize(self, session_id: str, cols: int, rows: int) -> dict[str, Any]:
        return self._rpc("session_resize", sessionId=session_id, cols=cols, rows=rows)

    def session_signal(self, session_id: str, sig: str) -> None:
        self._send({"id": self._next_id("ssig"), "op": "session_signal", "sessionId": session_id, "signal": sig})

    def session_wait_exit(self, session_id: str) -> SessionOutput:
        out_b = bytearray()
        err_b = bytearray()
        while True:
            ev = self._recv()
            if ev.get("id") != session_id:
                continue
            t = ev.get("type")
            if t == "session_stdout":
                out_b.extend(base64.b64decode(ev["data_b64"]))
            elif t == "session_stderr":
                err_b.extend(base64.b64decode(ev["data_b64"]))
            elif t == "session_exit":
                return SessionOutput(int(ev.get("exitCode", 0)), bytes(out_b), bytes(err_b))
            elif t == "error":
                raise BrokerError(session_id, str(ev.get("error", "session error")), ev)

    def mount_workspace(
        self,
        lease_id: str,
        guest_path: str,
        *,
        fuse_token: str | None = None,
        read_only: bool = False,
        cache_subdirs: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        return self._rpc(
            "mount_workspace",
            leaseId=lease_id,
            guestPath=guest_path,
            fuseToken=fuse_token,
            readOnly=read_only,
            cacheSubdirs=list(cache_subdirs) if cache_subdirs else None,
        )

    def unmount_workspace(self, lease_id: str) -> dict[str, Any]:
        return self._rpc("unmount_workspace", leaseId=lease_id)

    def service_start(
        self,
        service_id: str,
        argv: Sequence[str],
        *,
        network: str = "offline",
        ready_port: int | None = None,
        ready_timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        return self._rpc(
            "service_start",
            serviceId=service_id,
            argv=list(argv),
            network=network,
            readyPort=ready_port,
            readyTimeoutMs=ready_timeout_ms,
        )

    def service_logs(self, service_id: str) -> dict[str, Any]:
        return self._rpc("service_logs", serviceId=service_id)

    def service_stop(self, service_id: str) -> dict[str, Any]:
        return self._rpc("service_stop", serviceId=service_id)

    def service_list(self) -> dict[str, Any]:
        return self._rpc("service_list")

    def health(self) -> dict[str, Any]:
        return self._rpc("health")

    def clock_sync(self, epoch_ms: int | None = None) -> dict[str, Any]:
        return self._rpc("clock_sync", epochMs=epoch_ms if epoch_ms is not None else int(time.time() * 1000))

    def reclaim(
        self,
        *,
        drop_caches: bool = True,
        gc_disk: bool = True,
        fstrim: bool = True,
        max_cache_bytes: int | None = None,
    ) -> dict[str, Any]:
        return self._rpc(
            "reclaim",
            dropCaches=drop_caches,
            gcDisk=gc_disk,
            fstrim=fstrim,
            maxCacheBytes=max_cache_bytes,
        )

    def shutdown(self) -> None:
        proc = self._proc
        if proc is None:
            return
        self._proc = None
        try:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.write(encode_frame({"id": self._next_id("shut"), "op": "shutdown"}))
                proc.stdin.flush()
                proc.stdin.close()
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
            proc.wait(timeout=5)
        finally:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream and not stream.closed:
                    try:
                        stream.close()
                    except Exception:
                        pass


class WsIoLeaseServer:
    """Managed `krun-vm native-workspace-io --dynamic-leases` host FUSE lease server."""

    def __init__(self, endpoint: Path, proc: subprocess.Popen[str]) -> None:
        self.endpoint = endpoint
        self._proc: subprocess.Popen[str] | None = proc

    @classmethod
    def start(
        cls,
        endpoint: str | Path,
        *,
        krun_vm_bin: str | Path = "krun-vm",
        env: Mapping[str, str] | None = None,
    ) -> WsIoLeaseServer:
        raw = Path(endpoint)
        ep = raw.parent.resolve() / raw.name if raw.parent.exists() else raw
        proc = subprocess.Popen(
            [str(krun_vm_bin), "native-workspace-io", "--endpoint", str(ep), "--dynamic-leases"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            env=dict(env) if env is not None else os.environ.copy(),
        )
        assert proc.stdout is not None
        banner = proc.stdout.readline().strip()
        if banner != "KRUN_WORKSPACE_IO_READY":
            err = proc.stderr.read() if proc.stderr else ""
            proc.kill()
            proc.wait(timeout=3)
            raise RuntimeError(f"native-workspace-io failed to start: {banner!r} {err!r}")
        return cls(ep, proc)

    def __enter__(self) -> WsIoLeaseServer:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _cmd(self, obj: Mapping[str, Any]) -> dict[str, Any]:
        assert self._proc and self._proc.stdin and self._proc.stdout
        self._proc.stdin.write(json.dumps(obj) + "\n")
        self._proc.stdin.flush()
        return json.loads(self._proc.stdout.readline().strip())

    def add_lease(
        self,
        token: str,
        host_path: str | Path,
        *,
        read_only: bool = False,
        read_only_files: Sequence[str] = (),
    ) -> dict[str, Any]:
        return self._cmd({
            "op": "add_lease",
            "token": token,
            "path": str(host_path),
            "readOnly": read_only,
            "readOnlyFiles": list(read_only_files),
        })

    def remove_lease(self, token: str) -> dict[str, Any]:
        return self._cmd({"op": "remove_lease", "token": token})

    def close(self) -> None:
        proc = self._proc
        if proc is None:
            return
        self._proc = None
        try:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
            proc.wait(timeout=5)
        finally:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream and not stream.closed:
                    try:
                        stream.close()
                    except Exception:
                        pass
