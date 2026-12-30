"""Synchronous multiplexed client for `krun-vm machine broker` (`krun.broker.v1`) and `native-workspace-io`."""

from __future__ import annotations

import base64
import json
import os
import struct
import subprocess
import threading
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


@dataclass
class _PendingRpc:
    event: threading.Event = field(default_factory=threading.Event)
    collect_output: bool = True
    stdout: bytearray = field(default_factory=bytearray)
    stderr: bytearray = field(default_factory=bytearray)
    on_stdout: Callable[[bytes], None] | None = None
    on_stderr: Callable[[bytes], None] | None = None
    result: dict[str, Any] | None = None
    error: BaseException | None = None


@dataclass
class _SessionState:
    event: threading.Event = field(default_factory=threading.Event)
    collect_output: bool = True
    stdout: bytearray = field(default_factory=bytearray)
    stderr: bytearray = field(default_factory=bytearray)
    stdout_cbs: list[Callable[[bytes], None]] = field(default_factory=list)
    stderr_cbs: list[Callable[[bytes], None]] = field(default_factory=list)
    result: SessionOutput | None = None
    error: BaseException | None = None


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


class SessionHandle:
    """Thread-safe interactive session / PTY handle over `BrokerClient`."""

    def __init__(self, client: BrokerClient, session_id: str, state: _SessionState) -> None:
        self._client = client
        self.session_id = session_id
        self._state = state

    def write_stdin(self, data: bytes | str) -> None:
        self._client.session_stdin(self.session_id, data)

    def end_stdin(self) -> None:
        self._client.session_stdin_eof(self.session_id)

    def resize(self, cols: int, rows: int) -> dict[str, Any]:
        return self._client.session_resize(self.session_id, cols, rows)

    def signal(self, sig: str) -> None:
        self._client.session_signal(self.session_id, sig)

    def on_stdout(self, cb: Callable[[bytes], None]) -> None:
        with self._client._lock:
            self._state.stdout_cbs.append(cb)

    def off_stdout(self, cb: Callable[[bytes], None]) -> None:
        with self._client._lock:
            if cb in self._state.stdout_cbs:
                self._state.stdout_cbs.remove(cb)

    def on_stderr(self, cb: Callable[[bytes], None]) -> None:
        with self._client._lock:
            self._state.stderr_cbs.append(cb)

    def off_stderr(self, cb: Callable[[bytes], None]) -> None:
        with self._client._lock:
            if cb in self._state.stderr_cbs:
                self._state.stderr_cbs.remove(cb)

    @property
    def exited(self) -> bool:
        return self._state.event.is_set()

    def wait_exit(self, timeout: float | None = None) -> SessionOutput:
        if not self._state.event.wait(timeout=timeout):
            raise TimeoutError(f"session {self.session_id} timed out after {timeout}s")
        if self._state.error is not None:
            raise self._state.error
        assert self._state.result is not None
        return self._state.result


class BrokerClient:
    """Thread-safe multiplexed client for `krun-vm machine broker --name <vm> [--start]`."""

    def __init__(
        self,
        proc: subprocess.Popen[bytes],
        ready_info: dict[str, Any],
    ) -> None:
        self._proc: subprocess.Popen[bytes] | None = proc
        self.ready_info = ready_info
        self._seq = 0
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._closed = False
        self._pending: dict[str, _PendingRpc] = {}
        self._sessions: dict[str, _SessionState] = {}
        self._opening: dict[str, tuple[str, _SessionState]] = {}
        self._stderr_tail = bytearray()
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr,
            name="krun-broker-stderr",
            daemon=True,
        )
        self._stderr_thread.start()
        self._reader_thread = threading.Thread(
            target=self._read_loop,
            name="krun-broker-reader",
            daemon=True,
        )
        self._reader_thread.start()

    def _drain_stderr(self) -> None:
        proc = self._proc
        if not proc or not proc.stderr:
            return
        try:
            while True:
                chunk = proc.stderr.read(4096)
                if not chunk:
                    break
                if len(self._stderr_tail) < 16384:
                    self._stderr_tail.extend(chunk[: 16384 - len(self._stderr_tail)])
        except Exception:
            pass

    @property
    def is_closed(self) -> bool:
        return self._closed

    @classmethod
    def connect(
        cls,
        machine_name: str,
        *,
        krun_vm_bin: str | Path = "krun-vm",
        auto_start: bool = True,
        ephemeral: bool = False,
        inline_workspace_io: bool = False,
        create_args: Sequence[str] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> BrokerClient:
        cmd = [str(krun_vm_bin), "machine", "broker", "--name", machine_name]
        if auto_start:
            cmd.append("--start")
        if ephemeral:
            cmd.append("--ephemeral")
        if inline_workspace_io:
            cmd.append("--inline-workspace-io")
        if create_args:
            cmd.extend(create_args)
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
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream and not stream.closed:
                    try:
                        stream.close()
                    except Exception:
                        pass
            if err_tail:
                raise RuntimeError(f"broker failed before ready: {err_tail}") from None
            raise

    def __enter__(self) -> BrokerClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.shutdown()

    def _next_id(self, prefix: str) -> str:
        with self._lock:
            self._seq += 1
            return f"{prefix}-{self._seq}"

    def _send(self, obj: Mapping[str, Any]) -> None:
        with self._write_lock:
            proc = self._proc
            if self._closed or not proc or not proc.stdin or proc.stdin.closed:
                raise RuntimeError("broker stdin already closed")
            proc.stdin.write(encode_frame(obj))
            proc.stdin.flush()

    def _fail_all(self, exc: BaseException) -> None:
        with self._lock:
            self._closed = True
            pending = list(self._pending.values())
            self._pending.clear()
            sessions = list(self._sessions.values())
            self._sessions.clear()
            self._opening.clear()
        for entry in pending:
            entry.error = exc
            entry.event.set()
        for sess in sessions:
            if not sess.event.is_set():
                sess.error = exc
                sess.event.set()

    def _read_loop(self) -> None:
        proc = self._proc
        if not proc or not proc.stdout:
            return
        try:
            while True:
                ev = decode_frame_from_stream(proc.stdout)
                self._dispatch(ev)
        except Exception as exc:
            self._fail_all(exc)

    def _dispatch(self, ev: dict[str, Any]) -> None:
        t = ev.get("type")
        rid = ev.get("id")
        if not isinstance(rid, str):
            return

        if t in ("session_stdout", "session_stderr", "session_exit"):
            with self._lock:
                sess = self._sessions.get(rid)
                if sess is None:
                    return
                if t == "session_stdout":
                    chunk = base64.b64decode(ev["data_b64"])
                    if sess.collect_output:
                        sess.stdout.extend(chunk)
                    cbs = list(sess.stdout_cbs)
                elif t == "session_stderr":
                    chunk = base64.b64decode(ev["data_b64"])
                    if sess.collect_output:
                        sess.stderr.extend(chunk)
                    cbs = list(sess.stderr_cbs)
                else:
                    self._sessions.pop(rid, None)
                    sess.result = SessionOutput(
                        exit_code=int(ev.get("exitCode", 0)),
                        stdout=bytes(sess.stdout) if sess.collect_output else b"",
                        stderr=bytes(sess.stderr) if sess.collect_output else b"",
                    )
                    sess.event.set()
                    return
            for cb in cbs:
                try:
                    cb(chunk)
                except Exception:
                    pass
            return

        with self._lock:
            if t in ("result", "error") and rid in self._opening:
                sid, opening = self._opening.pop(rid)
                if t == "error":
                    if self._sessions.get(sid) is opening:
                        self._sessions.pop(sid, None)
                    opening.error = BrokerError(rid, str(ev.get("error", "broker error")), ev)
                    opening.event.set()
                return
            entry = self._pending.get(rid)
            if entry is None:
                return
            if t == "stdout":
                chunk = base64.b64decode(ev["data_b64"])
                if entry.collect_output:
                    entry.stdout.extend(chunk)
                cb = entry.on_stdout
            elif t == "stderr":
                chunk = base64.b64decode(ev["data_b64"])
                if entry.collect_output:
                    entry.stderr.extend(chunk)
                cb = entry.on_stderr
            elif t == "result":
                self._pending.pop(rid, None)
                entry.result = ev
                entry.event.set()
                return
            elif t == "error":
                self._pending.pop(rid, None)
                entry.error = BrokerError(rid, str(ev.get("error", "broker error")), ev)
                entry.event.set()
                return
            else:
                return
        if cb is not None:
            try:
                cb(chunk)
            except Exception:
                pass

    def _rpc(self, op: str, **extra: Any) -> dict[str, Any]:
        rid = self._next_id(op[:5])
        entry = _PendingRpc()
        with self._lock:
            if self._closed:
                raise RuntimeError("broker is closed")
            self._pending[rid] = entry
        req: dict[str, Any] = {"id": rid, "op": op}
        req.update({k: v for k, v in extra.items() if v is not None})
        try:
            self._send(req)
        except Exception:
            with self._lock:
                self._pending.pop(rid, None)
            raise
        entry.event.wait()
        if entry.error is not None:
            raise entry.error
        assert entry.result is not None
        return entry.result

    def exec(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        uid: int | None = None,
        gid: int | None = None,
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
        collect_output: bool = True,
        cancel_event: threading.Event | None = None,
    ) -> ExecOutput:
        """Request cancellation when signalled, still waiting for the broker's final result."""
        if not argv:
            raise ValueError("broker_exec requires non-empty argv")
        rid = self._next_id("exec")
        req: dict[str, Any] = {"id": rid, "op": "broker_exec", "argv": list(argv)}
        if cwd is not None:
            req["cwd"] = cwd
        if env:
            req["env"] = dict(env)
        if uid is not None:
            req["uid"] = uid
        if gid is not None:
            req["gid"] = gid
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

        entry = _PendingRpc(
            collect_output=collect_output,
            on_stdout=on_stdout,
            on_stderr=on_stderr,
        )
        with self._lock:
            if self._closed:
                raise RuntimeError("broker is closed")
            self._pending[rid] = entry
        try:
            self._send(req)
        except Exception:
            with self._lock:
                self._pending.pop(rid, None)
            raise

        if cancel_event is not None:
            while not entry.event.wait(.1):
                if cancel_event.is_set():
                    self.cancel(rid)
                    break
        entry.event.wait()
        if entry.error is not None:
            raise entry.error
        ev = entry.result
        assert ev is not None
        return ExecOutput(
            exit_code=int(ev.get("exitCode", 1)),
            stdout=bytes(entry.stdout) if collect_output else b"",
            stderr=bytes(entry.stderr) if collect_output else b"",
            timed_out=bool(ev.get("timedOut", False)),
            cancelled=bool(ev.get("cancelled", False)),
            oom_killed=bool(ev.get("oomKilled", False)),
            memory_peak_bytes=ev.get("memoryPeakBytes"),
            cpu_time_ms=ev.get("cpuTimeMs"),
            pids_peak=ev.get("pidsPeak"),
        )

    def cancel(self, job_id: str) -> None:
        self._send({"id": self._next_id("can"), "op": "broker_cancel", "jobId": job_id})

    def session_open(
        self,
        session_id: str,
        argv: Sequence[str],
        *,
        pty: bool = False,
        timeout_ms: int | None = None,
        cols: int | None = None,
        rows: int | None = None,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        uid: int | None = None,
        gid: int | None = None,
        network: str | None = None,
        mounts: Sequence[Mapping[str, Any]] | None = None,
        on_stdout: Callable[[bytes], None] | None = None,
        on_stderr: Callable[[bytes], None] | None = None,
        collect_output: bool = True,
    ) -> SessionHandle:
        """Open a session. None uses the broker default, zero requests its longest duration."""
        if timeout_ms is not None and (type(timeout_ms) is not int or timeout_ms < 0):
            raise ValueError("timeout_ms must be a non-negative integer")
        state = _SessionState(collect_output=collect_output)
        if on_stdout is not None:
            state.stdout_cbs.append(on_stdout)
        if on_stderr is not None:
            state.stderr_cbs.append(on_stderr)
        with self._lock:
            if self._closed:
                raise RuntimeError("broker is closed")
            if session_id in self._sessions:
                raise ValueError("session already open")
            self._sessions[session_id] = state

        req: dict[str, Any] = {
            "id": self._next_id("sopen"),
            "op": "session_open",
            "sessionId": session_id,
            "argv": list(argv),
            "pty": pty,
        }
        if timeout_ms is not None:
            req["timeoutMs"] = timeout_ms
        if cols is not None:
            req["cols"] = cols
        if rows is not None:
            req["rows"] = rows
        if cwd is not None:
            req["cwd"] = cwd
        if env:
            req["env"] = dict(env)
        if uid is not None:
            req["uid"] = uid
        if gid is not None:
            req["gid"] = gid
        if network is not None:
            req["network"] = network
        if mounts:
            req["mounts"] = [dict(m) for m in mounts]
        with self._lock:
            self._opening[req["id"]] = (session_id, state)
        try:
            self._send(req)
        except Exception:
            with self._lock:
                self._opening.pop(req["id"], None)
                if self._sessions.get(session_id) is state:
                    self._sessions.pop(session_id, None)
            raise
        return SessionHandle(self, session_id, state)

    def session_stdin(self, session_id: str, data: bytes | str) -> None:
        raw = data.encode("utf-8") if isinstance(data, str) else data
        self._send({
            "id": self._next_id("sin"),
            "op": "session_stdin",
            "sessionId": session_id,
            "data_b64": base64.b64encode(raw).decode("ascii"),
        })

    def session_stdin_eof(self, session_id: str) -> None:
        if threading.current_thread() is self._reader_thread:
            raise RuntimeError("end_stdin must be called outside the broker reader callback")
        self._rpc("session_stdin_eof", sessionId=session_id)

    def session_resize(self, session_id: str, cols: int, rows: int) -> dict[str, Any]:
        return self._rpc("session_resize", sessionId=session_id, cols=cols, rows=rows)

    def session_signal(self, session_id: str, sig: str) -> None:
        self._send({"id": self._next_id("ssig"), "op": "session_signal", "sessionId": session_id, "signal": sig})

    def session_wait_exit(self, session_id: str, timeout: float | None = None) -> SessionOutput:
        with self._lock:
            state = self._sessions.get(session_id)
        if state is None:
            raise KeyError(f"unknown or already finished session: {session_id}")
        if not state.event.wait(timeout=timeout):
            raise TimeoutError(f"session {session_id} timed out after {timeout}s")
        if state.error is not None:
            raise state.error
        assert state.result is not None
        return state.result

    def mount_workspace(
        self,
        lease_id: str,
        guest_path: str,
        *,
        fuse_token: str | None = None,
        host_path: str | None = None,
        read_only: bool = False,
        read_only_files: Sequence[str] | None = None,
        cache_subdirs: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        return self._rpc(
            "mount_workspace",
            leaseId=lease_id,
            guestPath=guest_path,
            fuseToken=fuse_token,
            hostPath=host_path,
            readOnly=read_only,
            readOnlyFiles=list(read_only_files) if read_only_files else None,
            cacheSubdirs=list(cache_subdirs) if cache_subdirs else None,
        )

    def unmount_workspace(self, lease_id: str) -> dict[str, Any]:
        return self._rpc("unmount_workspace", leaseId=lease_id)

    def net_policy_update(
        self,
        allow_domains: Sequence[str],
        *,
        block_private: bool | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"allowDomains": list(allow_domains)}
        if block_private is not None:
            payload["blockPrivate"] = block_private
        return self._rpc("net_policy_update", **payload)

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

    def shutdown(self, *, fast: bool = False) -> None:
        with self._write_lock:
            proc = self._proc
            if proc is None:
                return
            self._proc = None
            self._closed = True
            try:
                if proc.stdin and not proc.stdin.closed:
                    req: dict[str, Any] = {"id": self._next_id("shut"), "op": "shutdown"}
                    if fast:
                        req["fast"] = True
                    proc.stdin.write(encode_frame(req))
                    proc.stdin.flush()
                    proc.stdin.close()
            except Exception:
                pass
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
            proc.wait(timeout=5)
        finally:
            self._reader_thread.join(timeout=2.0)
            self._fail_all(EOFError("broker shut down"))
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
        self._lock = threading.Lock()
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr,
            name="krun-wsio-stderr",
            daemon=True,
        )
        self._stderr_thread.start()

    def _drain_stderr(self) -> None:
        proc = self._proc
        if not proc or not proc.stderr:
            return
        try:
            while proc.stderr.read(4096):
                pass
        except Exception:
            pass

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
        with self._lock:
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
