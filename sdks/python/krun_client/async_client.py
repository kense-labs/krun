"""Asyncio multiplexed client for `krun-vm machine broker` (`krun.broker.v1`)."""

from __future__ import annotations

import asyncio
import base64
import inspect
import json
import os
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .client import BrokerError, ExecOutput, MAX_BROKER_FRAME_BYTES, SessionOutput, encode_frame


@dataclass
class _AsyncPendingRpc:
    future: asyncio.Future[dict[str, Any]]
    collect_output: bool = True
    stdout: bytearray = field(default_factory=bytearray)
    stderr: bytearray = field(default_factory=bytearray)
    on_stdout: Callable[[bytes], Any] | None = None
    on_stderr: Callable[[bytes], Any] | None = None


@dataclass
class _AsyncSessionState:
    future: asyncio.Future[SessionOutput]
    collect_output: bool = True
    stdout: bytearray = field(default_factory=bytearray)
    stderr: bytearray = field(default_factory=bytearray)
    stdout_cbs: list[Callable[[bytes], Any]] = field(default_factory=list)
    stderr_cbs: list[Callable[[bytes], Any]] = field(default_factory=list)


def _invoke_cb(cb: Callable[[bytes], Any], chunk: bytes) -> None:
    try:
        res = cb(chunk)
        if inspect.isawaitable(res):
            asyncio.get_running_loop().create_task(res)
    except Exception:
        pass


class AsyncSessionHandle:
    """Async interactive session / PTY handle over `AsyncBrokerClient`."""

    def __init__(self, client: AsyncBrokerClient, session_id: str, state: _AsyncSessionState) -> None:
        self._client = client
        self.session_id = session_id
        self._state = state

    async def write_stdin(self, data: bytes | str) -> None:
        await self._client.session_stdin(self.session_id, data)

    async def end_stdin(self) -> None:
        await self._client.session_stdin_eof(self.session_id)

    async def resize(self, cols: int, rows: int) -> dict[str, Any]:
        return await self._client.session_resize(self.session_id, cols, rows)

    async def signal(self, sig: str) -> None:
        await self._client.session_signal(self.session_id, sig)

    def on_stdout(self, cb: Callable[[bytes], Any]) -> None:
        self._state.stdout_cbs.append(cb)

    def off_stdout(self, cb: Callable[[bytes], Any]) -> None:
        if cb in self._state.stdout_cbs:
            self._state.stdout_cbs.remove(cb)

    def on_stderr(self, cb: Callable[[bytes], Any]) -> None:
        self._state.stderr_cbs.append(cb)

    def off_stderr(self, cb: Callable[[bytes], Any]) -> None:
        if cb in self._state.stderr_cbs:
            self._state.stderr_cbs.remove(cb)

    @property
    def exited(self) -> bool:
        return self._state.future.done()

    async def wait_exit(self) -> SessionOutput:
        return await asyncio.shield(self._state.future)


class AsyncBrokerClient:
    """Asyncio multiplexed client for `krun-vm machine broker --name <vm> [--start]`."""

    def __init__(self, proc: asyncio.subprocess.Process, ready_info: dict[str, Any]) -> None:
        self._proc = proc
        self.ready_info = ready_info
        self._seq = 0
        self._closed = False
        self._pending: dict[str, _AsyncPendingRpc] = {}
        self._sessions: dict[str, _AsyncSessionState] = {}
        self._opening: dict[str, tuple[str, _AsyncSessionState]] = {}
        self._stderr_task = asyncio.create_task(self._drain_stderr())
        self._reader_task = asyncio.create_task(self._read_loop())

    async def _drain_stderr(self) -> None:
        if self._proc.stderr is None:
            return
        try:
            while await self._proc.stderr.read(4096):
                pass
        except (asyncio.CancelledError, Exception):
            pass

    @property
    def is_closed(self) -> bool:
        return self._closed

    @classmethod
    async def connect(
        cls,
        machine_name: str,
        *,
        krun_vm_bin: str | Path = "krun-vm",
        auto_start: bool = True,
        ephemeral: bool = False,
        inline_workspace_io: bool = False,
        create_args: Sequence[str] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> AsyncBrokerClient:
        args = ["machine", "broker", "--name", machine_name]
        if auto_start:
            args.append("--start")
        if ephemeral:
            args.append("--ephemeral")
        if inline_workspace_io:
            args.append("--inline-workspace-io")
        if create_args:
            args.extend(create_args)
        proc = await asyncio.create_subprocess_exec(
            str(krun_vm_bin),
            *args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=dict(env) if env is not None else os.environ.copy(),
        )
        assert proc.stdout is not None
        try:
            while True:
                hdr = await proc.stdout.readexactly(4)
                ln = struct.unpack(">I", hdr)[0]
                if ln == 0 or ln > MAX_BROKER_FRAME_BYTES:
                    raise ValueError(f"invalid broker frame length: {ln}")
                ev = json.loads((await proc.stdout.readexactly(ln)).decode("utf-8"))
                if ev.get("type") == "ready":
                    return cls(proc, ev)
                if ev.get("type") == "error":
                    raise BrokerError(str(ev.get("id", "")), str(ev.get("error", "unknown")), ev)
        except asyncio.CancelledError:
            # EOF lets an ephemeral broker finish startup and remove its inventory.
            drain = asyncio.create_task(proc.communicate())
            try:
                await asyncio.wait_for(asyncio.shield(drain), timeout=1.0)
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await drain
            raise
        except Exception:
            err_tail = ""
            if proc.stderr:
                try:
                    raw_err = await asyncio.wait_for(proc.stderr.read(), timeout=1.0)
                    err_tail = raw_err.decode("utf-8", errors="replace").strip()[:400]
                except Exception:
                    pass
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()
            if err_tail:
                raise RuntimeError(f"broker failed before ready: {err_tail}") from None
            raise

    async def __aenter__(self) -> AsyncBrokerClient:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.shutdown()

    def _next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq}"

    async def _send(self, obj: Mapping[str, Any]) -> None:
        if self._closed or self._proc.stdin is None or self._proc.stdin.is_closing():
            raise RuntimeError("broker stdin already closed")
        self._proc.stdin.write(encode_frame(obj))
        await self._proc.stdin.drain()

    async def _read_loop(self) -> None:
        assert self._proc.stdout is not None
        try:
            while True:
                hdr = await self._proc.stdout.readexactly(4)
                ln = struct.unpack(">I", hdr)[0]
                if ln == 0 or ln > MAX_BROKER_FRAME_BYTES:
                    raise ValueError(f"invalid broker frame length: {ln}")
                ev = json.loads((await self._proc.stdout.readexactly(ln)).decode("utf-8"))
                rid = ev.get("id")
                t = ev.get("type")
                if not isinstance(rid, str):
                    continue

                if t in ("session_stdout", "session_stderr", "session_exit"):
                    sess = self._sessions.get(rid)
                    if sess is None:
                        continue
                    if t == "session_stdout":
                        chunk = base64.b64decode(ev["data_b64"])
                        if sess.collect_output:
                            sess.stdout.extend(chunk)
                        for cb in list(sess.stdout_cbs):
                            _invoke_cb(cb, chunk)
                    elif t == "session_stderr":
                        chunk = base64.b64decode(ev["data_b64"])
                        if sess.collect_output:
                            sess.stderr.extend(chunk)
                        for cb in list(sess.stderr_cbs):
                            _invoke_cb(cb, chunk)
                    elif t == "session_exit":
                        self._sessions.pop(rid, None)
                        if not sess.future.done():
                            sess.future.set_result(
                                SessionOutput(
                                    exit_code=int(ev.get("exitCode", 0)),
                                    stdout=bytes(sess.stdout) if sess.collect_output else b"",
                                    stderr=bytes(sess.stderr) if sess.collect_output else b"",
                                )
                            )
                    continue

                if t in ("result", "error") and rid in self._opening:
                    sid, opening = self._opening.pop(rid)
                    if t == "error":
                        if self._sessions.get(sid) is opening:
                            self._sessions.pop(sid, None)
                        if not opening.future.done():
                            opening.future.set_exception(BrokerError(rid, str(ev.get("error", "broker error")), ev))
                    continue
                entry = self._pending.get(rid)
                if entry is None:
                    continue
                if t == "stdout":
                    chunk = base64.b64decode(ev["data_b64"])
                    if entry.collect_output:
                        entry.stdout.extend(chunk)
                    if entry.on_stdout is not None:
                        _invoke_cb(entry.on_stdout, chunk)
                elif t == "stderr":
                    chunk = base64.b64decode(ev["data_b64"])
                    if entry.collect_output:
                        entry.stderr.extend(chunk)
                    if entry.on_stderr is not None:
                        _invoke_cb(entry.on_stderr, chunk)
                elif t == "result":
                    self._pending.pop(rid, None)
                    if not entry.future.done():
                        entry.future.set_result(ev)
                elif t == "error":
                    self._pending.pop(rid, None)
                    if not entry.future.done():
                        entry.future.set_exception(BrokerError(rid, str(ev.get("error", "broker error")), ev))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._closed = True
            for entry in list(self._pending.values()):
                if not entry.future.done():
                    entry.future.set_exception(exc)
            self._pending.clear()
            for sess in list(self._sessions.values()):
                if not sess.future.done():
                    sess.future.set_exception(exc)
            self._sessions.clear()
            self._opening.clear()

    async def _rpc(self, op: str, **extra: Any) -> dict[str, Any]:
        rid = self._next_id(op[:5])
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending[rid] = _AsyncPendingRpc(future=fut)
        req: dict[str, Any] = {"id": rid, "op": op}
        req.update({k: v for k, v in extra.items() if v is not None})
        try:
            await self._send(req)
        except Exception:
            self._pending.pop(rid, None)
            raise
        return await fut

    async def exec(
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
        on_stdout: Callable[[bytes], Any] | None = None,
        on_stderr: Callable[[bytes], Any] | None = None,
        collect_output: bool = True,
    ) -> ExecOutput:
        if not argv:
            raise ValueError("broker_exec requires non-empty argv")
        rid = self._next_id("exec")
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        entry = _AsyncPendingRpc(
            future=fut,
            collect_output=collect_output,
            on_stdout=on_stdout,
            on_stderr=on_stderr,
        )
        self._pending[rid] = entry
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
        try:
            await self._send(req)
        except Exception:
            self._pending.pop(rid, None)
            raise
        ev = await fut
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

    async def cancel(self, job_id: str) -> None:
        await self._send({"id": self._next_id("can"), "op": "broker_cancel", "jobId": job_id})

    async def open_session(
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
        on_stdout: Callable[[bytes], Any] | None = None,
        on_stderr: Callable[[bytes], Any] | None = None,
        collect_output: bool = True,
    ) -> AsyncSessionHandle:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[SessionOutput] = loop.create_future()
        state = _AsyncSessionState(future=fut, collect_output=collect_output)
        if on_stdout is not None:
            state.stdout_cbs.append(on_stdout)
        if on_stderr is not None:
            state.stderr_cbs.append(on_stderr)
        if timeout_ms is not None and (type(timeout_ms) is not int or timeout_ms < 0):
            raise ValueError("timeout_ms must be a non-negative integer")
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
        self._opening[req["id"]] = (session_id, state)
        try:
            await self._send(req)
        except BaseException:
            self._opening.pop(req["id"], None)
            if self._sessions.get(session_id) is state:
                self._sessions.pop(session_id, None)
            raise
        return AsyncSessionHandle(self, session_id, state)

    async def session_stdin(self, session_id: str, data: bytes | str) -> None:
        raw = data.encode("utf-8") if isinstance(data, str) else data
        await self._send({
            "id": self._next_id("sin"),
            "op": "session_stdin",
            "sessionId": session_id,
            "data_b64": base64.b64encode(raw).decode("ascii"),
        })

    async def session_stdin_eof(self, session_id: str) -> None:
        await self._rpc("session_stdin_eof", sessionId=session_id)

    async def session_resize(self, session_id: str, cols: int, rows: int) -> dict[str, Any]:
        return await self._rpc("session_resize", sessionId=session_id, cols=cols, rows=rows)

    async def session_signal(self, session_id: str, sig: str) -> None:
        await self._send({"id": self._next_id("ssig"), "op": "session_signal", "sessionId": session_id, "signal": sig})

    async def mount_workspace(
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
        return await self._rpc(
            "mount_workspace",
            leaseId=lease_id,
            guestPath=guest_path,
            fuseToken=fuse_token,
            hostPath=host_path,
            readOnly=read_only,
            readOnlyFiles=list(read_only_files) if read_only_files else None,
            cacheSubdirs=list(cache_subdirs) if cache_subdirs else None,
        )

    async def unmount_workspace(self, lease_id: str) -> dict[str, Any]:
        return await self._rpc("unmount_workspace", leaseId=lease_id)

    async def service_start(
        self,
        service_id: str,
        argv: Sequence[str],
        *,
        network: str = "offline",
        ready_port: int | None = None,
        ready_timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        return await self._rpc(
            "service_start",
            serviceId=service_id,
            argv=list(argv),
            network=network,
            readyPort=ready_port,
            readyTimeoutMs=ready_timeout_ms,
        )

    async def service_logs(self, service_id: str) -> dict[str, Any]:
        return await self._rpc("service_logs", serviceId=service_id)

    async def service_stop(self, service_id: str) -> dict[str, Any]:
        return await self._rpc("service_stop", serviceId=service_id)

    async def service_list(self) -> dict[str, Any]:
        return await self._rpc("service_list")

    async def health(self) -> dict[str, Any]:
        return await self._rpc("health")

    async def clock_sync(self, epoch_ms: int | None = None) -> dict[str, Any]:
        return await self._rpc("clock_sync", epochMs=epoch_ms if epoch_ms is not None else int(time.time() * 1000))

    async def reclaim(
        self,
        *,
        drop_caches: bool = True,
        gc_disk: bool = True,
        fstrim: bool = True,
        max_cache_bytes: int | None = None,
    ) -> dict[str, Any]:
        return await self._rpc(
            "reclaim",
            dropCaches=drop_caches,
            gcDisk=gc_disk,
            fstrim=fstrim,
            maxCacheBytes=max_cache_bytes,
        )

    async def shutdown(self, *, fast: bool = False) -> None:
        if self._closed and self._proc.returncode is not None:
            return
        if self._proc.stdin and not self._proc.stdin.is_closing():
            try:
                req: dict[str, Any] = {"id": self._next_id("shut"), "op": "shutdown"}
                if fast:
                    req["fast"] = True
                await self._send(req)
                self._proc.stdin.close()
            except Exception:
                pass
        self._closed = True
        try:
            await asyncio.wait_for(self._proc.wait(), timeout=5.0)
        except asyncio.TimeoutError:
            try:
                self._proc.kill()
            except ProcessLookupError:
                pass
            await self._proc.wait()
        self._reader_task.cancel()
        self._stderr_task.cancel()
        try:
            await self._reader_task
        except (asyncio.CancelledError, Exception):
            pass
        try:
            await self._stderr_task
        except (asyncio.CancelledError, Exception):
            pass
        shut_err = EOFError("broker shut down")
        for entry in list(self._pending.values()):
            if not entry.future.done():
                entry.future.set_exception(shut_err)
        self._pending.clear()
        for sess in list(self._sessions.values()):
            if not sess.future.done():
                sess.future.set_exception(shut_err)
        self._sessions.clear()
        self._opening.clear()
        transport = getattr(self._proc, "_transport", None)
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        await asyncio.sleep(0)
