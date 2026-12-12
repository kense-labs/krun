"""Asyncio client for `krun-vm machine broker` (`krun.broker.v1`)."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import struct
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from .client import BrokerError, ExecOutput, MAX_BROKER_FRAME_BYTES, encode_frame


class AsyncBrokerClient:
    """Asyncio multiplexed client for `krun-vm machine broker --name <vm> [--start]`."""

    def __init__(self, proc: asyncio.subprocess.Process, ready_info: dict[str, Any]) -> None:
        self._proc = proc
        self.ready_info = ready_info
        self._seq = 0
        self._pending: dict[str, tuple[asyncio.Future[dict[str, Any]], bytearray, bytearray]] = {}
        self._reader_task = asyncio.create_task(self._read_loop())

    @classmethod
    async def connect(
        cls,
        machine_name: str,
        *,
        krun_vm_bin: str | Path = "krun-vm",
        auto_start: bool = True,
        env: Mapping[str, str] | None = None,
    ) -> AsyncBrokerClient:
        args = ["machine", "broker", "--name", machine_name]
        if auto_start:
            args.append("--start")
        proc = await asyncio.create_subprocess_exec(
            str(krun_vm_bin),
            *args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=dict(env) if env is not None else os.environ.copy(),
        )
        assert proc.stdout is not None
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

    async def __aenter__(self) -> AsyncBrokerClient:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.shutdown()

    def _next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq}"

    async def _send(self, obj: Mapping[str, Any]) -> None:
        assert self._proc.stdin is not None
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
                if not isinstance(rid, str) or rid not in self._pending:
                    continue
                fut, out_b, err_b = self._pending[rid]
                t = ev.get("type")
                if t == "stdout":
                    out_b.extend(base64.b64decode(ev["data_b64"]))
                elif t == "stderr":
                    err_b.extend(base64.b64decode(ev["data_b64"]))
                elif t == "result":
                    self._pending.pop(rid, None)
                    if not fut.done():
                        fut.set_result(ev)
                elif t == "error":
                    self._pending.pop(rid, None)
                    if not fut.done():
                        fut.set_exception(BrokerError(rid, str(ev.get("error", "broker error")), ev))
        except Exception as exc:
            for _, (fut, _, _) in list(self._pending.items()):
                if not fut.done():
                    fut.set_exception(exc)
            self._pending.clear()

    async def _rpc(self, op: str, **extra: Any) -> dict[str, Any]:
        rid = self._next_id(op[:5])
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending[rid] = (fut, bytearray(), bytearray())
        req: dict[str, Any] = {"id": rid, "op": op}
        req.update({k: v for k, v in extra.items() if v is not None})
        await self._send(req)
        return await fut

    async def exec(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        network: str | None = None,
        timeout_ms: int | None = None,
        stdin: bytes | str | None = None,
    ) -> ExecOutput:
        rid = self._next_id("exec")
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        out_b = bytearray()
        err_b = bytearray()
        self._pending[rid] = (fut, out_b, err_b)
        req: dict[str, Any] = {"id": rid, "op": "broker_exec", "argv": list(argv)}
        if cwd is not None:
            req["cwd"] = cwd
        if env:
            req["env"] = dict(env)
        if network is not None:
            req["network"] = network
        if timeout_ms is not None:
            req["timeoutMs"] = timeout_ms
        if stdin is not None:
            raw = stdin.encode("utf-8") if isinstance(stdin, str) else stdin
            req["stdin_b64"] = base64.b64encode(raw).decode("ascii")
        await self._send(req)
        ev = await fut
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

    async def health(self) -> dict[str, Any]:
        return await self._rpc("health")

    async def clock_sync(self, epoch_ms: int | None = None) -> dict[str, Any]:
        return await self._rpc("clock_sync", epochMs=epoch_ms if epoch_ms is not None else int(time.time() * 1000))

    async def shutdown(self) -> None:
        if self._proc.stdin and not self._proc.stdin.is_closing():
            try:
                await self._send({"id": self._next_id("shut"), "op": "shutdown"})
                self._proc.stdin.close()
            except Exception:
                pass
        try:
            await asyncio.wait_for(self._proc.wait(), timeout=5.0)
        except asyncio.TimeoutError:
            self._proc.kill()
            await self._proc.wait()
        self._reader_task.cancel()
