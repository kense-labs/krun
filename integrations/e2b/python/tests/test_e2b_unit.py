"""Unit tests for `krun_e2b` (sync Sandbox and AsyncSandbox) with mock brokers."""

from __future__ import annotations

import asyncio
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
SDK_ROOT = ROOT.parents[2] / "sdks" / "python"
for p in (str(ROOT), str(SDK_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from krun_client import ExecOutput, SessionOutput  # noqa: E402
from krun_e2b import (  # noqa: E402
    AsyncSandbox,
    CodeInterpreter,
    CommandExitException,
    FileType,
    InvalidArgumentException,
    NotFoundException,
    PtySize,
    Sandbox,
    SandboxException,
    SandboxMetric,
    SandboxQuery,
    TimeoutException,
    list_templates,
    register_template,
    resolve_template,
)


class _MockSyncSession:
    def __init__(
        self,
        session_id: str,
        argv: list[str],
        *,
        on_stdout: Callable[[bytes], None] | None = None,
        on_stderr: Callable[[bytes], None] | None = None,
        real_python: bool = False,
        remove_cb: Callable[[str], None] | None = None,
    ) -> None:
        self.session_id = session_id
        self.argv = list(argv)
        self.stdout_cbs: list[Callable[[bytes], None]] = [on_stdout] if on_stdout else []
        self.stderr_cbs: list[Callable[[bytes], None]] = [on_stderr] if on_stderr else []
        self.resizes: list[tuple[int, int]] = []
        self.signals: list[str] = []
        self.stdin_writes: list[bytes] = []
        self._done = threading.Event()
        self._result = SessionOutput()
        self._out = bytearray()
        self._err = bytearray()
        self._remove_cb = remove_cb
        self._proc: subprocess.Popen[bytes] | None = None

        if real_python and argv and argv[0] == "python3":
            self._proc = subprocess.Popen(
                [sys.executable, *argv[1:]],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            threading.Thread(target=self._pump_proc, daemon=True).start()

    def _pump_proc(self) -> None:
        proc = self._proc
        assert proc and proc.stdout
        try:
            while True:
                chunk = proc.stdout.read1(4096) if hasattr(proc.stdout, "read1") else proc.stdout.read(4096)
                if not chunk:
                    break
                self.emit_stdout(chunk)
        finally:
            rc = proc.wait()
            for s in (proc.stdin, proc.stdout, proc.stderr):
                if s and not s.closed:
                    try:
                        s.close()
                    except Exception:
                        pass
            self.finish(rc)

    def emit_stdout(self, data: bytes | str) -> None:
        b = data.encode() if isinstance(data, str) else data
        self._out.extend(b)
        for cb in list(self.stdout_cbs):
            cb(b)

    def emit_stderr(self, data: bytes | str) -> None:
        b = data.encode() if isinstance(data, str) else data
        self._err.extend(b)
        for cb in list(self.stderr_cbs):
            cb(b)

    def finish(self, code: int = 0) -> None:
        if self._done.is_set():
            return
        self._result = SessionOutput(code, bytes(self._out), bytes(self._err))
        if self._remove_cb:
            self._remove_cb(self.session_id)
        self._done.set()

    def write_stdin(self, data: bytes | str) -> None:
        b = data.encode() if isinstance(data, str) else data
        self.stdin_writes.append(b)
        if self._proc and self._proc.stdin and not self._proc.stdin.closed:
            self._proc.stdin.write(b)
            self._proc.stdin.flush()

    def end_stdin(self) -> None:
        if self._proc and self._proc.stdin and not self._proc.stdin.closed:
            self._proc.stdin.close()
        else:
            self.finish(0)

    def resize(self, cols: int, rows: int) -> dict[str, Any]:
        self.resizes.append((cols, rows))
        return {"ok": True, "cols": cols, "rows": rows}

    def signal(self, sig: str) -> None:
        self.signals.append(sig)
        if self._proc:
            try:
                self._proc.kill()
            except Exception:
                pass
        elif sig in ("SIGKILL", "SIGTERM"):
            self.finish(137)

    def on_stdout(self, cb: Callable[[bytes], None]) -> None:
        self.stdout_cbs.append(cb)

    def off_stdout(self, cb: Callable[[bytes], None]) -> None:
        if cb in self.stdout_cbs:
            self.stdout_cbs.remove(cb)

    def on_stderr(self, cb: Callable[[bytes], None]) -> None:
        self.stderr_cbs.append(cb)

    def off_stderr(self, cb: Callable[[bytes], None]) -> None:
        if cb in self.stderr_cbs:
            self.stderr_cbs.remove(cb)

    def wait_exit(self, timeout: float | None = None) -> SessionOutput:
        if not self._done.wait(timeout=timeout):
            raise TimeoutError("session wait timeout")
        return self._result


class _MockSyncBroker:
    def __init__(self, exec_fn: Callable[..., ExecOutput] | None = None, real_python: bool = False) -> None:
        self.is_closed = False
        self.exec_fn = exec_fn
        self.real_python = real_python
        self.sessions: dict[str, _MockSyncSession] = {}
        self.spawn_count = 0

    def health(self) -> dict[str, Any]:
        if self.is_closed:
            raise RuntimeError("closed")
        return {"ok": True}

    def exec(self, argv: list[str], **kwargs: Any) -> ExecOutput:
        if self.is_closed:
            raise RuntimeError("closed")
        if self.exec_fn:
            return self.exec_fn(argv, **kwargs)
        return ExecOutput(0, b"ok\n", b"")

    def session_open(self, session_id: str, argv: list[str], **kwargs: Any) -> _MockSyncSession:
        self.spawn_count += 1
        sess = _MockSyncSession(
            session_id,
            list(argv),
            on_stdout=kwargs.get("on_stdout"),
            on_stderr=kwargs.get("on_stderr"),
            real_python=self.real_python,
            remove_cb=lambda sid: self.sessions.pop(sid, None),
        )
        self.sessions[session_id] = sess
        return sess

    def shutdown(self, *, fast: bool = False) -> None:
        self.is_closed = True
        for s in list(self.sessions.values()):
            s.signal("SIGKILL")
            s.wait_exit(timeout=2.0)
        self.sessions.clear()


class _MockAsyncSession:
    def __init__(self, session_id: str, argv: list[str], *, on_stdout: Any = None, real_python: bool = False) -> None:
        self.session_id = session_id
        self.argv = list(argv)
        self.stdout_cbs: list[Any] = [on_stdout] if on_stdout else []
        self.stderr_cbs: list[Any] = []
        self._future: asyncio.Future[SessionOutput] = asyncio.get_running_loop().create_future()
        self._proc: asyncio.subprocess.Process | None = None
        self._closed = False
        self._pump_task: asyncio.Task[None] | None = None
        if real_python and argv and argv[0] == "python3":
            self._pump_task = asyncio.create_task(self._run_real_py())

    async def _run_real_py(self) -> None:
        if self._closed:
            if not self._future.done():
                self._future.set_result(SessionOutput(0, b"", b""))
            return
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            *self.argv[1:],
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        self._proc = proc
        if self._closed:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            rc = await proc.wait()
            transport = getattr(proc, "_transport", None)
            if transport is not None:
                transport.close()
            if not self._future.done():
                self._future.set_result(SessionOutput(rc, b"", b""))
            return
        assert proc.stdout is not None
        try:
            while True:
                chunk = await proc.stdout.read(4096)
                if not chunk:
                    break
                for cb in list(self.stdout_cbs):
                    r = cb(chunk)
                    if asyncio.iscoroutine(r):
                        await r
        finally:
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
            rc = await proc.wait()
            transport = getattr(proc, "_transport", None)
            if transport is not None:
                transport.close()
            if not self._future.done():
                self._future.set_result(SessionOutput(rc, b"", b""))

    async def _ensure_proc(self) -> None:
        for _ in range(100):
            if self._proc is not None or self._closed:
                return
            await asyncio.sleep(0.005)

    async def write_stdin(self, data: bytes | str) -> None:
        b = data.encode() if isinstance(data, str) else data
        if self._pump_task is not None:
            await self._ensure_proc()
            assert self._proc and self._proc.stdin
            self._proc.stdin.write(b)
            await self._proc.stdin.drain()

    async def end_stdin(self) -> None:
        self._closed = True
        if self._proc and self._proc.stdin and not self._proc.stdin.is_closing():
            self._proc.stdin.close()
        elif self._pump_task is None and not self._future.done():
            self._future.set_result(SessionOutput(0, b"", b""))

    async def resize(self, cols: int, rows: int) -> dict[str, Any]:
        return {"ok": True, "cols": cols, "rows": rows}

    async def signal(self, sig: str) -> None:
        self._closed = True
        if self._proc:
            try:
                self._proc.kill()
            except ProcessLookupError:
                pass
        elif self._pump_task is None and not self._future.done():
            self._future.set_result(SessionOutput(137, b"", b""))

    def on_stdout(self, cb: Any) -> None:
        self.stdout_cbs.append(cb)

    def off_stdout(self, cb: Any) -> None:
        if cb in self.stdout_cbs:
            self.stdout_cbs.remove(cb)

    def on_stderr(self, cb: Any) -> None:
        self.stderr_cbs.append(cb)

    def off_stderr(self, cb: Any) -> None:
        if cb in self.stderr_cbs:
            self.stderr_cbs.remove(cb)

    async def wait_exit(self) -> SessionOutput:
        return await asyncio.shield(self._future)


class _MockAsyncBroker:
    def __init__(self, real_python: bool = False) -> None:
        self.is_closed = False
        self.real_python = real_python
        self.sessions: dict[str, _MockAsyncSession] = {}
        self.spawn_count = 0

    async def health(self) -> dict[str, Any]:
        if self.is_closed:
            raise RuntimeError("closed")
        return {"ok": True}

    async def exec(self, argv: list[str], **kwargs: Any) -> ExecOutput:
        return ExecOutput(0, b"async-ok\n", b"")

    async def open_session(self, session_id: str, argv: list[str], **kwargs: Any) -> _MockAsyncSession:
        self.spawn_count += 1
        sess = _MockAsyncSession(
            session_id, list(argv), on_stdout=kwargs.get("on_stdout"), real_python=self.real_python
        )
        self.sessions[session_id] = sess
        return sess

    async def shutdown(self, *, fast: bool = False) -> None:
        self.is_closed = True
        for s in list(self.sessions.values()):
            await s.signal("SIGKILL")
            try:
                await asyncio.wait_for(s.wait_exit(), timeout=2.0)
            except Exception:
                pass
        self.sessions.clear()


class TestSyncE2bUnit(unittest.TestCase):
    def test_lifecycle_registry_get_host_and_stale_timer(self) -> None:
        broker = _MockSyncBroker()
        sbx = Sandbox.create(
            "code-interpreter-v1",
            timeout=0.12,
            metadata={"suite": "py-unit"},
            _broker=broker,
        )
        self.assertIs(CodeInterpreter, Sandbox)
        self.assertTrue(sbx.is_running())
        self.assertEqual(sbx.get_host(8080), "127.0.0.1:8080")
        with self.assertRaises(InvalidArgumentException):
            sbx.get_host(0)
        with self.assertRaises(InvalidArgumentException):
            sbx.get_host(70000)

        # Advance timeout epoch before original 120ms deadline expires.
        time.sleep(0.04)
        sbx.set_timeout(10.0)
        time.sleep(0.14)
        self.assertFalse(sbx.is_disposed)
        self.assertTrue(sbx.is_running())

        # Registry connect & metadata query
        self.assertIs(Sandbox.connect(sbx.sandbox_id), sbx)
        items = Sandbox.list(query=SandboxQuery(metadata={"suite": "py-unit"})).next_items()
        self.assertTrue(any(i.sandbox_id == sbx.sandbox_id for i in items))

        # Traversal sandboxId must never read/delete/write outside persistent registry.
        from krun_e2b.interpreter import delete_persistent_record, read_persistent_record, write_persistent_record
        with self.assertRaises(InvalidArgumentException):
            write_persistent_record({}, {"sandboxId": "../escape"})
        self.assertIsNone(read_persistent_record({}, "../escape"))
        delete_persistent_record({}, "../escape")

        # Idempotent kill & hybrid Sandbox.kill(id)
        self.assertTrue(sbx.kill())
        self.assertFalse(sbx.kill())
        self.assertFalse(Sandbox.kill(sbx.sandbox_id))
        self.assertFalse(sbx.is_running())
        with self.assertRaises(NotFoundException):
            Sandbox.connect(sbx.sandbox_id)
        with self.assertRaises(SandboxException):
            sbx.get_host(8080)

    def test_commands_files_and_pty(self) -> None:
        fs_store: dict[str, bytes] = {}

        def exec_fn(argv: list[str], **kwargs: Any) -> ExecOutput:
            if argv[0] == "/bin/cat":
                p = argv[2]
                if p not in fs_store:
                    return ExecOutput(1, b"", b"No such file or directory\n")
                return ExecOutput(0, fs_store[p], b"")
            if argv[0] == "/bin/sh" and 'exec cat > "$1"' in argv[2]:
                fs_store[argv[4]] = bytes(kwargs.get("stdin", b""))
                return ExecOutput(0, b"", b"")
            if argv[0] == "/bin/sh" and argv[2] == "fail":
                return ExecOutput(9, b"", b"bad\n")
            if argv[0] == "/bin/sh" and argv[2] == "slow":
                return ExecOutput(124, b"", b"", timed_out=True)
            if argv[0] == "/bin/sh" and argv[2] == "ok":
                return ExecOutput(0, f"uid={kwargs.get('uid')}".encode(), b"")
            return ExecOutput(0, b"", b"")

        broker = _MockSyncBroker(exec_fn=exec_fn)
        with Sandbox.create(_broker=broker) as sbx:
            res = sbx.commands.run("ok", user="root")
            self.assertEqual(res.stdout, "uid=0")
            with self.assertRaises(CommandExitException) as cm:
                sbx.commands.run("fail")
            self.assertEqual(cm.exception.exit_code, 9)
            with self.assertRaises(TimeoutException):
                sbx.commands.run("slow", timeout=0.1)

            sbx.files.write("sub/a b.bin", b"\x00\x01\xff")
            self.assertEqual(sbx.files.read("sub/a b.bin", format="bytes"), b"\x00\x01\xff")
            with self.assertRaises(NotFoundException):
                sbx.files.read("missing.txt")
            with self.assertRaises(InvalidArgumentException):
                sbx.files.read("bad\x00path")

            pty = sbx.pty.create(PtySize(100, 30))
            sbx.pty.resize(pty.pid, PtySize(120, 40))
            sbx.pty.send_input(pty.pid, "ls\n")
            self.assertTrue(sbx.pty.kill(pty.pid))
        self.assertTrue(broker.is_closed)

    def test_code_interpreter_single_flight_and_serialization(self) -> None:
        broker = _MockSyncBroker(real_python=True)
        with tempfile.TemporaryDirectory() as td:
            with Sandbox.create(_broker=broker, cwd=td) as sbx:
                results: list[Any] = [None, None]

                def worker(idx: int, code: str) -> None:
                    results[idx] = sbx.run_code(code)

                t1 = threading.Thread(target=worker, args=(0, "a = 10\na + 5"))
                t2 = threading.Thread(target=worker, args=(1, "b = 27\nb"))
                t1.start()
                t2.start()
                t1.join()
                t2.join()
                self.assertEqual(broker.spawn_count, 1)
                self.assertEqual(results[0].text, "15")
                self.assertEqual(results[1].text, "27")

                combined = sbx.run_code("a + b")
                self.assertEqual(combined.text, "37")

                err_exec = sbx.run_code("1 / 0")
                assert err_exec.error is not None
                self.assertEqual(err_exec.error.name, "ZeroDivisionError")

                ctx2 = sbx.create_code_context(cwd=td, language="python")
                self.assertEqual(sbx.run_code("'a' in globals()", context=ctx2).text, "False")
                sbx.run_code("k = 77", context=ctx2)
                sbx.restart_code_context(ctx2)
                self.assertEqual(sbx.run_code("'k' in globals()", context=ctx2).text, "False")
                sbx.remove_code_context(ctx2)
                with self.assertRaises(NotFoundException):
                    sbx.run_code("1", context=ctx2)
            self.assertEqual(sbx._active_code_session_count, 0)


    def test_streaming_read_metrics_and_template_registry(self) -> None:
        payload = b"chunk-01|chunk-02|chunk-03|chunk-04"

        def exec_fn(argv: list[str], **kwargs: Any) -> ExecOutput:
            if argv[:2] == ["/bin/cat", "--"]:
                if argv[2].endswith("missing.bin"):
                    err = b"cat: No such file or directory\n"
                    if kwargs.get("on_stderr"):
                        kwargs["on_stderr"](err)
                    return ExecOutput(1, b"", err)
                cb = kwargs.get("on_stdout")
                if cb:
                    for off in range(0, len(payload), 9):
                        cb(payload[off : off + 9])
                return ExecOutput(0, b"" if kwargs.get("collect_output") is False else payload, b"")
            if argv[0] == "python3" and "/proc/stat" in argv[2]:
                return ExecOutput(
                    0,
                    b'{"timestamp":"2026-12-12T00:00:00+00:00","cpuCount":4,"cpuUsedPct":7.5,"memUsed":100,"memTotal":1000,"diskUsed":50,"diskTotal":500}',
                    b"",
                )
            return ExecOutput(0, b"", b"")

        broker = _MockSyncBroker(exec_fn=exec_fn)
        with tempfile.TemporaryDirectory() as td:
            env = {"KRUN_VM_STATE_DIR": td}
            register_template("py-custom", {"image": "/tmp/fake.ext4", "envs": {"TPL_OK": "yes"}}, env)
            self.assertEqual(resolve_template("py-custom", env)["envs"]["TPL_OK"], "yes")
            self.assertEqual(len(list_templates(env)), 1)
            with self.assertRaises(InvalidArgumentException):
                register_template("../bad", {"image": "/tmp/x"}, env)

            with Sandbox.create("py-custom", _broker=broker, state_dir=td) as sbx:
                chunks = list(sbx.files.read("/home/user/data.bin", format="stream"))
                self.assertGreaterEqual(len(chunks), 3)
                self.assertEqual(b"".join(chunks), payload)
                with self.assertRaises(NotFoundException):
                    list(sbx.files.read("/home/user/missing.bin", format="stream"))

                metrics = sbx.get_metrics()
                self.assertEqual(len(metrics), 1)
                self.assertIsInstance(metrics[0], SandboxMetric)
                self.assertEqual(metrics[0].cpu_count, 4)
                self.assertEqual(metrics[0].cpu_used_pct, 7.5)


class TestAsyncE2bUnit(unittest.TestCase):
    def test_async_sandbox_lifecycle_and_code_interpreter(self) -> None:
        async def run() -> None:
            broker = _MockAsyncBroker(real_python=True)
            with tempfile.TemporaryDirectory() as td:
                async with await AsyncSandbox.create(_broker=broker, cwd=td, timeout=10.0) as sbx:
                    self.assertTrue(await sbx.is_running())
                    self.assertEqual(sbx.get_host(3000), "127.0.0.1:3000")
                    out = await sbx.commands.run("echo hi")
                    self.assertEqual(out.stdout.strip(), "async-ok")

                    e1, e2 = await asyncio.gather(
                        sbx.run_code("v = 20\nv + 1"),
                        sbx.run_code("v = v + 22\nv"),
                    )
                    self.assertEqual(broker.spawn_count, 1)
                    self.assertEqual(e1.text, "21")
                    self.assertEqual(e2.text, "42")

                    ctx = await sbx.create_code_context(cwd=td)
                    self.assertEqual(len(await sbx.list_code_contexts()), 2)
                    await sbx.remove_code_context(ctx)
                    self.assertEqual(len(await sbx.list_code_contexts()), 1)
                self.assertEqual(sbx._active_code_session_count, 0)
                self.assertTrue(broker.is_closed)

        asyncio.run(run())


class TestSessionBudget(unittest.IsolatedAsyncioTestCase):
    async def test_forward_broker_timeout(self):
        broker = _MockSyncBroker()
        with Sandbox.create(_broker=broker) as box, patch.object(
            broker, "session_open", side_effect=ValueError("captured")
        ) as opened:
            for timeout, expected in [(90, 90000), (0, 0), (0.25, 250)]:
                with self.assertRaisesRegex(ValueError, "captured"):
                    box.commands.start("sleep 40", timeout=timeout)
                self.assertEqual(opened.call_args.kwargs["timeout_ms"], expected)
        async_broker = _MockAsyncBroker()
        async with await AsyncSandbox.create(_broker=async_broker) as box:
            with patch.object(async_broker, "open_session", side_effect=ValueError("captured")) as opened:
                with self.assertRaisesRegex(ValueError, "captured"):
                    await box.commands.start("sleep 40", timeout=90)
                self.assertEqual(opened.call_args.kwargs["timeout_ms"], 90000)


if __name__ == "__main__":
    unittest.main()
