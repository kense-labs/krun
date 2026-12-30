"""Real-hardware microVM E2E tests for `krun_e2b` (sync Sandbox & AsyncSandbox)."""

from __future__ import annotations

import asyncio
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SDK_ROOT = ROOT.parents[2] / "sdks" / "python"
for p in (str(ROOT), str(SDK_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from krun_e2b import (  # noqa: E402
    AsyncSandbox,
    CommandExitException,
    FileType,
    NotFoundException,
    PtySize,
    Sandbox,
    SandboxQuery,
    TimeoutException,
    discover_krun_environment,
)

ENV_INFO = discover_krun_environment()
HAS_LIVE_RUNTIME = bool(ENV_INFO.get("krun_vm_bin") and Path(ENV_INFO["krun_vm_bin"]).exists())


def _wait_for_http(url: str, timeout: float = 8.0) -> str:
    deadline = time.monotonic() + timeout
    last_err: BaseException | None = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                if resp.status == 200:
                    return resp.read().decode("utf-8")
        except BaseException as exc:
            last_err = exc
        time.sleep(0.1)
    raise AssertionError(f"Timed out waiting for {url}: {last_err}")


@unittest.skipUnless(HAS_LIVE_RUNTIME, "No krun runtime image discovered for live E2E test")
class TestLiveE2bPython(unittest.TestCase):
    def test_sync_sandbox_full_e2e(self) -> None:
        t0 = time.perf_counter()
        with Sandbox.create(
            "code-interpreter-v1",
            timeout=120,
            metadata={"suite": "py-e2b-live"},
            envs={"E2B_PY_ENV": "krun-ok"},
        ) as sbx:
            boot_ms = (time.perf_counter() - t0) * 1000.0
            print(f"[e2b-py-e2e] sync sandbox booted in {boot_ms:.1f} ms ({sbx.sandbox_id})")

            self.assertTrue(sbx.is_running())
            self.assertIs(Sandbox.connect(sbx.sandbox_id), sbx)
            found = Sandbox.list(query=SandboxQuery(metadata={"suite": "py-e2b-live"})).next_items()
            self.assertTrue(any(x.sandbox_id == sbx.sandbox_id for x in found))
            sbx.set_timeout(180)

            # Commands: cwd, uid, env, root, error, timeout
            res = sbx.commands.run('pwd && id -u && printf "%s\\n" "$E2B_PY_ENV"')
            lines = res.stdout.strip().splitlines()
            self.assertEqual(lines, ["/home/user", "2000", "krun-ok"])
            self.assertEqual(sbx.commands.run("id -u", user="root").stdout.strip(), "0")
            with self.assertRaises(CommandExitException) as cm:
                sbx.commands.run("echo py-err >&2; exit 5")
            self.assertEqual(cm.exception.exit_code, 5)
            with self.assertRaises(TimeoutException):
                sbx.commands.run("sleep 5", timeout=0.3)

            # Filesystem: make_dir, write text/bytes/special chars, list, get_info, rename, watch_dir, remove
            self.assertTrue(sbx.files.make_dir("dir/sub"))
            self.assertFalse(sbx.files.make_dir("dir/sub"))
            tricky = "dir/sub/x y'z\"$HOME.txt"
            sbx.files.write(tricky, "py-safe")
            self.assertEqual(sbx.files.read(tricky), "py-safe")
            raw = bytes([0, 1, 127, 128, 255])
            sbx.files.write("dir/raw.bin", raw)
            self.assertEqual(sbx.files.read("dir/raw.bin", format="bytes"), raw)

            sbx.files.write_files([{"path": "b/1.txt", "data": "a"}, {"path": "b/2.txt", "data": "b"}])
            entries = sbx.files.list("b")
            self.assertEqual([e.name for e in entries], ["1.txt", "2.txt"])
            self.assertEqual(entries[0].type, FileType.FILE)
            renamed = sbx.files.rename("b/1.txt", "b/1r.txt")
            self.assertEqual(renamed.name, "1r.txt")

            watcher = sbx.files.watch_dir("b", interval=0.08)
            try:
                self.assertIn(watcher.backend, ("inotify", "poll"))
                # A polling interval is the delay before listing, not a deadline
                # for the guest to finish that listing. Keep the file until seen.
                def wait_for_event(kind):
                    deadline = time.monotonic() + 3
                    while time.monotonic() < deadline:
                        if any(e.type.value == kind and e.name == "w.txt" for e in watcher.get_new_events()):
                            return
                        time.sleep(0.025)
                    self.fail(f"{watcher.backend} did not report {kind} for w.txt")

                sbx.files.write("b/w.txt", "hello")
                wait_for_event("create")
                sbx.files.remove("b/w.txt")
                wait_for_event("remove")
            finally:
                watcher.stop()

            # True O(1) chunked stream read on 256 KiB binary file + live kernel metrics
            big_bin = bytes(range(256)) * 1024
            sbx.files.write("dir/big.bin", big_bin)
            streamed = b"".join(sbx.files.read("dir/big.bin", format="stream"))
            self.assertEqual(streamed, big_bin)
            with self.assertRaises(NotFoundException):
                list(sbx.files.read("no-such-file.txt", format="stream"))

            metrics = sbx.get_metrics()
            self.assertEqual(len(metrics), 1)
            self.assertGreaterEqual(metrics[0].cpu_count, 1)
            self.assertGreater(metrics[0].mem_total, 0)
            self.assertGreaterEqual(metrics[0].disk_total, 0)

            with self.assertRaises(NotFoundException):
                sbx.files.read("no-such-file.txt")

            # Background command + stdin
            bg = sbx.commands.run("read l; printf 'PYBG:%s\\n' \"$l\"", background=True, tag="py-bg")
            self.assertTrue(any(p.pid == bg.pid for p in sbx.commands.list()))
            bg.send_stdin("hello-bg\n")
            bg_res = bg.wait()
            self.assertEqual(bg_res.stdout.strip(), "PYBG:hello-bg")

            # Real PTY
            pty_buf: list[bytes] = []
            pty = sbx.pty.create(PtySize(80, 24), on_data=lambda b: pty_buf.append(b))
            sbx.pty.resize(pty.pid, PtySize(100, 30))
            sbx.pty.send_input(pty.pid, "printf 'PY_PTY_%s\\n' \"$((7*6))\"\nexit 0\n")
            pty_res = pty.wait()
            self.assertEqual(pty_res.exit_code, 0)
            self.assertIn("PY_PTY_42", b"".join(pty_buf).decode("utf-8", errors="replace"))

            # Automatic loopback preview via get_host(port)
            port = 18322
            sbx.files.write("/home/user/www/index.txt", "hello-py-e2b-host")
            srv = sbx.commands.start(
                f"python3 -m http.server {port} --bind 0.0.0.0 --directory /home/user/www",
                tag="py-http",
            )
            try:
                host = sbx.get_host(port)
                self.assertEqual(host, f"127.0.0.1:{port}")
                body = _wait_for_http(f"http://{host}/index.txt")
                self.assertEqual(body, "hello-py-e2b-host")
            finally:
                srv.kill()

            # Code Interpreter stateful Python + rich display + isolated context
            e1 = sbx.run_code("n = 21\nprint('py-cell')\nn * 2")
            self.assertIsNone(e1.error)
            self.assertEqual(e1.text, "42")
            self.assertEqual("".join(e1.logs.stdout), "py-cell\n")

            t_warm = time.perf_counter()
            e2 = sbx.run_code("n + 100")
            warm_ms = (time.perf_counter() - t_warm) * 1000.0
            self.assertEqual(e2.text, "121")
            print(f"[e2b-py-e2e] warm run_code turn: {warm_ms:.2f} ms")

            ctx2 = sbx.create_code_context(language="python")
            self.assertEqual(sbx.run_code("'n' in globals()", context=ctx2).text, "False")
            sbx.remove_code_context(ctx2)

            bash_e = sbx.run_code("echo py-bash-ok", language="bash")
            self.assertIsNone(bash_e.error)
            self.assertEqual("".join(bash_e.logs.stdout).strip(), "py-bash-ok")

        self.assertFalse(sbx.is_running())

    def test_async_sandbox_and_workspace_mount_e2e(self) -> None:
        async def run() -> None:
            with tempfile.TemporaryDirectory(prefix="e2b-pyws-") as ws_dir:
                (Path(ws_dir) / "host.txt").write_text("from-host-py", encoding="utf-8")
                async with await AsyncSandbox.create(workspace_dir=ws_dir, timeout=60) as sbx:
                    self.assertTrue(await sbx.is_running())
                    self.assertEqual(await sbx.files.read("host.txt"), "from-host-py")
                    await sbx.files.write("guest.txt", "from-guest-py")
                    self.assertEqual((Path(ws_dir) / "guest.txt").read_text(encoding="utf-8"), "from-guest-py")

                    r1, r2 = await asyncio.gather(
                        sbx.commands.run("echo C1"),
                        sbx.commands.run("echo C2"),
                    )
                    self.assertEqual(r1.stdout.strip(), "C1")
                    self.assertEqual(r2.stdout.strip(), "C2")

                    c1, c2 = await asyncio.gather(
                        sbx.run_code("x = 15\nx"),
                        sbx.run_code("x = x * 3\nx"),
                    )
                    self.assertEqual(c1.text, "15")
                    self.assertEqual(c2.text, "45")

                    # Async stream read, inotify watch_dir, and live metrics
                    big = b"async-stream-" * 4096
                    await sbx.files.write("/home/user/async.bin", big)
                    chunks = [c async for c in await sbx.files.read("/home/user/async.bin", format="stream")]
                    self.assertEqual(b"".join(chunks), big)
                    m = await sbx.get_metrics()
                    self.assertGreater(m[0].mem_total, 0)

                    await sbx.files.make_dir("/home/user/aw")
                    aw = await sbx.files.watch_dir("/home/user/aw")
                    try:
                        self.assertIn(aw.backend, ("inotify", "poll"))
                        await sbx.files.write("/home/user/aw/ping.txt", "1")
                        evs = []
                        for _ in range(30):
                            evs.extend(aw.get_new_events())
                            if any(e.name == "ping.txt" for e in evs):
                                break
                            await asyncio.sleep(0.025)
                        self.assertTrue(any(e.name == "ping.txt" for e in evs))
                    finally:
                        await aw.stop()
                self.assertFalse(await sbx.is_running())

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
