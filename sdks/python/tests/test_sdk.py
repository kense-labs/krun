from __future__ import annotations

import asyncio
import io
import os
import sys
import threading
import unittest
from unittest.mock import MagicMock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krun_client import AsyncBrokerClient, BrokerClient, BrokerError, decode_frame_from_stream, encode_frame


class TestFraming(unittest.TestCase):
    def test_roundtrip_and_invalid_len(self) -> None:
        wire = encode_frame({"id": "1", "op": "health"}) + encode_frame({"id": "2", "type": "result", "ok": True})
        stream = io.BytesIO(wire)
        self.assertEqual(decode_frame_from_stream(stream), {"id": "1", "op": "health"})
        self.assertEqual(decode_frame_from_stream(stream), {"id": "2", "type": "result", "ok": True})
        with self.assertRaises(ValueError):
            decode_frame_from_stream(io.BytesIO(b"\x00\x00\x00\x00"))


class TestExecCancellation(unittest.TestCase):
    def test_cancel_targets_own_request_and_waits_for_result(self) -> None:
        client = MagicMock()
        client._closed = False
        client._pending = {}
        client._next_id.return_value = "exec-42"
        cancel = threading.Event()

        def accept(request):
            self.assertEqual(request["id"], "exec-42")
            cancel.set()

        def finish(rid):
            BrokerClient._dispatch(client, {"id": rid, "type": "result",
                                           "exitCode": 137, "cancelled": True})

        client._send.side_effect = accept
        client.cancel.side_effect = finish
        result = BrokerClient.exec(client, ["display"], cancel_event=cancel)
        client.cancel.assert_called_once_with("exec-42")
        self.assertTrue(result.cancelled)
        self.assertEqual(result.exit_code, 137)
        self.assertEqual(client._pending, {})


class TestSessionOptions(unittest.TestCase):
    def test_timeout_is_optional_and_zero_is_explicit(self) -> None:
        client = MagicMock()
        client._closed = False
        client._sessions = {}
        for sid, options in [("default", {}), ("desktop", {"timeout_ms": 0}),
                             ("short", {"timeout_ms": 1500})]:
            BrokerClient.session_open(client, sid, ["test"], **options)
            request = client._send.call_args.args[0]
            if options:
                self.assertEqual(request["timeoutMs"], options["timeout_ms"])
            else:
                self.assertNotIn("timeoutMs", request)
        with self.assertRaises(ValueError):
            BrokerClient.session_open(client, "invalid", ["test"], timeout_ms=-1)
        self.assertNotIn("invalid", client._sessions)


class TestLiveVm(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("KRUN_E2E_VM_NAME"), "set KRUN_E2E_VM_NAME for live microVM test")
    def test_sync_and_async_broker(self) -> None:
        vm = os.environ["KRUN_E2E_VM_NAME"]
        krun_vm = os.environ.get("KRUN_VM_BIN", "krun-vm")
        auto_start = os.environ.get("KRUN_E2E_AUTO_START") == "1"
        with BrokerClient.connect(vm, krun_vm_bin=krun_vm, auto_start=auto_start) as c:
            self.assertTrue(c.ready_info.get("seccompEnabled"))
            out = c.exec(["/bin/sh", "-c", "read l; printf 'PY:%s\\n' \"$l\""], stdin="hello-py\n", network="offline")
            self.assertEqual(out.exit_code, 0)
            self.assertEqual(out.stdout.decode().strip(), "PY:hello-py")
            c.session_open("pypty", ["/bin/sh", "-c", "read l; echo PTY:$l"], pty=True, cols=80, rows=24)
            c.session_resize("pypty", 100, 30)
            with self.assertRaisesRegex(BrokerError, "cannot close"):
                c.session_stdin_eof("pypty")
            c.session_stdin("pypty", "ok\n")
            sout = c.session_wait_exit("pypty")
            self.assertEqual(sout.exit_code, 0)
            self.assertIn("PTY:ok", sout.stdout.decode(errors="replace"))
            if sys.platform == "linux":
                pipe = c.session_open("pypipe", ["/bin/cat"], pty=False, timeout_ms=5000)
                pipe.write_stdin(b"before-eof")
                pipe.end_stdin()
                result = pipe.wait_exit(timeout=8)
                self.assertEqual(result.exit_code, 0)
                self.assertEqual(result.stdout, b"before-eof")
            self.assertIn("openFds", c.health())

        async def run_async() -> None:
            async with await AsyncBrokerClient.connect(vm, krun_vm_bin=krun_vm, auto_start=auto_start) as ac:
                r1, r2 = await asyncio.gather(
                    ac.exec(["/bin/sh", "-c", "echo A1"]),
                    ac.exec(["/bin/sh", "-c", "echo A2"]),
                )
                self.assertEqual(r1.stdout.decode().strip(), "A1")
                self.assertEqual(r2.stdout.decode().strip(), "A2")

                if sys.platform == "linux":
                    pipe = await ac.open_session("asyncpipe", ["/bin/cat"], pty=False, timeout_ms=5000)
                    await pipe.write_stdin(b"async-eof")
                    await pipe.end_stdin()
                    result = await asyncio.wait_for(pipe.wait_exit(), timeout=8)
                    self.assertEqual((result.exit_code, result.stdout), (0, b"async-eof"))
                    with self.assertRaisesRegex(BrokerError, "not found"):
                        await pipe.end_stdin()

        asyncio.run(run_async())


if __name__ == "__main__":
    unittest.main()
