from __future__ import annotations

import asyncio
import io
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from krun_client import AsyncBrokerClient, BrokerClient, decode_frame_from_stream, encode_frame


class TestFraming(unittest.TestCase):
    def test_roundtrip_and_invalid_len(self) -> None:
        wire = encode_frame({"id": "1", "op": "health"}) + encode_frame({"id": "2", "type": "result", "ok": True})
        stream = io.BytesIO(wire)
        self.assertEqual(decode_frame_from_stream(stream), {"id": "1", "op": "health"})
        self.assertEqual(decode_frame_from_stream(stream), {"id": "2", "type": "result", "ok": True})
        with self.assertRaises(ValueError):
            decode_frame_from_stream(io.BytesIO(b"\x00\x00\x00\x00"))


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
            c.session_stdin("pypty", "ok\n")
            sout = c.session_wait_exit("pypty")
            self.assertEqual(sout.exit_code, 0)
            self.assertIn("PTY:ok", sout.stdout.decode(errors="replace"))
            self.assertIn("openFds", c.health())

        async def run_async() -> None:
            async with await AsyncBrokerClient.connect(vm, krun_vm_bin=krun_vm, auto_start=auto_start) as ac:
                r1, r2 = await asyncio.gather(
                    ac.exec(["/bin/sh", "-c", "echo A1"]),
                    ac.exec(["/bin/sh", "-c", "echo A2"]),
                )
                self.assertEqual(r1.stdout.decode().strip(), "A1")
                self.assertEqual(r2.stdout.decode().strip(), "A2")

        asyncio.run(run_async())


if __name__ == "__main__":
    unittest.main()
