"""Fail-closed accounting and optional Linux smoke test with a real CRI daemon."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"scripts"))
import bench_k3s_agent_sandbox as bench


class ReclaimTest(unittest.TestCase):
    def test_incomplete_measurements_fail(self):
        before = dict(pid=50, start=100, fds=10, pss_kib=1024, survivors=[])
        measured = [[51, 101], [52, 102]]
        self.assertTrue(bench.reclaimed(before, before, 2, measured, 0, 0, 0))
        for change in (dict(pid=49), dict(start=101), dict(fds=0), dict(fds=11),
                       dict(pss_kib=0), dict(pss_kib=1025), dict(survivors=[51])):
            self.assertFalse(bench.reclaimed(before, dict(before, **change), 2, measured, 0, 0, 0))
        for tracked in ([], measured[:1], measured[:1]*2, [[0, 101], [52, 102]]):
            self.assertFalse(bench.reclaimed(before, before, 2, tracked, 0, 0, 0))
        for remaining in ((1,0,0), (0,1,0), (0,0,1)):
            self.assertFalse(bench.reclaimed(before, before, 2, measured, *remaining))

    def test_restore_original_warm_pool_even_on_failure(self):
        original = dict(metadata={"uid":"existing"},spec={"replicas":7})
        changes = []
        def api(action, *args):
            if action=="get":
                return subprocess.CompletedProcess([],0,stdout=json.dumps(original))
            self.assertEqual(action,"patch")
            changes.append(json.loads(args[-1]))
        with tempfile.TemporaryDirectory() as d, patch.object(bench, "OUT_JSONL", d+"/out"), \
                patch.object(bench, "kubectl", api), patch.object(bench.time, "sleep"), \
                patch.object(bench, "run_benchmarks", side_effect=RuntimeError("reclaim")):
            with self.assertRaisesRegex(RuntimeError,"reclaim"):
                bench.main()
        self.assertEqual([[x["value"] for x in step] for step in changes],
                         [["existing",7,0], ["existing",0,7]])

    @unittest.skipUnless(sys.platform=="linux" and os.getenv("KRUN_BIN"), "requires Linux KRUN_BIN")
    def test_live_runtime(self):
        def local(_, script):
            return subprocess.check_output(["bash", "-ec", script], text=True)
        with tempfile.TemporaryDirectory() as d, patch.object(bench,"vm_sudo",local):
            sock = d+"/cri.sock"
            daemon = subprocess.Popen([os.environ["KRUN_BIN"], "cri", "serve", "--socket", sock,
                                       "--state-dir", d+"/state", "--cidr", "10.88.0.0/16"])
            try:
                for _ in range(200):
                    if Path(sock).is_socket():
                        break
                    self.assertIsNone(daemon.poll())
                    time.sleep(.05)
                self.assertTrue(Path(sock).is_socket())
                def sample(tracked=()):
                    return bench.runtime_sample("local","krun-knix",tracked,sock)
                before = sample()
                self.assertEqual(before["pid"], daemon.pid)
                stamp = int(Path("/proc/self/stat").read_text().rsplit(")",1)[1].split()[19])
                tracked = [[os.getpid(),stamp]]
                with socket.socket(socket.AF_UNIX) as conn:
                    conn.connect(sock)
                    peak = sample(tracked)
                    self.assertGreater(peak["fds"], before["fds"])
                    self.assertEqual(peak["survivors"], [os.getpid()])
                    self.assertFalse(bench.reclaimed(before, peak, 1, tracked, 0, 0, 0))
                for _ in range(50):
                    after = sample([[os.getpid(),stamp+1]])
                    if after["fds"] == before["fds"]:
                        break
                    time.sleep(.05)
                self.assertEqual(after["fds"], before["fds"])
                self.assertEqual(after["survivors"], [])
                print("daemon FD before, connected, closed",before["fds"],peak["fds"],after["fds"])
            finally:
                daemon.terminate()
                daemon.wait(timeout=10)


if __name__ == "__main__":
    unittest.main()
