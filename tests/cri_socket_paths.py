"""The managed gateway must start both local sockets before signaling ready."""
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile


def exercise(binary, root, size, allowed):
    suffix = "/pod-dial.sock"
    state = root / ("x" * (size - len(os.fsencode(root)) - len(suffix) - 1))
    state.mkdir()
    cri = state / "cri.sock"
    dial = state / "pod-dial.sock"
    assert len(os.fsencode(dial)) == size
    with subprocess.Popen([binary, "cri", "serve", "--socket", cri, "--state-dir", state],
                          env=dict(os.environ, KRUN_CRI_PARENT=str(os.getpid())),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            assert select.select([proc.stdout], [], [], 10)[0], "managed gateway did not answer"
            line = proc.stdout.readline()
            if allowed:
                assert line == b"krun-cri-v1\n"
                for endpoint in (cri, dial):
                    with socket.socket(socket.AF_UNIX) as client:
                        client.settimeout(2)
                        client.connect(str(endpoint))
                proc.terminate()
                assert proc.wait(8) == 0
            else:
                assert line == b"" and proc.wait(8) == 1
                assert b"pod dial socket unavailable" in proc.stderr.read()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    assert not cri.exists() and not dial.exists()
    print("PASS managed CRI socket bytes", size, "ready" if allowed else "refused", "and cleanup")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("enable assertions")
    limit = {"darwin": 103, "linux": 107}[sys.platform]
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="cri-") as tmp:
        for size in (limit - 1, limit, limit + 1):
            exercise(sys.argv[1], Path(tmp).resolve(), size, size <= limit)
