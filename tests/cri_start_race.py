"""Concurrent real CRI clients must launch a new container exactly once."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

from _guest_elf import compile_static_linux_elf
from cri_gateway_e2e import build_minimal_oci_tar, fields
from cri_soak_chaos import H2GrpcClient, pb_bytes, pb_str, start_cri_daemon


def race(krun, root):
    tag = "race:1"
    guest = root / "guest.c"
    guest.write_text('#include <unistd.h>\nint main(void) { return write(1, "launched\\n", 9) == 9 ? 0 : 1; }\n')
    compile_static_linux_elf(guest, root / "guest.elf")
    image = root / "guest.tar"
    build_minimal_oci_tar(image, tag)
    state, sock = root / "state", str(root / "cri.sock")
    subprocess.run([krun, "cri", "load", image, "--tag", tag, "--state-dir", state],
                   check=True, timeout=30)
    server, _ = start_cri_daemon(krun, sock, str(state))
    try:
        service = "/runtime.v1.RuntimeService/"

        def rpc(method, data):
            client = H2GrpcClient(sock)
            try:
                return client.call(service + method, data)
            finally:
                client.close()

        def success(method, data):
            code, body = rpc(method, data)
            assert code == 0, (method, code)
            return fields(body)

        logs = root / "logs"
        cfg = pb_bytes(1, pb_str(1, "race") + pb_str(2, "uid") + pb_str(3, "default"))
        cfg += pb_str(3, str(logs))
        sid = pb_str(1, success("RunPodSandbox", pb_bytes(1, cfg))[1].decode())
        cc = pb_bytes(1, pb_str(1, "once")) + pb_bytes(2, pb_str(1, tag)) + pb_str(11, "once.log")
        cid = success("CreateContainer", sid + pb_bytes(2, cc) + pb_bytes(3, cfg))[1].decode()
        contenders = 8
        barrier = threading.Barrier(contenders, timeout=10)

        def start(index):
            client = H2GrpcClient(sock)
            try:
                barrier.wait()
                key = cid if index % 2 else cid[:16]
                return client.call(service + "StartContainer", pb_str(1, key))[0]
            finally:
                client.close()

        with ThreadPoolExecutor(max_workers=contenders) as pool:
            results = list(pool.map(start, range(contenders)))
        assert sorted(results) == [0] + [13] * (contenders - 1), results
        log = logs / "once.log"
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if log.exists() and "launched" in log.read_text():
                break
            time.sleep(.05)
        success("StopContainer", pb_str(1, cid))
        success("RemoveContainer", pb_str(1, cid))
        success("StopPodSandbox", sid)
        success("RemovePodSandbox", sid)
        events = [json.loads(line) for line in (state / "audit.jsonl").read_text().splitlines()]
        assert [e["resource_id"] for e in events if e["event"] == "StartContainer"] == [cid]
        assert log.read_text().count("launched") == 1
        assert not list((state / "containers").iterdir())
        print("PASS eight CRI starts, one admission, one guest execution, clean teardown")
    finally:
        server.terminate()
        try:
            server.wait(5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
            raise


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("enable assertions")
    with tempfile.TemporaryDirectory(prefix="cri-race-", dir="/tmp") as path:
        race(sys.argv[1], Path(path))
