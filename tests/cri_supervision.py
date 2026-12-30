"""Linux CRI launch identity, shared supervision and simulated checkpoint transitions."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import fcntl
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

from cri_sandbox_race import (gateway, ensure_guest_tool_elf, build_minimal_oci_tar,
                              H2GrpcClient, fields, pb_str, pb_bytes)
from cri_soak_chaos import pb_int


def read_request(listener):
    conn, _ = listener.accept()
    conn.settimeout(8)
    size, = struct.unpack(">I", conn.recv(4, socket.MSG_WAITALL))
    frame = conn.recv(size, socket.MSG_WAITALL)
    assert len(frame) == size
    pos = 20  # log size, rotation count, memory limit
    parts = []
    for _ in range(4):
        length, = struct.unpack_from(">I", frame, pos)
        pos += 4
        parts.append(frame[pos:pos + length])
        pos += length
    directory, launch, log, command = parts
    argv = command.split(b"\0")
    assert b"--no-timeout" in argv and b"--timeout" not in argv, argv
    return conn, Path(os.fsdecode(directory)), launch.decode(), argv


def check(krun, root):
    state = root / "state"
    sock = str(root / "cri.sock")
    (root / "guest.elf").write_bytes(Path(ensure_guest_tool_elf(root)).read_bytes())
    image = root / "guest.tar"
    build_minimal_oci_tar(image, "sup:1")
    subprocess.run([krun, "cri", "load", image, "--tag", "sup:1", "--state-dir", state],
                   check=True, timeout=30)

    def rpc(method, data, expected=0):
        with closing(H2GrpcClient(sock)) as client:
            code, payload = client.call("/runtime.v1.RuntimeService/" + method, data)
            assert code == expected, (method, code, expected, payload)
            return fields(payload) if code == 0 else None

    def metadata(cid):
        return json.loads((state / "containers_meta" / (cid + ".json")).read_text())

    def create(name):
        config = pb_bytes(1, pb_str(1, name)) + pb_bytes(2, pb_str(1, "sup:1"))
        config += pb_str(4, "sleep") + pb_str(4, "30000") + pb_str(11, name + ".log")
        return rpc("CreateContainer", sid + pb_bytes(2, config) + pb_bytes(3, cfg))[1].decode()

    def snapshot(op, arg, path):
        return subprocess.run([krun, "snapshot", op, "--state-dir", state, "--container", cid, arg, path],
                              text=True, capture_output=True, timeout=15)

    with gateway(krun, sock, state), ThreadPoolExecutor(3) as pool:
        cfg = pb_bytes(1, pb_str(1, "sup") + pb_str(2, "uid") + pb_str(3, "default"))
        cfg += pb_str(3, str(root / "logs"))
        sid = pb_str(1, rpc("RunPodSandbox", pb_bytes(1, cfg))[1].decode())
        mux = state / "supd.sock"
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(mux))
            listener.listen()
            listener.settimeout(8)
            # Delay an ACK beyond the deadline after fully receiving a launch.
            cid = create("uncertain")
            key = pb_str(1, cid)
            pending = pool.submit(rpc, "StartContainer", key, 13)
            conn, directory, launch, argv = read_request(listener)
            with conn:
                assert b"run" in argv and directory.name == cid
                assert pending.result(timeout=7) is None
            assert metadata(cid)["state"] == 3 and metadata(cid)["launch_id"] == launch
            rpc("StartContainer", key, 13)
            listener.setblocking(False)
            try:
                listener.accept()
            except BlockingIOError:
                pass
            else:
                raise AssertionError("unconfirmed launch was dispatched again")
            listener.settimeout(8)
            assert not (directory / "sup.pid").exists()  # no fallback supervisor
            (directory / "exit").write_text("0")
            rpc("RemoveContainer", key)
            # Explicit refusal is safe to retry. An accepted launch with lost
            # ACK can be reconciled by the generation-specific receipt.
            cid = create("pause")
            key = pb_str(1, cid)
            pending = pool.submit(rpc, "StartContainer", key, 13)
            conn, directory, _, _ = read_request(listener)
            with conn:
                conn.sendall(b"0")
            pending.result()
            assert metadata(cid)["state"] == 0
            pending = pool.submit(rpc, "StartContainer", key)
            conn, directory, launch, _ = read_request(listener)
            with conn:
                (directory / "mux.accepted").write_text(launch)
            pending.result()
            assert metadata(cid)["state"] == 1
            print("PASS lost, rejected and reconciled launch acknowledgements")

            # Controlled backend fixture tests orchestration only. The live
            # restoration gate separately requires real guest memory evidence.
            snap = root / "paused.ksnap"
            marker = directory / "suspended"
            for mode in ("no-exit", "bad-marker", "success"):
                if mode == "bad-marker":
                    marker.mkdir()
                pending = pool.submit(snapshot, "pause", "--out", snap)
                req = directory / "live.ksnap.req"
                for _ in range(200):
                    if req.exists() or pending.done():
                        break
                    time.sleep(.01)
                assert req.exists(), pending.result()
                req.unlink()
                (directory / "live.ksnap").write_bytes(mode.encode())
                if mode != "no-exit":
                    (directory / "exit").write_text("0")
                (directory / "live.ksnap.ok").touch()
                result = pending.result()
                assert snap.read_bytes() == mode.encode(), result
                if mode == "success":
                    assert result.returncode == 0 and metadata(cid)["state"] == 2, result
                    assert marker.read_text() == str(snap)
                else:
                    assert result.returncode != 0 and metadata(cid)["state"] == 1, result
                    assert "SnapshotPause" not in (state / "audit.jsonl").read_text()
                    if mode == "bad-marker":
                        marker.rmdir()
            pending = pool.submit(snapshot, "resume", "--snapshot", snap)
            conn, directory, _, _ = read_request(listener)
            with conn:
                conn.sendall(b"0")
            assert pending.result().returncode != 0
            assert metadata(cid)["state"] == 2 and marker.read_text() == str(snap)
            pending = pool.submit(subprocess.run, [krun, "snapshot", "resume", "--state-dir", state,
                                                  "--container", cid], capture_output=True, timeout=15)
            conn, directory, restored, argv = read_request(listener)
            with conn:
                assert b"restore" in argv and restored != launch
                conn.sendall(b"1")
            assert pending.result().returncode == 0 and metadata(cid)["state"] == 1
            (directory / "exit").write_text("0")
            rpc("RemoveContainer", key)
            print("PASS simulated pause exit, marker, resume generation and supervised command flags")
        mux.unlink()

        cid = create("first")
        other = create("second")
        key = pb_str(1, cid)
        directory = state / "containers" / cid
        # Both operations must wait on the same lock, then read the latest generation.
        lock = state / "containers_meta" / (".lifecycle-" + cid[:2] + ".lock")
        with lock.open("a") as stream:
            fcntl.lockf(stream, fcntl.LOCK_EX)
            launch_task = pool.submit(rpc, "StartContainer", key)
            time.sleep(.05)
            update = pool.submit(rpc, "UpdateContainerResources", key + pb_bytes(2, pb_int(4, 134217728)))
            time.sleep(.12)
            assert not launch_task.done() and not update.done()
        launch_task.result()
        update.result()
        rec = metadata(cid)
        assert rec["state"] == 1 and rec["mem_max"] == 134217728
        assert rec["launch_id"] == (directory / "mux.accepted").read_text()
        assert (directory / "limits").read_text().split()[0] == "134217728"
        events = [json.loads(row) for row in (state / "audit.jsonl").read_text().splitlines()]
        assert sum(e["event"] == "StartContainer" and e["resource_id"] == cid for e in events) == 1
        print("PASS concurrent start and resource update preserve launch identity")
        rpc("StartContainer", pb_str(1, other))
        second = state / "containers" / other
        supervisor = int((directory / "sup.pid").read_text())
        assert (second / "sup.pid").read_text() == str(supervisor)
        child = directory / "child.pid"
        child_id = child.read_text()
        os.kill(supervisor, signal.SIGSTOP)
        try:
            child.unlink()
            rpc("StopContainer", key, 13)
            assert not (directory / "exit").exists()
            assert metadata(cid)["state"] == 1
        finally:
            child.write_text(child_id)
            os.kill(supervisor, signal.SIGCONT)
        rpc("StopContainer", key)
        assert not (second / "exit").exists()
        os.kill(int((second / "child.pid").read_text()), 0)
        rpc("StopContainer", pb_str(1, other))
        rpc("RemovePodSandbox", sid)
        print("PASS stop uncertainty leaves the shared supervisor and sibling job intact")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        check(sys.argv[1], Path(tmp))
