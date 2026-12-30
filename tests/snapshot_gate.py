"""Require a live checkpoint, CLI transitions and guest memory continuity."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import closing

from _guest_elf import compile_static_linux_elf
from cri_gateway_e2e import fields, build_minimal_oci_tar
from cri_soak_chaos import H2GrpcClient, pb_bytes, pb_str


GUEST_SOURCE = r"""
#include <stdio.h>
#include <sys/random.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "sdk") == 0) {
        puts("SDK_LIVE_OK");
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "spdy") == 0) {
        puts("SPDY_EXEC_OK");
        fprintf(stderr, "SPDY_ERR_OK\n");
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "fail") == 0) {
        usleep(120000);
        puts("TTY_FAIL_OK");
        return 7;
    }
    puts("CONTAINER_ALIVE");
    unsigned long long nonce;
    if (getrandom(&nonce, sizeof(nonce), 0) != sizeof(nonce)) return 3;
    for (int count = 0; count < 600; count++) {
        printf("SNAP_STATE %llx %d\n", nonce, count);
        fflush(stdout);
        usleep(100000);
    }
    return 0;
}
"""


class IncompleteSnapshot(RuntimeError):
    pass


def check_artifact(path):
    # knix snapshot v1 stores the payload length at offset 56 and its SHA-256 at 64.
    with path.open("rb") as stream:
        header = stream.read(96)
        if len(header) != 96 or header[:12] != b"KNIXSNAP\x01\0\0\0":
            raise ValueError(f"invalid knix snapshot header: {path}")
        size, = struct.unpack_from("<Q", header, 56)
        if not size or size != path.stat().st_size - 96:
            raise ValueError(f"wrong snapshot length: {path}")
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(65536), b""):
            digest.update(block)
        if digest.digest() != header[64:]:
            raise ValueError(f"wrong snapshot payload digest: {path}")


def checkpoint_result(status, path):
    if status in (9, 12):
        raise IncompleteSnapshot(f"CheckpointContainer status={status}, no restore evidence")
    if status:
        raise RuntimeError(f"CheckpointContainer failed with status={status}")
    check_artifact(path)


def snapshot_command(binary, state, action, *options, invalid_name=False):
    cmd = [binary, "snapshot", action, "--state-dir", str(state), *options]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    if invalid_name:
        if out.returncode != 1 or "invalid fork name" not in out.stderr:
            raise RuntimeError(f"expected invalid fork name rejection, got {out}")
    elif out.returncode:
        raise RuntimeError(f"snapshot {action} exited {out.returncode}: {out.stderr}")
    return out.stdout.strip()


def read_guest(log, offset=0, previous=None):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        if log.is_file():
            records = re.findall(rb"SNAP_STATE ([0-9a-f]+) (\d+)\n", log.read_bytes()[offset:])
            if records:
                nonce, count = records[-1]
                if previous is not None and (nonce != previous[0] or int(count) <= previous[1]):
                    raise RuntimeError("guest memory or counter reset after restore")
                return nonce, int(count)
        time.sleep(0.05)
    raise IncompleteSnapshot(f"no fresh guest state in {log}")


def exercise(binary, state, root, client, cid, log):
    def status(container, expected):
        rc, data = client.call("/runtime.v1.RuntimeService/ContainerStatus", pb_str(1, container))
        if rc or fields(fields(data)[1]).get(3) != expected:
            raise RuntimeError(f"expected container {container} in state {expected}, RPC status {rc}")

    def command(action, *args, **kwargs):
        return snapshot_command(binary, state, action, *args, **kwargs)

    status(cid, 1)
    original = read_guest(log)
    checkpoint = root / "checkpoint.ksnap"
    rc, _ = client.call("/runtime.v1.RuntimeService/CheckpointContainer",
                        pb_str(1, cid) + pb_str(2, str(checkpoint)))
    if rc == 9 and (state / "audit.jsonl").exists():
        for line in reversed((state / "audit.jsonl").read_text().splitlines()):
            record = json.loads(line)
            if record.get("event") == "CheckpointContainerRejected" and cid in record.values():
                print(f"Checkpoint rejected: {record.get('detail')}", file=sys.stderr)
                break
    checkpoint_result(rc, checkpoint)
    golden = root / "golden.ksnap"
    paused = root / "paused.ksnap"
    command("create", "--container", cid, "--out", str(golden), "--golden")
    check_artifact(golden)
    if Path(str(golden) + ".golden").read_text().strip() != "sealed" or golden.stat().st_mode & 0o222:
        raise RuntimeError("golden snapshot was not sealed")
    status(cid, 1)
    command("pause", "--container", cid, "--out", str(paused))
    check_artifact(paused)
    status(cid, 2)
    directory = state / "containers" / cid
    if not (directory / "exit").exists() or (directory / "suspended").read_text().strip() != str(paused):
        raise RuntimeError("pause missing exit confirmation or suspended marker")
    offset = log.stat().st_size
    command("resume", "--container", cid, "--snapshot", str(paused))
    read_guest(log, offset, original)
    status(cid, 1)
    fork = ["--from-container", cid, "--snapshot", str(golden), "--name"]
    command("fork", *fork, "../bad", invalid_name=True)
    child = command("fork", *fork, "forked-1")
    if not re.fullmatch("[0-9a-f]{32}", child) or child == cid:
        raise RuntimeError(f"invalid fork identity {child!r}")
    read_guest(state / "logs" / (child + ".log"), previous=original)
    status(child, 1)
    for method in ("StopContainer", "RemoveContainer"):
        rc, _ = client.call("/runtime.v1.RuntimeService/" + method, pb_str(1, child))
        if rc:
            raise RuntimeError(f"fork cleanup {method} failed with status {rc}")


def standalone(binary):
    from cri_sandbox_race import gateway
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src = root / "guest.c"
        src.write_text(GUEST_SOURCE)
        compile_static_linux_elf(src, root / "guest.elf")
        state = root / "state"
        sock = str(root / "cri.sock")
        image = root / "guest.tar"
        build_minimal_oci_tar(image, "snapshot:1")
        subprocess.run([binary, "cri", "load", image, "--tag", "snapshot:1", "--state-dir", state],
                       timeout=20, check=True)
        with gateway(binary, sock, state), closing(H2GrpcClient(sock)) as client:
            def rpc(method, req):
                rc, data = client.call("/runtime.v1.RuntimeService/" + method, req)
                if rc:
                    raise RuntimeError(f"{method} failed with status {rc}")
                return fields(data)
            cfg = pb_bytes(1, pb_str(1, "snap") + pb_str(2, "uid") + pb_str(3, "default"))
            cfg += pb_str(3, str(root / "logs"))
            sid = pb_str(1, rpc("RunPodSandbox", pb_bytes(1, cfg))[1].decode())
            cc = pb_bytes(1, pb_str(1, "app")) + pb_bytes(2, pb_str(1, "snapshot:1")) + pb_str(11, "app.log")
            cid = rpc("CreateContainer", sid + pb_bytes(2, cc) + pb_bytes(3, cfg))[1].decode()
            try:
                rpc("StartContainer", pb_str(1, cid))
                exercise(binary, state, root, client, cid, root / "logs/app.log")
            finally:
                rpc("StopPodSandbox", sid)
                rpc("RemovePodSandbox", sid)


if __name__ == "__main__":
    try:
        standalone(sys.argv[1])
    except IncompleteSnapshot as exc:
        print(f"INCOMPLETE snapshot: {exc}", file=sys.stderr)
        raise SystemExit(77)
    print("PASS snapshot, pause, resume, fork and guest state")
