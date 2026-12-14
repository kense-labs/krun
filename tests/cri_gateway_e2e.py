"""Run a real Linux image via the CRI v1 socket, with no platform-specific success criteria."""
import argparse
import hashlib
import io
import json
import os
from unittest.mock import patch
import shutil
import platform
import struct
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

from cri_soak_chaos import H2GrpcClient, pb_bytes, pb_fields, pb_int, pb_str, start_cri_daemon


def build_minimal_oci_tar(path: Path, tag: str) -> None:
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w") as ltf:
        payload = path.with_suffix(".elf").read_bytes()
        ti = tarfile.TarInfo("bin/hello")
        ti.size = len(payload)
        ti.mode = 0o755
        ltf.addfile(ti, io.BytesIO(payload))
        link = tarfile.TarInfo("bin/alias")
        link.type = tarfile.SYMTYPE
        link.linkname = "/bin/hello"
        ltf.addfile(link)
        sh_body = b"#!/bin/hello exec\n"
        sh_ti = tarfile.TarInfo("bin/entry.sh")
        sh_ti.size = len(sh_body)
        sh_ti.mode = 0o755
        ltf.addfile(sh_ti, io.BytesIO(sh_body))
    layer = layer_buf.getvalue()
    lhash = hashlib.sha256(layer).hexdigest()
    cfg = {
        "architecture": "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "amd64",
        "os": "linux",
        "config": {
            "Entrypoint": ["/bin/hello"],
            "WorkingDir": "/",
            "Env": ["PATH=/usr/local/bin:/usr/bin:/bin"],
        },
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{lhash}"]},
    }
    cfg_bytes = json.dumps(cfg).encode()
    chash = hashlib.sha256(cfg_bytes).hexdigest()
    manifest = [{"Config": f"{chash}.json", "RepoTags": [tag], "Layers": ["layer.tar"]}]
    man_bytes = json.dumps(manifest).encode()
    with tarfile.open(path, "w") as tf:
        for name, data in [(f"{chash}.json", cfg_bytes), ("layer.tar", layer), ("manifest.json", man_bytes)]:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))


def fields(data):
    return {i: value for i, _, value in pb_fields(data)}


def exit_only_stub(path):
    # Linux validates the ELF machine before launching a configured runner.
    if platform.system() == "Linux":
        machine, code = {
            "aarch64": (183, bytes.fromhex("a00480d2 a80b80d2 010000d4")),
            "x86_64": (62, bytes.fromhex("bf25000000 b83c000000 0f05")),
        }[platform.machine()]
        header = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 3,
                             machine, 1, 120, 64, 0, 0, 64, 56, 1, 0, 0, 0)
        size = 120 + len(code)
        segment = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, size, size, 4096)
        path.write_bytes(header + segment + code)
    else:
        path.write_text("#!/bin/sh\nexit 37\n")
    path.chmod(0o700)
    assert subprocess.run([path], timeout=2).returncode == 37


def stream_buffers(sock):
    from cri_soak_chaos import h2_frame, hpack_lit, recv_exact
    client = H2GrpcClient(sock)
    def send(kind,flags,sid,payload):
        client.s.sendall(h2_frame(kind,flags,sid,payload))
    def start(sid,method):
        headers = b"\x83\x86"+hpack_lit(":path","/runtime.v1.RuntimeService/"+method)+hpack_lit("content-type","application/grpc")
        send(1,0,sid,headers[:7])
        send(9,4,sid,headers[7:])
    def receive(requests):
        bodies = {sid:bytearray() for sid in requests}
        pending = set(requests)
        while pending:
            h = recv_exact(client.s,9)
            sid = int.from_bytes(h[5:],"big")
            payload = recv_exact(client.s,int.from_bytes(h[:3],"big"))
            if h[3] == 4 and not (h[4]&1):
                send(4,1,0,b"")
            elif h[3] == 0:
                bodies[sid].extend(payload)
            elif h[3] == 1 and h[4]&1:
                expected = requests[sid]
                code = expected if isinstance(expected,int) else 0
                assert b"grpc-status\x01"+str(code).encode() in payload,(sid,code,payload)
                if code == 0:
                    assert fields(bodies[sid][5:])[2] == b"krun" if expected=="Version" else 1 in fields(bodies[sid][5:])
                pending.remove(sid)
    try:
        streams = {sid:("Status" if sid%4==1 else "Version") for sid in range(1,65,2)}
        for sid,method in streams.items():
            start(sid,method)
            send(0,0,sid,b"\0\0")
        start(65,"Version")
        send(3,0,1,b"\0\0\0\x08")
        del streams[1]
        start(67,"Version")
        send(0,1,67,bytes(5))
        for sid in reversed(streams):
            send(0,1,sid,bytes(3))
        receive({**streams,65:8,67:"Version"})
        for sid,body,code in [(69,bytes(4),3),(71,bytes(6),3),(73,bytes(262145),8)]:
            start(sid,"Version")
            send(0,1,sid,body)
            receive({sid:code})
        start(75,"Version")
        send(0,0,75,b"\0"+struct.pack(">I",262139))
        send(0,1,75,pb_bytes(1,bytes(262135)))
        receive({75:"Version"})
        # Persistent RFC 7541 HPACK dynamic table across sequential RPCs (poll() roundtrips):
        # 0x44 = literal header with incremental indexing, indexed name #4 (:path).
        path_val = b"/runtime.v1.RuntimeService/Version"
        h_idx = b"\x83\x86\x44" + bytes([len(path_val)]) + path_val + hpack_lit("content-type","application/grpc")
        send(1,4,77,h_idx)
        send(0,1,77,bytes(5))
        receive({77:"Version"})
        # Dynamic table index 62 (0x80 | 62 = 0xbe) must survive across h2c_drain_ready turns.
        h_dyn = b"\x83\x86\xbe" + hpack_lit("content-type","application/grpc")
        send(1,4,79,h_dyn)
        send(0,1,79,bytes(5))
        receive({79:"Version"})
        # RFC 7540: HEADERS on stream_id=0 must close connection cleanly (PROTOCOL_ERROR).
        send(1,4,0,b"\x83\x86")
        try:
            assert client.s.recv(64) == b""
        except OSError:
            pass
        print("PASS CRI 32 interleaved streams, fragmented headers and DATA, reset, slot reuse, HPACK dyn table and 256 KiB limit")
    finally:
        client.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--krun", required=True)
    parser.add_argument("--guest-elf", type=Path, help="precompiled test executable for cross builds")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="cri-") as tmp:
        root = Path(tmp)
        src = root / "demo.c"
        src.write_text(r"""
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    FILE *resolver = fopen("/etc/resolv.conf", "r");
    char text[256] = {0};
    if (!resolver || !fread(text, 1, sizeof(text)-1, resolver) ||
        strcmp(text, "nameserver 10.43.0.2\nsearch demo.svc.cluster.local svc.cluster.local\noptions ndots:5\n")) return 98;
    fclose(resolver);
    char name[65] = {0};
    if (gethostname(name, sizeof(name)) || strcmp(name, "test-uts")) return 91;
    if (!getenv("HOSTNAME") || strcmp(getenv("HOSTNAME"), "test-uts")) return 92;
    if ((argc == 2 || (argc == 3 && !strcmp(argv[2], "/bin/entry.sh"))) && !strcmp(argv[1], "exec")) {
        FILE *in = fopen("/marker", "r");
        if (!in || fgetc(in) != 'X') return 93;
        fclose(in);
        puts("exec through knix");
        return 7;
    }
    if (fopen("/marker", "r")) return 94;
    if (fopen("/bin/new", "w") || fopen("/proc/new", "w") ||
        fopen("/dev/new", "w") || fopen("/sys/new", "w")) return 95;
    FILE *out = fopen("marker", "w");
    if (argc == 2 && !strcmp(argv[1], "readonly")) return out ? 96 : 42;
    if (!out || fputc('X', out) != 'X' || fclose(out)) return 97;
    puts("running through knix");
    fflush(stdout);
    if (argc == 2 && !strcmp(argv[1], "exit")) return 42;
    sleep(15);
    return 0;
}
""")
        if args.guest_elf:
            shutil.copyfile(args.guest_elf, root / "demo.elf")
        else:
            from _guest_elf import compile_static_linux_elf
            compile_static_linux_elf(src, root / "demo.elf")
        tag = "krun-demo:test"
        build_minimal_oci_tar(root / "demo.tar", tag)
        sock = str(root / "cri.sock")
        state = root / "state"
        subprocess.run([args.krun, "cri", "load", root / "demo.tar", "--tag", tag,
                        "--state-dir", state], check=True, timeout=10)
        meta = next((state / "images/meta").glob("*.json"))
        assert "rootfs_dir" not in json.loads(meta.read_text())
        state = state.rename(root / "relocated")
        # A process returning the expected exit status cannot prove packet delivery.
        stub = root/"exit-only"
        exit_only_stub(stub)
        with patch.dict(os.environ,KRUN_KNIX_BIN=str(stub)):
            offline,_ = start_cri_daemon(args.krun,sock,str(state))
        try:
            client = H2GrpcClient(sock)
            status,reply = client.call("/runtime.v1.RuntimeService/Status",b"")
            assert status==0
            conditions = [fields(v) for key,_,v in pb_fields(fields(reply)[1]) if key==1]
            assert {c[1]:c.get(2,0) for c in conditions}=={b"RuntimeReady":1,b"NetworkReady":0},conditions
            client.close()
        finally:
            offline.terminate()
            offline.wait(5)
        srv, _ = start_cri_daemon(args.krun, sock, str(state))
        try:
            client = H2GrpcClient(sock)

            def rpc(name, request=b"", expected=0):
                service = "ImageService" if name in ("ImageStatus", "ListImages") else "RuntimeService"
                status, data = client.call(f"/runtime.v1.{service}/{name}", request)
                assert status == expected, (name, status, expected, data)
                return fields(data)

            stream_buffers(sock)
            assert rpc("Version")[2] == b"krun"
            conditions = [fields(v) for key, _, v in pb_fields(rpc("Status")[1]) if key == 1]
            assert {c[1]: c.get(2, 0) for c in conditions} == {b"RuntimeReady": 1, b"NetworkReady": 1}, conditions
            assert not list(state.glob(".probe-*"))
            assert rpc("ListImages")[1]
            # Malformed nested filter protobuf MUST fail-closed (status 3), never bypass filter
            rpc("ListImages", pb_bytes(1, b"\x0a\xff\xff\xff"), expected=3)
            rpc("ListPodSandbox", pb_bytes(1, b"\x0a\xff\xff\xff"), expected=3)
            rpc("ListContainers", pb_bytes(1, b"\x0a\xff\xff\xff"), expected=3)
            # 64-char traversal ref_or_id must NOT probe outside images/meta/
            trav64 = ("../" * 20) + "abcd"
            assert len(trav64) == 64
            assert not rpc("ImageStatus", pb_bytes(1, pb_str(1, trav64)))
            assert rpc("ImageStatus", pb_bytes(1, pb_str(1, tag)))[1]
            assert not rpc("ImageStatus", pb_bytes(1, pb_str(1, "missing:image")))
            config = pb_bytes(1, pb_str(1, "demo") + pb_str(2, "uid") + pb_str(3, "default"))
            for invalid in ("x"*65, "pod\x00name"):
                rpc("RunPodSandbox", pb_bytes(1, config + pb_str(2, invalid)), expected=3)
            for bad_log_dir in ("/etc/shadow", "/tmp/../etc/shadow", "relative/logs"):
                rpc("RunPodSandbox", pb_bytes(1, config + pb_str(3, bad_log_dir)), expected=3)
            # 32-bit port varint truncation bypass (1<<32 | 80) MUST fail-closed
            rpc("RunPodSandbox", pb_bytes(1, config + pb_bytes(5, pb_int(2, (1 << 32) | 80))), expected=3)
            rpc("RunPodSandbox", pb_bytes(1, config + pb_bytes(5, pb_int(2, 80) + pb_int(3, 70000))), expected=3)
            config += pb_str(2, "test-uts") + pb_str(3, str(root / "logs"))
            for bad in (pb_str(1, "256.1.2.3"), pb_str(2, "x\nnameserver"), pb_str(3, "foo bar")):
                rpc("RunPodSandbox", pb_bytes(1, config + pb_bytes(4, bad)), expected=3)
            config += pb_bytes(4, pb_str(1, "10.43.0.2") + pb_str(2, "demo.svc.cluster.local") +
                               pb_str(2, "svc.cluster.local") + pb_str(3, "ndots:5"))
            sandbox = rpc("RunPodSandbox", pb_bytes(1, config))[1].decode()
            sid = pb_str(1, sandbox)

            base = pb_bytes(1, pb_str(1, "invalid")) + pb_bytes(2, pb_str(1, tag))
            uid = pb_bytes(5, pb_int(1, 405))
            group = pb_bytes(12, pb_int(1, 100))
            invalid = [pb_int(2, 1), pb_int(5, 1), pb_int(6, 1), pb_bytes(7, b"x"),
                       pb_bytes(11, b"user"), pb_int(12, 1), group, uid + uid,
                       pb_bytes(5, pb_int(1, 1 << 31)), uid + pb_str(6, "root"),
                       pb_str(6, "root:0"), uid + group + group]
            for wire in [pb_bytes(14, pb_bytes(2, pb_int(7, 1))),
                         *(pb_bytes(15, pb_bytes(2, bad)) for bad in invalid),
                         pb_str(11, "../../../../etc/shadow"),
                         pb_str(11, "/etc/shadow")]:
                rpc("CreateContainer", sid + pb_bytes(2, base + wire) + pb_bytes(3, config), 3)
            assert not rpc("ListContainers")

            def create(name, mode):
                cc = pb_bytes(1, pb_str(1, name)) + pb_bytes(2, pb_str(1, tag))
                cc += pb_str(4, mode) + pb_str(11, name + ".log")
                if mode == "readonly":
                    cc += pb_bytes(15, pb_bytes(2, pb_int(7, 1) + pb_bytes(5, b"") +
                                                pb_bytes(12, b"") + pb_int(11, 1)))
                cid = rpc("CreateContainer", sid + pb_bytes(2, cc) + pb_bytes(3, config))[1].decode()
                if mode == "readonly":
                    stored = json.loads((state / "containers_meta" / (cid + ".json")).read_bytes())
                    assert stored["user_spec"] == "0:0" and stored["readonly_rootfs"]
                assert fields(rpc("ContainerStatus", pb_str(1, cid))[1])[1].decode() == cid
                return pb_str(1, cid)

            main_id = create("main", "wait")
            # Read failure is never evidence of removal.
            meta = state / "sandboxes" / (sandbox + ".json")
            raw = meta.read_bytes()
            meta.write_bytes(b"{")
            rpc("ListPodSandbox", expected=13)
            rpc("PodSandboxStatus", sid, 13)
            rpc("RemovePodSandbox", sid, 13)
            assert meta.exists()
            meta.write_bytes(raw)
            child_meta = next((state / "containers_meta").glob("*.json"))
            raw = child_meta.read_bytes()
            child_meta.write_bytes(b"{")
            rpc("ListContainers", expected=13)
            rpc("ContainerStatus", main_id, 13)
            rpc("RemovePodSandbox", sid, 13)
            assert meta.exists() and child_meta.exists()
            child_meta.write_bytes(raw)
            rpc("StartContainer", main_id)
            log = root / "logs/main.log"
            for _ in range(250):
                if log.exists() and "running through knix" in log.read_text():
                    break
                time.sleep(.02)
            else:
                raise AssertionError((log.read_text() if log.exists() else "no logs",
                                      fields(rpc("ContainerStatus", main_id)[1])))
            assert fields(rpc("ContainerStatus", main_id)[1])[3] == 1
            result = rpc("ExecSync", main_id + pb_str(2, "/bin/alias") + pb_str(2, "exec") + pb_int(3, 3))
            assert result[1] == b"exec through knix\n" and result[3] == 7, result
            sh_res = rpc("ExecSync", main_id + pb_str(2, "/bin/entry.sh") + pb_int(3, 3))
            assert sh_res[1] == b"exec through knix\n" and sh_res[3] == 7, sh_res
            children = [create("second", "exit"), create("sealed", "readonly")]
            for child in children:
                rpc("StartContainer", child)
                for _ in range(100):
                    status = fields(rpc("ContainerStatus", child)[1])
                    if status.get(3) == 2:
                        break
                    time.sleep(.02)
                assert status.get(7) == 42, status
            rpc("StopContainer", main_id + pb_int(2, 1))
            assert fields(rpc("ContainerStatus", main_id)[1])[3] == 2
            for container in [*children, main_id]:
                rpc("RemoveContainer", container)
                rpc("RemoveContainer", container)
                rpc("ContainerStatus", container, 5)
            rpc("StopPodSandbox", sid)
            rpc("RemovePodSandbox", sid)
            assert not rpc("ListContainers") and not rpc("ListPodSandbox")
            assert not list((state / "containers").iterdir())
            print("PASS CRI v1 sandbox hostname, private root, readonly grants, logs, exec, exit and removal")
        finally:
            srv.terminate()
            try:
                srv.wait(3)
            except subprocess.TimeoutExpired:
                srv.kill()
                srv.wait()


if __name__ == "__main__":
    main()
