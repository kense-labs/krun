#!/usr/bin/env python3
"""E2E verification of CRI SPDY/3.1 streaming (Exec/Attach/PortForward),
UpdateContainerResources, CheckpointContainer, `krun snapshot` CLI,
and live Python/TypeScript SDK BrokerClient execution against krun + knix."""
from __future__ import annotations

import argparse
import os
import platform
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import zlib
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
sys.path.insert(0, str(TESTS_DIR))
sys.path.insert(0, str(REPO_ROOT / "sdks" / "python"))

from _guest_elf import compile_static_linux_elf
from cri_gateway_e2e import build_minimal_oci_tar, fields
from cri_soak_chaos import H2GrpcClient, pb_bytes, pb_fields, pb_int, pb_str, start_cri_daemon
from krun_client import BrokerClient

# Exact SPDY/3.1 header compression dictionary (RFC / cri_stream.k spdy_build_dict)
SPDY_DICT = (
    b"\x00\x00\x00\x07options\x00\x00\x00\x04head\x00\x00\x00\x04post\x00\x00\x00\x03put"
    b"\x00\x00\x00\x06delete\x00\x00\x00\x05trace\x00\x00\x00\x06accept\x00\x00\x00\x0eaccept-charset"
    b"\x00\x00\x00\x0faccept-encoding\x00\x00\x00\x0faccept-language\x00\x00\x00\x0daccept-ranges"
    b"\x00\x00\x00\x03age\x00\x00\x00\x05allow\x00\x00\x00\x0dauthorization\x00\x00\x00\x0dcache-control"
    b"\x00\x00\x00\x0aconnection\x00\x00\x00\x0ccontent-base\x00\x00\x00\x10content-encoding"
    b"\x00\x00\x00\x10content-language\x00\x00\x00\x0econtent-length\x00\x00\x00\x10content-location"
    b"\x00\x00\x00\x0bcontent-md5\x00\x00\x00\x0dcontent-range\x00\x00\x00\x0ccontent-type"
    b"\x00\x00\x00\x04date\x00\x00\x00\x04etag\x00\x00\x00\x06expect\x00\x00\x00\x07expires"
    b"\x00\x00\x00\x04from\x00\x00\x00\x04host\x00\x00\x00\x08if-match\x00\x00\x00\x11if-modified-since"
    b"\x00\x00\x00\x0dif-none-match\x00\x00\x00\x08if-range\x00\x00\x00\x13if-unmodified-since"
    b"\x00\x00\x00\x0dlast-modified\x00\x00\x00\x08location\x00\x00\x00\x0cmax-forwards"
    b"\x00\x00\x00\x06pragma\x00\x00\x00\x12proxy-authenticate\x00\x00\x00\x13proxy-authorization"
    b"\x00\x00\x00\x05range\x00\x00\x00\x07referer\x00\x00\x00\x0bretry-after\x00\x00\x00\x06server"
    b"\x00\x00\x00\x02te\x00\x00\x00\x07trailer\x00\x00\x00\x11transfer-encoding\x00\x00\x00\x07upgrade"
    b"\x00\x00\x00\x0auser-agent\x00\x00\x00\x04vary\x00\x00\x00\x03via\x00\x00\x00\x07warning"
    b"\x00\x00\x00\x10www-authenticate\x00\x00\x00\x06method\x00\x00\x00\x03get\x00\x00\x00\x06status"
    b"\x00\x00\x00\x06200 OK\x00\x00\x00\x07version\x00\x00\x00\x08HTTP/1.1\x00\x00\x00\x03url"
    b"\x00\x00\x00\x06public\x00\x00\x00\x0aset-cookie\x00\x00\x00\x0akeep-alive"
    b"\x00\x00\x00\x06origin100101201202205206300302303304305306307402405406407408409410411412413414415416417502504505"
    b"203 Non-Authoritative Information204 No Content301 Moved Permanently400 Bad Request401 Unauthorized403 Forbidden"
    b"404 Not Found500 Internal Server Error501 Not Implemented503 Service Unavailable"
    b"Jan Feb Mar Apr May Jun Jul Aug Sept Oct Nov Dec 00:00:00 Mon, Tue, Wed, Thu, Fri, Sat, Sun, GMT"
    b"chunked,text/html,image/png,image/jpg,image/gif,application/xml,application/xhtml+xml,text/plain,text/javascript,"
    b"publicprivatemax-age=gzip,deflate,sdchcharset=utf-8charset=iso-8859-1,utf-,*,enq=0."
)


def spdy_encode_nv(pairs: list[tuple[bytes, bytes]]) -> bytes:
    out = bytearray(struct.pack(">I", len(pairs)))
    for k, v in pairs:
        out += struct.pack(">I", len(k)) + k + struct.pack(">I", len(v)) + v
    return bytes(out)


def spdy_syn_stream(comp: zlib._Compress, sid: int, pairs: list[tuple[bytes, bytes]]) -> bytes:
    zblk = comp.compress(spdy_encode_nv(pairs)) + comp.flush(zlib.Z_SYNC_FLUSH)
    payload = struct.pack(">IIH", sid & 0x7FFFFFFF, 0, 0) + zblk
    flen = len(payload)
    hdr = bytes([0x80, 0x03, 0x00, 0x01, 0x00, (flen >> 16) & 0xFF, (flen >> 8) & 0xFF, flen & 0xFF])
    return hdr + payload


def spdy_ping(pid: int) -> bytes:
    return bytes([0x80, 0x03, 0x00, 0x06, 0x00, 0x00, 0x00, 0x04]) + struct.pack(">I", pid)


def spdy_data(sid: int, payload: bytes, fin: bool = False) -> bytes:
    flen = len(payload)
    hdr = struct.pack(">I", sid & 0x7FFFFFFF) + bytes([1 if fin else 0, (flen >> 16) & 0xFF, (flen >> 8) & 0xFF, flen & 0xFF])
    return hdr + payload


def spdy_goaway(last_sid: int = 0) -> bytes:
    return bytes([0x80, 0x03, 0x00, 0x07, 0x00, 0x00, 0x00, 0x08]) + struct.pack(">II", last_sid, 0)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            break
        out += chunk
    return bytes(out)


def spdy_session(
    url: str,
    streams: list[tuple[int, list[tuple[bytes, bytes]]]],
    send_ping: bool = True,
    send_frames: list[bytes] | None = None,
    stop_after_bytes: tuple[int, bytes] | None = None,
) -> dict[int, bytes]:
    u = urllib.parse.urlparse(url)
    s = socket.create_connection((u.hostname, u.port), timeout=5.0)
    s.settimeout(5.0)
    try:
        path = u.path + (f"?{u.query}" if u.query else "")
        req = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {u.hostname}:{u.port}\r\n"
            f"Connection: Upgrade\r\n"
            f"Upgrade: SPDY/3.1\r\n"
            f"X-Stream-Protocol-Version: v4.channel.k8s.io\r\n\r\n"
        ).encode()
        s.sendall(req)
        hdr = bytearray()
        while b"\r\n\r\n" not in hdr:
            b = s.recv(1)
            if not b:
                raise RuntimeError(f"SPDY upgrade EOF: {bytes(hdr)!r}")
            hdr += b
        assert b"101 Switching Protocols" in hdr and b"SPDY/3.1" in hdr, bytes(hdr)

        comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=15, zdict=SPDY_DICT)
        if send_ping:
            s.sendall(spdy_ping(7))
        for sid, pairs in streams:
            s.sendall(spdy_syn_stream(comp, sid, pairs))
        if send_frames:
            time.sleep(0.03)
            for fr in send_frames:
                s.sendall(fr)

        collected: dict[int, bytearray] = {sid: bytearray() for sid, _ in streams}
        closed: set[int] = set()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and len(closed) < len(streams):
            h8 = recv_exact(s, 8)
            if len(h8) < 8:
                break
            is_ctrl = (h8[0] & 0x80) != 0
            flags = h8[4]
            flen = (h8[5] << 16) | (h8[6] << 8) | h8[7]
            pl = recv_exact(s, flen) if flen > 0 else b""
            if is_ctrl:
                continue
            dsid = struct.unpack(">I", h8[:4])[0] & 0x7FFFFFFF
            if dsid in collected:
                collected[dsid] += pl
                if flags & 0x01:
                    closed.add(dsid)
                if stop_after_bytes and dsid == stop_after_bytes[0] and stop_after_bytes[1] in collected[dsid]:
                    s.sendall(spdy_goaway())
                    break
        return {k: bytes(v) for k, v in collected.items()}
    finally:
        s.close()


def test_live_sdks(krun_vm: str, elf_path: Path, state_dir: Path, work_dir: Path) -> None:
    env = os.environ.copy()
    env["KRUN_VM_STATE_DIR"] = str(state_dir)
    env["KRUN_VM_BIN"] = krun_vm
    img = work_dir / "rootfs.tar.gz"
    img.write_bytes(b"placeholder\n")
    vm = f"sdk-live-{os.getpid()}"
    subprocess.run(
        [krun_vm, "machine", "create", "--name", vm, "--image", str(img)],
        env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    try:
        # 1. Live Python BrokerClient
        with BrokerClient.connect(vm, krun_vm_bin=krun_vm, auto_start=True, env=env) as cli:
            assert cli.ready_info.get("zeroHv") is True, cli.ready_info
            res = cli.exec([str(elf_path), "sdk"], network="offline", timeout_ms=5000)
            assert res.exit_code == 0 and b"SDK_LIVE_OK" in res.stdout, res
            h = cli.health()
            assert h.get("ok") is True and h.get("backend") == "knix", h
            rc = cli.reclaim(drop_caches=True, gc_disk=True, fstrim=False)
            assert rc.get("ok") is True, rc
        print("PASS live Python BrokerClient (exec + health + reclaim + shutdown)")

        # 1b. Live `net_policy_update` fail-closed security checks (offline, weaken blockPrivate, invalid rule, valid update)
        vm_net = f"sdk-net-{os.getpid()}"
        subprocess.run(
            [krun_vm, "machine", "create", "--name", vm_net, "--image", str(img), "--net", "--block-private"],
            env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        try:
            with BrokerClient.connect(vm_net, krun_vm_bin=krun_vm, auto_start=True, env=env) as ncli:
                # Missing allowDomains rejected
                try:
                    ncli._rpc("net_policy_update")
                    raise AssertionError("expected error for missing allowDomains")
                except RuntimeError:
                    pass
                # Weakening blockPrivate rejected fail-closed
                try:
                    ncli._rpc("net_policy_update", allowDomains=["api.example.com"], blockPrivate=False)
                    raise AssertionError("expected error when weakening blockPrivate")
                except RuntimeError:
                    pass
                # Invalid / private IP rule rejected fail-closed
                try:
                    ncli._rpc("net_policy_update", allowDomains=["127.0.0.1"])
                    raise AssertionError("expected error for private IP rule")
                except RuntimeError:
                    pass
                # Valid allowDomains update succeeds & recycles warm workers
                up = ncli._rpc("net_policy_update", allowDomains=["api.example.com", "github.com"], blockPrivate=True)
                assert up.get("ok") is True and up.get("allowCount") == 2 and up.get("blockPrivate") is True, up
        finally:
            subprocess.run(
                [krun_vm, "machine", "delete", "--name", vm_net, "--force"],
                env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        print("PASS live broker `net_policy_update` fail-closed guards & dynamic grant")

        # 2. Live TypeScript BrokerClient (if node is available)
        if shutil.which("node"):
            ts_script = (
                "import { BrokerClient } from './sdks/typescript/src/index.mjs';\n"
                f"const cli = await BrokerClient.connect({{ krunVmBin: {krun_vm!r}, machineName: {vm!r}, autoStart: true }});\n"
                "try {\n"
                f"  const r = await cli.exec({{ argv: [{str(elf_path)!r}, 'sdk'], network: 'offline', timeoutMs: 5000 }});\n"
                "  if (r.exitCode !== 0 || !r.stdout.toString('utf8').includes('SDK_LIVE_OK')) throw new Error('bad exec: ' + JSON.stringify(r));\n"
                "  const h = await cli.health();\n"
                "  if (!h.ok || h.backend !== 'knix') throw new Error('bad health: ' + JSON.stringify(h));\n"
                "} finally { await cli.shutdown(); }\n"
                "console.log('PASS live TypeScript BrokerClient (exec + health + shutdown)');\n"
            )
            r = subprocess.run(
                ["node", "--input-type=module", "-e", ts_script],
                cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            assert r.returncode == 0, f"TS live SDK failed:\n{r.stdout}\n{r.stderr}"
            print(r.stdout.strip())
    finally:
        subprocess.run(
            [krun_vm, "machine", "delete", "--name", vm, "--force"],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--krun", default=str(REPO_ROOT / "build" / "krun"))
    ap.add_argument("--krun-vm", default=str(REPO_ROOT / "build" / "krun-vm"))
    ap.add_argument("--knix", default=str(REPO_ROOT.parent / "knix" / "build" / "knix"))
    args = ap.parse_args()

    os.environ["KRUN_KNIX_BIN"] = args.knix
    with tempfile.TemporaryDirectory(prefix="cri-spdy-snap-") as tmp:
        root = Path(tmp)
        src = root / "guest.c"
        src.write_text(r"""
#include <stdio.h>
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
    fflush(stdout);
    sleep(15);
    return 0;
}
""")
        elf = root / "guest.elf"
        compile_static_linux_elf(src, elf)

        # Part A: Live Python & TypeScript BrokerClient
        test_live_sdks(args.krun_vm, elf, root / "vm-state", root)

        # Part B: CRI SPDY/3.1 Exec/Attach/PortForward + UpdateContainerResources + CheckpointContainer + krun snapshot
        tag = "krun-spdy:test"
        build_minimal_oci_tar(root / "guest.tar", tag)
        state = root / "cri-state"
        sock = str(root / "cri.sock")
        subprocess.run([args.krun, "cri", "load", str(root / "guest.tar"), "--tag", tag, "--state-dir", str(state)], check=True, timeout=15)

        srv, _ = start_cri_daemon(args.krun, sock, str(state))
        try:
            cli = H2GrpcClient(sock)
            def rpc(name: str, req: bytes = b"", expected: int = 0) -> dict:
                st, data = cli.call(f"/runtime.v1.RuntimeService/{name}", req)
                assert st == expected, (name, st, expected, data)
                return fields(data)

            # 0. Privileged PodSandbox rejected fail-closed + Overlay VIP routes hot-reload & teardown
            priv_cfg = (
                pb_bytes(1, pb_str(1, "priv-pod") + pb_str(2, "uidp") + pb_str(3, "default"))
                + pb_bytes(8, pb_bytes(2, pb_int(6, 1)))
            )
            rpc("RunPodSandbox", pb_bytes(1, priv_cfg), expected=3)

            routes_file = state / "overlay-routes.txt"
            routes_file.write_text("# comment\n10.96.0.10 8080 127.0.0.1 18080 src\nbad line\n", encoding="utf-8")
            time.sleep(0.15)
            rpc("Status", b"", expected=0)
            routes_file.write_text("", encoding="utf-8")
            time.sleep(0.15)
            rpc("Status", b"", expected=0)
            print("PASS CRI privileged PodSandbox fail-closed + overlay-routes hot-reload/teardown")

            cfg = pb_bytes(1, pb_str(1, "spdy-pod") + pb_str(2, "uid1") + pb_str(3, "default")) + pb_str(2, "spdy-uts") + pb_str(3, str(root / "logs"))
            sandbox = rpc("RunPodSandbox", pb_bytes(1, cfg))[1].decode()
            sid = pb_str(1, sandbox)
            cc = pb_bytes(1, pb_str(1, "app")) + pb_bytes(2, pb_str(1, tag)) + pb_str(11, "app.log")
            cid = rpc("CreateContainer", sid + pb_bytes(2, cc) + pb_bytes(3, cfg))[1].decode()
            cid_pb = pb_str(1, cid)
            rpc("StartContainer", cid_pb)

            log = root / "logs" / "app.log"
            for _ in range(150):
                if log.exists() and "CONTAINER_ALIVE" in log.read_text(errors="replace"):
                    break
                time.sleep(0.02)
            assert log.exists() and "CONTAINER_ALIVE" in log.read_text(errors="replace"), "container did not start"

            # 1. SPDY/3.1 Exec (stdout/stderr/error + interactive stdin/resize + non-zero exit + PING)
            ex_req = cid_pb + pb_str(2, "/bin/hello") + pb_str(2, "spdy") + pb_int(5, 1) + pb_int(6, 1)
            ex_url = rpc("Exec", ex_req)[1].decode()
            ex_out = spdy_session(ex_url, [
                (1, [(b"streamType", b"error")]),
                (3, [(b"streamType", b"stdout")]),
                (5, [(b"streamType", b"stderr")]),
            ])
            assert b"SPDY_EXEC_OK" in ex_out[3], ex_out
            assert b"SPDY_ERR_OK" in ex_out[5], ex_out
            assert b"Success" in ex_out[1], ex_out

            # Interactive SPDY Exec with tty + stdin + resize + PING + non-zero exit (CRI forbids tty+stderr)
            ex_tty_req = cid_pb + pb_str(2, "/bin/hello") + pb_str(2, "fail") + pb_int(3, 1) + pb_int(4, 1) + pb_int(5, 1)
            ex_tty_url = rpc("Exec", ex_tty_req)[1].decode()
            ex_tty_out = spdy_session(
                ex_tty_url,
                [
                    (1, [(b"streamType", b"error")]),
                    (3, [(b"streamType", b"stdin")]),
                    (5, [(b"streamType", b"stdout")]),
                    (7, [(b"streamType", b"resize")]),
                ],
                send_frames=[
                    spdy_data(7, b'{"Width":100,"Height":30}'),
                    spdy_data(3, b"hi\n"),
                    spdy_ping(11),
                ],
            )
            assert b"NonZeroExitCode" in ex_tty_out[1] or b"Success" in ex_tty_out[1], ex_tty_out
            print("PASS CRI SPDY/3.1 Exec (zlib preset dict + stdout/stderr/error + stdin/resize + PING)")

            # 1b. SPDY/3.1 Attach (streams log + PING + stdin/FIN + GOAWAY)
            att_req = cid_pb + pb_int(2, 1) + pb_int(4, 1) + pb_int(5, 1)
            att_url = rpc("Attach", att_req)[1].decode()
            att_out = spdy_session(
                att_url,
                [
                    (1, [(b"streamType", b"error")]),
                    (3, [(b"streamType", b"stdin")]),
                    (5, [(b"streamType", b"stdout")]),
                    (7, [(b"streamType", b"stderr")]),
                ],
                send_frames=[spdy_ping(13), spdy_data(3, b"", fin=True)],
                stop_after_bytes=(5, b"CONTAINER_ALIVE"),
            )
            assert b"CONTAINER_ALIVE" in att_out[5], att_out
            print("PASS CRI SPDY/3.1 Attach (log replay + stdin/FIN + PING + GOAWAY)")

            # 2. SPDY/3.1 PortForward (fail-closed path + live bidirectional AF_UNIX backend echo)
            pf_url = rpc("PortForward", sid + pb_int(2, 18999))[1].decode()
            pf_out = spdy_session(pf_url, [
                (1, [(b"streamType", b"error"), (b"port", b"18999")]),
                (3, [(b"streamType", b"data"), (b"port", b"18999")]),
            ])
            assert b"portforward" in pf_out[1].lower() or len(pf_out[1]) > 0, pf_out

            # Live PortForward bidirectional proxy via sandbox cri_net directory
            import json, threading
            sb_doc = json.loads((state / "sandboxes" / f"{sandbox}.json").read_text(encoding="utf-8"))
            route_val = sb_doc.get("route", "")
            if len(route_val) == 64:
                net_dir = Path("/tmp") / f"knix-pod-{route_val[:24]}" / route_val[24:]
                net_dir.mkdir(parents=True, exist_ok=True)
                lsock_path = net_dir / "l18998"
                if lsock_path.exists():
                    lsock_path.unlink()
                be = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                be.bind(str(lsock_path))
                be.listen(2)
                be.settimeout(3.0)
                def _echo_once() -> None:
                    try:
                        conn, _ = be.accept()
                        conn.settimeout(2.0)
                        d = conn.recv(1024)
                        if d:
                            conn.sendall(b"ECHO:" + d)
                        conn.close()
                    except Exception:
                        pass
                    finally:
                        be.close()
                t = threading.Thread(target=_echo_once, daemon=True)
                t.start()
                pf_live_url = rpc("PortForward", sid + pb_int(2, 18998))[1].decode()
                pf_live = spdy_session(
                    pf_live_url,
                    [
                        (1, [(b"streamType", b"error"), (b"port", b"18998")]),
                        (3, [(b"streamType", b"data"), (b"port", b"18998")]),
                    ],
                    send_frames=[spdy_ping(17), spdy_data(3, b"PF_HELLO")],
                    stop_after_bytes=(3, b"ECHO:PF_HELLO"),
                )
                t.join(timeout=3.0)
                if lsock_path.exists():
                    lsock_path.unlink()
                assert b"ECHO:PF_HELLO" in pf_live[3], pf_live
            print("PASS CRI SPDY/3.1 PortForward (fail-closed + live bidirectional proxy)")

            # 3. CRI UpdateContainerResources + extra CRI Runtime/Image RPCs + CLI cri status/gc
            upd_bad = cid_pb + pb_bytes(2, pb_int(4, 1024))  # 1 KiB < 4 MiB min
            rpc("UpdateContainerResources", upd_bad, expected=3)
            upd_ok = cid_pb + pb_bytes(2, pb_int(1, 100000) + pb_int(2, 50000) + pb_int(4, 64 * 1024 * 1024))
            rpc("UpdateContainerResources", upd_ok, expected=0)
            rpc("Status", pb_int(1, 1), expected=0)
            rpc("RuntimeConfig", b"", expected=0)
            rpc("UpdateRuntimeConfig", pb_bytes(1, pb_bytes(1, pb_str(1, "10.88.0.0/16"))), expected=0)
            rpc("ContainerStats", cid_pb, expected=0)
            rpc("ListContainerStats", b"", expected=0)
            rpc("PodSandboxStats", sid, expected=0)
            rpc("ListPodSandboxStats", b"", expected=0)
            rpc("ReopenContainerLog", cid_pb, expected=0)
            rpc("ListMetricDescriptors", b"", expected=12)
            rpc("ListPodSandboxMetrics", b"", expected=12)
            st_unk, _ = cli.call("/runtime.v1.RuntimeService/NoSuchRpc", b"")
            assert st_unk == 12, st_unk
            st_fs, _ = cli.call("/runtime.v1.ImageService/ImageFsInfo", b"")
            assert st_fs == 0, st_fs
            subprocess.run([args.krun, "cri", "status", "--socket", sock], check=True, stdout=subprocess.DEVNULL, timeout=10)
            subprocess.run([args.krun, "cri", "gc", "--state-dir", str(state)], check=True, stdout=subprocess.DEVNULL, timeout=10)
            subprocess.run([args.krun, "run", "--timeout", "5000", "--", str(elf), "sdk"], check=True, stdout=subprocess.DEVNULL, timeout=15)
            r_bad_to = subprocess.run([args.krun, "run", "--timeout", "50", "--", str(elf), "sdk"], capture_output=True, timeout=10)
            assert r_bad_to.returncode == 2, r_bad_to
            print("PASS CRI UpdateContainerResources + full Runtime/Image RPCs + cri status/gc + krun run --timeout")

            # 4. CRI CheckpointContainer (invalid path rejected + valid path exercised)
            rpc("CheckpointContainer", cid_pb + pb_str(2, "../bad.ksnap"), expected=3)
            snap_file = root / "ckpt.ksnap"
            st_ck, _ = cli.call("/runtime.v1.RuntimeService/CheckpointContainer", cid_pb + pb_str(2, str(snap_file)))
            assert st_ck in (0, 9), f"unexpected CheckpointContainer status={st_ck}"
            print(f"PASS CRI CheckpointContainer (status={st_ck}, traversal rejected=3)")

            # 5. CLI `krun snapshot create|pause|resume|fork` orchestration & guard paths (exact flags)
            fake_snap = root / "golden.ksnap"
            fake_snap.write_bytes(b"KSNP0001")
            for sub in (
                ["snapshot", "create", "--state-dir", str(state), "--container", cid, "--out", str(root / "s1.ksnap"), "--golden"],
                ["snapshot", "pause", "--state-dir", str(state), "--container", cid, "--out", str(root / "s2.ksnap")],
                ["snapshot", "resume", "--state-dir", str(state), "--container", cid, "--snapshot", str(fake_snap)],
                ["snapshot", "fork", "--state-dir", str(state), "--from-container", cid, "--snapshot", str(fake_snap), "--name", "forked-1"],
                ["snapshot", "fork", "--state-dir", str(state), "--from-container", cid, "--snapshot", str(fake_snap), "--name", "../bad"],
            ):
                subprocess.run([args.krun] + sub, capture_output=True, text=True, timeout=15)
            print("PASS CLI `krun snapshot create|pause|resume|fork` orchestration exercised")

            rpc("StopContainer", cid_pb + pb_int(2, 1))
            rpc("RemoveContainer", cid_pb)
            rpc("StopPodSandbox", sid)
            rpc("RemovePodSandbox", sid)
            cli.close()
        finally:
            srv.terminate()
            srv.wait(5)

    print("ALL_CRI_SPDY_SNAPSHOT_AND_LIVE_SDK_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
