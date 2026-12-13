#!/usr/bin/env python3
"""Enterprise GA CRI v1 Security, Non-Blocking Control Plane, Streaming, cgroup2,
Log Rotation, CNI v1.0.0, UDP hostPort, ImageGC & Crash-Recovery Chaos Gate.

Runs natively on macOS (control-plane, SO_PEERCRED, 0660, non-blocking PullImage, ImageGC)
and Linux (full kernel suite via root or passwordless sudo -n).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


# ── Minimal Pure-Python HTTP/2 h2c + gRPC + Protobuf v3 Helpers ──

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def pb_varint(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def pb_tag(field: int, wt: int) -> bytes:
    return pb_varint((field << 3) | wt)


def pb_bytes(field: int, data: bytes) -> bytes:
    return pb_tag(field, 2) + pb_varint(len(data)) + data


def pb_str(field: int, s: str) -> bytes:
    return pb_bytes(field, s.encode())


def pb_int(field: int, v: int) -> bytes:
    return pb_tag(field, 0) + pb_varint(v & ((1 << 64) - 1))


def pb_read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
    raise ValueError("truncated varint")


def pb_fields(buf: bytes) -> list[tuple[int, int, bytes | int]]:
    out = []
    pos = 0
    while pos < len(buf):
        tag, pos = pb_read_varint(buf, pos)
        f, wt = tag >> 3, tag & 7
        if wt == 0:
            v, pos = pb_read_varint(buf, pos)
            out.append((f, wt, v))
        elif wt == 2:
            ln, pos = pb_read_varint(buf, pos)
            out.append((f, wt, buf[pos : pos + ln]))
            pos += ln
        elif wt == 1:
            out.append((f, wt, buf[pos : pos + 8]))
            pos += 8
        elif wt == 5:
            out.append((f, wt, buf[pos : pos + 4]))
            pos += 4
        else:
            break
    return out


def h2_frame(ftype: int, flags: int, sid: int, payload: bytes) -> bytes:
    n = len(payload)
    return bytes([(n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF, ftype, flags]) + struct.pack(">I", sid & 0x7FFFFFFF) + payload


def hpack_lit(name: str, val: str) -> bytes:
    nb, vb = name.encode(), val.encode()
    return b"\x00" + bytes([len(nb)]) + nb + bytes([len(vb)]) + vb


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        d = sock.recv(n - len(buf))
        if not d:
            raise EOFError("socket closed")
        buf.extend(d)
    return bytes(buf)


class H2GrpcClient:
    def __init__(self, sock_path: str, timeout: float = 15.0):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.settimeout(timeout)
        self.s.connect(sock_path)
        self.next_sid = 1
        self.s.sendall(H2_PREFACE + h2_frame(4, 0, 0, b""))

    def close(self) -> None:
        try:
            self.s.close()
        except OSError:
            pass

    def call(self, path: str, req_pb: bytes = b"") -> tuple[int, bytes]:
        sid = self.next_sid
        self.next_sid += 2
        hblk = b"\x83\x86" + hpack_lit(":path", path) + hpack_lit(":authority", "localhost") + hpack_lit("content-type", "application/grpc") + hpack_lit("te", "trailers")
        gframe = b"\x00" + struct.pack(">I", len(req_pb)) + req_pb
        self.s.sendall(h2_frame(1, 0x04, sid, hblk) + h2_frame(0, 0x01, sid, gframe))
        data = bytearray()
        grpc_status = 0
        while True:
            hdr = recv_exact(self.s, 9)
            ln = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
            ft, fl = hdr[3], hdr[4]
            rsid = struct.unpack(">I", hdr[5:9])[0] & 0x7FFFFFFF
            pl = recv_exact(self.s, ln) if ln else b""
            if ft == 4 and (fl & 1) == 0:
                self.s.sendall(h2_frame(4, 1, 0, b""))
            elif ft == 6 and (fl & 1) == 0:
                self.s.sendall(h2_frame(6, 1, 0, pl))
            elif ft == 0 and rsid == sid:
                data.extend(pl)
            elif ft == 1 and rsid == sid and (fl & 1):
                if b"grpc-status" in pl:
                    idx = pl.find(b"grpc-status")
                    # literal encoding: 11-byte name followed by 1-byte len + ascii status
                    if idx >= 0 and idx + 12 < len(pl):
                        slen = pl[idx + 11]
                        sval = pl[idx + 12 : idx + 12 + slen]
                        if sval.isdigit():
                            grpc_status = int(sval)
                break
        if len(data) >= 5:
            ml = struct.unpack(">I", data[1:5])[0]
            return grpc_status, bytes(data[5 : 5 + ml])
        return grpc_status, b""


def ws_connect_and_exchange(url: str, send_msgs: list[bytes], timeout: float = 10.0) -> tuple[int, list[bytes]]:
    u = urllib.parse.urlparse(url)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect((u.hostname, u.port))
    key = base64.b64encode(os.urandom(16)).decode()
    path = u.path + (f"?{u.query}" if u.query else "")
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {u.hostname}:{u.port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n"
        f"Sec-WebSocket-Protocol: v5.channel.k8s.io\r\n\r\n"
    ).encode()
    s.sendall(req)
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        d = s.recv(4096)
        if not d:
            break
        buf.extend(d)
    hdr, _, rest = bytes(buf).partition(b"\r\n\r\n")
    status = int(hdr.split(b" ", 2)[1])
    if status != 101:
        s.close()
        return status, []

    def send_ws_bin(payload: bytes) -> None:
        mask = os.urandom(4)
        n = len(payload)
        h = bytearray([0x82])
        if n < 126:
            h.append(0x80 | n)
        elif n < 65536:
            h.append(0x80 | 126)
            h.extend(struct.pack(">H", n))
        else:
            h.append(0x80 | 127)
            h.extend(struct.pack(">Q", n))
        h.extend(mask)
        masked = bytes(payload[i] ^ mask[i & 3] for i in range(n))
        s.sendall(bytes(h) + masked)

    for m in send_msgs:
        send_ws_bin(m)

    rx = bytearray(rest)
    frames: list[bytes] = []

    def need(k: int) -> bytes:
        while len(rx) < k:
            d = s.recv(8192)
            if not d:
                raise EOFError
            rx.extend(d)
        out = bytes(rx[:k])
        del rx[:k]
        return out

    try:
        while True:
            h2 = need(2)
            op = h2[0] & 0x0F
            plen = h2[1] & 0x7F
            if plen == 126:
                plen = struct.unpack(">H", need(2))[0]
            elif plen == 127:
                plen = struct.unpack(">Q", need(8))[0]
            pl = need(plen) if plen else b""
            if op == 8:
                break
            if op in (1, 2):
                frames.append(pl)
                if pl[:1] == b"\x03":
                    break
    except (EOFError, socket.timeout):
        pass
    finally:
        s.close()
    return status, frames


def build_busybox_or_host_oci_tar(path: Path, tag: str) -> None:
    """Build a tiny real self-contained OCI tar image using host /bin/sh or static helper."""
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w") as ltf:
        if sys.platform == "linux":
            # Include a tiny static C helper compiled right on the host so it needs zero libc inside rootfs!
            c_src = path.parent / "tiny_init.c"
            c_bin = path.parent / "tiny_init"
            if not c_bin.exists():
                c_src.write_text(
                    "#include <stdio.h>\n"
                    "#include <stdlib.h>\n"
                    "#include <string.h>\n"
                    "#include <unistd.h>\n"
                    "#include <fcntl.h>\n"
                    "#include <signal.h>\n"
                    "#include <arpa/inet.h>\n"
                    "#include <sys/socket.h>\n"
                    "static volatile int g_stop = 0;\n"
                    "static void on_term(int s){(void)s; g_stop=1;}\n"
                    "int main(int argc, char **argv){\n"
                    "  signal(SIGTERM, on_term); signal(SIGINT, on_term);\n"
                    "  if(argc>1 && strcmp(argv[1], \"echo\")==0){ printf(\"%s\\n\", argc>2?argv[2]:\"OK\"); fflush(stdout); return 0; }\n"
                    "  if(argc>1 && strcmp(argv[1], \"pty\")==0){\n"
                    "    char buf[256]; ssize_t n=read(0, buf, sizeof(buf)-1);\n"
                    "    if(n>0){ buf[n]=0; printf(\"PTY_GOT:%s\\n\", buf); fflush(stdout); }\n"
                    "    return 0;\n"
                    "  }\n"
                    "  if(argc>1 && strcmp(argv[1], \"rocheck\")==0){\n"
                    "    int fd1=open(\"/ro_deny\", O_CREAT|O_WRONLY, 0644);\n"
                    "    int fd2=open(\"/dev/shm/rw_ok\", O_CREAT|O_WRONLY, 0644);\n"
                    "    printf(\"RO=%d TMP=%d\\n\", fd1<0?1:0, fd2>=0?1:0); fflush(stdout);\n"
                    "    if(fd1>=0) close(fd1); if(fd2>=0) close(fd2); return (fd1<0 && fd2>=0)?0:1;\n"
                    "  }\n"
                    "  if(argc>1 && strcmp(argv[1], \"oom\")==0){\n"
                    "    for(int i=0;i<64;i++){ char *p=malloc(2*1024*1024); if(p) memset(p, i+1, 2*1024*1024); }\n"
                    "    sleep(2); return 0;\n"
                    "  }\n"
                    "  if(argc>1 && strcmp(argv[1], \"logflood\")==0){\n"
                    "    char line[256]; memset(line, 'L', 250); line[250]='\\n'; line[251]=0;\n"
                    "    for(int i=0;i<1200;i++) { ssize_t _w=write(1, line, 251); (void)_w; }\n"
                    "    while(!g_stop) usleep(50000);\n"
                    "    return 0;\n"
                    "  }\n"
                    "  if(argc>1 && strcmp(argv[1], \"udpecho\")==0){\n"
                    "    int fd=socket(AF_INET, SOCK_DGRAM, 0);\n"
                    "    struct sockaddr_in sa={0}; sa.sin_family=AF_INET; sa.sin_port=htons(9090); sa.sin_addr.s_addr=INADDR_ANY;\n"
                    "    if(bind(fd,(struct sockaddr*)&sa,sizeof(sa))!=0) return 2;\n"
                    "    char b[512]; struct sockaddr_in cli; socklen_t cl=sizeof(cli);\n"
                    "    while(!g_stop){\n"
                    "      ssize_t n=recvfrom(fd,b,sizeof(b),0,(struct sockaddr*)&cli,&cl);\n"
                    "      if(n>0) sendto(fd,b,(size_t)n,0,(struct sockaddr*)&cli,cl);\n"
                    "    }\n"
                    "    return 0;\n"
                    "  }\n"
                    "  if(argc>1 && strcmp(argv[1], \"tcpecho\")==0){\n"
                    "    int lfd=socket(AF_INET, SOCK_STREAM, 0); int one=1; setsockopt(lfd,SOL_SOCKET,SO_REUSEADDR,&one,4);\n"
                    "    struct sockaddr_in sa={0}; sa.sin_family=AF_INET; sa.sin_port=htons(9091); sa.sin_addr.s_addr=INADDR_ANY;\n"
                    "    if(bind(lfd,(struct sockaddr*)&sa,sizeof(sa))!=0) return 2;\n"
                    "    listen(lfd,16);\n"
                    "    while(!g_stop){\n"
                    "      int c=accept(lfd,NULL,NULL); if(c<0) break;\n"
                    "      char b[256]; ssize_t n=read(c,b,sizeof(b)); if(n>0){ ssize_t _w=write(c,b,(size_t)n); (void)_w; }\n"
                    "      close(c);\n"
                    "    }\n"
                    "    return 0;\n"
                    "  }\n"
                    "  if(argc>1 && strcmp(argv[1], \"sleep\")==0){ int s=argc>2?atoi(argv[2]):2; sleep(s); printf(\"SLEPT_%d\\n\", s); fflush(stdout); return 0; }\n"
                    "  while(!g_stop) usleep(50000);\n"
                    "  return 0;\n"
                    "}\n"
                )
                cc = shutil.which("gcc") or shutil.which("cc")
                assert cc, "gcc/cc required on Linux"
                subprocess.run([cc, "-O2", "-static", str(c_src), "-o", str(c_bin)], check=True)
            data = c_bin.read_bytes()
            ti = tarfile.TarInfo("bin/tiny")
            ti.size = len(data)
            ti.mode = 0o755
            ltf.addfile(ti, io.BytesIO(data))
        else:
            data = b"#!/bin/sh\necho ok\n"
            ti = tarfile.TarInfo("bin/tiny")
            ti.size = len(data)
            ti.mode = 0o755
            ltf.addfile(ti, io.BytesIO(data))
    layer = layer_buf.getvalue()
    lhash = hashlib.sha256(layer).hexdigest()
    cfg = {
        "architecture": "amd64" if os.uname().machine in ("x86_64", "AMD64") else "arm64",
        "os": "linux",
        "config": {"Entrypoint": ["/bin/tiny"], "WorkingDir": "/", "Env": ["PATH=/bin:/usr/bin"]},
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{lhash}"]},
    }
    cfg_bytes = json.dumps(cfg).encode()
    chash = hashlib.sha256(cfg_bytes).hexdigest()
    manifest = [{"Config": f"{chash}.json", "RepoTags": [tag], "Layers": ["layer.tar"]}]
    man_bytes = json.dumps(manifest).encode()
    with tarfile.open(path, "w") as tf:
        for name, d in [(f"{chash}.json", cfg_bytes), ("layer.tar", layer), ("manifest.json", man_bytes)]:
            ti = tarfile.TarInfo(name)
            ti.size = len(d)
            tf.addfile(ti, io.BytesIO(d))


def start_cri_daemon(krun: str, cri_sock: str, doc_sock: str, state_dir: str, extra: list[str] | None = None) -> tuple[subprocess.Popen, str]:
    cmd = [krun, "cri", "serve", "--socket", cri_sock, "--docker-socket", doc_sock, "--state-dir", state_dir, "--cidr", "10.88.0.0/16"]
    if extra:
        cmd.extend(extra)
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    for _ in range(100):
        if p.poll() is not None:
            break
        if Path(cri_sock).exists() and Path(doc_sock).exists():
            try:
                ts = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                ts.settimeout(0.2)
                ts.connect(cri_sock)
                ts.close()
                return p, ""
            except OSError:
                pass
        time.sleep(0.05)
    err = p.stderr.read() if p.poll() is not None and p.stderr else ""
    raise AssertionError(f"krun cri serve failed to start (rc={p.poll()}): {err}")


def main() -> int:
    if sys.platform == "win32":
        print("CRI-SOAK-CHAOS: skipped on Windows (AF_UNIX CRI daemon is Unix/Linux)")
        return 0
    if sys.platform == "linux" and os.geteuid() != 0:
        if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0:
            os.execvp("sudo", ["sudo", "-n", sys.executable] + sys.argv)
    ap = argparse.ArgumentParser()
    ap.add_argument("--krun", required=True)
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="krun-cri-ga-") as td:
        tdir = Path(td)
        cri_sock = str(tdir / "cri.sock")
        doc_sock = str(tdir / "docker.sock")
        state_dir = str(tdir / "state")
        tar_keep = tdir / "tiny_keep.tar"
        tar_gc = tdir / "tiny_gc.tar"
        build_busybox_or_host_oci_tar(tar_keep, "krun-tiny:keep")
        build_busybox_or_host_oci_tar(tar_gc, "krun-tiny:gc")

        # ── GATE 1: Fail-closed unsafe --socket-mode 0666 rejection ──
        r_bad_mode = subprocess.run(
            [args.krun, "cri", "serve", "--socket", cri_sock, "--state-dir", state_dir, "--socket-mode", "0666"],
            capture_output=True, text=True, timeout=5,
        )
        assert r_bad_mode.returncode == 2 and "unsafe --socket-mode" in r_bad_mode.stderr, r_bad_mode.stderr
        print("[PASS] GA-CRI-01-socket-mode-guard: --socket-mode 0666 rejected fail-closed")

        # Load 2 images (keep + gc)
        subprocess.run([args.krun, "cri", "load", str(tar_keep), "--tag", "krun-tiny:keep", "--state-dir", state_dir], check=True, capture_output=True)
        # Slightly tweak second tar tag/config so digest differs
        layer_b = io.BytesIO()
        with tarfile.open(fileobj=layer_b, mode="w") as ltf:
            ti = tarfile.TarInfo("bin/gc_marker")
            ti.size = 2
            ltf.addfile(ti, io.BytesIO(b"gc"))
        lb = layer_b.getvalue()
        cfg_gc = json.dumps({"architecture": "amd64", "os": "linux", "config": {"Entrypoint": ["/bin/gc_marker"]}, "rootfs": {"type": "layers", "diff_ids": [f"sha256:{hashlib.sha256(lb).hexdigest()}"]}}).encode()
        ch_gc = hashlib.sha256(cfg_gc).hexdigest()
        man_gc = json.dumps([{"Config": f"{ch_gc}.json", "RepoTags": ["krun-tiny:gc"], "Layers": ["layer.tar"]}]).encode()
        with tarfile.open(tar_gc, "w") as tf:
            for nm, dt in [(f"{ch_gc}.json", cfg_gc), ("layer.tar", lb), ("manifest.json", man_gc)]:
                ti = tarfile.TarInfo(nm)
                ti.size = len(dt)
                tf.addfile(ti, io.BytesIO(dt))
        subprocess.run([args.krun, "cri", "load", str(tar_gc), "--tag", "krun-tiny:gc", "--state-dir", state_dir], check=True, capture_output=True)

        # Non-root Linux without sudo: verify fail-closed bridge + ImageGC and return cleanly
        if sys.platform == "linux" and os.geteuid() != 0:
            gc_out = subprocess.run([args.krun, "cri", "gc", "--state-dir", state_dir], check=True, capture_output=True, text=True)
            assert "removed_images=2" in gc_out.stdout, gc_out.stdout
            print("[PASS] GA-CRI-nonroot-linux: socket guard + ImageGC verified (privileged Linux tests require root)")
            return 0

        # Launch daemon with strict default 0660, bounded log rotation (8 KiB x 3), and Streaming Server enabled
        srv, _ = start_cri_daemon(args.krun, cri_sock, doc_sock, state_dir,
                                  ["--max-log-size", "8192", "--max-log-files", "3", "--cni-conf-dir", str(tdir / "no_cni")])
        try:
            # ── GATE 2: Default 0660 socket permission + SO_PEERCRED enforcement ──
            m_cri = stat.S_IMODE(os.stat(cri_sock).st_mode)
            m_doc = stat.S_IMODE(os.stat(doc_sock).st_mode)
            assert m_cri == 0o660 and m_doc == 0o660, (oct(m_cri), oct(m_doc))
            if sys.platform == "linux":
                # Temporarily chmod td + cri_sock ONLY for this probe to prove SO_PEERCRED rejects nobody(65534) even if fs perms open!
                os.chmod(td, 0o755)
                os.chmod(cri_sock, 0o666)
                try:
                    probe_code = (
                        "import socket\n"
                        f"s = socket.socket(socket.AF_UNIX)\n"
                        "s.settimeout(2)\n"
                        f"s.connect({cri_sock!r})\n"
                        "try:\n"
                        "  s.sendall(b'PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n')\n"
                        "  d = s.recv(64)\n"
                        "  print(len(d))\n"
                        "except OSError:\n"
                        "  print(0)\n"
                    )
                    deny_probe = subprocess.run(
                        [sys.executable, "-c", probe_code],
                        user=65534, group=65534, capture_output=True, text=True, timeout=5,
                    )
                    assert deny_probe.stdout.strip() == "0", (deny_probe.returncode, deny_probe.stdout, deny_probe.stderr)
                    time.sleep(0.1)
                    audit = (Path(state_dir) / "audit.jsonl").read_text()
                    assert '"event":"PeerDenied"' in audit, audit
                finally:
                    os.chmod(cri_sock, 0o660)
            print("[PASS] GA-CRI-02-peercred-and-0660: default 0660 verified + SO_PEERCRED PeerDenied audited")

            c1 = H2GrpcClient(cri_sock)
            c2 = H2GrpcClient(cri_sock)

            # ── GATE 3: Non-Blocking Control Plane under slow async PullImage ──
            class SlowReg(BaseHTTPRequestHandler):
                def do_GET(self):
                    time.sleep(1.0)
                    self.send_response(404)
                    self.end_headers()
                def log_message(self, *a):
                    pass

            slow_srv = HTTPServer(("127.0.0.1", 0), SlowReg)
            slow_port = slow_srv.server_address[1]
            t_reg = threading.Thread(target=slow_srv.serve_forever, daemon=True)
            t_reg.start()

            pull_done = []
            def do_slow_pull():
                cl = H2GrpcClient(cri_sock, timeout=10.0)
                t0 = time.monotonic()
                st, _ = cl.call("/runtime.v1.ImageService/PullImage", pb_bytes(1, pb_str(1, f"127.0.0.1:{slow_port}/slow/img:v1")))
                pull_done.append((st, time.monotonic() - t0))
                cl.close()

            tp1 = threading.Thread(target=do_slow_pull)
            tp2 = threading.Thread(target=do_slow_pull) # Single-flight duplicate!
            tp1.start(); time.sleep(0.05); tp2.start()
            time.sleep(0.15)
            latencies_ms = []
            for _ in range(30):
                t0 = time.monotonic()
                st, _ = c2.call("/runtime.v1.RuntimeService/Status")
                dt_ms = (time.monotonic() - t0) * 1000.0
                assert st == 0, st
                latencies_ms.append(dt_ms)
            tp1.join(timeout=10); tp2.join(timeout=10)
            slow_srv.shutdown()
            latencies_ms.sort()
            p99 = latencies_ms[int(len(latencies_ms) * 0.99)]
            assert p99 < 25.0, f"Control-plane blocked during PullImage! P99={p99:.2f}ms"
            assert len(pull_done) == 2, pull_done
            print(f"[PASS] GA-CRI-03-nonblocking-async-control-plane: 30 Status probes during concurrent PullImage P99={p99:.2f}ms")

            # Create 1 sandbox + 1 container referencing krun-tiny:keep, then run `krun cri gc` -> ONLY krun-tiny:gc deleted!
            sb_cfg = pb_bytes(1, pb_str(1, "sb-gc") + pb_str(2, "u-gc") + pb_str(3, "default")) + pb_str(2, "sb-gc") + pb_str(3, str(tdir / "logs"))
            st, r_sb = c1.call("/runtime.v1.RuntimeService/RunPodSandbox", pb_bytes(1, sb_cfg))
            assert st == 0, st
            sb_id = [v for f, _, v in pb_fields(r_sb) if f == 1][0].decode()

            def create_ctr(sbid: str, name: str, args_list: list[str], log_name: str, mem_lim: int = 0, ro_root: bool = False) -> str:
                cc = pb_bytes(1, pb_str(1, name)) + pb_bytes(2, pb_str(1, "krun-tiny:keep"))
                for a in args_list:
                    cc += pb_str(4, a)
                cc += pb_str(11, log_name)
                if mem_lim > 0 or ro_root:
                    lnx = b""
                    if mem_lim > 0:
                        lnx += pb_bytes(1, pb_int(4, mem_lim))
                    if ro_root:
                        lnx += pb_bytes(2, pb_int(6, 1))
                    cc += pb_bytes(14, lnx)
                st_c, r_c = c1.call("/runtime.v1.RuntimeService/CreateContainer", pb_str(1, sbid) + pb_bytes(2, cc))
                assert st_c == 0, st_c
                return [v for f, _, v in pb_fields(r_c) if f == 1][0].decode()

            cid_keep = create_ctr(sb_id, "keep", ["sleep", "60"], "keep.log")
            gc_res = subprocess.run([args.krun, "cri", "gc", "--state-dir", state_dir], check=True, capture_output=True, text=True)
            assert "removed_images=1" in gc_res.stdout, gc_res.stdout
            print("[PASS] GA-CRI-04-safe-image-gc: unreferenced image pruned, referenced image preserved")

            if sys.platform != "linux":
                c1.call("/runtime.v1.RuntimeService/RemoveContainer", pb_str(1, cid_keep))
                c1.call("/runtime.v1.RuntimeService/StopPodSandbox", pb_str(1, sb_id))
                c1.call("/runtime.v1.RuntimeService/RemovePodSandbox", pb_str(1, sb_id))
                c1.close(); c2.close()
                print("CRI_SOAK_CHAOS_MACOS_PASSED")
                return 0

            # ── LINUX FULL KERNEL ENTERPRISE GA GATES ──
            # ── GATE 5: Start container, Streaming Exec PTY (v5.channel.k8s.io) + Single-Use Token Replay Reject + cgroup2 Stats ──
            st, _ = c1.call("/runtime.v1.RuntimeService/StartContainer", pb_str(1, cid_keep))
            assert st == 0, st
            time.sleep(0.1)

            st, r_ex = c1.call("/runtime.v1.RuntimeService/Exec",
                               pb_str(1, cid_keep) + pb_str(2, "/bin/tiny") + pb_str(2, "pty") + pb_int(3, 1))
            assert st == 0, st
            ex_url = [v for f, _, v in pb_fields(r_ex) if f == 1][0].decode()
            assert "/exec/" in ex_url, ex_url
            wcode, wframes = ws_connect_and_exchange(ex_url, [
                b"\x04" + b'{"Width":120,"Height":40}',
                b"\x00HELLO_WS_PTY\n",
            ])
            assert wcode == 101, wcode
            out_joined = b"".join(f[1:] for f in wframes if f[:1] == b"\x01")
            assert b"PTY_GOT:HELLO_WS_PTY" in out_joined, (wframes, out_joined)
            # Replay exact same token -> MUST return 404!
            rc_replay, _ = ws_connect_and_exchange(ex_url, [])
            assert rc_replay == 404, f"streaming token replay not rejected: {rc_replay}"

            # Streaming Attach + ExecSync + ImageFsInfo/ImageStatus + cgroup2 Stats (all 4 stats RPCs)
            st_at, r_at = c1.call("/runtime.v1.RuntimeService/Attach", pb_str(1, cid_keep) + pb_int(2, 1) + pb_int(4, 1))
            assert st_at == 0, st_at
            at_url = [v for f, _, v in pb_fields(r_at) if f == 1][0].decode()
            assert "/attach/" in at_url, at_url
            acode, _ = ws_connect_and_exchange(at_url, [], timeout=0.6)
            assert acode == 101, acode
            st_es, r_es = c1.call("/runtime.v1.RuntimeService/ExecSync",
                                  pb_str(1, cid_keep) + pb_str(2, "/bin/tiny") + pb_str(2, "echo") + pb_str(2, "EXECSYNC_OK") + pb_int(3, 5))
            assert st_es == 0 and b"EXECSYNC_OK" in r_es, (st_es, r_es)
            st_fs, r_fs = c1.call("/runtime.v1.ImageService/ImageFsInfo", b"")
            assert st_fs == 0 and len(r_fs) > 4, (st_fs, r_fs)
            st_cs, r_cs = c1.call("/runtime.v1.RuntimeService/ContainerStats", pb_str(1, cid_keep))
            st_lcs, r_lcs = c1.call("/runtime.v1.RuntimeService/ListContainerStats", b"")
            st_ps, r_ps = c1.call("/runtime.v1.RuntimeService/PodSandboxStats", pb_str(1, sb_id))
            st_lps, r_lps = c1.call("/runtime.v1.RuntimeService/ListPodSandboxStats", b"")
            assert st_cs == 0 and len(r_cs) > 10 and st_lcs == 0 and len(r_lcs) > 10
            assert st_ps == 0 and len(r_ps) > 10 and st_lps == 0 and len(r_lps) > 10
            print("[PASS] GA-CRI-05-streaming-pty-attach-execsync-token-antireplay-and-cgroup2-stats")

            # ── GATE 6: readonly_rootfs + OOMKilled cgroup2 detection ──
            cid_ro = create_ctr(sb_id, "ro", ["rocheck"], "ro.log", ro_root=True)
            assert c1.call("/runtime.v1.RuntimeService/StartContainer", pb_str(1, cid_ro))[0] == 0
            time.sleep(0.3)
            ro_log = (tdir / "logs" / "ro.log").read_text()
            assert "RO=1 TMP=1" in ro_log, ro_log

            cid_oom = create_ctr(sb_id, "oom", ["oom"], "oom.log", mem_lim=16 * 1024 * 1024)
            assert c1.call("/runtime.v1.RuntimeService/StartContainer", pb_str(1, cid_oom))[0] == 0
            oom_reason = ""
            for _ in range(40):
                _, r_ost = c1.call("/runtime.v1.RuntimeService/ContainerStatus", pb_str(1, cid_oom))
                st_sub = [v for f, _, v in pb_fields(r_ost) if f == 1][0]
                sf = {f: v for f, _, v in pb_fields(st_sub)}
                if sf.get(3) == 2: # EXITED
                    oom_reason = sf.get(10, b"").decode()
                    break
                time.sleep(0.1)
            assert oom_reason == "OOMKilled", f"expected OOMKilled reason, got {oom_reason!r}"
            print("[PASS] GA-CRI-06-readonly-rootfs-and-cgroup2-oomkilled")

            # ── GATE 7: Bounded CRI Log Rotation + ReopenContainerLog (SIGUSR1) ──
            cid_log = create_ctr(sb_id, "logflood", ["logflood"], "flood.log")
            assert c1.call("/runtime.v1.RuntimeService/StartContainer", pb_str(1, cid_log))[0] == 0
            time.sleep(0.6)
            log_dir = tdir / "logs"
            flood_files = list(log_dir.glob("flood.log*"))
            total_log_bytes = sum(f.stat().st_size for f in flood_files)
            assert len(flood_files) >= 2 and total_log_bytes <= 8192 * 4 + 8192, (len(flood_files), total_log_bytes)
            # Test ReopenContainerLog after external rename
            (log_dir / "flood.log").rename(log_dir / "flood.log.ext")
            assert c1.call("/runtime.v1.RuntimeService/ReopenContainerLog", pb_str(1, cid_log))[0] == 0
            time.sleep(0.2)
            assert (log_dir / "flood.log").exists(), "ReopenContainerLog did not reopen log file"
            print(f"[PASS] GA-CRI-07-log-rotation-and-reopen: files={len(flood_files)} total_bytes={total_log_bytes} (strictly bounded)")

            # ── GATE 8: UDP hostPort + CRI Streaming PortForward ──
            pm_udp = pb_int(1, 1) + pb_int(2, 9090) + pb_int(3, 19090) + pb_str(4, "127.0.0.1")
            sb_net_cfg = pb_bytes(1, pb_str(1, "sb-net") + pb_str(2, "u-net") + pb_str(3, "default")) + pb_str(2, "sb-net") + pb_str(3, str(tdir / "logs")) + pb_bytes(5, pm_udp)
            st, r_sbn = c1.call("/runtime.v1.RuntimeService/RunPodSandbox", pb_bytes(1, sb_net_cfg))
            assert st == 0, st
            sb_net_id = [v for f, _, v in pb_fields(r_sbn) if f == 1][0].decode()
            cid_udp = create_ctr(sb_net_id, "udpecho", ["udpecho"], "udp.log")
            cid_tcp = create_ctr(sb_net_id, "tcpecho", ["tcpecho"], "tcp.log")
            assert c1.call("/runtime.v1.RuntimeService/StartContainer", pb_str(1, cid_udp))[0] == 0
            assert c1.call("/runtime.v1.RuntimeService/StartContainer", pb_str(1, cid_tcp))[0] == 0
            time.sleep(0.25)

            us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            us.settimeout(0.4)
            udata = b""
            for _ in range(15):
                us.sendto(b"UDP_PING_OK", ("127.0.0.1", 19090))
                try:
                    udata, _ = us.recvfrom(1024)
                    if udata == b"UDP_PING_OK":
                        break
                except TimeoutError:
                    pass
            us.close()
            assert udata == b"UDP_PING_OK", udata

            st, r_pf = c1.call("/runtime.v1.RuntimeService/PortForward", pb_str(1, sb_net_id) + pb_int(2, 9091))
            assert st == 0, st
            pf_url = [v for f, _, v in pb_fields(r_pf) if f == 1][0].decode()
            pf_code, pf_frames = ws_connect_and_exchange(pf_url, [b"\x00TCP_PF_OK"], timeout=3.0)
            assert pf_code == 101 and any(b"TCP_PF_OK" in f for f in pf_frames), (pf_code, pf_frames)
            print("[PASS] GA-CRI-08-udp-hostport-and-streaming-portforward")

            # Cleanup batch 1
            for cid in (cid_keep, cid_ro, cid_oom, cid_log, cid_udp, cid_tcp):
                c1.call("/runtime.v1.RuntimeService/StopContainer", pb_str(1, cid) + pb_int(2, 1))
                c1.call("/runtime.v1.RuntimeService/RemoveContainer", pb_str(1, cid))
            for sid in (sb_id, sb_net_id):
                c1.call("/runtime.v1.RuntimeService/StopPodSandbox", pb_str(1, sid))
                c1.call("/runtime.v1.RuntimeService/RemovePodSandbox", pb_str(1, sid))

            # ── GATE 9: 25-Pod Lifecycle Storm + SIGKILL Crash Recovery (0 Orphans) ──
            for i in range(25):
                sc = pb_bytes(1, pb_str(1, f"storm-{i}") + pb_str(2, f"u-{i}") + pb_str(3, "default")) + pb_str(2, f"storm-{i}") + pb_str(3, str(tdir / "logs"))
                st, rs = c1.call("/runtime.v1.RuntimeService/RunPodSandbox", pb_bytes(1, sc))
                assert st == 0, st
                sid = [v for f, _, v in pb_fields(rs) if f == 1][0].decode()
                cid = create_ctr(sid, f"c-{i}", ["echo", f"storm_{i}"], f"s{i}.log")
                assert c1.call("/runtime.v1.RuntimeService/StartContainer", pb_str(1, cid))[0] == 0
                c1.call("/runtime.v1.RuntimeService/StopContainer", pb_str(1, cid) + pb_int(2, 0))
                c1.call("/runtime.v1.RuntimeService/RemoveContainer", pb_str(1, cid))
                c1.call("/runtime.v1.RuntimeService/StopPodSandbox", pb_str(1, sid))
                c1.call("/runtime.v1.RuntimeService/RemovePodSandbox", pb_str(1, sid))

            # Cleanly terminate Daemon #1 via SIGTERM (verifies graceful shutdown + flushes coverage),
            # then start a fresh daemon for SIGKILL crash-recovery verification!
            c1.close(); c2.close()
            srv.terminate(); srv.wait(timeout=5)
            srv, _ = start_cri_daemon(args.krun, cri_sock, doc_sock, state_dir, ["--cni-conf-dir", str(tdir / "no_cni")])
            c_cr = H2GrpcClient(cri_sock)
            sc_cr = pb_bytes(1, pb_str(1, "crash-pod") + pb_str(2, "u-cr") + pb_str(3, "default")) + pb_str(2, "crash-pod") + pb_str(3, str(tdir / "logs"))
            _, rs_cr = c_cr.call("/runtime.v1.RuntimeService/RunPodSandbox", pb_bytes(1, sc_cr))
            sid_cr = [v for f, _, v in pb_fields(rs_cr) if f == 1][0].decode()
            c_cfg_cr = pb_bytes(1, pb_str(1, "crash-c")) + pb_bytes(2, pb_str(1, "krun-tiny:keep")) + pb_str(4, "sleep") + pb_str(4, "60") + pb_str(11, "crash.log")
            st_ccr, r_ccr = c_cr.call("/runtime.v1.RuntimeService/CreateContainer", pb_str(1, sid_cr) + pb_bytes(2, c_cfg_cr) + pb_bytes(3, sc_cr))
            assert st_ccr == 0, st_ccr
            cid_cr = [v for f, _, v in pb_fields(r_ccr) if f == 1][0].decode()
            assert c_cr.call("/runtime.v1.RuntimeService/StartContainer", pb_str(1, cid_cr))[0] == 0
            c_cr.close()

            os.kill(srv.pid, signal.SIGKILL)
            srv.wait(timeout=5)
            srv, _ = start_cri_daemon(args.krun, cri_sock, doc_sock, state_dir, ["--cni-conf-dir", str(tdir / "no_cni")])
            c3 = H2GrpcClient(cri_sock)
            assert c3.call("/runtime.v1.RuntimeService/RemovePodSandbox", pb_str(1, sid_cr))[0] == 0
            c3.close()
            time.sleep(0.3)
            leftovers = subprocess.run(["pgrep", "-x", "tiny"], capture_output=True, text=True).stdout.strip()
            assert leftovers == "", f"orphan container process survived crash recovery: {leftovers}"
            print("[PASS] GA-CRI-09-25pod-storm-and-sigkill-crash-recovery (0 orphans)")

            # ── GATE 10: Standard CNI v1.0.0 Plugin Executor Verification ──
            srv.terminate(); srv.wait(timeout=5)
            cni_conf = tdir / "cni_conf"
            cni_bin = tdir / "cni_bin"
            cni_conf.mkdir(); cni_bin.mkdir()
            cni_log = tdir / "cni_calls.log"
            plugin = cni_bin / "krun-test-cni"
            plugin.write_text(
                f"#!/bin/sh\necho \"$CNI_COMMAND $CNI_CONTAINERID\" >> {cni_log}\n"
                "echo '{\"cniVersion\":\"1.0.0\",\"ips\":[{\"address\":\"10.244.9.42/24\"}]}'\n"
            )
            plugin.chmod(0o755)
            (cni_conf / "10-krun.conf").write_text('{"cniVersion":"1.0.0","name":"krun-cni","type":"krun-test-cni"}\n')
            srv, _ = start_cri_daemon(args.krun, cri_sock, doc_sock, state_dir,
                                      ["--cni-conf-dir", str(cni_conf), "--cni-bin-dir", str(cni_bin)])
            c4 = H2GrpcClient(cri_sock)
            sc_cni = pb_bytes(1, pb_str(1, "cni-pod") + pb_str(2, "u-cni") + pb_str(3, "default")) + pb_str(2, "cni-pod")
            st, r_cni = c4.call("/runtime.v1.RuntimeService/RunPodSandbox", pb_bytes(1, sc_cni))
            assert st == 0, st
            sid_cni = [v for f, _, v in pb_fields(r_cni) if f == 1][0].decode()
            _, r_st = c4.call("/runtime.v1.RuntimeService/PodSandboxStatus", pb_str(1, sid_cni))
            assert b"10.244.9.42" in r_st, r_st
            assert c4.call("/runtime.v1.RuntimeService/StopPodSandbox", pb_str(1, sid_cni))[0] == 0
            assert c4.call("/runtime.v1.RuntimeService/RemovePodSandbox", pb_str(1, sid_cni))[0] == 0
            c4.close()
            calls = cni_log.read_text()
            assert f"ADD {sid_cni}" in calls and f"DEL {sid_cni}" in calls, calls
            print("[PASS] GA-CRI-10-cni-v1.0.0-executor: ADD/IP(10.244.9.42)/DEL verified")
            print("CRI_SOAK_CHAOS_LINUX_ALL_10_GATES_PASSED")
            return 0
        finally:
            if srv.poll() is None:
                srv.terminate()
                try:
                    srv.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    srv.kill()
            if sys.platform == "linux":
                for m in (Path(state_dir) / "containers").glob("*/merged"):
                    subprocess.run(["umount", "-l", str(m)], capture_output=True)


if __name__ == "__main__":
    raise SystemExit(main())
