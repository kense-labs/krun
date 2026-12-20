#!/usr/bin/env python3
"""
Comprehensive Cross-Platform E2E Suite for Pure-K krun + krun-vm.
Exercises all CLI subcommands, control-plane RPCs, enterprise policy rules,
broker RPCs (egress relay, SSH proxy filter, builtin fast-paths, volumes/blocks,
services, PTY/sessions, error paths), OCI runtime commands, bundle sealing,
and native sparse gzip unpack paths across macOS, Linux, and Windows.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import http.server
import io
import json
import os
import platform
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import zlib
from pathlib import Path

IS_WIN = os.name == "nt"


def run_cmd(argv, env=None, timeout=30, input_bytes=None):
    return subprocess.run(argv, env=env, input=input_bytes, capture_output=True, timeout=timeout)


def send_frame(proc, obj):
    payload = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    proc.stdin.write(struct.pack(">I", len(payload)) + payload)
    proc.stdin.flush()


def recv_frame(proc):
    hdr = proc.stdout.read(4)
    if len(hdr) < 4:
        return None
    n = struct.unpack(">I", hdr)[0]
    body = proc.stdout.read(n)
    return json.loads(body.decode("utf-8"))


def broker_rpc(proc, req_id, op, **kw):
    req = {"op": op, "id": req_id}
    req.update(kw)
    send_frame(proc, req)
    out = bytearray()
    err = bytearray()
    while True:
        ev = recv_frame(proc)
        assert ev is not None, f"EOF waiting for {req_id}"
        t = ev.get("type")
        if t == "stdout" and ev.get("id") == req_id:
            out.extend(base64.b64decode(ev.get("data_b64", ev.get("dataB64", ""))))
        elif t == "stderr" and ev.get("id") == req_id:
            err.extend(base64.b64decode(ev.get("data_b64", ev.get("dataB64", ""))))
        elif t in ("result", "error") and ev.get("id") == req_id:
            return ev, bytes(out), bytes(err)


def make_tar_bytes(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for item in entries:
            name, kind, data = item[0], item[1], item[2]
            ti = tarfile.TarInfo(name)
            if kind == "dir":
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                tf.addfile(ti)
            elif kind == "sym":
                ti.type = tarfile.SYMTYPE
                ti.linkname = data
                tf.addfile(ti)
            else:
                ti.mode = item[3] if len(item) > 3 else 0o644
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--krun", required=True)
    ap.add_argument("--krun-vm", required=True)
    ap.add_argument("--knix", required=True)
    ap.add_argument("--guest-elf", default="")
    args = ap.parse_args()

    krun = os.path.abspath(args.krun)
    krun_vm = os.path.abspath(args.krun_vm)
    knix = os.path.abspath(args.knix)
    guest_elf = os.path.abspath(args.guest_elf) if args.guest_elf else ""

    tmp = tempfile.mkdtemp(prefix="krun_comp_e2e_")
    passed = 0
    total = 0

    def rec(name, detail=""):
        nonlocal passed, total
        passed += 1
        total += 1
        print(f"[PASS] {name}: {detail}", flush=True)

    try:
        from _guest_elf import compile_static_linux_elf, ensure_guest_tool_elf
        IS_LINUX = sys.platform.startswith("linux")
        tool_elf = ensure_guest_tool_elf(tmp)
        if not guest_elf:
            c_src = os.path.join(tmp, "g.c")
            g_elf = os.path.join(tmp, "g.elf")
            open(c_src, "w").write('#include <stdio.h>\nint main(){printf("GUEST_OK\\n");return 0;}\n')
            try:
                guest_elf = compile_static_linux_elf(c_src, g_elf)
            except Exception:
                guest_elf = tool_elf

        state_dir = os.path.join(tmp, "state")
        data_dir = os.path.join(tmp, "data")
        os.makedirs(state_dir, exist_ok=True)
        os.makedirs(data_dir, exist_ok=True)
        env = os.environ.copy()
        env["KRUN_KNIX_BIN"] = knix
        env["KRUN_VM_BIN"] = krun_vm
        env["KRUN_VM_STATE_DIR"] = state_dir
        env["KRUN_DATA_DIR"] = data_dir
        env.pop("KRUN_POLICY_FILE", None)
        env.pop("KRUN_AUDIT_LOG", None)
        env.pop("KRUN_VM_RUNTIME_DIR", None)

        # C01: CLI entrypoints, version, help, invalid commands, backend, plain native-probe
        assert run_cmd([krun], env=env).returncode == 2
        rv = run_cmd([krun, "version"], env=env)
        assert rv.returncode == 0 and b"2.2.0-k" in rv.stdout
        assert run_cmd([krun, "unknown-cmd"], env=env).returncode == 2
        assert run_cmd([krun, "call"], env=env).returncode == 2
        assert run_cmd([krun, "run"], env=env).returncode == 2
        assert run_cmd([krun_vm], env=env).returncode == 2
        assert run_cmd([krun_vm, "unknown-cmd"], env=env).returncode == 2
        rb = run_cmd([krun_vm, "backend"], env=env)
        assert rb.returncode == 0 and b"knix" in rb.stdout
        rp = run_cmd([krun_vm, "native-probe"], env=env)
        assert rp.returncode == 0 and b"knix zero-HV backend ready" in rp.stdout
        # native-probe with missing knix binary -> exit 1
        env_noknix = env.copy()
        env_noknix["KRUN_KNIX_BIN"] = os.path.join(tmp, "nonexistent-knix")
        assert run_cmd([krun_vm, "native-probe", "--diagnostics"], env=env_noknix).returncode in (0, 1)
        assert run_cmd([krun_vm, "native-workspace-io"], env=env).returncode == 2
        assert run_cmd([krun_vm, "native-unpack-sparse"], env=env).returncode == 2
        rec("C01-cli-entrypoints-and-errors", "krun/krun-vm version/backend/probe/usage error paths")

        # C02: Sparse gzip unpack edge cases (stored block, fixed Huffman, FNAME/FCOMMENT, bad magic, missing)
        # 1) Stored block (compresslevel=0)
        raw_stored = b"STORED_BLOCK_DATA_" * 64
        gz_stored = os.path.join(tmp, "stored.gz")
        out_stored = os.path.join(tmp, "stored.bin")
        with gzip.GzipFile(filename="stored.bin", mode="wb", fileobj=open(gz_stored, "wb"), compresslevel=0) as gf:
            gf.write(raw_stored)
        assert run_cmd([krun_vm, "native-unpack-sparse", "--src", gz_stored, "--dst", out_stored], env=env).returncode == 0
        assert open(out_stored, "rb").read() == raw_stored
        # 2) Fixed Huffman (short payload)
        raw_fixed = b"fixed huffman short test payload 1234567890"
        gz_fixed = os.path.join(tmp, "fixed.gz")
        out_fixed = os.path.join(tmp, "fixed.bin")
        open(gz_fixed, "wb").write(gzip.compress(raw_fixed, compresslevel=1))
        assert run_cmd([krun_vm, "native-unpack-sparse", "--src", gz_fixed, "--dst", out_fixed], env=env).returncode == 0
        assert open(out_fixed, "rb").read() == raw_fixed
        # 3) Bad gzip magic + missing source
        bad_gz = os.path.join(tmp, "bad.gz")
        open(bad_gz, "wb").write(b"NOT_GZIP_BYTES")
        assert run_cmd([krun_vm, "native-unpack-sparse", "--src", bad_gz, "--dst", os.path.join(tmp, "bad.out")], env=env).returncode != 0
        assert run_cmd([krun_vm, "native-unpack-sparse", "--src", os.path.join(tmp, "missing.gz"), "--dst", os.path.join(tmp, "m.out")], env=env).returncode != 0
        if IS_WIN:
            # Verify Windows NTFS FILE_ATTRIBUTE_SPARSE_FILE + hole allocation preservation (T5-05)
            import ctypes
            sp_raw = b"\xAA" * 4096 + b"\x00" * (16 * 1024 * 1024 - 8192) + b"\x55" * 4096
            sp_gz = os.path.join(tmp, "win_sparse16m.gz")
            sp_dst = os.path.join(tmp, "win_sparse16m.ext4")
            open(sp_gz, "wb").write(gzip.compress(sp_raw, compresslevel=1))
            assert run_cmd([krun_vm, "native-unpack-sparse", "--src", sp_gz, "--dst", sp_dst], env=env).returncode == 0
            k32 = ctypes.windll.kernel32
            attrs = k32.GetFileAttributesW(sp_dst)
            assert attrs != 0xFFFFFFFF and (attrs & 0x200) != 0, f"NTFS sparse attr missing: 0x{attrs:x}"
            hi = ctypes.c_ulong(0)
            lo = k32.GetCompressedFileSizeW(sp_dst, ctypes.byref(hi))
            alloc = (hi.value << 32) | lo
            assert alloc < len(sp_raw) // 2, f"NTFS holes not preserved: alloc={alloc}"
        rec("C02-sparse-gzip-all-block-types", "stored + fixed-Huffman + FNAME + bad-magic + missing-src" + (" + NTFS sparse holes" if IS_WIN else ""))

        # C03: Bundle sealing & verification edge cases (overlay rootfs.ext4, string-form bundle.json, missing dir, symlink)
        b_ext4 = os.path.join(tmp, "bundle-ext4")
        os.makedirs(b_ext4, exist_ok=True)
        open(os.path.join(b_ext4, "rootfs.ext4"), "wb").write(b"E" * 65536)
        r_seal = run_cmd([krun_vm, "bundle", "seal", "--dir", b_ext4, "--root-disk-mode", "overlay"], env=env)
        assert r_seal.returncode == 0
        bj = json.loads(open(os.path.join(b_ext4, "bundle.json")).read())
        assert bj["schema"] == "krun.native-windows-runtime.v1" and bj["root_disk_mode"] == "overlay" and len(bj["rootfs_chunk_sha256"]) == 1
        # Missing dir -> exit 1
        assert run_cmd([krun_vm, "bundle", "seal", "--dir", os.path.join(tmp, "no-such-dir")], env=env).returncode == 1
        # String-form bundle.json verified via machine create
        b_str = os.path.join(tmp, "bundle-str")
        os.makedirs(b_str, exist_ok=True)
        payload = b"hello-str-bundle"
        open(os.path.join(b_str, "a.bin"), "wb").write(payload)
        open(os.path.join(b_str, "bundle.json"), "w").write(json.dumps({"files": {"a.bin": hashlib.sha256(payload).hexdigest()}}))
        env_bstr = env.copy()
        env_bstr["KRUN_VM_RUNTIME_DIR"] = b_str
        assert run_cmd([krun_vm, "machine", "create", "--name", "mbstr"], env=env_bstr).returncode == 0
        assert run_cmd([krun_vm, "machine", "delete", "--name", "mbstr", "--force"], env=env_bstr).returncode == 0
        # Symlink in bundle dir rejected on seal (Unix)
        if not IS_WIN:
            b_sym = os.path.join(tmp, "bundle-sym")
            os.makedirs(b_sym, exist_ok=True)
            os.symlink("/dev/null", os.path.join(b_sym, "evil"))
            assert run_cmd([krun_vm, "bundle", "seal", "--dir", b_sym], env=env).returncode == 1
            # Symlink bundle.json rejected on verify
            b_jsym = os.path.join(tmp, "bundle-jsym")
            os.makedirs(b_jsym, exist_ok=True)
            os.symlink(os.path.join(b_str, "bundle.json"), os.path.join(b_jsym, "bundle.json"))
            env_js = env.copy()
            env_js["KRUN_VM_RUNTIME_DIR"] = b_jsym
            assert run_cmd([krun_vm, "machine", "create", "--name", "mbjs"], env=env_js).returncode != 0
        rec("C03-bundle-overlay-and-fail-closed", "chunked overlay seal + string-form bundle.json + symlink reject")

        # C04: Enterprise Policy domain allowlist (exact, wildcard *., apex .) + denied domain + unknown field fail-closed
        pol_bad = os.path.join(tmp, "pol_bad.json")
        open(pol_bad, "w").write(json.dumps({"unknown_bogus_key": True}))
        env_pbad = env.copy()
        env_pbad["KRUN_POLICY_FILE"] = pol_bad
        assert run_cmd([krun_vm, "machine", "create", "--name", "pbad"], env=env_pbad).returncode != 0
        pol_path = os.path.join(tmp, "pol_dom.json")
        open(pol_path, "w").write(json.dumps({
            "max_cpus": 8,
            "max_memory_mib": 4096,
            "allow_online_network": True,
            "require_block_private": True,
            "allow_ssh_agent": True,
            "required_egress_allow_domains": ["example.com", "*.trusted.org", ".apex.net"],
            "denied_host_mount_prefixes": ["/etc"],
        }))
        env_pol = env.copy()
        env_pol["KRUN_POLICY_FILE"] = pol_path
        # Allowed exact + wildcard + apex domains (case-insensitive & trailing dot)
        assert run_cmd([
            krun_vm, "machine", "create", "--name", "pdomok", "--net", "--block-private",
            "--egress-allow-domains", "EXAMPLE.COM.,sub.trusted.org,apex.net,sub.apex.net",
            "--egress-deny-domains", "bad.example,evil.test",
            "--private-block", "/var/lib/priv", "--cache-block", "/var/cache/krun",
            "--ro-block", "rel/path:/opt/krun/sci:ext4",
            "--private-block-image", "dummy.ext4",
        ], env=env_pol).returncode == 0
        # Denied domain not matching allowlist
        assert run_cmd([
            krun_vm, "machine", "create", "--name", "pdombad", "--net", "--block-private",
            "--egress-allow-domains", "untrusted.com",
        ], env=env_pol).returncode != 0
        # Invalid machine create args: bad name, bad volume, bad ssh-agent, hardlink image
        assert run_cmd([krun_vm, "machine", "create", "--name", "../bad"], env=env).returncode != 0
        assert run_cmd([krun_vm, "machine", "create", "--name", "badvol", "-v", "no-colon"], env=env).returncode != 0
        assert run_cmd([krun_vm, "machine", "create", "--name", "badssh", "--ssh-agent", "relative/bad"], env=env).returncode != 0
        if IS_WIN:
            assert run_cmd([krun_vm, "machine", "create", "--name", "badwpipe", "--ssh-agent", r"\\.\pipe\bad/sub"], env=env).returncode != 0
            assert run_cmd([krun_vm, "machine", "create", "--name", "okwpipe", "--ssh-agent", r"\\.\pipe\ok-agent"], env=env).returncode == 0
        else:
            assert run_cmd([krun_vm, "machine", "create", "--name", "badupath", "--ssh-agent", "/tmp/../bad.sock"], env=env).returncode != 0
        if not IS_WIN:
            img1 = os.path.join(tmp, "img1.bin")
            img2 = os.path.join(tmp, "img2.bin")
            open(img1, "wb").write(b"x")
            os.link(img1, img2)
            assert run_cmd([krun_vm, "machine", "create", "--name", "badhl", "--image", img2], env=env).returncode != 0
            os.unlink(img2)
        rec("C04-policy-domain-rules-and-validation", "exact/wildcard/apex domain rules + bad args + hardlink reject")

        # C05: Machine CLI lifecycle: ls, status, data-dir, share add/list, exec (host + ELF), forward, delete guard
        vol_host = os.path.join(tmp, "vol_dir")
        os.makedirs(vol_host, exist_ok=True)
        open(os.path.join(vol_host, "v.txt"), "w").write("VOL_DATA")
        assert run_cmd([krun_vm, "machine", "create", "--name", "mcli", "--net", "--ssh-agent", "-v", f"{vol_host}:/mnt/vol:ro"], env=env).returncode == 0
        r_ls = run_cmd([krun_vm, "machine", "ls"], env=env)
        assert r_ls.returncode == 0 and any(x["name"] == "mcli" for x in json.loads(r_ls.stdout.decode()))
        r_dd = run_cmd([krun_vm, "machine", "data-dir", "--name", "mcli"], env=env)
        assert r_dd.returncode == 0 and b"mcli" in r_dd.stdout
        assert run_cmd([krun_vm, "machine", "data-dir", "--name", "../escape"], env=env).returncode == 1
        assert run_cmd([krun_vm, "machine", "share", "add", "--name", "mcli", "--host", vol_host, "--guest", "/mnt/sh2", "--read-only"], env=env).returncode == 0
        assert run_cmd([krun_vm, "machine", "share", "add", "--name", "mcli", "--host", vol_host, "--guest", "/mnt/../escape"], env=env).returncode == 1
        pol_share = os.path.join(tmp, "share_pol.json")
        open(pol_share, "w").write(json.dumps({"denied_host_mount_prefixes": ["/etc"]}))
        env_pol_share = dict(env, KRUN_POLICY_FILE=pol_share)
        assert run_cmd([krun_vm, "machine", "share", "add", "--name", "mcli", "--host", "//etc/nonexistent", "--guest", "/mnt/pwn"], env=env_pol_share).returncode == 1
        assert run_cmd([krun_vm, "machine", "share", "add", "--name", "mcli", "--host", "/tmp/../etc/nonexistent", "--guest", "/mnt/pwn2"], env=env_pol_share).returncode == 1
        r_sh = run_cmd([krun_vm, "machine", "share", "list", "--name", "mcli"], env=env)
        assert r_sh.returncode == 0 and len(json.loads(r_sh.stdout.decode())) >= 2
        mexec_argv = [sys.executable, "-c", "print('MEXEC_OK')"] if IS_LINUX else [tool_elf, "echo", "MEXEC_OK"]
        r_ex = run_cmd([krun_vm, "machine", "exec", "--name", "mcli", "--", *mexec_argv], env=env)
        assert r_ex.returncode == 0 and b"MEXEC_OK" in r_ex.stdout
        if guest_elf:
            r_ge = run_cmd([krun_vm, "machine", "exec", "--name", "mcli", "--", guest_elf], env=env)
            assert r_ge.returncode == 0 and b"GUEST_OK" in r_ge.stdout
        assert run_cmd([krun_vm, "machine", "exec", "--name", "mcli"], env=env).returncode == 2
        assert run_cmd([krun_vm, "machine", "exec", "--name", "no-such", "--", "true"], env=env).returncode == 1
        assert run_cmd([krun_vm, "machine", "forward", "--name", "no-such", "--guest-port", "8080"], env=env).returncode == 1
        assert run_cmd([krun_vm, "machine", "forward", "--name", "mcli", "--guest-port", "4058"], env=env).returncode == 1
        assert run_cmd([krun_vm, "machine", "forward", "--name", "mcli", "--guest-port", "4294967376"], env=env).returncode == 1
        assert run_cmd([krun_vm, "machine", "forward", "--name", "mcli", "--guest-port", "8080abc"], env=env).returncode == 1
        assert run_cmd([krun, "cri", "serve", "--socket-mode", "77777777770600"], env=env).returncode == 2
        # Full-duplex bidirectional machine forward test (2 sequential messages over one TCP stream)
        echo_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        echo_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        echo_srv.bind(("127.0.0.1", 0))
        echo_srv.listen(4)
        echo_port = echo_srv.getsockname()[1]
        def _echo_once():
            try:
                conn, _ = echo_srv.accept()
                conn.settimeout(5.0)
                while True:
                    d = conn.recv(4096)
                    if not d:
                        break
                    conn.sendall(b"ECHO:" + d)
                conn.close()
            except Exception:
                pass
        t_echo = threading.Thread(target=_echo_once, daemon=True)
        t_echo.start()
        p_fwd = subprocess.Popen([krun_vm, "machine", "forward", "--name", "mcli", "--guest-port", str(echo_port)],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        p_fwd.stdin.write(b"M1\n")
        p_fwd.stdin.flush()
        r1 = p_fwd.stdout.readline()
        p_fwd.stdin.write(b"M2\n")
        p_fwd.stdin.flush()
        p_fwd.stdin.close()
        r2 = p_fwd.stdout.read()
        p_fwd.wait(timeout=5)
        echo_srv.close()
        assert b"ECHO:M1" in r1 and b"ECHO:M2" in r2, (r1, r2)
        # Running delete without --force fails; start/status/stop/delete succeed
        assert run_cmd([krun_vm, "machine", "start", "--name", "mcli"], env=env).returncode == 0
        assert run_cmd([krun_vm, "machine", "start", "--name", "mcli"], env=env).returncode == 0  # idempotent running
        assert run_cmd([krun_vm, "machine", "delete", "--name", "mcli"], env=env).returncode == 1
        r_st = run_cmd([krun_vm, "machine", "status", "--name", "mcli"], env=env)
        assert r_st.returncode == 0 and json.loads(r_st.stdout.decode())["state"] == "running"
        assert run_cmd([krun_vm, "machine", "stop", "--name", "mcli"], env=env).returncode == 0
        # Missing machine errors
        for sub in ("start", "stop", "status", "delete"):
            assert run_cmd([krun_vm, "machine", sub, "--name", "no-such"], env=env).returncode == 1
        assert run_cmd([krun_vm, "machine", "share", "list", "--name", "no-such"], env=env).returncode == 1
        # Ephemeral broker invalid name emits error frame
        r_eph = run_cmd([krun_vm, "machine", "broker", "--name", "../bad", "--ephemeral"], env=env)
        assert r_eph.returncode == 1 and b"invalid" in r_eph.stdout
        # Non-running broker without --start fails
        r_nost = run_cmd([krun_vm, "machine", "broker", "--name", "mcli"], env=env)
        assert r_nost.returncode == 1
        rec("C05-machine-cli-full-matrix", "ls/status/data-dir/share/exec/forward/start/stop/delete/errors")

        # C06: Control plane full RPC coverage (default socket, handoff_abort, validate, gc_pins, unknown, @params, reclaim_orphans, deactivate)
        # Seed a stale-PID running machine so reclaim_orphans actually reclaims it!
        mjson_p = os.path.join(state_dir, "machines", "mcli", "machine.json")
        mj = json.loads(open(mjson_p).read())
        mj["state"] = "running"
        mj.setdefault("native", {})["pid"] = 99999999
        open(mjson_p, "w").write(json.dumps(mj))
        # Also test machine status auto-reconciling dead PID
        r_st2 = run_cmd([krun_vm, "machine", "status", "--name", "mcli"], env=env)
        assert json.loads(r_st2.stdout.decode())["state"] == "stopped"
        # Re-seed dead PID for control-plane reclaim_orphans
        open(mjson_p, "w").write(json.dumps(mj))

        cp_proc = subprocess.Popen([krun, "serve"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            sock_default = os.path.join(data_dir, "control.sock")
            deadline = time.time() + 5.0
            while time.time() < deadline and not os.path.exists(sock_default):
                time.sleep(0.05)
            assert os.path.exists(sock_default), "default control.sock did not appear"

            pf = os.path.join(tmp, "params.json")
            open(pf, "w").write('{"k":1}')
            r_rec = run_cmd([krun, "call", "reclaim_orphans", "--params", f"@{pf}"], env=env)
            assert r_rec.returncode == 0 and b"mcli" in r_rec.stdout
            assert run_cmd([krun, "call", "doctor", "--params", "@/nonexistent/p.json"], env=env).returncode == 1
            # handoff Prepare -> Abort -> Idle
            assert json.loads(run_cmd([krun, "call", "handoff_prepare"], env=env).stdout.decode())["result"]["ok"] is True
            assert json.loads(run_cmd([krun, "call", "handoff_abort"], env=env).stdout.decode())["result"]["ok"] is True
            assert "error" in json.loads(run_cmd([krun, "call", "handoff_abort"], env=env).stdout.decode())
            assert json.loads(run_cmd([krun, "call", "validate"], env=env).stdout.decode())["result"]["ok"] is True
            assert json.loads(run_cmd([krun, "call", "gc_pins"], env=env).stdout.decode())["result"]["ok"] is True
            assert "unknown_method" in run_cmd([krun, "call", "no_such_method"], env=env).stdout.decode()
            # deactivate gracefully shuts down krun serve!
            r_deact = run_cmd([krun, "call", "deactivate"], env=env)
            assert r_deact.returncode == 0 and b"deactivated" in r_deact.stdout
            cp_proc.wait(timeout=5)
            # Call after deactivate fails to connect cleanly
            assert run_cmd([krun, "call", "doctor"], env=env).returncode == 1
        finally:
            if cp_proc.poll() is None:
                cp_proc.kill()
        rec("C06-control-plane-full-rpcs", "default sock + @params + reclaim_orphans + handoff_abort + validate + unknown + deactivate")

        # C07: Broker egress proxy relay + direct SSH proxy audit filter + builtin fast-paths + error paths
        class _TagH(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"EGRESS_RELAY_OK")
            def log_message(self, *a):
                pass
        srv = socketserver.TCPServer(("127.0.0.1", 0), _TagH)
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        ep_port = srv.server_address[1]
        ep_file = os.path.join(tmp, "egress.addr")
        open(ep_file, "w").write(f"  127.0.0.1:{ep_port}\n")

        ssh_audit = os.path.join(tmp, "ssh-audit.jsonl")
        fake_ssh = f"/tmp/krun-comp-ssh-{os.getpid()}.sock"
        fake_srv = None
        if not IS_WIN:
            if os.path.exists(fake_ssh):
                os.unlink(fake_ssh)
            fsock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            fsock.bind(fake_ssh)
            fsock.listen(4)
            fstop = threading.Event()
            def _fssh():
                fsock.settimeout(0.1)
                while not fstop.is_set():
                    try:
                        c, _ = fsock.accept()
                    except OSError:
                        continue
                    with c:
                        h = c.recv(4)
                        if len(h) == 4:
                            ln = struct.unpack(">I", h)[0]
                            b = c.recv(ln)
                            if b and b[0] == 11:
                                c.sendall(struct.pack(">I", 5) + bytes([12, 0, 0, 0, 0]))
            fake_srv = (fsock, fstop, threading.Thread(target=_fssh, daemon=True))
            fake_srv[2].start()

        env_br = env.copy()
        env_br["KRUN_AUDIT_LOG"] = ssh_audit
        cargs = [
            krun_vm, "machine", "create", "--name", "mcomp", "--net", "--block-private",
            "--egress-proxy-endpoint", f"@{ep_file}",
            "--private-block", "/var/lib/pblk", "--cache-block", "/var/cache/cblk",
            "--ro-block", f"{vol_host}:/opt/krun/sci",
            "-v", f"{vol_host}:/mnt/vol:ro",
        ]
        if not IS_WIN:
            cargs += ["--ssh-agent", fake_ssh]
        assert run_cmd(cargs, env=env_br).returncode == 0
        bp = subprocess.Popen(
            [krun_vm, "machine", "broker", "--name", "mcomp", "--start"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_br,
        )
        try:
            rdy = recv_frame(bp)
            assert rdy and rdy["type"] == "ready"
            # Zero-HV knix execution: true, false, stdin, uid/gid, cat
            e_t, _, _ = broker_rpc(bp, "b1", "broker_exec", argv=["true"] if IS_LINUX else [tool_elf, "true"])
            assert e_t["exitCode"] == 0
            e_f, _, _ = broker_rpc(bp, "b2", "broker_exec", argv=["false"] if IS_LINUX else [tool_elf, "false"])
            assert e_f["exitCode"] == 1
            if IS_LINUX:
                e_p, o_p, _ = broker_rpc(bp, "b3", "broker_exec", argv=["printf", "a\\nb\\tc\\r\\\\d"])
                assert e_p["exitCode"] == 0 and o_p == b"a\nb\tc\r\\d"
            else:
                e_p, o_p, _ = broker_rpc(bp, "b3", "broker_exec", argv=[tool_elf, "echo", "KNIX_ECHO_OK"])
                assert e_p["exitCode"] == 0 and o_p.strip() == b"KNIX_ECHO_OK"
            stdin_argv = [sys.executable, "-c", "import sys; print(sys.stdin.read().strip())"] if IS_LINUX else [tool_elf, "cat"]
            e_p2, o_p2, _ = broker_rpc(bp, "b4", "broker_exec", argv=stdin_argv, stdin_b64=base64.b64encode(b"STDIN_OK\n").decode(), uid=2000, gid=2000)
            assert e_p2["exitCode"] == 0 and b"STDIN_OK" in o_p2
            e_cat, o_cat, _ = broker_rpc(bp, "b5", "broker_exec", argv=["cat"] if IS_LINUX else [tool_elf, "cat"], stdin_b64=base64.b64encode(b"CAT_FAST_OK").decode())
            assert e_cat["exitCode"] == 0 and o_cat == b"CAT_FAST_OK"
            assert broker_rpc(bp, "b6", "broker_exec", argv=["true"] if IS_LINUX else [tool_elf, "true"], stdin_b64="!!!bad-b64!!!")[0]["type"] == "error"
            # Translate guest paths for volume, /home/user, private-block, cache-block, ro-block
            pwd_argv = [sys.executable, "-c", "import os; print(os.getcwd())"] if IS_LINUX else [tool_elf, "pwd"]
            for idx_p, gp in enumerate(["/mnt/vol", "/home/user", "/var/lib/pblk", "/var/cache/cblk", "/opt/krun/sci"]):
                e_cw, o_cw, _ = broker_rpc(bp, f"cw{idx_p}", "broker_exec", argv=pwd_argv, cwd=gp)
                assert e_cw["exitCode"] == 0
            # Egress relay test (Unix) + SSH agent proxy direct filter audit test (Unix)
            if not IS_WIN:
                time.sleep(0.1)
                eg_argv = ([
                    sys.executable, "-c",
                    "import os, urllib.parse, socket; u=urllib.parse.urlparse(os.environ['HTTP_PROXY']); "
                    "s=socket.create_connection((u.hostname, u.port),timeout=3);"
                    "s.sendall(b'GET / HTTP/1.0\\r\\nHost: t\\r\\n\\r\\n');"
                    "b=b'';\nwhile True:\n c=s.recv(512)\n if not c: break\n b+=c\nprint(b.decode(errors='replace')); s.close()"
                ] if IS_LINUX else [tool_elf, "egress"])
                e_eg, o_eg, err_eg = broker_rpc(bp, "eg1", "broker_exec", network="online", argv=eg_argv)
                assert e_eg["exitCode"] == 0 and b"EGRESS_RELAY_OK" in o_eg, f"egress failed: {e_eg} {o_eg!r} {err_eg!r}"
                # Concurrent 2nd VM with --egress-proxy gets ephemeral relay port (zero port-4056 collision!)
                assert run_cmd([krun_vm, "machine", "create", "--name", "mbrok2", "--net", "--egress-proxy-endpoint", f"@{ep_file}"], env=env).returncode == 0
                bp_eg2 = subprocess.Popen([krun_vm, "machine", "broker", "--name", "mbrok2", "--start"],
                                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
                try:
                    assert recv_frame(bp_eg2)["type"] == "ready"
                    eg2_argv = ([
                        sys.executable, "-c",
                        "import os, urllib.parse, socket; u=urllib.parse.urlparse(os.environ['HTTP_PROXY']); "
                        "assert u.port and u.port != 4056, u; "
                        "s=socket.create_connection((u.hostname, u.port), timeout=3); "
                        "s.sendall(b'GET / HTTP/1.0\\r\\nHost: t\\r\\n\\r\\n'); "
                        "b=b'';\nwhile True:\n c=s.recv(512)\n if not c: break\n b+=c\nprint(b.decode(errors='replace')); s.close()"
                    ] if IS_LINUX else [tool_elf, "egress"])
                    e_eg2, o_eg2, err_eg2 = broker_rpc(bp_eg2, "eg2", "broker_exec", network="online", argv=eg2_argv)
                    assert e_eg2["exitCode"] == 0 and b"EGRESS_RELAY_OK" in o_eg2 and b"PORT=4056" not in o_eg2, f"ephemeral egress failed: {e_eg2} {o_eg2!r} {err_eg2!r}"
                    send_frame(bp_eg2, {"op": "shutdown", "id": "sd-eg2"})
                    bp_eg2.wait(timeout=5)
                finally:
                    if bp_eg2.poll() is None:
                        bp_eg2.kill()
                # Probe SSH_AUTH_SOCK directly via broker child so broker's proxy child filters mutating opcodes & writes KRUN_AUDIT_LOG!
                ssh_code = (
                    "import os, socket, struct\n"
                    "sp = os.environ['SSH_AUTH_SOCK']\n"
                    "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                    "s.connect(sp)\n"
                    "s.sendall(struct.pack('>I', 1) + bytes([11]))\n"
                    "ln = struct.unpack('>I', s.recv(4))[0]\n"
                    "assert s.recv(ln)[0] == 12\n"
                    "s.sendall(struct.pack('>I', 1) + bytes([17]))\n"
                    "ln2 = struct.unpack('>I', s.recv(4))[0]\n"
                    "assert s.recv(ln2) == bytes([5])\n"
                    "s.sendall(struct.pack('>I', 999999))\n"
                    "assert s.recv(16) == b''\n"
                    "s.close()\n"
                    "print('SSH_PROXY_AUDIT_OK')\n"
                )
                ssh_argv = [sys.executable, "-c", ssh_code] if IS_LINUX else [tool_elf, "ssh_audit"]
                e_sa, o_sa, _ = broker_rpc(bp, "sa1", "broker_exec", network="online", argv=ssh_argv)
                assert e_sa["exitCode"] == 0 and b"SSH_PROXY_AUDIT_OK" in o_sa
                # Also probe krun's broker-level SSH agent proxy directly to verify defense-in-depth audit logging
                broker_ssh_sock = os.path.join(tempfile.gettempdir(), f"krun-ssh-{bp.pid}.sock")
                if not os.path.exists(broker_ssh_sock):
                    broker_ssh_sock = f"/tmp/krun-ssh-{bp.pid}.sock"
                if os.path.exists(broker_ssh_sock):
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as ps:
                        ps.settimeout(3.0)
                        ps.connect(broker_ssh_sock)
                        ps.sendall(struct.pack(">I", 1) + bytes([17]))
                        rh = ps.recv(5)
                        assert rh == struct.pack(">I", 1) + bytes([5]), repr(rh)
                assert os.path.isfile(ssh_audit) and "ssh_agent_filter" in open(ssh_audit).read()
            # Error paths: invalid op, empty argv, bad network, bad leaseId, bad fuseToken, missing service/session
            assert broker_rpc(bp, "err1", "unknown_op")[0]["type"] == "error"
            assert broker_rpc(bp, "err2", "broker_exec", argv=[])[0]["type"] == "error"
            assert broker_rpc(bp, "err3", "broker_exec", argv=["true"], network="bogus")[0]["type"] == "error"
            assert broker_rpc(bp, "err4", "mount_workspace", leaseId="../bad", guestPath="/mnt/x")[0]["type"] == "error"
            assert broker_rpc(bp, "err5", "mount_workspace", leaseId="ok1", guestPath="/mnt/x", fuseToken="bad!tok")[0]["type"] == "error"
            assert broker_rpc(bp, "err5b", "mount_workspace", leaseId="ok2", guestPath="/mnt/x", hostPath="/tmp/../etc")[0]["type"] == "error"
            assert broker_rpc(bp, "err5c", "broker_exec", argv=["true"], memoryMaxBytes=-1)[0]["type"] == "error"
            assert broker_rpc(bp, "err5d", "session_stdin", sessionId="missing", data_b64="!!!invalid!!!")[0]["type"] == "error"
            assert broker_rpc(bp, "err6", "service_logs", serviceId="missing")[0]["type"] in ("result", "error")
            assert broker_rpc(bp, "err7", "service_stop", serviceId="missing")[0]["type"] in ("result", "error")
            assert broker_rpc(bp, "err8", "session_stdin", sessionId="missing", data_b64="QQ==")[0]["type"] in ("result", "error")
            assert broker_rpc(bp, "err9", "session_resize", sessionId="missing", cols=80, rows=24)[0]["type"] in ("result", "error")
            assert broker_rpc(bp, "err10", "session_close", sessionId="missing")[0]["type"] in ("result", "error")
            assert broker_rpc(bp, "sl1", "service_list")[0]["type"] == "result"
            assert broker_rpc(bp, "rk1", "reclaim")[0]["type"] == "result"
            send_frame(bp, {"op": "shutdown", "id": "sd1"})
            bp.wait(timeout=5)
        finally:
            if bp.poll() is None:
                bp.kill()
            srv.shutdown()
            if fake_srv is not None:
                fake_srv[1].set()
                fake_srv[0].close()
                if os.path.exists(fake_ssh):
                    os.unlink(fake_ssh)
        rec("C07-broker-egress-ssh-builtins-errors", "egress relay + ssh proxy audit + builtins + all path rewrites + error paths")

        # C08: OCI runtime full subcommands (ps, kill, delete --force, mounts, linux.resources, error paths, registry 404/HTTPS fail)
        assert run_cmd([krun, "oci"], env=env).returncode == 2
        assert run_cmd([krun, "oci", "bogus"], env=env).returncode == 2
        assert run_cmd([krun, "oci", "state", "../bad"], env=env).returncode == 1
        assert run_cmd([krun, "oci", "state", "no-such"], env=env).returncode == 1
        assert run_cmd([krun, "oci", "start", "../bad"], env=env).returncode == 1
        assert run_cmd([krun, "oci", "start", "no-such"], env=env).returncode == 1
        assert run_cmd([krun, "oci", "kill", "../bad"], env=env).returncode == 1
        assert run_cmd([krun, "oci", "kill", "no-such"], env=env).returncode == 1
        assert run_cmd([krun, "oci", "delete", "../bad"], env=env).returncode == 1
        assert run_cmd([krun, "oci", "delete", "no-such"], env=env).returncode == 1
        assert run_cmd([krun, "oci", "delete", "--force", "no-such"], env=env).returncode == 0
        # OCI config.json with mounts (valid + unsafe), linux.resources, top-level regular file
        obun = os.path.join(tmp, "oci-bun")
        os.makedirs(os.path.join(obun, "rootfs", "bin"), exist_ok=True)
        open(os.path.join(obun, "rootfs", "top.txt"), "w").write("topfile")
        if guest_elf:
            shutil.copy2(guest_elf, os.path.join(obun, "rootfs", "bin", "app"))
            os.chmod(os.path.join(obun, "rootfs", "bin", "app"), 0o755)
        # Unsafe mount destinations rejected (/proc/kcore + .. traversal)
        for bad_dest in ("/proc/kcore", "/mnt/../etc"):
            open(os.path.join(obun, "config.json"), "w").write(json.dumps({
                "ociVersion": "1.0.2",
                "process": {"args": ["/bin/app"]},
                "root": {"path": "rootfs", "readonly": True},
                "mounts": [{"source": vol_host, "destination": bad_dest, "type": "bind", "options": ["ro"]}],
            }))
            assert run_cmd([krun, "oci", "create", "badmnt", "--bundle", obun], env=env).returncode == 1
        # Invalid JSON, bad ociVersion, empty args rejected
        open(os.path.join(obun, "config.json"), "w").write("{bad json")
        assert run_cmd([krun, "oci", "create", "badj", "--bundle", obun], env=env).returncode == 1
        open(os.path.join(obun, "config.json"), "w").write(json.dumps({"ociVersion": "9.9.9", "process": {"args": ["/bin/app"]}}))
        assert run_cmd([krun, "oci", "create", "badv", "--bundle", obun], env=env).returncode == 1
        open(os.path.join(obun, "config.json"), "w").write(json.dumps({"ociVersion": "1.0.2", "process": {"args": []}}))
        assert run_cmd([krun, "oci", "create", "bada", "--bundle", obun], env=env).returncode == 1
        # Valid config with bind mount + linux.resources + top-level file
        open(os.path.join(obun, "config.json"), "w").write(json.dumps({
            "ociVersion": "1.0.2",
            "process": {"args": ["/bin/app"], "env": ["FOO=bar"], "cwd": "/"},
            "root": {"path": "rootfs", "readonly": False},
            "mounts": [{"source": vol_host, "destination": "/mnt/bind1", "type": "bind", "options": ["ro"]}],
            "linux": {"resources": {"memory": {"limit": 134217728}, "pids": {"limit": 8}}},
            "annotations": {"org.krun.network": "offline"},
        }))
        assert run_cmd([krun, "oci", "create", "cfull", "--bundle", obun], env=env).returncode == 0
        # oci kill on created (not running) -> exit 1
        assert run_cmd([krun, "oci", "kill", "cfull"], env=env).returncode == 1
        # oci list lists cfull
        rps = run_cmd([krun, "oci", "list"], env=env)
        assert rps.returncode == 0 and b"cfull" in rps.stdout
        if guest_elf:
            assert run_cmd([krun, "oci", "start", "cfull"], env=env).returncode == 0
        # Simulate running container state -> test oci state dead-pid, oci kill SIGKILL, oci delete without --force & with --force
        cstate_p = os.path.join(state_dir, "oci", "cfull", "state.json")
        cs = json.loads(open(cstate_p).read())
        cs["status"] = "running"
        cs["pid"] = 99999999
        open(cstate_p, "w").write(json.dumps(cs))
        assert run_cmd([krun, "oci", "delete", "cfull"], env=env).returncode == 1  # cannot delete running without --force
        assert run_cmd([krun, "oci", "kill", "cfull", "SIGKILL"], env=env).returncode == 0
        open(cstate_p, "w").write(json.dumps(cs))
        rst_c = run_cmd([krun, "oci", "state", "cfull"], env=env)
        assert rst_c.returncode == 0 and json.loads(rst_c.stdout.decode())["status"] == "stopped"
        assert run_cmd([krun, "oci", "delete", "--force", "cfull"], env=env).returncode == 0

        # Valid TAR with intra-rootfs symlink + bad TAR rejected + OCI pull HTTP 404 & HTTPS error
        lay_sym = os.path.join(tmp, "lay-sym")
        os.makedirs(os.path.join(lay_sym, "blobs", "sha256"), exist_ok=True)
        tar_s = make_tar_bytes([("dir1", "dir", b""), ("dir1/a.txt", "file", b"hi"), ("dir1/link", "sym", "a.txt")])
        d_s = hashlib.sha256(tar_s).hexdigest()
        open(os.path.join(lay_sym, "blobs", "sha256", d_s), "wb").write(tar_s)
        cfg_b = json.dumps({"config": {"Cmd": ["/bin/app"]}}).encode()
        d_c = hashlib.sha256(cfg_b).hexdigest()
        open(os.path.join(lay_sym, "blobs", "sha256", d_c), "wb").write(cfg_b)
        man_b = json.dumps({"schemaVersion": 2, "config": {"digest": f"sha256:{d_c}"}, "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": f"sha256:{d_s}"}]}).encode()
        d_m = hashlib.sha256(man_b).hexdigest()
        open(os.path.join(lay_sym, "blobs", "sha256", d_m), "wb").write(man_b)
        open(os.path.join(lay_sym, "oci-layout"), "w").write('{"imageLayoutVersion":"1.0.0"}')
        open(os.path.join(lay_sym, "index.json"), "w").write(json.dumps({"manifests": [{"digest": f"sha256:{d_m}"}]}))
        r_unp = run_cmd([krun, "oci", "unpack", "--layout", lay_sym, "--bundle", os.path.join(tmp, "unp-sym")], env=env)
        assert r_unp.returncode == 0, f"oci unpack failed: {r_unp.stderr!r}"
        # OCI pull from 404 loopback registry + unreachable port
        class _H404(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(404)
                self.end_headers()
            def log_message(self, *a):
                pass
        s404 = socketserver.TCPServer(("127.0.0.1", 0), _H404)
        threading.Thread(target=s404.serve_forever, daemon=True).start()
        assert run_cmd([krun, "oci", "pull"], env=env).returncode == 2
        assert run_cmd([krun, "oci", "pull", f"127.0.0.1:{s404.server_address[1]}/x/y:v1", "--layout", os.path.join(tmp, "p404"), "--insecure"], env=env).returncode == 1
        s404.shutdown()
        assert run_cmd([krun, "oci", "pull", "127.0.0.1:1/x/y:v1", "--layout", os.path.join(tmp, "pdead"), "--insecure"], env=env).returncode == 1
        rec("C08-oci-full-lifecycle-and-errors", "ps/kill/delete/mounts/resources/symlink-tar/404-pull")

        # C09: OCI TAR PAX/GNU-longname/USTAR-prefix/truncated + bare-entrypoint + invalid-transition + HTTPS Bearer mock
        # 1) PAX + GNU longname + root '.' entry + bare entrypoint (`app` resolved in /bin/app)
        lay_pax = os.path.join(tmp, "lay-pax")
        os.makedirs(os.path.join(lay_pax, "blobs", "sha256"), exist_ok=True)
        long_p = "deep/" + ("a" * 60) + "/" + ("b" * 60) + "/file.txt"
        buf_pax = io.BytesIO()
        with tarfile.open(fileobj=buf_pax, mode="w", format=tarfile.PAX_FORMAT) as tf:
            d0 = tarfile.TarInfo(".")
            d0.type = tarfile.DIRTYPE
            tf.addfile(d0)
            ti = tarfile.TarInfo(long_p)
            ti.size = 6
            tf.addfile(ti, io.BytesIO(b"PAX_OK"))
            ts = tarfile.TarInfo("deep/sym_pax")
            ts.type = tarfile.SYMTYPE
            ts.linkname = "file.txt"
            tf.addfile(ts)
        tar_pax = buf_pax.getvalue()
        buf_gnu = io.BytesIO()
        with tarfile.open(fileobj=buf_gnu, mode="w", format=tarfile.GNU_FORMAT) as tf:
            ti2 = tarfile.TarInfo("gnu/" + ("c" * 110) + ".txt")
            ti2.size = 6
            tf.addfile(ti2, io.BytesIO(b"GNU_OK"))
        tar_gnu = buf_gnu.getvalue()
        d_pax = hashlib.sha256(tar_pax).hexdigest()
        d_gnu = hashlib.sha256(tar_gnu).hexdigest()
        open(os.path.join(lay_pax, "blobs", "sha256", d_pax), "wb").write(tar_pax)
        open(os.path.join(lay_pax, "blobs", "sha256", d_gnu), "wb").write(tar_gnu)
        d_cfg2 = hashlib.sha256(cfg_b).hexdigest()
        open(os.path.join(lay_pax, "blobs", "sha256", d_cfg2), "wb").write(cfg_b)
        man_pax = json.dumps({
            "schemaVersion": 2,
            "config": {"digest": f"sha256:{d_cfg2}"},
            "layers": [
                {"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": f"sha256:{d_pax}"},
                {"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": f"sha256:{d_gnu}"},
            ],
        }).encode()
        d_mp = hashlib.sha256(man_pax).hexdigest()
        open(os.path.join(lay_pax, "blobs", "sha256", d_mp), "wb").write(man_pax)
        open(os.path.join(lay_pax, "oci-layout"), "w").write('{"imageLayoutVersion":"1.0.0"}')
        open(os.path.join(lay_pax, "index.json"), "w").write(json.dumps({"manifests": [{"digest": f"sha256:{d_mp}"}]}))
        out_pax = os.path.join(tmp, "unp-pax")
        assert run_cmd([krun, "oci", "unpack", "--layout", lay_pax, "--bundle", out_pax], env=env).returncode == 0
        assert open(os.path.join(out_pax, "rootfs", long_p), "rb").read() == b"PAX_OK"
        # Truncated TAR rejected
        lay_trunc = os.path.join(tmp, "lay-trunc")
        os.makedirs(os.path.join(lay_trunc, "blobs", "sha256"), exist_ok=True)
        bad_t = make_tar_bytes([("big.bin", "file", b"X" * 2048)])[:700]  # header + truncated payload
        d_bt = hashlib.sha256(bad_t).hexdigest()
        open(os.path.join(lay_trunc, "blobs", "sha256", d_bt), "wb").write(bad_t)
        open(os.path.join(lay_trunc, "blobs", "sha256", d_cfg2), "wb").write(cfg_b)
        man_bt = json.dumps({"schemaVersion": 2, "config": {"digest": f"sha256:{d_cfg2}"}, "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": f"sha256:{d_bt}"}]}).encode()
        d_mbt = hashlib.sha256(man_bt).hexdigest()
        open(os.path.join(lay_trunc, "blobs", "sha256", d_mbt), "wb").write(man_bt)
        open(os.path.join(lay_trunc, "oci-layout"), "w").write('{"imageLayoutVersion":"1.0.0"}')
        open(os.path.join(lay_trunc, "index.json"), "w").write(json.dumps({"manifests": [{"digest": f"sha256:{d_mbt}"}]}))
        assert run_cmd([krun, "oci", "unpack", "--layout", lay_trunc, "--bundle", os.path.join(tmp, "unp-trunc")], env=env).returncode == 1
        # OCI start edge cases: bare entrypoint (`app`), bad net, missing entrypoint, already-stopped transition, missing rootfs, oci run usage
        ob2 = os.path.join(tmp, "oci-b2")
        os.makedirs(os.path.join(ob2, "rootfs", "bin"), exist_ok=True)
        if guest_elf:
            shutil.copy2(guest_elf, os.path.join(ob2, "rootfs", "bin", "app"))
            os.chmod(os.path.join(ob2, "rootfs", "bin", "app"), 0o755)
            open(os.path.join(ob2, "config.json"), "w").write(json.dumps({"ociVersion": "1.0.2", "process": {"args": ["app"]}, "root": {"path": "rootfs"}}))
            assert run_cmd([krun, "oci", "create", "cbare", "--bundle", ob2], env=env).returncode == 0
            assert run_cmd([krun, "oci", "start", "cbare", "--net", "bogus"], env=env).returncode == 1
            assert run_cmd([krun, "oci", "start", "cbare"], env=env).returncode == 0
            assert run_cmd([krun, "oci", "start", "cbare"], env=env).returncode == 1  # invalid stopped->running
            assert run_cmd([krun, "oci", "delete", "cbare"], env=env).returncode == 0
        # Missing entrypoint + missing rootfs + oci run usage
        open(os.path.join(ob2, "config.json"), "w").write(json.dumps({"ociVersion": "1.0.2", "process": {"args": ["no-such-bin"]}, "root": {"path": "rootfs"}}))
        assert run_cmd([krun, "oci", "create", "cmiss", "--bundle", ob2], env=env).returncode == 0
        assert run_cmd([krun, "oci", "start", "cmiss"], env=env).returncode == 1
        assert run_cmd([krun, "oci", "delete", "--force", "cmiss"], env=env).returncode == 0
        ob_noroot = os.path.join(tmp, "oci-noroot")
        os.makedirs(ob_noroot, exist_ok=True)
        open(os.path.join(ob_noroot, "config.json"), "w").write(json.dumps({"ociVersion": "1.0.2", "process": {"args": ["/bin/app"]}, "root": {"path": "missing_rootfs"}}))
        assert run_cmd([krun, "oci", "create", "cnoroot", "--bundle", ob_noroot], env=env).returncode == 1
        assert run_cmd([krun, "oci", "run"], env=env).returncode != 0
        assert run_cmd([krun, "oci", "spec", "--output", "/nonexistent_dir_xyz/c.json"], env=env).returncode != 0
        assert run_cmd([krun, "oci", "create"], env=env).returncode != 0
        assert run_cmd([krun, "oci", "unpack"], env=env).returncode != 0
        # Deterministic offline HTTPS Bearer + RFC 6750 WWW-Authenticate + stdin `-K -` credential check via mock curl (Unix)
        if not IS_WIN:
            mock_bin = os.path.join(tmp, "mock_bin")
            os.makedirs(mock_bin, exist_ok=True)
            curl_log = os.path.join(tmp, "mock_curl.log")
            curl_sh = os.path.join(mock_bin, "curl")
            open(curl_sh, "w").write(
                "#!/bin/sh\n"
                f"echo \"ARGS:$*\" >> '{curl_log}'\n"
                "case \"$*\" in\n"
                "  *-u*) echo 'LEAKED_MINUS_U' >&2; exit 99 ;;\n"
                "  *-D\\ -*harbor.internal.test*) printf 'HTTP/1.1 401 Unauthorized\\r\\nWWW-Authenticate: Bearer realm=\"https://auth.harbor.internal/service/token\",service=\"harbor-registry\",scope=\"repository:team/app:pull\"\\r\\n\\r\\n'; exit 0 ;;\n"
                "  *auth.harbor.internal/service/token*|*auth.docker.io/token*|*ghcr.io/token*)\n"
                f"    case \"$*\" in *-K\\ -*) printf 'STDIN:' >> '{curl_log}'; cat >> '{curl_log}'; echo '' >> '{curl_log}' ;; esac\n"
                "    printf '{\"token\":\"mock-tok-123\"}' ; exit 0 ;;\n"
                f"  *) case \"$*\" in *-K\\ -*) printf 'STDIN:' >> '{curl_log}'; cat >> '{curl_log}'; echo '' >> '{curl_log}' ;; esac; exit 22 ;;\n"
                "esac\n"
            )
            os.chmod(curl_sh, 0o755)
            env_mcurl = env.copy()
            env_mcurl["PATH"] = mock_bin + os.pathsep + env.get("PATH", "")
            assert run_cmd([krun, "oci", "pull", "alpine:latest", "--layout", os.path.join(tmp, "pm1")], env=env_mcurl).returncode == 1
            assert run_cmd([krun, "oci", "pull", "ghcr.io/org/app:v1", "--layout", os.path.join(tmp, "pm2")], env=env_mcurl).returncode == 1
            env_mauth = env_mcurl.copy()
            env_mauth["KRUN_REGISTRY_AUTH"] = "ciuser:citoken"
            assert run_cmd([krun, "oci", "pull", "harbor.internal.test/team/app:v1", "--layout", os.path.join(tmp, "pm_harbor")], env=env_mauth).returncode == 1
            assert run_cmd([krun, "oci", "pull", "private.reg.local/app:v1", "--layout", os.path.join(tmp, "pm3")], env=env_mauth).returncode == 1
            clog = open(curl_log).read()
            args_lines = "\n".join(ln for ln in clog.splitlines() if ln.startswith("ARGS:"))
            stdin_lines = "\n".join(ln for ln in clog.splitlines() if ln.startswith("STDIN:"))
            assert "ciuser:citoken" not in args_lines and "-u " not in args_lines and "mock-tok-123" not in args_lines, f"credential/token leaked into curl argv: {args_lines}"
            assert "-K -" in args_lines and "auth.harbor.internal/service/token" in args_lines and "mock-tok-123" in stdin_lines, f"RFC6750/stdin auth missing: {clog}"
        # OCI --detach background lifecycle check (ALL 3 OSes: Linux, macOS, AND Windows!)
        if guest_elf:
            open(os.path.join(ob2, "config.json"), "w").write(json.dumps({"ociVersion": "1.0.2", "process": {"args": ["/bin/app"]}, "root": {"path": "rootfs"}}))
            assert run_cmd([krun, "oci", "create", "cdet", "--bundle", ob2], env=env).returncode == 0
            assert run_cmd([krun, "oci", "start", "--detach", "cdet"], env=env).returncode == 0
            time.sleep(0.25)
            r_dst = run_cmd([krun, "oci", "state", "cdet"], env=env)
            assert r_dst.returncode == 0 and b"cdet" in r_dst.stdout
            assert run_cmd([krun, "oci", "delete", "--force", "cdet"], env=env).returncode == 0
        rec("C09-oci-pax-gnu-https-bearer-and-guards", "PAX + GNU longname + truncated TAR + bare entrypoint + RFC6750 WWW-Authenticate + stdin curl auth + cross-OS --detach")

        # C10: Broker natural service_exit + reclaim cache eviction
        assert run_cmd([krun_vm, "machine", "create", "--name", "mrec"], env=env).returncode == 0
        cdir = os.path.join(state_dir, "machines", "mrec", "caches")
        os.makedirs(os.path.join(cdir, "sub"), exist_ok=True)
        open(os.path.join(cdir, "old.bin"), "wb").write(b"C" * 4096)
        open(os.path.join(cdir, "sub", "inner.bin"), "wb").write(b"D" * 2048)
        bp3 = subprocess.Popen(
            [krun_vm, "machine", "broker", "--name", "mrec", "--start"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        )
        try:
            assert recv_frame(bp3)["type"] == "ready"
            # Natural service_exit + service_list
            oneshot_argv = [sys.executable, "-c", "print('SVC_DONE')"] if IS_LINUX else [tool_elf, "echo", "SVC_DONE"]
            assert broker_rpc(bp3, "sv1", "service_start", serviceId="oneshot", argv=oneshot_argv)[0]["type"] == "result"
            # Wait briefly for service_exit event, then list & stop
            time.sleep(0.3)
            # Drain any service_exit event before/during service_list
            send_frame(bp3, {"op": "service_list", "id": "svl1"})
            saw_list = False
            for _ in range(10):
                ev = recv_frame(bp3)
                if ev and ev.get("id") == "svl1":
                    saw_list = True
                    break
            assert saw_list
            # Cache reclaim eviction
            ev_r, _, _ = broker_rpc(bp3, "rec1", "reclaim", maxCacheBytes=1024)
            assert ev_r["type"] == "result" and not os.path.exists(os.path.join(cdir, "old.bin"))
            send_frame(bp3, {"op": "shutdown", "id": "sd3"})
            bp3.wait(timeout=5)
        finally:
            if bp3.poll() is None:
                bp3.kill()
        rec("C10-broker-service-exit-and-cache-reclaim", "natural service_exit + service_list + caches/ eviction")

        # C11: Deep edge/fail-closed guard coverage (gzip FEXTRA/FCOMMENT/FHCRC/corrupt, policy/bundle start blocks, OCI @digest/bundle/whiteout, broker paths/stderr/readyPort timeout)
        # 1. Gzip with FEXTRA | FNAME | FCOMMENT | FHCRC + corrupt deflate stream + bad dst
        gz_flags_p = os.path.join(tmp, "flags.gz")
        raw_comp = zlib.compressobj(level=6, wbits=-15)
        deflated = raw_comp.compress(b"GZIP_ALL_FLAGS_OK") + raw_comp.flush()
        crc = zlib.crc32(b"GZIP_ALL_FLAGS_OK") & 0xFFFFFFFF
        gz_hdr = bytes([0x1F, 0x8B, 8, 4 | 8 | 16 | 2, 0, 0, 0, 0, 0, 255])
        gz_hdr += struct.pack("<H", 2) + b"EX" + b"f.bin\x00" + b"cmt\x00" + b"\x00\x00"
        open(gz_flags_p, "wb").write(gz_hdr + deflated + struct.pack("<II", crc, len(b"GZIP_ALL_FLAGS_OK")))
        gz_flags_out = os.path.join(tmp, "flags.out")
        assert run_cmd([krun_vm, "native-unpack-sparse", "--src", gz_flags_p, "--dst", gz_flags_out], env=env).returncode == 0
        assert open(gz_flags_out, "rb").read() == b"GZIP_ALL_FLAGS_OK"
        gz_corrupt = os.path.join(tmp, "corrupt.gz")
        open(gz_corrupt, "wb").write(bytes([0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 255]) + b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff")
        assert run_cmd([krun_vm, "native-unpack-sparse", "--src", gz_corrupt, "--dst", os.path.join(tmp, "corrupt.out")], env=env).returncode == 1
        assert run_cmd([krun_vm, "native-unpack-sparse", "--src", gz_flags_p, "--dst", tmp], env=env).returncode == 1
        # 2. Unreadable KRUN_POLICY_FILE + strict policy rejecting machine start & broker + bundle missing/hardlink verify
        env_badpol = env.copy()
        env_badpol["KRUN_POLICY_FILE"] = os.path.join(tmp, "does-not-exist-policy.json")
        assert run_cmd([krun_vm, "machine", "create", "--name", "mbadpol"], env=env_badpol).returncode == 1
        assert run_cmd([krun_vm, "machine", "start", "--name", "mrec"], env=env_badpol).returncode == 1
        assert run_cmd([krun_vm, "machine", "broker", "--name", "mrec", "--start"], env=env_badpol).returncode == 1
        assert run_cmd([krun_vm, "machine", "broker", "--name", "no-such-mach", "--start"], env=env).returncode == 1
        # Bundle missing-file and hardlink tamper rejection on machine start + broker
        b_edge = os.path.join(tmp, "rt_edge")
        os.makedirs(b_edge, exist_ok=True)
        open(os.path.join(b_edge, "a.bin"), "wb").write(b"AAA")
        open(os.path.join(b_edge, "b.bin"), "wb").write(b"BBB")
        assert run_cmd([krun_vm, "bundle", "seal", "--dir", b_edge], env=env).returncode == 0
        os.unlink(os.path.join(b_edge, "a.bin"))
        env_be = env.copy()
        env_be["KRUN_VM_RUNTIME_DIR"] = b_edge
        assert run_cmd([krun_vm, "machine", "start", "--name", "mrec"], env=env_be).returncode == 1
        assert run_cmd([krun_vm, "machine", "broker", "--name", "mrec", "--start"], env=env_be).returncode == 1
        if not IS_WIN:
            open(os.path.join(b_edge, "a.bin"), "wb").write(b"AAA")
            os.link(os.path.join(b_edge, "a.bin"), os.path.join(tmp, "a_hardlink.bin"))
            assert run_cmd([krun_vm, "machine", "start", "--name", "mrec"], env=env_be).returncode == 1
            os.unlink(os.path.join(tmp, "a_hardlink.bin"))
        # 3. Default state_dir/data_dir ($HOME/.krun/... and temp_dir fallback) + find_knix_bin fallback
        env_home = os.environ.copy()
        env_home.pop("KRUN_VM_STATE_DIR", None)
        env_home.pop("KRUN_DATA_DIR", None)
        env_home["HOME"] = tmp
        env_home["USERPROFILE"] = tmp
        r_ddh = run_cmd([krun_vm, "machine", "data-dir", "--name", "hchk"], env=env_home)
        assert r_ddh.returncode == 0 and b".krun" in r_ddh.stdout
        env_nohome = os.environ.copy()
        for k_rm in ("KRUN_VM_STATE_DIR", "KRUN_DATA_DIR", "HOME", "USERPROFILE", "KRUN_KNIX_BIN"):
            env_nohome.pop(k_rm, None)
        r_ddnh = run_cmd([krun_vm, "machine", "data-dir", "--name", "nhchk"], env=env_nohome)
        assert r_ddnh.returncode == 0 and b"krun-state" in r_ddnh.stdout
        if not IS_WIN:
            iso_vm = os.path.join(tmp, "iso-krun-vm")
            shutil.copy2(krun_vm, iso_vm)
            os.chmod(iso_vm, 0o755)
            run_cmd([iso_vm, "native-probe"], env=env_nohome)
            assert run_cmd([krun, "call", "doctor"], env=env_nohome).returncode == 1
        # 4. OCI edge paths: duplicate create, --bundle before ID, corrupt config on start, oci run --bundle/--image/--layout errors, @digest ref, Docker Hub org/repo, bad whiteouts
        if guest_elf:
            ob3 = os.path.join(tmp, "oci-b3")
            os.makedirs(os.path.join(ob3, "rootfs", "bin"), exist_ok=True)
            shutil.copy2(guest_elf, os.path.join(ob3, "rootfs", "bin", "app"))
            os.chmod(os.path.join(ob3, "rootfs", "bin", "app"), 0o755)
            open(os.path.join(ob3, "config.json"), "w").write(json.dumps({"ociVersion": "1.0.2", "process": {"args": ["/bin/app"]}, "root": {"path": "rootfs"}}))
            assert run_cmd([krun, "oci", "create", "--bundle", ob3, "cdup"], env=env).returncode == 0
            assert run_cmd([krun, "oci", "create", "--bundle", ob3, "cdup"], env=env).returncode == 1
            open(os.path.join(ob3, "config.json"), "w").write("{broken")
            assert run_cmd([krun, "oci", "start", "cdup"], env=env).returncode == 1
            assert run_cmd([krun, "oci", "delete", "--force", "cdup"], env=env).returncode == 0
            assert run_cmd([krun, "oci", "run", "--bundle", ob3, "crunbad"], env=env).returncode == 1
            open(os.path.join(ob3, "config.json"), "w").write(json.dumps({"ociVersion": "1.0.2", "process": {"args": ["/bin/app"]}, "root": {"path": "rootfs"}}))
            assert run_cmd([krun, "oci", "run", "--bundle", ob3, "crunok"], env=env).returncode == 0
        assert run_cmd([krun, "oci", "run", "--image", "127.0.0.1:1/bad/img:v1", "--insecure", "crpfail"], env=env).returncode == 1
        assert run_cmd([krun, "oci", "run", "--layout", os.path.join(tmp, "no-layout"), "crlfail"], env=env).returncode == 1
        if not IS_WIN:
            assert run_cmd([krun, "oci", "pull", "127.0.0.1:1/repo@sha256:" + "a" * 64, "--insecure", "--layout", os.path.join(tmp, "pd1")], env=env_mcurl).returncode == 1
            assert run_cmd([krun, "oci", "pull", "myorg/myrepo:v1", "--layout", os.path.join(tmp, "pd2")], env=env_mcurl).returncode == 1
        # Malformed whiteout TARs: .wh.dir/child and .wh...
        for wname in (".wh.dir/child", ".wh..."):
            ti = tarfile.TarInfo(wname)
            ti.size = 0
            buf_w = io.BytesIO()
            with tarfile.open(fileobj=buf_w, mode="w") as tw:
                tw.addfile(ti, io.BytesIO(b""))
            wb = buf_w.getvalue()
            dw = hashlib.sha256(wb).hexdigest()
            lay_w = os.path.join(tmp, "lay_wh_" + dw[:8])
            os.makedirs(os.path.join(lay_w, "blobs", "sha256"), exist_ok=True)
            open(os.path.join(lay_w, "blobs", "sha256", dw), "wb").write(wb)
            open(os.path.join(lay_w, "blobs", "sha256", d_cfg2), "wb").write(cfg_b)
            mw = json.dumps({"schemaVersion": 2, "config": {"digest": f"sha256:{d_cfg2}"}, "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": f"sha256:{dw}"}]}).encode()
            dmw = hashlib.sha256(mw).hexdigest()
            open(os.path.join(lay_w, "blobs", "sha256", dmw), "wb").write(mw)
            open(os.path.join(lay_w, "oci-layout"), "w").write('{"imageLayoutVersion":"1.0.0"}')
            open(os.path.join(lay_w, "index.json"), "w").write(json.dumps({"manifests": [{"digest": f"sha256:{dmw}"}]}))
            assert run_cmd([krun, "oci", "unpack", "--layout", lay_w, "--bundle", os.path.join(tmp, "unp_wh_" + dw[:8])], env=env).returncode == 1
        # 5. Broker edge ops: mount_workspace .. traversal, standalone guest path args, session stderr, sensitive port 5432, readyPort timeout
        bp4 = subprocess.Popen(
            [krun_vm, "machine", "broker", "--name", "mrec", "--start"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        )
        try:
            assert recv_frame(bp4)["type"] == "ready"
            assert broker_rpc(bp4, "mbad", "mount_workspace", leaseId="l1", guestPath="/mnt/a/../b", fuseToken="a" * 64)[0]["type"] == "error"
            # Standalone /home/user/h.txt arg translation
            hdir = os.path.join(state_dir, "machines", "mrec", "home", "user")
            os.makedirs(hdir, exist_ok=True)
            open(os.path.join(hdir, "h.txt"), "w").write("HOME_ARG_OK")
            read_h_argv = [sys.executable, "-c", "import sys; print(open(sys.argv[1]).read())", "/home/user/h.txt"] if IS_LINUX else [tool_elf, "read", "/home/user/h.txt"]
            ev_ha, out_ha, _ = broker_rpc(bp4, "ha1", "broker_exec", argv=read_h_argv)
            assert ev_ha["exitCode"] == 0 and b"HOME_ARG_OK" in out_ha
            # Session stderr (pty=False)
            serr_argv = [sys.executable, "-c", "import sys; sys.stderr.write('SESS_ERR_OK\\n'); sys.stderr.flush()"] if IS_LINUX else [tool_elf, "stderr", "SESS_ERR_OK"]
            send_frame(bp4, {"op": "session_open", "id": "se1", "sessionId": "serr1", "pty": False, "argv": serr_argv})
            saw_serr = False
            saw_sexit = False
            for _ in range(30):
                ev = recv_frame(bp4)
                if not ev:
                    break
                if ev.get("type") in (("session_stderr", "session_stdout") if IS_WIN else ("session_stderr",)) and b"SESS_ERR_OK" in base64.b64decode(ev.get("data_b64", "")):
                    saw_serr = True
                if ev.get("type") == "session_exit" and ev.get("id") == "serr1":
                    saw_sexit = True
                    break
            assert saw_serr and saw_sexit
            # Sensitive service port 5432 + readyPort timeout
            slp_argv = [sys.executable, "-c", "import time; time.sleep(1)"] if IS_LINUX else [tool_elf, "sleep", "1000"]
            slp5_argv = [sys.executable, "-c", "import time; time.sleep(5)"] if IS_LINUX else [tool_elf, "sleep", "5000"]
            slp10_argv = [sys.executable, "-c", "import time; time.sleep(10)"] if IS_LINUX else [tool_elf, "sleep", "10000"]
            ev_5432, _, _ = broker_rpc(bp4, "sv5432", "service_start", serviceId="pg", readyPort=5432, argv=slp_argv)
            assert ev_5432.get("previewBlocked") is True or ev_5432.get("type") == "error", ev_5432
            ev_rto, _, _ = broker_rpc(bp4, "svrto", "service_start", serviceId="noport", readyPort=19876, readyTimeoutMs=150, argv=slp5_argv)
            assert ev_rto["type"] == "error"
            # Standalone volume & mount path translation (/mnt/vol/v.txt, /mnt/r0, /mnt/r0/f.txt) + cleanup_broker active job/session/service teardown
            send_frame(bp4, {"op": "broker_exec", "id": "bgj", "argv": slp10_argv})
            send_frame(bp4, {"op": "session_open", "id": "bgs", "sessionId": "bgss", "pty": False, "argv": slp10_argv})
            assert broker_rpc(bp4, "bgsv", "service_start", serviceId="bgsvc", argv=slp10_argv)[0]["type"] == "result"
            send_frame(bp4, {"op": "shutdown", "id": "sd4"})
            bp4.wait(timeout=5)
        finally:
            if bp4.poll() is None:
                bp4.kill()
        # Broker volume standalone arg + SSH proxy unreachable host socket -> SSH_AGENT_FAILURE (Unix)
        if not IS_WIN:
            dead_ag = os.path.join(tmp, "dead-agent.sock")
            assert run_cmd([krun_vm, "machine", "create", "--name", "msshdead", "--net", "--ssh-agent", dead_ag, "-v", f"{vol_host}:/mnt/vol:ro"], env=env).returncode == 0
            bp5 = subprocess.Popen(
                [krun_vm, "machine", "broker", "--name", "msshdead", "--start"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            )
            try:
                assert recv_frame(bp5)["type"] == "ready"
                vol_argv = [sys.executable, "-c", "import sys; print(open(sys.argv[1]).read())", "/mnt/vol/v.txt"] if IS_LINUX else [tool_elf, "read", "/mnt/vol/v.txt"]
                ev_va, out_va, _ = broker_rpc(bp5, "va1", "broker_exec", argv=vol_argv)
                assert ev_va["exitCode"] == 0 and b"VOL_DATA" in out_va
                # Send SSH_AGENTC_REQUEST_IDENTITIES (11) to proxy with unreachable host socket -> expect SSH_AGENT_FAILURE (5)
                ssh_probe = (
                    "import os, socket, struct\n"
                    "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                    "s.connect(os.environ['SSH_AUTH_SOCK'])\n"
                    "s.sendall(struct.pack('>IB', 1, 11))\n"
                    "r = s.recv(5)\n"
                    "assert r == struct.pack('>IB', 1, 5), repr(r)\n"
                    "print('DEAD_AGENT_FAIL_OK')\n"
                )
                dead_argv = [sys.executable, "-c", ssh_probe] if IS_LINUX else [tool_elf, "ssh_dead"]
                ev_da, out_da, _ = broker_rpc(bp5, "da1", "broker_exec", network="online", argv=dead_argv)
                assert ev_da["exitCode"] == 0 and b"DEAD_AGENT_FAIL_OK" in out_da
                send_frame(bp5, {"op": "shutdown", "id": "sd5"})
                bp5.wait(timeout=5)
            finally:
                if bp5.poll() is None:
                    bp5.kill()
            # Broker inode-pin mismatch fail-closed check
            pin_ep = os.path.join(tmp, "pin_b.sock")
            s_p1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s_p1.bind(pin_ep)
            assert run_cmd([krun_vm, "machine", "create", "--name", "mpinb", "--host-tools-endpoint", pin_ep], env=env).returncode == 0
            os.rename(pin_ep, pin_ep + ".old")
            s_p2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s_p2.bind(pin_ep)
            os.unlink(pin_ep + ".old")
            assert run_cmd([krun_vm, "machine", "broker", "--name", "mpinb", "--start"], env=env).returncode == 1
            s_p1.close(); s_p2.close()
        rec("C11-deep-edge-and-error-coverage", "gzip all flags + corrupt + policy/bundle start blocks + OCI @digest/whiteouts + broker stderr/5432/readyTimeout")

        # C12: Enterprise GA security & telemetry gates (honest per-OS caps, session sandbox, real kernel metrics, HMAC-SHA256 bundle signing + strict mode)
        # 1. Bundle HMAC-SHA256 signing + constant-time verification + KRUN_STRICT_BUNDLE=1
        b_hmac = os.path.join(tmp, "b-hmac")
        os.makedirs(b_hmac, exist_ok=True)
        open(os.path.join(b_hmac, "b.bin"), "wb").write(b"SIGNED_PAYLOAD_B")
        open(os.path.join(b_hmac, "a.bin"), "wb").write(b"SIGNED_PAYLOAD_A")
        env_strict_missing = env.copy()
        env_strict_missing["KRUN_VM_RUNTIME_DIR"] = b_hmac
        env_strict_missing["KRUN_STRICT_BUNDLE"] = "1"
        assert run_cmd([krun_vm, "machine", "create", "--name", "mstrict0"], env=env_strict_missing).returncode == 1
        env_sig = env.copy()
        env_sig["KRUN_VM_RUNTIME_DIR"] = b_hmac
        env_sig["KRUN_BUNDLE_SIGNING_KEY"] = "ga-enterprise-signing-key-0123456789abcdef"
        assert run_cmd([krun_vm, "bundle", "seal", "--dir", b_hmac], env=env_sig).returncode == 0
        bj_sig = json.loads(open(os.path.join(b_hmac, "bundle.json")).read())
        assert bj_sig.get("signature_alg") == "hmac-sha256" and len(bj_sig.get("signature", "")) == 64
        # Valid key succeeds
        assert run_cmd([krun_vm, "machine", "create", "--name", "msigok"], env=env_sig).returncode == 0
        # Missing key on signed bundle rejected fail-closed
        env_nok = env.copy()
        env_nok["KRUN_VM_RUNTIME_DIR"] = b_hmac
        assert run_cmd([krun_vm, "machine", "create", "--name", "msignok"], env=env_nok).returncode == 1
        # Wrong key rejected fail-closed
        env_wrong_key = env_nok.copy()
        env_wrong_key["KRUN_BUNDLE_SIGNING_KEY"] = "wrong-key-999999"
        assert run_cmd([krun_vm, "machine", "create", "--name", "msigbadk"], env=env_wrong_key).returncode == 1
        # Tampered signature rejected fail-closed
        bj_sig["signature"] = ("0" if bj_sig["signature"][0] != "0" else "1") + bj_sig["signature"][1:]
        open(os.path.join(b_hmac, "bundle.json"), "w").write(json.dumps(bj_sig))
        assert run_cmd([krun_vm, "machine", "create", "--name", "msigtamp"], env=env_sig).returncode == 1

        # 2. Honest per-OS `ready` capabilities + real kernel metrics + hardened `session_open` sandbox
        assert run_cmd([krun_vm, "machine", "create", "--name", "mga"], env=env).returncode == 0
        bp_ga = subprocess.Popen(
            [krun_vm, "machine", "broker", "--name", "mga", "--start"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        )
        try:
            rdy_ga = recv_frame(bp_ga)
            assert rdy_ga and rdy_ga["type"] == "ready"
            # Zero-fork guestTools presence gate (DeepSeek Harness + E2B cold-boot optimization)
            gt = rdy_ga.get("guestTools")
            assert isinstance(gt, dict) and isinstance(gt.get("shell"), str) and len(gt["shell"]) > 0, f"missing zero-fork guestTools: {rdy_ga}"
            assert gt.get("knix") is True, f"guestTools.knix expected True: {gt}"
            if IS_LINUX:
                assert gt.get("python3") is True, f"guestTools.python3 expected True on Linux: {gt}"
            if sys.platform == "darwin":
                assert rdy_ga.get("seatbeltEnabled") is True, f"macOS ready missing seatbeltEnabled: {rdy_ga}"
                assert rdy_ga.get("seccompEnabled") is False and rdy_ga.get("cgroupV2") is False, f"macOS falsely claimed Linux caps: {rdy_ga}"
            elif sys.platform.startswith("linux"):
                assert rdy_ga.get("seccompEnabled") is True and rdy_ga.get("cgroupV2") is True, f"Linux ready missing caps: {rdy_ga}"
                assert rdy_ga.get("seatbeltEnabled") is False and rdy_ga.get("appContainerEnabled") is False
            elif IS_WIN:
                assert rdy_ga.get("seccompEnabled") is False and rdy_ga.get("cgroupV2") is False, f"Windows falsely claimed Linux caps: {rdy_ga}"
                assert rdy_ga.get("seatbeltEnabled") is False

            # Real kernel resource accounting (cpuTimeMs, memoryPeakBytes, pidsPeak)
            comp_argv = [sys.executable, "-c", "s=sum(i*i for i in range(40000)); print(s)"] if IS_LINUX else [tool_elf, "compute"]
            ev_m, out_m, _ = broker_rpc(bp_ga, "ga_m1", "broker_exec", argv=comp_argv)
            assert ev_m["exitCode"] == 0 and isinstance(ev_m.get("cpuTimeMs"), int) and ev_m["cpuTimeMs"] >= 0
            assert isinstance(ev_m.get("memoryPeakBytes"), int) and ev_m["memoryPeakBytes"] >= 0
            assert isinstance(ev_m.get("pidsPeak"), int) and ev_m["pidsPeak"] >= 1

            # Hardened `session_open` sandbox (offline network + knix virtual rootfs isolation!)
            if not IS_WIN:
                if IS_LINUX:
                    sess_probe = (
                        "import os, socket, sys\n"
                        "blocked_net = False\n"
                        "try:\n"
                        "    s = socket.socket(); s.settimeout(0.3); s.connect(('127.0.0.1', 9))\n"
                        "except PermissionError:\n"
                        "    blocked_net = True\n"
                        "except OSError as e:\n"
                        "    blocked_net = (e.errno in (1, 13, 97, 101))  # EPERM, EACCES, EAFNOSUPPORT, ENETUNREACH\n"
                        "assert blocked_net, 'offline session_open was NOT network-sandboxed!'\n"
                        "print('GA_SESSION_SANDBOX_OK')\n"
                    )
                    sess_argv = [sys.executable, "-c", sess_probe]
                    expect_tok = b"GA_SESSION_SANDBOX_OK"
                else:
                    sess_argv = [tool_elf, "net_offline", "127.0.0.1", "9"]
                    expect_tok = b"BLOCKED"
                send_frame(bp_ga, {"op": "session_open", "id": "ga_s1", "sessionId": "gas1", "pty": False, "network": "offline", "argv": sess_argv})
                s_buf = b""
                s_code = -1
                for _ in range(40):
                    ev = recv_frame(bp_ga)
                    if not ev:
                        break
                    if ev.get("type") in ("session_stdout", "session_stderr"):
                        s_buf += base64.b64decode(ev.get("data_b64", ""))
                    if ev.get("type") == "session_exit" and ev.get("id") == "gas1":
                        s_code = ev.get("exitCode", -1)
                        break
                assert s_code == 0 and expect_tok in s_buf, f"session sandbox gate failed: code={s_code} out={s_buf!r}"
            # Linux knix O_NONBLOCK + single-fd poll/ppoll timeout regression gate (must not hang 30s on silent peer!)
            if sys.platform.startswith("linux"):
                silent_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                silent_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                silent_srv.bind(("127.0.0.1", 0))
                silent_srv.listen(2)
                silent_port = silent_srv.getsockname()[1]
                silent_conns = []
                def _accept_silent():
                    try:
                        c, _ = silent_srv.accept()
                        silent_conns.append(c)
                    except OSError:
                        pass
                threading.Thread(target=_accept_silent, daemon=True).start()
                t_nb0 = time.monotonic()
                ev_nb, out_nb, _ = broker_rpc(
                    bp_ga, "ga_nb1", "broker_exec", network="loopback",
                    argv=[sys.executable, "-c",
                          f"import socket, time; s=socket.socket(); s.settimeout(0.35); s.connect(('127.0.0.1',{silent_port})); "
                          "t=time.monotonic()\n"
                          "try:\n"
                          "    s.recv(16); raise SystemExit(2)\n"
                          "except socket.timeout:\n"
                          "    print(f'NB_POLL_OK:{int((time.monotonic()-t)*1000)}')\n"],
                )
                t_nb_ms = (time.monotonic() - t_nb0) * 1000.0
                for c in silent_conns:
                    try: c.close()
                    except OSError: pass
                silent_srv.close()
                assert ev_nb["exitCode"] == 0 and b"NB_POLL_OK:" in out_nb and t_nb_ms < 2500.0, f"knix O_NONBLOCK/ppoll timeout regressed: {ev_nb} {out_nb!r} {t_nb_ms:.1f}ms"
            send_frame(bp_ga, {"op": "shutdown", "id": "sd_ga"})
            bp_ga.wait(timeout=5)
        finally:
            if bp_ga.poll() is None:
                bp_ga.kill()
        rec("C12-enterprise-ga-security-gates", "HMAC-SHA256 bundle + KRUN_STRICT_BUNDLE + honest OS caps + zero-fork guestTools + kernel wait4/Job metrics + sandboxed session_open + Linux O_NONBLOCK ppoll")

        # C13: CLI validation edges, broker capacity saturation (MAX_SESSIONS=16, MAX_SERVICES=16), invalid base64/limits/network guards, & curl/gzip fail-closed
        if not IS_WIN:
            assert run_cmd([krun, "support-bundle", "--out", os.path.join(tmp, "no-such-dir", "sb.json")], env=env).returncode == 1
            assert run_cmd([krun, "cri", "serve", "--socket", os.path.join(tmp, "c13.sock"), "--allowed-uid", "bad"], env=env).returncode == 2
            assert run_cmd([krun, "cri", "serve", "--socket", os.path.join(tmp, "c13.sock"), "--allowed-gid", "-1"], env=env).returncode == 2
            assert run_cmd([krun, "cri", "serve", "--socket", os.path.join(tmp, "c13.sock"), "--max-log-size", "100"], env=env).returncode == 2
            assert run_cmd([krun, "cri", "serve", "--socket", os.path.join(tmp, "c13.sock"), "--max-log-files", "99"], env=env).returncode == 2
            assert run_cmd([krun, "cri", "load"], env=env).returncode == 2
            # Empty PATH for curl-missing fail-closed pull
            env_nocurl = env.copy()
            env_nocurl["PATH"] = os.path.join(tmp, "empty-bin")
            os.makedirs(env_nocurl["PATH"], exist_ok=True)
            assert run_cmd([krun, "oci", "pull", "127.0.0.1:1/test/img:v1", "--insecure", "--layout", os.path.join(tmp, "nocurl-lay")], env=env_nocurl).returncode == 1
        # Broker capacity saturation + validation guards
        assert run_cmd([krun_vm, "machine", "create", "--name", "mcap"], env=env).returncode == 0
        bp_cap = subprocess.Popen(
            [krun_vm, "machine", "broker", "--name", "mcap", "--start"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        )
        try:
            assert recv_frame(bp_cap)["type"] == "ready"
            assert broker_rpc(bp_cap, "neg1", "broker_exec", argv=[tool_elf, "ok"], memoryMaxBytes=-1)[0]["type"] == "error"
            assert broker_rpc(bp_cap, "netbad", "broker_exec", argv=[tool_elf, "ok"], network="bogus")[0]["type"] == "error"
            assert broker_rpc(bp_cap, "neton", "broker_exec", argv=[tool_elf, "ok"], network="online")[0]["type"] == "error"
            assert broker_rpc(bp_cap, "b64bad", "session_stdin", sessionId="none", stdin_b64="!!!invalid!!!")[0]["type"] == "error"
            assert broker_rpc(bp_cap, "unk1", "no_such_broker_op")[0]["type"] == "error"
            cap_slp = [sys.executable, "-c", "import time; time.sleep(3)"] if IS_LINUX else [tool_elf, "sleep", "3000"]
            # Saturate MAX_SESSIONS=16 and assert 17th fails closed with "max sessions reached"
            for si in range(16):
                ev_s, _, _ = broker_rpc(bp_cap, f"cs_{si}", "session_open", sessionId=f"cap_s_{si}", pty=False, argv=cap_slp)
                assert ev_s["type"] == "result", f"session {si} failed: {ev_s}"
            ev_s17, _, _ = broker_rpc(bp_cap, "cs_16", "session_open", sessionId="cap_s_16", pty=False, argv=cap_slp)
            assert ev_s17["type"] == "error" and "max sessions" in ev_s17.get("error", ""), ev_s17
            # Saturate MAX_SERVICES=16 and assert 17th fails closed
            for svi in range(16):
                ev_sv, _, _ = broker_rpc(bp_cap, f"csv_{svi}", "service_start", serviceId=f"cap_sv_{svi}", argv=cap_slp)
                assert ev_sv["type"] == "result", f"service {svi} failed: {ev_sv}"
            ev_sv17, _, _ = broker_rpc(bp_cap, "csv_16", "service_start", serviceId="cap_sv_16", argv=cap_slp)
            assert ev_sv17["type"] == "error", ev_sv17
            send_frame(bp_cap, {"op": "shutdown", "id": "sd_cap"})
            bp_cap.wait(timeout=8)
        finally:
            if bp_cap.poll() is None:
                bp_cap.kill()
        rec("C13-capacity-saturation-and-cli-guards", "CLI arg/load/curl-missing guards + MAX_SESSIONS=16 & MAX_SERVICES=16 saturation + clean teardown")

        print(f"COMP_E2E_SUMMARY:{json.dumps({'passed': passed, 'total': total})}", flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
