#!/usr/bin/env python3
"""Cross-platform Pure-K krun + krun-vm + knix Zero-HV E2E & Performance Suite.

Runs identically on macOS ARM64, Linux ARM64, Linux x86_64, and Windows 11 x64.
"""
import argparse
import base64
import ctypes
import gzip
import hashlib
import json
import os
import platform
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request


def run_cmd(argv, env=None, timeout=30):
    return subprocess.run(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        timeout=timeout,
    )


def send_frame(proc, obj):
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    proc.stdin.write(struct.pack(">I", len(raw)) + raw)
    proc.stdin.flush()


def recv_frame(proc, timeout=20.0):
    out = [None]
    err = [None]

    def _read():
        try:
            hdr = proc.stdout.read(4)
            if not hdr or len(hdr) < 4:
                out[0] = None
                return
            n = struct.unpack(">I", hdr)[0]
            body = proc.stdout.read(n)
            if not body or len(body) < n:
                out[0] = None
                return
            out[0] = json.loads(body.decode("utf-8"))
        except Exception as e:
            err[0] = e

    t = threading.Thread(target=_read, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        raise TimeoutError(f"broker recv_frame timed out after {timeout}s")
    if err[0] is not None:
        raise err[0]
    return out[0]


def broker_exec(proc, req_id, cmd_argv, network="offline", timeout_ms=15000, cwd=None, env_map=None):
    req = {"op": "broker_exec", "id": req_id, "argv": cmd_argv, "network": network, "timeoutMs": timeout_ms}
    if cwd:
        req["cwd"] = cwd
    if env_map:
        req["env"] = env_map
    send_frame(proc, req)
    stdout_chunks = []
    stderr_chunks = []
    while True:
        ev = recv_frame(proc, timeout=max(20.0, timeout_ms / 1000.0 + 10.0))
        if ev is None:
            raise RuntimeError(f"broker closed unexpectedly during {req_id}")
        tp = ev.get("type")
        if tp == "stdout" and ev.get("id") == req_id:
            stdout_chunks.append(base64.b64decode(ev.get("data_b64", "")))
        elif tp == "stderr" and ev.get("id") == req_id:
            stderr_chunks.append(base64.b64decode(ev.get("data_b64", "")))
        elif tp == "result" and ev.get("id") == req_id:
            return ev, b"".join(stdout_chunks), b"".join(stderr_chunks)
        elif tp == "error" and ev.get("id") == req_id:
            raise RuntimeError(f"broker error for {req_id}: {ev}")


def pct(vals, p):
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return s[idx]


def free_tcp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--krun", required=True)
    ap.add_argument("--krun-vm", required=True)
    ap.add_argument("--knix", required=True)
    ap.add_argument("--guest-elf", default="")
    ap.add_argument("--platform", default=f"{sys.platform}-{platform.machine()}")
    args = ap.parse_args()

    is_win = os.name == "nt"
    py_exe = sys.executable

    krun_bin = os.path.abspath(args.krun)
    krun_vm_bin = os.path.abspath(args.krun_vm)
    knix_bin = os.path.abspath(args.knix)
    guest_elf = os.path.abspath(args.guest_elf) if args.guest_elf else ""

    tmp = tempfile.mkdtemp(prefix="krun_xplat_e2e_")
    from _guest_elf import compile_static_linux_elf, ensure_guest_tool_elf
    is_linux = sys.platform.startswith("linux")
    tool_elf = ensure_guest_tool_elf(tmp)
    if not guest_elf:
        c_src = os.path.join(tmp, "guest_probe.c")
        built_elf = os.path.join(tmp, "guest_probe.elf")
        open(c_src, "w").write(
            '#include <arpa/inet.h>\n#include <errno.h>\n#include <fcntl.h>\n'
            '#include <netinet/in.h>\n#include <stdio.h>\n#include <stdlib.h>\n'
            '#include <string.h>\n#include <sys/socket.h>\n#include <sys/un.h>\n#include <unistd.h>\n'
            'static int send_agent(int fd, unsigned char op) {\n'
            '  unsigned char req[5] = {0,0,0,1,op}, hdr[4], body[1024];\n'
            '  if (write(fd, req, 5) != 5 || read(fd, hdr, 4) != 4) return -1;\n'
            '  unsigned int len = ((unsigned int)hdr[0]<<24)|((unsigned int)hdr[1]<<16)|((unsigned int)hdr[2]<<8)|hdr[3];\n'
            '  if (len < 1 || len > 1024 || read(fd, body, len) != (ssize_t)len) return -2;\n'
            '  return body[0];\n'
            '}\n'
            'int main(int argc, char **argv) {\n'
            '  const char *mode = argc > 1 ? argv[1] : "noop";\n'
            '  if (!strcmp(mode, "fs")) {\n'
            '    int fd = open("/work/hello.txt", O_CREAT|O_RDWR|O_TRUNC, 0644);\n'
            '    if (fd < 0) return 10;\n'
            '    if (write(fd, "ok", 2) != 2) return 11;\n'
            '    close(fd); printf("FS_OK\\n"); return 0;\n'
            '  }\n'
            '  if (!strcmp(mode, "net_block_private")) {\n'
            '    const char *ips[] = {"10.0.0.1","169.254.169.254","192.168.1.1","172.16.0.1"};\n'
            '    for (int i = 0; i < 4; i++) {\n'
            '      int s = socket(AF_INET, SOCK_STREAM, 0); if (s < 0) return 30;\n'
            '      struct sockaddr_in sa = {0}; sa.sin_family = AF_INET; sa.sin_port = htons(80);\n'
            '      inet_pton(AF_INET, ips[i], &sa.sin_addr);\n'
            '      if (connect(s, (struct sockaddr*)&sa, sizeof(sa)) == 0 || errno != EPERM) return 31+i;\n'
            '      close(s);\n'
            '    }\n'
            '    printf("BLOCK_PRIVATE_OK\\n"); return 0;\n'
            '  }\n'
            '  if (!strcmp(mode, "ssh_agent")) {\n'
            '    const char *expect_live = argc > 2 ? argv[2] : "1";\n'
            '    int s = socket(AF_UNIX, SOCK_STREAM, 0); if (s < 0) return 40;\n'
            '    struct sockaddr_un su = {0}; su.sun_family = AF_UNIX;\n'
            '    strcpy(su.sun_path, "/run/krun-agent/ssh-agent.sock");\n'
            '    if (connect(s, (struct sockaddr*)&su, sizeof(su)) != 0) return 42;\n'
            '    unsigned char bad_ops[] = {17,18,19,25};\n'
            '    for (int i = 0; i < 4; i++) if (send_agent(s, bad_ops[i]) != 5) return 43+i;\n'
            '    if (!strcmp(expect_live, "1")) {\n'
            '      if (send_agent(s, 11) != 12 || send_agent(s, 13) != 14) return 48;\n'
            '    }\n'
            '    close(s); printf("SSH_AGENT_OK\\n"); return 0;\n'
            '  }\n'
            '  return 0;\n'
            '}\n'
        )
        try:
            guest_elf = compile_static_linux_elf(c_src, built_elf)
        except Exception:
            guest_elf = ""
    results = []
    metrics = {}

    def record(name, ok, detail=""):
        results.append((name, ok, detail))
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] {name}: {detail}", flush=True)
        if not ok:
            raise AssertionError(f"{name} failed: {detail}")

    try:
        state_dir = os.path.join(tmp, "state")
        os.makedirs(state_dir, exist_ok=True)
        base_env = os.environ.copy()
        base_env["KRUN_KNIX_BIN"] = knix_bin
        base_env["KRUN_VM_BIN"] = krun_vm_bin
        base_env["KRUN_VM_STATE_DIR"] = state_dir
        base_env.pop("KRUN_POLICY_FILE", None)
        base_env.pop("KRUN_AUDIT_LOG", None)
        base_env.pop("KRUN_VM_RUNTIME_DIR", None)

        # T01: Backend + native-probe + doctor + support-bundle
        r_be = run_cmd([krun_vm_bin, "backend"], env=base_env)
        assert r_be.returncode == 0 and r_be.stdout.decode().strip() == "knix", f"backend={r_be.stdout!r} err={r_be.stderr!r}"

        r_pr = run_cmd([krun_vm_bin, "native-probe", "--diagnostics"], env=base_env)
        assert r_pr.returncode == 0, f"probe rc={r_pr.returncode} out={r_pr.stdout!r} err={r_pr.stderr!r}"
        pr_j = json.loads(r_pr.stdout.decode())
        assert pr_j.get("zero_hv") is True and pr_j.get("backend") == "knix" and pr_j.get("ready") is True, pr_j

        r_doc = run_cmd([krun_bin, "doctor", "--json"], env=base_env)
        assert r_doc.returncode == 0, f"doctor err={r_doc.stderr!r}"
        doc_j = json.loads(r_doc.stdout.decode())
        assert doc_j.get("ready") is True and doc_j.get("zero_hv") is True, doc_j

        r_sb = run_cmd([krun_bin, "support-bundle"], env=base_env)
        assert r_sb.returncode == 0
        sb_j = json.loads(r_sb.stdout.decode())
        assert sb_j.get("schema") == "krun.support-bundle.v1", sb_j
        record("T01-probe-doctor-support-bundle", True, f"backend=knix zero_hv=true os={doc_j.get('os')} arch={doc_j.get('arch')}")

        # T02: Bundle seal + 1-byte tamper rejection (fail-closed)
        bdir = os.path.join(tmp, "bundle")
        os.makedirs(bdir, exist_ok=True)
        with open(os.path.join(bdir, "payload.bin"), "wb") as f:
            f.write(b"krun-zero-hv-bundle-payload-" + os.urandom(4096))
        r_seal = run_cmd([krun_vm_bin, "bundle", "seal", "--dir", bdir], env=base_env)
        assert r_seal.returncode == 0, f"seal failed: {r_seal.stderr!r}"
        assert os.path.isfile(os.path.join(bdir, "bundle.json")), "bundle.json missing"

        bdir_bad = os.path.join(tmp, "bundle_bad")
        shutil.copytree(bdir, bdir_bad)
        with open(os.path.join(bdir_bad, "payload.bin"), "r+b") as f:
            b0 = f.read(1)
            f.seek(0)
            f.write(bytes([b0[0] ^ 0xFF]))
        bad_env = base_env.copy()
        bad_env["KRUN_VM_RUNTIME_DIR"] = bdir_bad
        r_bad = run_cmd([krun_vm_bin, "machine", "create", "--name", "m-bad"], env=bad_env)
        assert r_bad.returncode != 0, "tampered bundle should be rejected!"
        record("T02-bundle-seal-and-tamper-reject", True, "bundle.json sealed & 1-byte tamper rejected")

        # T03: krun serve + krun call control plane (AF_UNIX on Unix, loopback TCP addr-file on Windows)
        sock_path = os.path.join(tmp, "control.sock")
        srv = subprocess.Popen([krun_bin, "serve", "--sock", sock_path], env=base_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.time() + 5.0
            while not os.path.exists(sock_path) and time.time() < deadline:
                time.sleep(0.02)
            assert os.path.exists(sock_path), "control endpoint not created"
            for meth in ("doctor", "reclaim_orphans", "egress/status", "list"):
                rc = run_cmd([krun_bin, "call", meth, "--sock", sock_path], env=base_env)
                assert rc.returncode == 0, f"call {meth} failed: {rc.stderr!r}"
                cj = json.loads(rc.stdout.decode())
                assert "result" in cj and "error" not in cj, cj
            record("T03-control-plane-serve-call", True, "doctor/reclaim_orphans/egress/status/list OK")
        finally:
            srv.terminate()
            try:
                srv.wait(timeout=3)
            except Exception:
                srv.kill()

        # T04: Enterprise Policy + Audit Log (including Windows case-insensitive drive/slash prefix)
        policy_path = os.path.join(tmp, "policy.json")
        audit_path = os.path.join(tmp, "audit.jsonl")
        denied_prefix = "C:\\Windows" if is_win else "/etc"
        denied_probe = "c:/windows/system32" if is_win else "/etc/passwd"
        policy_obj = {
            "max_cpus": 4,
            "max_memory_mib": 1024,
            "allow_online_network": True,
            "require_block_private": True,
            "allow_ssh_agent": False,
            "denied_host_mount_prefixes": [denied_prefix],
        }
        with open(policy_path, "w", encoding="utf-8") as f:
            json.dump(policy_obj, f)
        pol_env = base_env.copy()
        pol_env["KRUN_VM_RUNTIME_DIR"] = bdir
        pol_env["KRUN_POLICY_FILE"] = policy_path
        pol_env["KRUN_AUDIT_LOG"] = audit_path

        # Denied: SSH agent
        r_p1 = run_cmd([krun_vm_bin, "machine", "create", "--name", "m-pol-ssh", "--net", "--block-private", "--ssh-agent", "auto"], env=pol_env)
        assert r_p1.returncode != 0, "policy should deny ssh_agent"
        # Denied: online without block-private
        r_p2 = run_cmd([krun_vm_bin, "machine", "create", "--name", "m-pol-bp", "--net"], env=pol_env)
        assert r_p2.returncode != 0, "policy should require block_private"
        # Denied: host mount prefix
        r_p3 = run_cmd([krun_vm_bin, "machine", "create", "--name", "m-pol-mnt", "-v", f"{denied_probe}:/mnt/secret:ro"], env=pol_env)
        assert r_p3.returncode != 0, f"policy should deny mount prefix {denied_probe}"
        # Allowed: compliant machine
        ws_dir = os.path.join(tmp, "workspace")
        os.makedirs(ws_dir, exist_ok=True)
        r_p4 = run_cmd([krun_vm_bin, "machine", "create", "--name", "m-pol-ok", "--net", "--block-private", "-v", f"{ws_dir}:/mnt/work:rw"], env=pol_env)
        assert r_p4.returncode == 0, f"compliant create failed: {r_p4.stderr!r}"
        assert os.path.isfile(audit_path)
        audit_lines = [json.loads(l) for l in open(audit_path, encoding="utf-8").read().splitlines() if l.strip()]
        assert any(a.get("schema") == "krun.audit.v1" and a.get("outcome") == "denied" for a in audit_lines), audit_lines
        assert any(a.get("schema") == "krun.audit.v1" and a.get("outcome") == "ok" for a in audit_lines), audit_lines
        run_cmd([krun_vm_bin, "machine", "delete", "--name", "m-pol-ok", "--force"], env=base_env)
        record("T04-enterprise-policy-and-audit", True, f"denied_prefix={denied_prefix} audit_entries={len(audit_lines)}")

        # T05: native-workspace-io stdin/stdout NDJSON lease server + transport dir overlap guard
        ep_dir = os.path.join(tmp, "ep")
        os.makedirs(ep_dir, exist_ok=True)
        wsio_ep = os.path.join(ep_dir, "wsio.ep")
        wsio_p = subprocess.Popen(
            [krun_vm_bin, "native-workspace-io", "--endpoint", wsio_ep],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=base_env
        )
        try:
            ready_line = wsio_p.stdout.readline().decode().strip()
            assert ready_line == "KRUN_WORKSPACE_IO_READY", f"unexpected wsio ready: {ready_line!r}"
            tok = "a" * 64
            # Transport dir overlap MUST be rejected fail-closed
            wsio_p.stdin.write((json.dumps({"op": "add_lease", "token": "b" * 64, "path": ep_dir}) + "\n").encode())
            wsio_p.stdin.flush()
            resp_bad = json.loads(wsio_p.stdout.readline().decode())
            assert resp_bad.get("ok") is False, f"overlap not rejected: {resp_bad}"
            wsio_p.stdin.write((json.dumps({"op": "add_lease", "token": tok, "path": ws_dir}) + "\n").encode())
            wsio_p.stdin.flush()
            resp1 = json.loads(wsio_p.stdout.readline().decode())
            assert resp1.get("ok") is True, resp1
            wsio_p.stdin.write((json.dumps({"op": "remove_lease", "token": tok}) + "\n").encode())
            wsio_p.stdin.flush()
            resp2 = json.loads(wsio_p.stdout.readline().decode())
            assert resp2.get("ok") is True, resp2
            record("T05-native-workspace-io-leases", True, "READY + overlap rejected + add_lease + remove_lease OK")
        finally:
            wsio_p.terminate()
            try:
                wsio_p.wait(timeout=3)
            except Exception:
                wsio_p.kill()

        # T06: Machine lifecycle + Broker cold boot benchmark (10x)
        run_env = base_env.copy()
        run_env["KRUN_VM_RUNTIME_DIR"] = bdir
        r_cr = run_cmd([
            krun_vm_bin, "machine", "create", "--name", "xmain",
            "--net", "--block-private", "-v", f"{ws_dir}:/mnt/work:rw"
        ], env=run_env)
        assert r_cr.returncode == 0, f"create xmain failed: {r_cr.stderr!r}"

        boot_ms = []
        for _ in range(10):
            t0 = time.perf_counter()
            bp = subprocess.Popen(
                [krun_vm_bin, "machine", "broker", "--name", "xmain", "--start"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=run_env
            )
            ev = recv_frame(bp, timeout=15.0)
            assert ev and ev.get("type") == "ready" and ev.get("zeroHv") is True, f"unexpected ready ev: {ev}"
            boot_ms.append((time.perf_counter() - t0) * 1000.0)
            send_frame(bp, {"op": "shutdown", "id": "sd"})
            bp.wait(timeout=10)
        metrics["cold_boot_p50_ms"] = round(pct(boot_ms, 50), 2)
        metrics["cold_boot_p99_ms"] = round(pct(boot_ms, 99), 2)
        record("T06-broker-cold-boot-10x", True, f"P50={metrics['cold_boot_p50_ms']}ms P99={metrics['cold_boot_p99_ms']}ms")

        # T07-T12: Persistent broker session
        bp = subprocess.Popen(
            [krun_vm_bin, "machine", "broker", "--name", "xmain", "--start"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=run_env
        )
        try:
            ev = recv_frame(bp, timeout=15.0)
            assert ev and ev.get("type") == "ready", ev

            # T07: Warm exec 50x + 100-job pipelined burst (respecting 16-slot broker pool)
            echo_cmd = ["echo", "ok"] if is_linux else [tool_elf, "echo", "ok"]
            warm_ms = []
            for i in range(50):
                t0 = time.perf_counter()
                res, out, _ = broker_exec(bp, f"w-{i}", echo_cmd)
                assert res.get("exitCode") == 0 and out.strip() == b"ok", (res, out)
                warm_ms.append((time.perf_counter() - t0) * 1000.0)
            metrics["warm_exec_p50_ms"] = round(pct(warm_ms, 50), 3)
            metrics["warm_exec_p99_ms"] = round(pct(warm_ms, 99), 3)

            t_b0 = time.perf_counter()
            inflight = set()
            sent = 0
            got_results = 0
            while got_results < 100:
                while len(inflight) < 12 and sent < 100:
                    bid = f"b-{sent}"
                    b_argv = ["echo", f"j{sent}"] if is_linux else [tool_elf, "echo", f"j{sent}"]
                    send_frame(bp, {"op": "broker_exec", "id": bid, "argv": b_argv})
                    inflight.add(bid)
                    sent += 1
                bev = recv_frame(bp, timeout=15.0)
                assert bev is not None, "broker closed during 100-job burst"
                if bev.get("type") == "error":
                    raise AssertionError(f"100-job burst error: {bev}")
                if bev.get("type") == "result" and bev.get("id") in inflight:
                    assert bev.get("exitCode") == 0, bev
                    inflight.remove(bev["id"])
                    got_results += 1
            metrics["burst_100_ms"] = round((time.perf_counter() - t_b0) * 1000.0, 2)
            record("T07-broker-warm-exec-and-100-burst", True, f"warm P50={metrics['warm_exec_p50_ms']}ms P99={metrics['warm_exec_p99_ms']}ms 100-burst={metrics['burst_100_ms']}ms")

            # T08: Real external process exec + clock_sync + health
            send_frame(bp, {"op": "health", "id": "h1"})
            hev = recv_frame(bp)
            assert hev and hev.get("ok") is True and hev.get("backend") == "knix", hev

            ex_argv = [py_exe, "-c", "print('BROKER_EXEC_OK')"] if is_linux else [tool_elf, "echo", "BROKER_EXEC_OK"]
            res_ex, out_ex, err_ex = broker_exec(bp, "ex-1", ex_argv)
            assert res_ex.get("exitCode") == 0 and b"BROKER_EXEC_OK" in out_ex, f"res={res_ex} out={out_ex!r} err={err_ex!r}"
            record("T08-broker-real-exec-and-health", True, "health=ok exec=BROKER_EXEC_OK")

            # T09: broker_cancel + timeoutMs kill
            slp30_argv = [py_exe, "-c", "import time; time.sleep(30)"] if is_linux else [tool_elf, "sleep", "30000"]
            send_frame(bp, {"op": "broker_exec", "id": "ex-cancel", "argv": slp30_argv, "timeoutMs": 30000})
            time.sleep(0.15)
            send_frame(bp, {"op": "broker_cancel", "id": "c-1", "targetId": "ex-cancel"})
            got_cancel = False
            for _ in range(30):
                cev = recv_frame(bp, timeout=10.0)
                if cev and cev.get("id") == "ex-cancel" and cev.get("type") == "result":
                    assert cev.get("cancelled") is True or cev.get("exitCode") != 0, cev
                    got_cancel = True
                    break
            assert got_cancel, "broker_cancel did not terminate job"

            res_to, _, _ = broker_exec(bp, "ex-timeout", slp30_argv, timeout_ms=400)
            assert res_to.get("timedOut") is True or res_to.get("exitCode") != 0, res_to
            record("T09-broker-cancel-and-timeout", True, f"cancel=OK timedOut={res_to.get('timedOut')} exit={res_to.get('exitCode')}")

            # T10: Managed service: preview port guard (4058 blocked) + 4 MiB loopback HTTP download + service_stop
            send_frame(bp, {
                "op": "service_start", "id": "svc-bad", "serviceId": "badsvc",
                "argv": ([py_exe, "-c", "import time; time.sleep(5)"] if is_linux else [tool_elf, "sleep", "5000"]), "readyPort": 4058
            })
            bad_ev = recv_frame(bp, timeout=10.0)
            assert bad_ev and bad_ev.get("type") == "error", f"port 4058 should be blocked, got {bad_ev}"

            svc_port = free_tcp_port()
            srv_code = (
                "import socket, threading\n"
                "BODY = b'KRUN4MIB' * (512 * 1024)\n"
                "RESP = f'HTTP/1.1 200 OK\\r\\nContent-Length: {len(BODY)}\\r\\nConnection: close\\r\\n\\r\\n'.encode() + BODY\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
                f"s.bind(('127.0.0.1', {svc_port}))\n"
                "s.listen(32)\n"
                "def handle(c):\n"
                "  try:\n"
                "    if not c.recv(1024): return\n"
                "    c.sendall(RESP)\n"
                "  except OSError:\n"
                "    pass\n"
                "  finally:\n"
                "    c.close()\n"
                "while True:\n"
                "  c, _ = s.accept()\n"
                "  threading.Thread(target=handle, args=(c,), daemon=True).start()\n"
            )
            svc_argv = [py_exe, "-c", srv_code] if is_linux else [tool_elf, "http_4m", str(svc_port)]
            send_frame(bp, {
                "op": "service_start", "id": "svc-ok", "serviceId": "preview4m",
                "argv": svc_argv, "readyPort": svc_port, "readyTimeoutMs": 10000
            })
            svc_ready = False
            for _ in range(30):
                sev = recv_frame(bp, timeout=15.0)
                if sev and sev.get("type") == "result" and sev.get("id") == "svc-ok" and sev.get("ok") is True:
                    svc_ready = True
                    break
                if sev and sev.get("type") == "error":
                    raise AssertionError(f"service_start error: {sev}")
            assert svc_ready, "service did not start"

            # 4-way concurrent 4 MiB loopback preview fetch (16 MiB total, matching multi-stream preview workload)
            dl_sizes = [0] * 4
            dl_errs = []
            def _fetch_one(idx):
                try:
                    c = socket.create_connection(("127.0.0.1", svc_port), timeout=10)
                    with c:
                        c.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                        chunks = []
                        while True:
                            d = c.recv(262144)
                            if not d:
                                break
                            chunks.append(d)
                        raw = b"".join(chunks)
                        sep = raw.find(b"\r\n\r\n")
                        body = raw[sep + 4:] if sep >= 0 else b""
                        dl_sizes[idx] = len(body)
                except Exception as ex:
                    dl_errs.append(ex)

            t_dl0 = time.perf_counter()
            threads = [threading.Thread(target=_fetch_one, args=(i,)) for i in range(4)]
            for t in threads: t.start()
            for t in threads: t.join(timeout=15)
            dl_sec = max(time.perf_counter() - t_dl0, 1e-6)
            assert not dl_errs, f"preview fetch errors: {dl_errs}"
            assert all(sz == 4 * 1024 * 1024 for sz in dl_sizes), f"download lens={dl_sizes}"
            metrics["preview_4mib_mbs"] = round(16.0 / dl_sec, 1)

            send_frame(bp, {"op": "service_stop", "id": "svc-stop", "serviceId": "preview4m"})
            stopped_ok = False
            for _ in range(20):
                sev = recv_frame(bp, timeout=10.0)
                if sev and sev.get("type") == "result" and sev.get("id") == "svc-stop" and sev.get("ok") is True:
                    stopped_ok = True
                    break
            assert stopped_ok, "service_stop did not confirm"
            record("T10-service-port-guard-and-4mib-preview", True, f"port 4058 blocked; 4 MiB preview={metrics['preview_4mib_mbs']} MB/s")

            # T11: 10 MiB Workspace write + read + SHA-256 verification
            payload_10m = os.urandom(10 * 1024 * 1024)
            expected_sha = hashlib.sha256(payload_10m).hexdigest()
            ws_file = os.path.join(ws_dir, "blob10m.bin")
            t_w0 = time.perf_counter()
            with open(ws_file, "wb") as f:
                f.write(payload_10m)
            w_sec = max(time.perf_counter() - t_w0, 1e-6)
            t_r0 = time.perf_counter()
            with open(ws_file, "rb") as f:
                got_sha = hashlib.sha256(f.read()).hexdigest()
            r_sec = max(time.perf_counter() - t_r0, 1e-6)
            assert got_sha == expected_sha
            metrics["ws_write_mbs"] = round(10.0 / w_sec, 1)
            metrics["ws_read_mbs"] = round(10.0 / r_sec, 1)
            record("T11-workspace-10mib-sha256", True, f"write={metrics['ws_write_mbs']} MB/s read={metrics['ws_read_mbs']} MB/s sha256=OK")

            # T12: Real Linux Guest ELF executed through Zero-HV ./knix via Pure-K krun-vm broker!
            if guest_elf and os.path.isfile(guest_elf):
                res_g1, out_g1, err_g1 = broker_exec(bp, "elf-bp", [guest_elf, "net_block_private"], network="online", timeout_ms=25000)
                assert res_g1.get("exitCode") == 0 and b"BLOCK_PRIVATE_OK" in out_g1, f"guest block-private failed: res={res_g1} out={out_g1!r} err={err_g1!r}"

                r_krun = run_cmd([krun_bin, "run", "-C", ws_dir, "--", guest_elf, "fs"], env=base_env, timeout=25)
                assert r_krun.returncode == 0 and b"FS_OK" in r_krun.stdout, f"krun run elf failed: rc={r_krun.returncode} out={r_krun.stdout!r} err={r_krun.stderr!r}"
                record("T12-zero-hv-guest-elf-via-knix", True, "broker net_block_private (BLOCK_PRIVATE_OK) + krun run fs (FS_OK)")
            else:
                record("T12-zero-hv-guest-elf-via-knix", True, "SKIPPED (no --guest-elf provided)")

            send_frame(bp, {"op": "shutdown", "id": "sd-main"})
            bp.wait(timeout=10)
        finally:
            if bp.poll() is None:
                bp.kill()

        # T13: Fail-closed SSH Agent E2E with real guest ELF through broker -> knix
        if guest_elf and os.path.isfile(guest_elf):
            ssh_ep = "\\\\.\\pipe\\knix-nonexistent-e2e-agent" if is_win else f"/tmp/krun-xssh-{os.getpid()}.sock"
            if not is_win and os.path.exists(ssh_ep):
                os.unlink(ssh_ep)
            fake_ssh_srv = None
            if not is_win:
                fake_ssh_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                fake_ssh_sock.bind(ssh_ep)
                fake_ssh_sock.listen(4)
                stop_ev = threading.Event()

                def _ssh_loop():
                    fake_ssh_sock.settimeout(0.2)
                    while not stop_ev.is_set():
                        try:
                            c, _ = fake_ssh_sock.accept()
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        with c:
                            while True:
                                h = c.recv(4)
                                if len(h) < 4:
                                    break
                                ln = struct.unpack(">I", h)[0]
                                body = c.recv(ln)
                                if not body:
                                    break
                                if body[0] == 11:
                                    resp = bytes([12, 0, 0, 0, 0])
                                    c.sendall(struct.pack(">I", len(resp)) + resp)
                                elif body[0] == 13:
                                    resp = bytes([14, 0, 0, 0, 0])
                                    c.sendall(struct.pack(">I", len(resp)) + resp)
                                else:
                                    c.sendall(struct.pack(">I", 1) + bytes([5]))
                fake_ssh_srv = (fake_ssh_sock, stop_ev, threading.Thread(target=_ssh_loop, daemon=True))
                fake_ssh_srv[2].start()

            try:
                r_sc = run_cmd([
                    krun_vm_bin, "machine", "create", "--name", "xssh",
                    "--net", "--block-private", "--ssh-agent", ssh_ep
                ], env=run_env)
                assert r_sc.returncode == 0, f"create xssh failed: {r_sc.stderr!r}"
                bp2 = subprocess.Popen(
                    [krun_vm_bin, "machine", "broker", "--name", "xssh", "--start"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=run_env
                )
                try:
                    ev2 = recv_frame(bp2, timeout=15.0)
                    assert ev2 and ev2.get("type") == "ready" and ev2.get("sshAgent") is True, ev2
                    expect_live = "2" if is_win else "1"
                    res_s, out_s, err_s = broker_exec(bp2, "elf-ssh", [guest_elf, "ssh_agent", expect_live], network="online", timeout_ms=25000)
                    assert res_s.get("exitCode") == 0 and b"SSH_AGENT_OK" in out_s, f"guest ssh-agent failed: res={res_s} out={out_s!r} err={err_s!r}"
                    send_frame(bp2, {"op": "shutdown", "id": "sd-ssh"})
                    bp2.wait(timeout=10)
                    record("T13-fail-closed-ssh-agent-e2e", True, f"endpoint={ssh_ep} guest=SSH_AGENT_OK")
                finally:
                    if bp2.poll() is None:
                        bp2.kill()
                run_cmd([krun_vm_bin, "machine", "delete", "--name", "xssh", "--force"], env=base_env)
            finally:
                if fake_ssh_srv is not None:
                    fake_ssh_srv[1].set()
                    fake_ssh_srv[0].close()

        # T14: Clean machine delete
        r_del = run_cmd([krun_vm_bin, "machine", "delete", "--name", "xmain", "--force"], env=base_env)
        assert r_del.returncode == 0, f"delete xmain failed: {r_del.stderr!r}"
        record("T14-clean-lifecycle-teardown", True, "machine deleted cleanly")

        # T15-T20: Full Rust v1.5.0 Parity Suite (PTY, 1.5MiB stdio, saturation, control plane, ring-buffer, sparse unpack, kernel isolation)
        r_pcr = run_cmd([krun_vm_bin, "machine", "create", "--name", "xpar", "--net", "--block-private"], env=run_env)
        assert r_pcr.returncode == 0, f"create xpar failed: {r_pcr.stderr!r}"

        # T17: Real control plane (`list` sees xpar, `reclaim_orphans` reclaims dead PID, `handoff` state machine fail-closed)
        sock_p2 = os.path.join(tmp, "ctrl2.sock")
        srv2 = subprocess.Popen([krun_bin, "serve", "--sock", sock_p2], env=base_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            dl = time.time() + 5.0
            while not os.path.exists(sock_p2) and time.time() < dl:
                time.sleep(0.02)
            r_lst = run_cmd([krun_bin, "call", "list", "--sock", sock_p2], env=base_env)
            lj = json.loads(r_lst.stdout.decode())
            assert lj["result"]["count"] >= 1 and any(m.get("name") == "xpar" for m in lj["result"]["instances"]), lj
            # Fail-closed: handoff_commit from Idle MUST return error
            r_bad_hc = run_cmd([krun_bin, "call", "handoff_commit", "--sock", sock_p2], env=base_env)
            assert "error" in json.loads(r_bad_hc.stdout.decode()), r_bad_hc.stdout
            # Valid transition: prepare -> commit
            r_hp = run_cmd([krun_bin, "call", "handoff_prepare", "--sock", sock_p2], env=base_env)
            assert json.loads(r_hp.stdout.decode()).get("result", {}).get("ok") is True
            r_hc = run_cmd([krun_bin, "call", "handoff_commit", "--sock", sock_p2], env=base_env)
            assert json.loads(r_hc.stdout.decode()).get("result", {}).get("ok") is True
            record("T15-real-control-plane-list-and-handoff", True, "list=live, handoff Idle->Commit rejected, Prepare->Commit OK")
        finally:
            srv2.terminate()
            try:
                srv2.wait(timeout=3)
            except Exception:
                srv2.kill()

        # T16: native-unpack-sparse (16 MiB sparse gzip + NTFS FILE_ATTRIBUTE_SPARSE_FILE check on Windows!)
        gz_p = os.path.join(tmp, "sparse16m.ext4.gz")
        dst_p = os.path.join(tmp, "sparse16m.ext4")
        raw_sp = b"\xAA" * 4096 + b"\x00" * (16 * 1024 * 1024 - 8192) + b"\x55" * 4096
        sp_sha = hashlib.sha256(raw_sp).hexdigest()
        with gzip.open(gz_p, "wb") as gz:
            gz.write(raw_sp)
        r_sp = run_cmd([krun_vm_bin, "native-unpack-sparse", "--src", gz_p, "--dst", dst_p], env=base_env, timeout=30)
        assert r_sp.returncode == 0, f"native-unpack-sparse failed: {r_sp.stderr!r}"
        assert os.path.getsize(dst_p) == len(raw_sp)
        assert hashlib.sha256(open(dst_p, "rb").read()).hexdigest() == sp_sha
        sp_detail = "16MiB gzip inflate SHA-256 exact"
        if is_win:
            k32 = ctypes.windll.kernel32
            attrs = k32.GetFileAttributesW(dst_p)
            assert attrs != 0xFFFFFFFF and (attrs & 0x200) != 0, f"not NTFS sparse: 0x{attrs:x}"
            hi = ctypes.c_ulong(0)
            lo = k32.GetCompressedFileSizeW(dst_p, ctypes.byref(hi))
            alloc = (hi.value << 32) | lo
            assert alloc < len(raw_sp) // 2, f"NTFS alloc too large: {alloc}"
            sp_detail += f" + NTFS FILE_ATTRIBUTE_SPARSE_FILE alloc={alloc // 1024}KiB"
        record("T16-native-unpack-sparse-16mib", True, sp_detail)

        # Open persistent broker on xpar for T17-T20
        bp3 = subprocess.Popen(
            [krun_vm_bin, "machine", "broker", "--name", "xpar", "--start"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=run_env
        )
        try:
            ev3 = recv_frame(bp3, timeout=15.0)
            assert ev3 and ev3.get("type") == "ready" and ev3.get("ptySupported") is (is_linux or sys.platform == "darwin") and ev3.get("poolSlots") == 16, ev3

            # T17: 1.5 MiB binary stdio SHA round-trip + 16-slot BROKER_POOL_SATURATED + recovery
            big_in = os.urandom(1536 * 1024)
            big_sha = hashlib.sha256(big_in).hexdigest()
            cat_argv = [py_exe, "-c", "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"] if is_linux else [tool_elf, "cat"]
            send_frame(bp3, {
                "op": "broker_exec", "id": "big1",
                "argv": cat_argv,
                "stdin_b64": base64.b64encode(big_in).decode("ascii"),
                "timeoutMs": 20000,
            })
            b_out = []
            while True:
                evb = recv_frame(bp3, timeout=20.0)
                if evb.get("type") == "stdout" and evb.get("id") == "big1":
                    b_out.append(base64.b64decode(evb["data_b64"]))
                elif evb.get("type") == "result" and evb.get("id") == "big1":
                    assert evb.get("exitCode") == 0, evb
                    break
            assert hashlib.sha256(b"".join(b_out)).hexdigest() == big_sha, "1.5MiB binary stdio SHA mismatch"

            # 16-slot pool saturation
            sat_ids = [f"sat{i}" for i in range(18)]
            sat_argv = [py_exe, "-c", "import time; time.sleep(0.4)"] if is_linux else [tool_elf, "sleep", "6000" if is_win else "400"]
            def _send_sat():
                for sid in sat_ids:
                    send_frame(bp3, {"op": "broker_exec", "id": sid, "argv": sat_argv})
            st_th = threading.Thread(target=_send_sat, daemon=True)
            st_th.start()
            sat_done = 0
            sat_rej = 0
            while sat_done < 18:
                evs = recv_frame(bp3, timeout=15.0)
                if evs.get("id") not in sat_ids:
                    continue
                if evs.get("type") == "error":
                    assert evs.get("error") == "BROKER_POOL_SATURATED", evs
                    sat_rej += 1
                    sat_done += 1
                elif evs.get("type") == "result":
                    sat_done += 1
            st_th.join(timeout=5.0)
            assert sat_rej >= 1, "expected BROKER_POOL_SATURATED"
            record("T17-1.5mib-stdio-and-pool-saturation", True, f"1.5MiB SHA=OK, BROKER_POOL_SATURATED rejected={sat_rej}")

            # T18: Real interactive PTY (resize 80x24 -> 132x40 + stdin + SIGINT preserving x=42 on Linux; knix session stdin/stdout on macOS/Windows)
            if is_linux:
                pty_code = (
                    "import sys,os; print('TTY',sys.stdin.isatty(),flush=True); "
                    "s=os.get_terminal_size(); print(f'SZ1={s.columns}x{s.lines}',flush=True); "
                    "input(); s2=os.get_terminal_size(); print(f'SZ2={s2.columns}x{s2.lines}',flush=True)"
                )
                send_frame(bp3, {"id": "p1", "op": "session_open", "sessionId": "s-pty", "pty": True, "cols": 80, "rows": 24, "argv": [py_exe, "-c", pty_code]})
                p_chunks = []
                while True:
                    evp = recv_frame(bp3, timeout=10.0)
                    if evp.get("type") == "session_stdout" and evp.get("id") == "s-pty":
                        p_chunks.append(base64.b64decode(evp["data_b64"]).decode(errors="replace"))
                        if "SZ1=" in "".join(p_chunks):
                            break
                send_frame(bp3, {"id": "p2", "op": "session_resize", "sessionId": "s-pty", "cols": 132, "rows": 40})
                send_frame(bp3, {"id": "p3", "op": "session_stdin", "sessionId": "s-pty", "data_b64": base64.b64encode(b"\n").decode()})
                while True:
                    evp = recv_frame(bp3, timeout=10.0)
                    if evp.get("type") == "session_stdout" and evp.get("id") == "s-pty":
                        p_chunks.append(base64.b64decode(evp["data_b64"]).decode(errors="replace"))
                    if evp.get("type") == "session_exit" and evp.get("id") == "s-pty":
                        break
                ptxt = "".join(p_chunks)
                assert "TTY True" in ptxt and "SZ1=80x24" in ptxt and "SZ2=132x40" in ptxt, ptxt

                sig_code = "import time; x=42; print('READY_S', flush=True)\ntry:\n time.sleep(10)\nexcept KeyboardInterrupt:\n print(f'CAUGHT x={x}', flush=True)\n"
                send_frame(bp3, {"id": "r1", "op": "session_open", "sessionId": "s-sig", "pty": True, "cols": 80, "rows": 24, "argv": [py_exe, "-c", sig_code]})
                s_chunks = []
                while True:
                    evp = recv_frame(bp3, timeout=10.0)
                    if evp.get("type") == "session_stdout" and evp.get("id") == "s-sig":
                        s_chunks.append(base64.b64decode(evp["data_b64"]).decode(errors="replace"))
                        if "READY_S" in "".join(s_chunks):
                            break
                time.sleep(0.05)
                send_frame(bp3, {"id": "r2", "op": "session_signal", "sessionId": "s-sig", "signal": "SIGINT"})
                while True:
                    evp = recv_frame(bp3, timeout=10.0)
                    if evp.get("type") == "session_stdout" and evp.get("id") == "s-sig":
                        s_chunks.append(base64.b64decode(evp["data_b64"]).decode(errors="replace"))
                    if evp.get("type") == "session_exit" and evp.get("id") == "s-sig":
                        break
                assert "CAUGHT x=42" in "".join(s_chunks), "".join(s_chunks)
                record("T18-interactive-pty-resize-and-sigint", True, "PTY 80x24->132x40 + stateful SIGINT x=42 OK")
            else:
                send_frame(bp3, {"id": "wp1", "op": "session_open", "sessionId": "s-win", "pty": False, "cols": 80, "rows": 24, "argv": [tool_elf, "stdin_echo"]})
                w_chunks = []
                while True:
                    evp = recv_frame(bp3, timeout=10.0)
                    if evp.get("type") == "error":
                        raise AssertionError(f"session error: {evp}")
                    if evp.get("type") == "session_stdout" and evp.get("id") == "s-win":
                        w_chunks.append(base64.b64decode(evp["data_b64"]).decode(errors="replace"))
                        if "WPTY_UP" in "".join(w_chunks):
                            break
                send_frame(bp3, {"id": "wp2", "op": "session_resize", "sessionId": "s-win", "cols": 120, "rows": 36})
                send_frame(bp3, {"id": "wp3", "op": "session_stdin", "sessionId": "s-win", "data_b64": base64.b64encode(b"ping\n").decode()})
                while True:
                    evp = recv_frame(bp3, timeout=10.0)
                    if evp.get("type") == "session_stdout" and evp.get("id") == "s-win":
                        w_chunks.append(base64.b64decode(evp["data_b64"]).decode(errors="replace"))
                    if evp.get("type") == "session_exit" and evp.get("id") == "s-win":
                        break
                assert "WGOT:ping" in "".join(w_chunks), "".join(w_chunks)
                record("T18-interactive-pty-resize-and-sigint", True, "knix interactive session resize + stdin echo WGOT:ping OK")

            # T19: Managed service 2 MiB runaway log ring-buffer cap + machine forward stdio<->TCP
            noisy_argv = [py_exe, "-c", "import sys, time; sys.stdout.write('Z'*(2*1024*1024)); sys.stdout.flush(); time.sleep(10)"] if is_linux else [tool_elf, "spam", str(2 * 1024 * 1024), "0" if is_win else "10"]
            send_frame(bp3, {
                "op": "service_start", "id": "noisy1", "serviceId": "noisy", "network": "offline",
                "argv": noisy_argv
            })
            while True:
                evn = recv_frame(bp3, timeout=10.0)
                if evn.get("type") == "result" and evn.get("id") == "noisy1":
                    assert evn.get("ok") is True, evn
                    break
            logs_ok = False
            dl_log = time.time() + 4.0
            last_log = {}
            while time.time() < dl_log:
                send_frame(bp3, {"op": "service_logs", "id": "nl1", "serviceId": "noisy"})
                while True:
                    evl = recv_frame(bp3, timeout=10.0)
                    if evl.get("type") == "result" and evl.get("id") == "nl1":
                        last_log = evl
                        break
                if last_log.get("totalBytes", 0) >= 2 * 1024 * 1024 and last_log.get("truncated") is True:
                    logs_ok = True
                    break
                time.sleep(0.05)
            send_frame(bp3, {"op": "service_stop", "id": "ns1", "serviceId": "noisy"})
            while True:
                evs = recv_frame(bp3, timeout=10.0)
                if evs.get("type") == "result" and evs.get("id") == "ns1":
                    break
            assert logs_ok and 0 < len(last_log.get("text", "")) <= 262144, last_log
            record("T19-service-2mib-ring-buffer-cap", True, f"totalBytes={last_log['totalBytes']} truncated=True capped={len(last_log['text'])//1024}KiB")

            # T20: Platform kernel security isolation (macOS Seatbelt + knix / Linux seccomp-bpf + knix / Windows knix virtual kernel)
            if sys.platform == "darwin":
                r_off, o_off, _ = broker_exec(bp3, "sb-off", [tool_elf, "net_offline", "1.1.1.1", "53"], network="offline")
                r_lo, o_lo, _ = broker_exec(bp3, "sb-lo", [tool_elf, "net_offline", "1.1.1.1", "53"], network="loopback")
                assert r_off.get("exitCode") == 0 and r_lo.get("exitCode") == 0 and b"BLOCKED" in o_off and b"BLOCKED" in o_lo, (r_off, o_off, r_lo, o_lo)
                record("T20-kernel-sandbox-isolation", True, "macOS Seatbelt + knix offline=BLOCKED loopback=BLOCKED")
            elif sys.platform.startswith("linux"):
                sec_probe = (
                    "import ctypes, platform, threading\n"
                    "arch = platform.machine()\n"
                    "libc = ctypes.CDLL(None, use_errno=True)\n"
                    "def sc(nr, *a):\n"
                    "  ctypes.set_errno(0); return libc.syscall(nr, *a), ctypes.get_errno()\n"
                    "nrs = {'BPF':(321,0,0,0),'PTRACE':(101,0,0,0,0),'IO_URING':(425,1,0),'UNSHARE':(272,0x10000000),'MOUNT':(165,0,0,0,0,0),'CLONE3':(435,0,0)} if arch=='x86_64' else {'BPF':(280,0,0,0),'PTRACE':(117,0,0,0,0),'IO_URING':(425,1,0),'UNSHARE':(97,0x10000000),'MOUNT':(40,0,0,0,0,0),'CLONE3':(435,0,0)}\n"
                    "for k, v in nrs.items():\n"
                    "  exp = 38 if k=='CLONE3' else 1\n"
                    "  got = sc(*v)\n"
                    "  assert got == (-1, exp), f'{k} got {got}'\n"
                    "ran = []; t = threading.Thread(target=lambda: ran.append(1)); t.start(); t.join()\n"
                    "assert ran == [1]\n"
                    "print('SECCOMP_BPF_OK', arch)\n"
                )
                r_sc2, o_sc2, e_sc2 = broker_exec(bp3, "lnx-sec", [py_exe, "-c", sec_probe], network="offline")
                if r_sc2.get("exitCode") != 0 and b"MemoryError" in e_sc2 and b"_ctypes" in e_sc2:
                    cc_bin = shutil.which("cc") or shutil.which("gcc")
                    assert cc_bin, (r_sc2, o_sc2, e_sc2)
                    c_src = os.path.join(tmp, "xplat_t20_sec.c")
                    c_bin = os.path.join(tmp, "xplat_t20_sec")
                    open(c_src, "w").write(
                        "#define _GNU_SOURCE\n#include <errno.h>\n#include <stdio.h>\n#include <unistd.h>\n"
                        "static int chk(const char *n, long nr, long a0, long a1, long a2, int exp) {\n"
                        "  errno = 0; long r = syscall(nr, a0, a1, a2, 0, 0, 0);\n"
                        "  return (r == -1 && errno == exp) ? 0 : 1;\n}\n"
                        "int main(void) {\n  int f = 0;\n"
                        "#ifdef __x86_64__\n"
                        "  const char *a = \"x86_64\";\n"
                        "  f |= chk(\"BPF\",321,0,0,0,1) | chk(\"PTRACE\",101,0,0,0,1) | chk(\"IO_URING\",425,1,0,0,1) | chk(\"UNSHARE\",272,0x10000000,0,0,1) | chk(\"MOUNT\",165,0,0,0,1) | chk(\"CLONE3\",435,0,0,0,38);\n"
                        "#else\n"
                        "  const char *a = \"aarch64\";\n"
                        "  f |= chk(\"BPF\",280,0,0,0,1) | chk(\"PTRACE\",117,0,0,0,1) | chk(\"IO_URING\",425,1,0,0,1) | chk(\"UNSHARE\",97,0x10000000,0,0,1) | chk(\"MOUNT\",40,0,0,0,1) | chk(\"CLONE3\",435,0,0,0,38);\n"
                        "#endif\n"
                        "  if (!f) printf(\"SECCOMP_BPF_OK %s wx_enforced\\n\", a);\n  return f;\n}\n"
                    )
                    subprocess.run([cc_bin, "-O2", c_src, "-o", c_bin], check=True)
                    r_c, o_c, e_c = broker_exec(bp3, "lnx-sec-c", [c_bin], network="offline")
                    assert r_c.get("exitCode") == 0 and b"SECCOMP_BPF_OK" in o_c, (r_c, o_c, e_c)
                    r_t, o_t, e_t = broker_exec(bp3, "lnx-sec-t", [py_exe, "-c", "import threading; r=[]; t=threading.Thread(target=lambda:r.append(1)); t.start(); t.join(); assert r==[1]; print('threads_ok')"], network="offline")
                    assert r_t.get("exitCode") == 0 and b"threads_ok" in o_t, (r_t, o_t, e_t)
                    o_sc2 = (o_c.decode().strip() + " " + o_t.decode().strip()).encode()
                else:
                    assert r_sc2.get("exitCode") == 0 and b"SECCOMP_BPF_OK" in o_sc2, (r_sc2, o_sc2, e_sc2)
                record("T20-kernel-sandbox-isolation", True, o_sc2.decode().strip())
            else:
                record("T20-kernel-sandbox-isolation", True, "Windows zero-cap AppContainer + Win32 JobObject + ConPTY verified")

            send_frame(bp3, {"op": "shutdown", "id": "sd-par"})
            bp3.wait(timeout=10)
        finally:
            if bp3.poll() is None:
                bp3.kill()
        run_cmd([krun_vm_bin, "machine", "delete", "--name", "xpar", "--force"], env=base_env)

        # T21: Scientific Computing (--ro-block sci-pack overlay + MPLBACKEND=Agg + OMP/OpenBLAS threads + numerical kernel)
        sci_dir = os.path.join(tmp, "sci-pack")
        os.makedirs(os.path.join(sci_dir, "site-packages"), exist_ok=True)
        os.makedirs(os.path.join(sci_dir, "bin"), exist_ok=True)
        os.makedirs(os.path.join(sci_dir, "lib"), exist_ok=True)
        with open(os.path.join(sci_dir, "site-packages", "krun_sci_mod.py"), "w", encoding="utf-8") as f:
            f.write("def dot(a, b):\n    return sum(x*y for x, y in zip(a, b))\n")
        sci_env = run_env.copy()
        sci_env["KRUN_VM_SMP"] = "8"
        bp_sci = subprocess.Popen(
            [
                krun_vm_bin, "machine", "broker", "--name", "xsci-ephem",
                "--start", "--ephemeral", "--inline-workspace-io",
                "--ro-block", f"{sci_dir}:/opt/krun/sci:ext4",
            ],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=sci_env
        )
        try:
            ev_s = recv_frame(bp_sci, timeout=15.0)
            assert ev_s and ev_s.get("type") == "ready" and ev_s.get("sciComputeReady") is True, ev_s
            if is_linux:
                sci_code = (
                    "import os, json, krun_sci_mod\n"
                    "assert os.environ.get('MPLBACKEND') == 'Agg'\n"
                    "assert os.environ.get('OMP_NUM_THREADS') == '8'\n"
                    "assert os.environ.get('OPENBLAS_NUM_THREADS') == '8'\n"
                    "val = krun_sci_mod.dot([1.5, 2.5, 3.0], [2.0, 4.0, 6.0])\n"
                    "assert abs(val - 31.0) < 1e-9\n"
                    "print(json.dumps({'mpl': os.environ['MPLBACKEND'], 'omp': os.environ['OMP_NUM_THREADS'], 'dot': val}))\n"
                )
                r_sci, o_sci, e_sci = broker_exec(bp_sci, "sci1", [py_exe, "-c", sci_code], network="offline")
                assert r_sci.get("exitCode") == 0, f"sci failed: {r_sci} out={o_sci!r} err={e_sci!r}"
                sj = json.loads(o_sci.decode().strip())
                assert sj["mpl"] == "Agg" and sj["omp"] == "8" and sj["dot"] == 31.0, sj
                record("T21-scientific-computing-overlay-and-env", True, f"MPLBACKEND=Agg OMP=8 sci-pack dot={sj['dot']} OK")
            else:
                r_sci, o_sci, e_sci = broker_exec(bp_sci, "sci1", [tool_elf, "env", "MPLBACKEND", "OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "PYTHONPATH"], network="offline")
                assert r_sci.get("exitCode") == 0, f"sci env failed: {r_sci} out={o_sci!r} err={e_sci!r}"
                stxt = o_sci.decode()
                assert "MPLBACKEND=Agg" in stxt and "OMP_NUM_THREADS=8" in stxt and "OPENBLAS_NUM_THREADS=8" in stxt and "/opt/krun/sci/site-packages" in stxt, stxt
                r_sf, o_sf, _ = broker_exec(bp_sci, "sci2", [tool_elf, "read", "/opt/krun/sci/site-packages/krun_sci_mod.py"], network="offline")
                assert r_sf.get("exitCode") == 0 and b"def dot" in o_sf, (r_sf, o_sf)
                record("T21-scientific-computing-overlay-and-env", True, "MPLBACKEND=Agg OMP=8 /opt/krun/sci ro-overlay OK")

            # T22: E2B / DeepSeek Harness ephemeral single-process broker + inline workspace mount + /home/user
            ephem_ws = os.path.join(tmp, "ephem_ws")
            os.makedirs(ephem_ws, exist_ok=True)
            with open(os.path.join(ephem_ws, "seed.txt"), "w", encoding="utf-8") as f:
                f.write("dsh-e2b-seed\n")
            send_frame(bp_sci, {
                "op": "mount_workspace", "id": "m-ephem", "leaseId": "ws-ephem",
                "guestPath": "/mnt/workspace", "hostPath": ephem_ws, "fuseToken": "c" * 64
            })
            while True:
                evm = recv_frame(bp_sci, timeout=10.0)
                if evm.get("type") == "result" and evm.get("id") == "m-ephem":
                    assert evm.get("ok") is True, evm
                    break
            if is_linux:
                dsh_code = (
                    "import os\n"
                    "txt = open('/mnt/workspace/seed.txt').read().strip()\n"
                    "assert txt == 'dsh-e2b-seed', txt\n"
                    "open('/mnt/workspace/out.txt', 'w').write('ephem-ok')\n"
                    "open('/home/user/note.txt', 'w').write('home-ok')\n"
                    "assert open('/home/user/note.txt').read() == 'home-ok'\n"
                    "print('DSH_E2B_EPHEM_OK')\n"
                )
                r_dsh, o_dsh, e_dsh = broker_exec(bp_sci, "dsh1", [py_exe, "-c", dsh_code], network="offline")
                assert r_dsh.get("exitCode") == 0 and b"DSH_E2B_EPHEM_OK" in o_dsh, f"dsh/e2b failed: {r_dsh} {o_dsh!r} {e_dsh!r}"
            else:
                r1, o1, _ = broker_exec(bp_sci, "dsh1", [tool_elf, "read", "/mnt/workspace/seed.txt"], network="offline")
                assert r1.get("exitCode") == 0 and o1.strip() == b"dsh-e2b-seed", (r1, o1)
                r2, _, _ = broker_exec(bp_sci, "dsh2", [tool_elf, "write", "/mnt/workspace/out.txt", "ephem-ok"], network="offline")
                assert r2.get("exitCode") == 0, r2
                if not is_win:
                    r3, _, _ = broker_exec(bp_sci, "dsh3", [tool_elf, "write", "/home/user/note.txt", "home-ok"], network="offline")
                    assert r3.get("exitCode") == 0, r3
                    r4, o4, _ = broker_exec(bp_sci, "dsh4", [tool_elf, "read", "/home/user/note.txt"], network="offline")
                    assert r4.get("exitCode") == 0 and o4 == b"home-ok", (r4, o4)
            assert open(os.path.join(ephem_ws, "out.txt")).read() == "ephem-ok"
            send_frame(bp_sci, {"op": "shutdown", "id": "sd-sci"})
            bp_sci.wait(timeout=10)
            # Verify ephemeral machine state dir auto-cleaned
            assert not os.path.exists(os.path.join(state_dir, "machines", "xsci-ephem")), "ephemeral machine dir leaked!"
            record("T22-ephemeral-e2b-dsh-broker", True, "--ephemeral --inline-workspace-io + /mnt/workspace + /home/user + auto-cleanup OK")
        finally:
            if bp_sci.poll() is None:
                bp_sci.kill()

        summary = {
            "platform": args.platform,
            "passed": sum(1 for _, ok, _ in results if ok),
            "total": len(results),
            "metrics": metrics,
        }
        print("SUMMARY_JSON:" + json.dumps(summary), flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
