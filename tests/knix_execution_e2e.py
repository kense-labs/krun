"""Exercise Linux ELF dispatch through CLI, broker, session and service with real knix."""
import argparse
import base64
import contextlib
import hashlib
import json
import os
import shutil
import signal
import platform
import statistics
import subprocess as sp
import tempfile
import threading
import time
from pathlib import Path

from comprehensive_e2e import broker_rpc, recv_frame, send_frame


def run(env, *argv):
    return sp.run(argv, env=env, capture_output=True, timeout=15)


@contextlib.contextmanager
def broker(build, env):
    vm = build / "krun-vm"
    machine_name = "probe"
    created = run(env, vm, "machine", "create", "--name", machine_name)
    assert created.returncode == 0, created
    try:
        with sp.Popen([vm, "machine", "broker", "--name", machine_name, "--start"],
                      stdin=sp.PIPE, stdout=sp.PIPE, env=env) as proc:
            timer = threading.Timer(90, proc.kill)
            timer.start()
            try:
                ready = recv_frame(proc)
                assert ready and ready["type"] == "ready", ready
                yield proc
            finally:
                timer.cancel()
                proc.stdin.close()
                try:
                    proc.wait(timeout=3)
                except sp.TimeoutExpired:
                    proc.kill()
    finally:
        deleted = run(env, vm, "machine", "delete", "--name", machine_name, "--force")
        assert deleted.returncode == 0, deleted


def check_broker_fate_sharing(build, env, tree_elf):
    vm = build / "krun-vm"
    machine_name = "probe"
    created = run(env, vm, "machine", "create", "--name", machine_name)
    assert created.returncode == 0, created
    try:
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGKILL):
            with sp.Popen([vm, "machine", "broker", "--name", machine_name, "--start"],
                          stdin=sp.PIPE, stdout=sp.PIPE, env=env) as proc:
                try:
                    ready = recv_frame(proc)
                    assert ready and ready["type"] == "ready", ready
                    # Long-lived multi-process job (timeoutMs=0, like KOS Brave) + pipe session
                    send_frame(proc, {"id": "fate-job", "op": "broker_exec", "argv": [tree_elf],
                                      "timeoutMs": 0, "maxFileSizeBytes": 8 << 20})
                    pids = []
                    deadline = time.monotonic() + 10
                    buf = bytearray()
                    while time.monotonic() < deadline:
                        ev = recv_frame(proc)
                        assert ev, f"broker closed before guest reported PIDs ({sig})"
                        if ev.get("type") == "stdout" and ev.get("id") == "fate-job":
                            buf.extend(base64.b64decode(ev["data_b64"]))
                            if b"\n" in buf:
                                pids = [int(x) for x in buf.decode().strip().split()]
                                break
                    assert len(pids) == 2 and all(p > 1 for p in pids), (sig, pids, buf)
                    send_frame(proc, {"id": "fate-sess", "op": "session_open",
                                      "sessionId": "fate-s", "argv": [tree_elf],
                                      "pty": False, "timeoutMs": 0})
                    sbuf = bytearray()
                    spids = []
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline:
                        ev = recv_frame(proc)
                        assert ev, f"broker closed before session reported PIDs ({sig})"
                        if ev.get("type") == "session_stdout" and ev.get("id") == "fate-s":
                            sbuf.extend(base64.b64decode(ev["data_b64"]))
                            if b"\n" in sbuf:
                                spids = [int(x) for x in sbuf.decode().strip().split()]
                                break
                    assert len(spids) == 2 and all(p > 1 for p in spids), (sig, spids, sbuf)
                    os.kill(proc.pid, sig)
                    rc = proc.wait(timeout=5)
                    if sig != signal.SIGKILL:
                        assert rc == 0, f"expected clean broker cleanup on {sig}, got {rc}"
                    for p in pids + spids:
                        for _ in range(100):
                            try:
                                os.kill(p, 0)
                            except ProcessLookupError:
                                break
                            time.sleep(.02)
                        else:
                            os.kill(p, signal.SIGKILL)
                            raise AssertionError(f"orphan guest pid {p} survived broker {sig.name}")
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=3)
    finally:
        deleted = run(env, vm, "machine", "delete", "--name", machine_name, "--force")
        assert deleted.returncode == 0, deleted
    print("PASS broker fate-sharing on SIGTERM, SIGHUP and SIGKILL (0 orphan guest processes)")


def check_group_rss_and_dynamic_net_policy(build, env, mem_elf, hosts_elf):
    vm = build / "krun-vm"
    # 1. Verify macOS process-group RSS aggregation catches 2 child processes
    #    whose combined memory exceeds memoryMaxBytes while each stays under it.
    with broker(build, env) as proc:
        ev, _, _ = broker_rpc(proc, "rss-oom", "broker_exec", argv=[mem_elf],
                              memoryMaxBytes=16 << 20, timeoutMs=0)
        assert ev.get("oomKilled") is True and ev.get("memoryPeakBytes", 0) > (16 << 20), ev
    # 2. Verify dynamic net_policy_update RPC (hot-update + fail-closed private/wildcard rejections)
    online_env = dict(env, KRUN_VM_STATE_DIR=env["KRUN_VM_STATE_DIR"] + "-net",
                      KRUN_DATA_DIR=env["KRUN_DATA_DIR"] + "-net")
    created = run(online_env, vm, "machine", "create", "--name", "netprobe",
                  "--net", "--block-private", "--egress-allow-domains", "initial.example=1.1.1.1")
    assert created.returncode == 0, created
    try:
        with sp.Popen([vm, "machine", "broker", "--name", "netprobe", "--start"],
                      stdin=sp.PIPE, stdout=sp.PIPE, env=online_env) as proc:
            try:
                ready = recv_frame(proc)
                assert ready and ready["type"] == "ready", ready
                caps = set(ready.get("capabilities", ()))
                assert {"net_policy_update", "unbounded_timeout"} <= caps, caps
                # Reject attempts to weaken blockPrivate or inject private/Fake-IP/wildcard rules
                for bad_id, kw in (
                    ("weaken", dict(allowDomains=["ok.example=1.1.1.1"], blockPrivate=False)),
                    ("fakeip", dict(allowDomains=["store.example=198.18.0.5"])),
                    ("loopback", dict(allowDomains=["local.example=127.0.0.1"])),
                    ("wildcard", dict(allowDomains=["*.example.com"])),
                ):
                    err_ev, _, _ = broker_rpc(proc, bad_id, "net_policy_update", **kw)
                    assert err_ev.get("type") == "error", (bad_id, err_ev)
                # Hot-update allowDomains on running broker and verify guest /etc/hosts reflects it
                upd, _, _ = broker_rpc(proc, "upd", "net_policy_update",
                                       allowDomains=["updated.example=8.8.8.8", "second.example=1.1.1.1"])
                assert upd.get("ok") is True and upd.get("allowCount") == 2 and upd.get("blockPrivate") is True, upd
                ev, out, err = broker_rpc(proc, "hosts", "broker_exec", argv=[hosts_elf],
                                          network="online", timeoutMs=0)
                assert ev.get("exitCode") == 0, (ev, out, err)
                text = out.decode("utf-8", errors="replace")
                assert "8.8.8.8 updated.example" in text and "1.1.1.1 second.example" in text, text
                assert "initial.example" not in text, text
            finally:
                proc.stdin.close()
                try:
                    proc.wait(timeout=3)
                except sp.TimeoutExpired:
                    proc.kill()
    finally:
        deleted = run(online_env, vm, "machine", "delete", "--name", "netprobe", "--force")
        assert deleted.returncode == 0, deleted
    print("PASS macOS process-group RSS OOM enforcement, unbounded timeout and dynamic net_policy_update")


def check_session_input(proc, guest):
    # The guest only echoes after a newline or EOF. Keep stdout open across
    # the stdin half-close and check both RPC replies as well as guest exit.
    ev, _, _ = broker_rpc(proc, "stream", "session_open", argv=[guest, "stdin_echo"],
                          sessionId="pipe", pty=False, timeoutMs=5000)
    assert ev.get("ok"), ev
    send_frame(proc, {"op": "session_stdin", "sessionId": "pipe", "id": "write",
                      "data_b64": base64.b64encode(b"guest-input").decode()})
    send_frame(proc, {"op": "session_stdin_eof", "sessionId": "pipe", "id": "eof"})
    pending = {"write", "eof"}
    output = bytearray()
    while True:
        event = recv_frame(proc)
        assert event and event["type"] != "error", event
        if event["type"] == "result":
            assert event["ok"], event
            pending.remove(event["id"])
        elif event["type"] == "session_stdout":
            output.extend(base64.b64decode(event["data_b64"]))
        elif event["type"] == "session_exit":
            assert not pending and event["exitCode"] == 0, (event, pending)
            assert output == b"WPTY_UP\nWGOT:guest-input\n", output
            break
    print("PASS non-PTY session input, EOF, guest echo and exit")


def check(build, env, guest):
    vm = build / "krun-vm"
    missing = dict(env, KRUN_KNIX_BIN=guest + ".missing")
    with broker(build, env) as proc:
        for prefix in ([build / "krun", "run", "--"],
                       [vm, "machine", "exec", "--name", "probe", "--"]):
            ok = run(env, *prefix, guest)
            assert ok.returncode == 0 and ok.stdout == b"guest-ok\n", ok
            bad = run(missing, *prefix, guest)
            assert bad.returncode == 126, bad
            bad = run(env, *prefix, guest + ".sh")
            assert bad.returncode != 0 and b"HOST" not in bad.stdout, bad
        missing_broker = run(missing, vm, "machine", "broker", "--name", "probe", "--start")
        assert missing_broker.returncode != 0, missing_broker
        ev, out, err = broker_rpc(proc, "script", "broker_exec", argv=[guest + ".sh"])
        assert ev.get("exitCode", 1) != 0 and b"HOST" not in out, (ev, out, err)
        ev, out, err = broker_rpc(proc, "job", "broker_exec", argv=[guest])
        assert ev.get("exitCode") == 0 and out == b"guest-ok\n", (ev, out, err)
        if platform.system() == "Darwin" and Path(guest + ".child").exists():
            ev, out, err = broker_rpc(proc, "child", "broker_exec", argv=[guest + ".child"],
                                      maxFileSizeBytes=8 << 20, timeoutMs=5000)
            assert ev.get("exitCode") == 0 and out.strip().isdigit(), (ev, out, err)
            child = int(out)
            for _ in range(50):
                try:
                    os.kill(child, 0)
                except ProcessLookupError:
                    break
                time.sleep(.02)
            else:
                raise AssertionError("isolated guest job left its helper running")
        for op in ("session_open", "service_start", "broker_exec"):
            denied, _, _ = broker_rpc(proc, "invalid", op, argv=[guest], network="invalid",
                                      sessionId="bad", serviceId="bad")
            assert denied["type"] == "error", denied
        for port in (5432, -1, 65536):
            denied, _, _ = broker_rpc(proc, "denied", "service_start", argv=[guest],
                                      serviceId="blocked", readyPort=port)
            assert denied["type"] == "error", denied
        ev, _, _ = broker_rpc(proc, "open", "session_open", argv=[guest], sessionId="s", pty=False)
        assert ev.get("ok"), ev
        data = bytearray()
        while True:
            msg = recv_frame(proc)
            assert msg, "session closed without exit status"
            if msg["type"] == "session_stdout":
                data.extend(base64.b64decode(msg["data_b64"]))
            if msg["type"] == "session_exit":
                assert msg["exitCode"] == 0 and data.strip() == b"guest-ok", (msg, data)
                break
        if platform.system() == "Linux":
            from _guest_elf import ensure_guest_tool_elf
            check_session_input(proc, ensure_guest_tool_elf(Path(guest).parent))
        ev, _, _ = broker_rpc(proc, "service", "service_start", serviceId="svc", argv=[guest])
        assert ev.get("ok"), ev
        for n in range(100):
            logs, _, _ = broker_rpc(proc, str(n), "service_logs", serviceId="svc")
            if logs["text"]:
                break
            time.sleep(.02)
        assert logs["text"] == "guest-ok\n", logs
    if platform.system() == "Darwin" and Path(guest + ".tree").exists():
        check_broker_fate_sharing(build, env, guest + ".tree")
        check_group_rss_and_dynamic_net_policy(build, env, guest + ".memhog", guest + ".hosts")
    print("PASS real knix CLI, machine exec, broker, session, service and no host fallback")


def bench(root, env, builds, guest, count):
    cold = {key: [] for key in builds}
    samples = {key: [] for key in builds}
    with contextlib.ExitStack() as stack:
        procs = {}
        for key, folder in builds.items():
            local = dict(env, KRUN_VM_STATE_DIR=str(root / key), KRUN_DATA_DIR=str(root / (key+"-data")))
            procs[key] = stack.enter_context(broker(folder, local))
        for n in range(count + 5):
            for key in list(builds)[::1 if n % 2 else -1]:
                start = time.perf_counter_ns()
                ev, out, err = broker_rpc(procs[key], str(n), "broker_exec", argv=[guest])
                elapsed = (time.perf_counter_ns() - start) / 1e6
                assert ev.get("exitCode") == 0 and out == b"guest-ok\n", (key, n, ev, out, err)
                if n >= 5:
                    samples[key].append(elapsed)
    for n in range(count + 5):
        for key in list(builds)[::1 if n % 2 else -1]:
            start = time.perf_counter_ns()
            res = run(env, builds[key] / "krun", "run", "--", guest)
            elapsed = (time.perf_counter_ns() - start) / 1e6
            assert res.returncode == 0 and res.stdout == b"guest-ok\n", (key, n, res)
            if n >= 5:
                cold[key].append(elapsed)
    for exe, series in (("krun-vm", samples), ("krun", cold)):
        for key, timings in series.items():
            binary = (builds[key] / exe).read_bytes()
            print(json.dumps(dict(build=key, sha256=hashlib.sha256(binary).hexdigest(), size=len(binary),
                                  workload="broker_exec" if exe == "krun-vm" else "cli_run", n=count,
                                  p50_ms=statistics.median(timings), p95_ms=statistics.quantiles(
                                      timings, n=100, method="inclusive")[94], samples_ms=timings)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path, required=True)
    ap.add_argument("--knix", type=Path, required=True)
    ap.add_argument("--reference", type=Path)
    ap.add_argument("--samples", type=int, default=100)
    ap.add_argument("--guest-elf", type=Path, help="precompiled test executable for cross builds")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        env = dict(os.environ, KRUN_KNIX_BIN=str(args.knix.resolve()),
                   KRUN_VM_STATE_DIR=str(root / "state"), KRUN_DATA_DIR=str(root / "data"))
        src = root / "probe.c"
        src.write_text('#include <stdio.h>\nint main(void){return puts("guest-ok")<0;}\n')
        guest = str(root / "probe")
        script = root / "probe.sh"
        script.write_text("#!/bin/sh\necho HOST\n")
        script.chmod(0o700)
        if args.guest_elf:
            shutil.copyfile(args.guest_elf, guest)
        else:
            from _guest_elf import compile_static_linux_elf
            compile_static_linux_elf(src, guest)
            if platform.system() == "Darwin":
                src.write_text('#include <stdio.h>\n#include <unistd.h>\n'
                               'int main(void){int p=fork(); if(p<0)return 2;'
                               'if(!p){sleep(4);_exit(0);}printf("%d\\n",p);return 0;}\n')
                compile_static_linux_elf(src, guest + ".child")
                src.write_text('#include <stdio.h>\n#include <unistd.h>\n'
                               'int main(void){int p=fork(); if(p<0)return 2;'
                               'if(!p){sleep(30);_exit(0);}'
                               'printf("%d %d\\n",getpid(),p);fflush(stdout);sleep(30);return 0;}\n')
                compile_static_linux_elf(src, guest + ".tree")
                src.write_text('#include <sys/mman.h>\n#include <unistd.h>\n'
                               'int main(void){for(int k=0;k<2;k++){int p=fork();if(p<0)return 2;'
                               'if(!p){size_t sz=10u<<20;'
                               'char *m=mmap(0,sz,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);'
                               'if(m!=MAP_FAILED){for(size_t i=0;i<sz;i+=4096)m[i]=(char)(i>>12);}'
                               'sleep(5);_exit(0);}}sleep(5);return 0;}\n')
                compile_static_linux_elf(src, guest + ".memhog")
                src.write_text('#include <fcntl.h>\n#include <unistd.h>\n'
                               'int main(void){int fd=open("/etc/hosts",O_RDONLY);if(fd<0)return 2;'
                               'char b[1024];ssize_t n;while((n=read(fd,b,sizeof(b)))>0)write(1,b,n);'
                               'close(fd);return 0;}\n')
                compile_static_linux_elf(src, guest + ".hosts")
        check(args.build.resolve(), env, guest)
        if args.reference:
            bench(root, env, {"reference": args.reference.resolve(), "candidate": args.build.resolve()},
                  guest, args.samples)


if __name__ == "__main__":
    main()
