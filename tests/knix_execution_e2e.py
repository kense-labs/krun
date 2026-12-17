"""Exercise Linux ELF dispatch through CLI, broker, session and service with real knix."""
import argparse
import base64
import contextlib
import hashlib
import json
import os
import shutil
import platform
import statistics
import subprocess as sp
import tempfile
import threading
import time
from pathlib import Path

from comprehensive_e2e import broker_rpc, recv_frame


def run(env, *argv):
    return sp.run(argv, env=env, capture_output=True, timeout=15)


@contextlib.contextmanager
def broker(build, env):
    vm = build / "krun-vm"
    created = run(env, vm, "machine", "create", "--name", "probe")
    assert created.returncode == 0, created
    with sp.Popen([vm, "machine", "broker", "--name", "probe", "--start"],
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
        ev, _, _ = broker_rpc(proc, "service", "service_start", serviceId="svc", argv=[guest])
        assert ev.get("ok"), ev
        for n in range(100):
            logs, _, _ = broker_rpc(proc, str(n), "service_logs", serviceId="svc")
            if logs["text"]:
                break
            time.sleep(.02)
        assert logs["text"] == "guest-ok\n", logs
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
        check(args.build.resolve(), env, guest)
        if args.reference:
            bench(root, env, {"reference": args.reference.resolve(), "candidate": args.build.resolve()},
                  guest, args.samples)


if __name__ == "__main__":
    main()
