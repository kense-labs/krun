#!/usr/bin/env python3
"""
Same-host Linux ARM64 3-way benchmark comparing:
  - k3s + krun(knix) (pure-K zero-HV CRI runtime on krun-arm64)
  - k3s + containerd(runc) (standard containerd runtime on k3s-node-1)
  - k3s + gVisor(runsc) (user-space kernel sandbox via RuntimeClass=gvisor on k3s-node-1)

Both nodes run identical Ubuntu 26.04.1 / Linux 7.2.12-orbstack arm64 kernels on the same physical host.
Writes structured JSONL records to krun/benchmarks/k3s-agent-sandbox.jsonl.
"""
from __future__ import annotations

import json
import math
import os
import statistics
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

ORB = "/usr/local/bin/orb"
SERVER_VM = "k3s-node-1"
KRUN_VM = "krun-arm64"
OUT_JSONL = "/Volumes/GXF-Q-8T/kense/krun/benchmarks/k3s-agent-sandbox.jsonl"


def run_cmd(cmd, *, input_text=None, timeout=180, check=True):
    r = subprocess.run(cmd, input=input_text, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"cmd failed (rc={r.returncode}): {' '.join(cmd)}\n{r.stderr}")
    return r


def kubectl(*args, input_text=None, check=True, timeout=120):
    return run_cmd(
        [ORB, "-m", SERVER_VM, "env", "KUBECONFIG=/etc/rancher/k3s/k3s.yaml", "kubectl", *args],
        input_text=input_text, check=check, timeout=timeout,
    )


def vm_sudo(vm: str, script: str, timeout=120):
    return run_cmd([ORB, "-m", vm, "sudo", "bash", "-lc", script], timeout=timeout).stdout.strip()


def pct(vals: list[float], p: float) -> float:
    s = sorted(vals)
    if not s:
        return 0.0
    idx = min(len(s) - 1, max(0, int(math.ceil((p / 100.0) * len(s))) - 1))
    return round(s[idx], 1)


def summarize(vals: list[float]) -> dict:
    return {
        "n": len(vals),
        "p50_ms": pct(vals, 50),
        "p95_ms": pct(vals, 95),
        "p99_ms": pct(vals, 99),
        "mean_ms": round(statistics.mean(vals), 1) if vals else 0.0,
        "min_ms": round(min(vals), 1) if vals else 0.0,
        "max_ms": round(max(vals), 1) if vals else 0.0,
    }


def make_sandbox_spec(runtime_kind: str, name: str, *, with_http: bool = False) -> dict:
    is_krun = runtime_kind == "krun-knix"
    annos = {
        "krun.io/net-mode": "pod",
        "krun.io/isolate-pod-net": "true",
        "krun.io/block-private": "true",
    } if is_krun else {}
    if is_krun and with_http:
        annos["krun.io/expose-pod-port"] = "8888"

    cmd = (
        ["python3", "-u", "-c",
         "import http.server\n"
         "class H(http.server.BaseHTTPRequestHandler):\n"
         " def log_message(self,*a): pass\n"
         " def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b'ok\\n')\n"
         "http.server.HTTPServer(('0.0.0.0',8888),H).serve_forever()"]
        if with_http else
        ["/bin/sh", "-c", "sleep 300"]
    )
    pod_spec = {
        "automountServiceAccountToken": False,
        "terminationGracePeriodSeconds": 1,
        "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 1000},
        "containers": [{
            "name": "agent",
            "image": "docker.io/library/python:3.12-alpine",
            "command": cmd,
            "resources": {"requests": {"cpu": "10m", "memory": "16Mi"}, "limits": {"memory": "128Mi"}},
            "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True},
        }],
    }
    if is_krun:
        pod_spec["nodeSelector"] = {"node-role.kubernetes.io/agent-sandbox": "true"}
        pod_spec["tolerations"] = [{"key": "agent-sandbox", "operator": "Equal", "value": "true", "effect": "NoSchedule"}]
    else:
        pod_spec["nodeSelector"] = {"kubernetes.io/hostname": SERVER_VM}
        if runtime_kind == "gvisor-runsc":
            pod_spec["runtimeClassName"] = "gvisor"

    return {
        "apiVersion": "agents.x-k8s.io/v1beta1",
        "kind": "Sandbox",
        "metadata": {"name": name, "namespace": "default", "labels": {"bench-run": runtime_kind}},
        "spec": {
            "service": with_http,
            "operatingMode": "Running",
            "shutdownPolicy": "Delete",
            "podTemplate": {
                "metadata": {"labels": {"bench-run": runtime_kind}, "annotations": annos},
                "spec": pod_spec,
            },
        },
    }


def wait_sandbox_ready(name: str, timeout_s: float = 45.0) -> float:
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < timeout_s:
        r = kubectl("get", "sandbox", name,
                    "-o", "jsonpath={.status.conditions[?(@.type=='Ready')].status}", check=False)
        if r.returncode == 0 and r.stdout.strip() == "True":
            return (time.perf_counter() - t0) * 1000.0
        time.sleep(0.05)
    raise RuntimeError(f"Sandbox {name} not Ready within {timeout_s}s")


def bench_cold_start(runtime_kind: str, n: int = 12) -> dict:
    print(f"\n[Bench 1] Cold Start Sandbox Ready ({runtime_kind}, n={n})...")
    # Pre-warm image pull once so we measure runtime cold start, not network download
    warm = f"bench-pre-{runtime_kind}"
    kubectl("apply", "-f", "-", input_text=json.dumps(make_sandbox_spec(runtime_kind, warm)))
    wait_sandbox_ready(warm, timeout_s=60)
    kubectl("delete", "sandbox", warm, "--wait=true")

    latencies = []
    for i in range(n):
        name = f"bench-cold-{runtime_kind}-{i}"
        spec = make_sandbox_spec(runtime_kind, name)
        t0 = time.perf_counter()
        kubectl("apply", "-f", "-", input_text=json.dumps(spec))
        while True:
            r = kubectl("get", "sandbox", name,
                        "-o", "jsonpath={.status.conditions[?(@.type=='Ready')].status}", check=False)
            if r.returncode == 0 and r.stdout.strip() == "True":
                break
            time.sleep(0.04)
        dt = (time.perf_counter() - t0) * 1000.0
        latencies.append(dt)
        kubectl("delete", "sandbox", name, "--wait=false")
    kubectl("delete", "sandbox", "-l", f"bench-run={runtime_kind}", "--ignore-not-found", "--wait=true")
    res = summarize(latencies)
    print(f"  {runtime_kind} cold start: {res}")
    return res


def bench_warmpool_claim_and_exec(runtime_kind: str, n: int = 8) -> dict:
    print(f"\n[Bench 2] WarmPool Claim + First Command Exec ({runtime_kind}, n={n})...")
    tpl_name = f"bench-tpl-{runtime_kind}"
    pool_name = f"bench-pool-{runtime_kind}"
    sb_sample = make_sandbox_spec(runtime_kind, "tmp", with_http=False)
    tpl_obj = {
        "apiVersion": "extensions.agents.x-k8s.io/v1beta1",
        "kind": "SandboxTemplate",
        "metadata": {"name": tpl_name, "namespace": "default"},
        "spec": {
            "service": False,
            "networkPolicyManagement": "Unmanaged",
            "podTemplate": sb_sample["spec"]["podTemplate"],
        },
    }
    pool_obj = {
        "apiVersion": "extensions.agents.x-k8s.io/v1beta1",
        "kind": "SandboxWarmPool",
        "metadata": {"name": pool_name, "namespace": "default"},
        "spec": {"replicas": n, "sandboxTemplateRef": {"name": tpl_name}},
    }
    kubectl("apply", "-f", "-", input_text=json.dumps(tpl_obj))
    kubectl("apply", "-f", "-", input_text=json.dumps(pool_obj))
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < 60:
        r = kubectl("get", "sandboxwarmpool", pool_name, "-o", "jsonpath={.status.readyReplicas}", check=False)
        if r.returncode == 0 and r.stdout.strip() == str(n):
            break
        time.sleep(0.2)

    claim_lats = []
    exec_lats = []
    for i in range(n):
        cname = f"bench-claim-{runtime_kind}-{i}"
        claim_obj = {
            "apiVersion": "extensions.agents.x-k8s.io/v1beta1",
            "kind": "SandboxClaim",
            "metadata": {"name": cname, "namespace": "default"},
            "spec": {"warmPoolRef": {"name": pool_name}, "lifecycle": {"shutdownPolicy": "Delete"}},
        }
        tc = time.perf_counter()
        kubectl("apply", "-f", "-", input_text=json.dumps(claim_obj))
        sb_name = ""
        while time.perf_counter() - tc < 30:
            r = kubectl("get", "sandboxclaim", cname, "-o", "json", check=False)
            if r.returncode == 0:
                obj = json.loads(r.stdout)
                sb_name = obj.get("status", {}).get("sandbox", {}).get("name", "")
                conds = {cd["type"]: cd["status"] for cd in obj.get("status", {}).get("conditions", [])}
                if sb_name and conds.get("Ready") == "True":
                    break
            time.sleep(0.03)
        c_ms = (time.perf_counter() - tc) * 1000.0
        claim_lats.append(c_ms)

        te = time.perf_counter()
        ex = kubectl("exec", sb_name, "--", "/bin/sh", "-c", "echo ok")
        e_ms = (time.perf_counter() - te) * 1000.0
        assert "ok" in ex.stdout
        exec_lats.append(e_ms)
        kubectl("delete", "sandboxclaim", cname, "--wait=false")

    kubectl("delete", "sandboxwarmpool", pool_name, "--ignore-not-found", "--wait=true")
    kubectl("delete", "sandboxtemplate", tpl_name, "--ignore-not-found")
    kubectl("delete", "sandbox", "-l", f"bench-run={runtime_kind}", "--ignore-not-found", "--wait=true")
    res = {"claim_bind": summarize(claim_lats), "first_exec": summarize(exec_lats)}
    print(f"  {runtime_kind} warmpool: {res}")
    return res


def bench_golden_snapshot_and_suspend_wake() -> dict:
    print("\n[Bench 3] Golden Snapshot Restore & Suspended -> Running Wake (krun-knix, n=10)...")
    # 3a. Direct knix Golden Snapshot restore (shell + Python3) on krun-arm64
    raw = vm_sudo(KRUN_VM, r'''
python3 - << "PY"
import os, subprocess, tempfile, time, glob, json

KNIX = "/Volumes/GXF-Q-8T/kense/knix/build/linux-arm64/knix"
roots = [p for p in glob.glob("/var/lib/krun-k3s/images/ro-view/*") + glob.glob("/var/lib/krun-k3s/images/rootfs/*") if os.path.isdir(p)]
BB_ROOT = roots[0]
BB_BIN = os.path.join(BB_ROOT, "bin", "busybox")
bb_mounts = ["--ro-dir", "/bin", os.path.join(BB_ROOT, "bin")]
for sub in ("lib", "lib64", "usr", "etc"):
    p = os.path.join(BB_ROOT, sub)
    if os.path.isdir(p): bb_mounts += ["--ro-dir", "/" + sub, p]

def measure_restore(kind):
    with tempfile.TemporaryDirectory() as td:
        work = os.path.join(td, "work"); os.makedirs(work)
        snap = os.path.join(td, "g.ksnap")
        if kind == "shell":
            open(os.path.join(work, "s.sh"), "w").write("#!/bin/sh\necho 1 > /work/r\nwhile [ ! -f /work/g ]; do true; done\necho OK\n")
            cmd = [KNIX, "run", "--timeout", "15000"] + bb_mounts + ["--rw", work, "--checkpoint-out", snap, "--", BB_BIN, "sh", "/work/s.sh"]
            rmounts = bb_mounts
        else:
            open(os.path.join(work, "s.py"), "w").write("import os,time\nopen('/work/r','w').write('1')\nwhile not os.path.exists('/work/g'): time.sleep(0.005)\nprint('OK')\n")
            rmounts = ["--ro-dir", "/usr", "/usr", "--ro-dir", "/lib", "/lib", "--ro-dir", "/etc", "/etc"]
            cmd = [KNIX, "run", "--timeout", "15000", "--mem-limit", "128"] + rmounts + ["--rw", work, "--checkpoint-out", snap, "--", "/usr/bin/python3", "/work/s.py"]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        while not os.path.exists(os.path.join(work, "r")): time.sleep(0.01)
        time.sleep(0.05)
        open(snap + ".pause", "w").close(); open(snap + ".req", "w").close()
        p.communicate(timeout=10)
        assert p.returncode == 0
        open(os.path.join(work, "g"), "w").write("1")
        lats = []
        for _ in range(10):
            t0 = time.perf_counter()
            r = subprocess.run([KNIX, "restore", "--timeout", "15000", "--mem-limit", "128", "--snapshot", snap] + rmounts + ["--rw", work],
                               capture_output=True, text=True)
            assert r.returncode == 0 and "OK" in r.stdout
            lats.append((time.perf_counter() - t0) * 1000.0)
        return lats, os.path.getsize(snap)

sh_l, sh_sz = measure_restore("shell")
py_l, py_sz = measure_restore("python3")
print(json.dumps({"shell_lats": sh_l, "shell_bytes": sh_sz, "python_lats": py_l, "python_bytes": py_sz}))
PY
''')
    d = json.loads(raw)

    # 3b. K8s Sandbox operatingMode: Suspended -> Running wake latency (n=5)
    sb_name = "bench-wake-krun"
    kubectl("apply", "-f", "-", input_text=json.dumps(make_sandbox_spec("krun-knix", sb_name)))
    wait_sandbox_ready(sb_name)
    wake_lats = []
    for _ in range(5):
        kubectl("patch", "sandbox", sb_name, "--type=merge", "-p", '{"spec":{"operatingMode":"Suspended"}}')
        while kubectl("get", "pod", sb_name, check=False).returncode == 0:
            time.sleep(0.1)
        t0 = time.perf_counter()
        kubectl("patch", "sandbox", sb_name, "--type=merge", "-p", '{"spec":{"operatingMode":"Running"}}')
        wait_sandbox_ready(sb_name)
        wake_lats.append((time.perf_counter() - t0) * 1000.0)
    kubectl("delete", "sandbox", sb_name, "--wait=true")
    res = {
        "knix_golden_restore_shell": summarize(d["shell_lats"]),
        "knix_golden_restore_shell_bytes": d["shell_bytes"],
        "knix_golden_restore_python3": summarize(d["python_lats"]),
        "knix_golden_restore_python3_bytes": d["python_bytes"],
        "k8s_suspended_to_running_wake": summarize(wake_lats),
    }
    print(f"  golden/wake: {res}")
    return res


def runtime_sample(vm, runtime_kind, tracked=(), socket="/run/krun/cri.sock"):
    """Require one identifiable daemon and check exact workload PID lifetimes."""
    if runtime_kind not in ("krun-knix", "containerd-runc", "gvisor-runsc"):
        raise ValueError("unknown runtime")
    probe = f"""python3 - <<'PY'
import json
from pathlib import Path

def start(p):
    return int((p/"stat").read_text().rsplit(")", 1)[1].split()[19])

targets = []
for task in Path("/proc").glob("[0-9]*"):
    try:
        comm = (task/"comm").read_text().strip()
        if {runtime_kind == 'krun-knix'}:
            if comm != "krun":
                continue
            cmd = (task/"cmdline").read_bytes().split(bytes(1))
            if b"serve" not in cmd or {socket.encode()!r} not in cmd:
                continue
        elif comm != "containerd":
            continue
        targets.append((task, start(task)))
    except (FileNotFoundError, ProcessLookupError):
        continue
if len(targets) != 1:
    raise RuntimeError("expected exactly one runtime daemon")
task, born = targets[0]
fds = len(list((task/"fd").iterdir()))
pss, = [int(line.split()[1]) for line in (task/"smaps_rollup").read_text().splitlines()
        if line.startswith("Pss:")]
if start(task) != born or fds <= 0 or pss <= 0:
    raise RuntimeError("invalid runtime measurement")
alive = []
for pid, stamp in {list(tracked)!r}:
    try:
        if start(Path("/proc")/str(pid)) == stamp:
            alive.append(pid)
    except (FileNotFoundError, ProcessLookupError):
        pass
print(json.dumps(dict(pid=int(task.name), start=born, fds=fds, pss_kib=pss, survivors=alive)))
PY"""
    return json.loads(vm_sudo(vm, probe))


def reclaimed(before, after, count, tracked, orphans, pods, sandboxes):
    return (count > 0 and len({pid for pid, _ in tracked}) == len(tracked) >= count
            and all(pid > 0 and stamp > 0 for pid, stamp in tracked)
            and pods == sandboxes == orphans == 0 and not after["survivors"]
            and before["pid"] == after["pid"] > 0 and before["start"] == after["start"] > 0
            and 0 < after["fds"] <= before["fds"]
            and 0 < after["pss_kib"] <= before["pss_kib"])


def bench_concurrent_burst(runtime_kind: str, count: int) -> dict:
    print(f"\n[Bench 4] {count} Concurrent Dynamic Sandboxes Burst ({runtime_kind})...")
    vm = KRUN_VM if runtime_kind == "krun-knix" else SERVER_VM
    if count <= 0:
        raise ValueError("positive sandbox count required")
    before = runtime_sample(vm, runtime_kind)
    # Snapshot baseline PIDs and memory before burst for exact delta accounting
    base_pids_raw = vm_sudo(vm, "ls /proc | grep -E '^[0-9]+$' | tr '\\n' ','")
    base_mem_kb = int(vm_sudo(vm, "awk '/MemAvailable:/ {print $2}' /proc/meminfo"))

    tpl_name = f"bench-burst-tpl-{runtime_kind}-{count}"
    pool_name = f"bench-burst-pool-{runtime_kind}-{count}"
    sb_sample = make_sandbox_spec(runtime_kind, "tmp", with_http=False)
    tpl_obj = {
        "apiVersion": "extensions.agents.x-k8s.io/v1beta1",
        "kind": "SandboxTemplate",
        "metadata": {"name": tpl_name, "namespace": "default"},
        "spec": {
            "service": False,
            "networkPolicyManagement": "Unmanaged",
            "podTemplate": sb_sample["spec"]["podTemplate"],
        },
    }
    kubectl("apply", "-f", "-", input_text=json.dumps(tpl_obj))

    # Submit `count` Sandbox CRs concurrently via single kubectl apply list (tests true burst!)
    items = [make_sandbox_spec(runtime_kind, f"burst-{runtime_kind}-{count}-{i}") for i in range(count)]
    bundle = {"apiVersion": "v1", "kind": "List", "items": items}

    t0 = time.perf_counter()
    kubectl("apply", "-f", "-", input_text=json.dumps(bundle))
    expected_names = {obj["metadata"]["name"] for obj in items}
    sbs = []
    ready_count = 0
    while time.perf_counter() - t0 < 180:
        r = kubectl("get", "sandboxes", "-l", f"bench-run={runtime_kind}", "-o", "json")
        sbs = json.loads(r.stdout).get("items", [])
        ready_count = sum(
            1 for s in sbs
            if any(c.get("type") == "Ready" and c.get("status") == "True"
                   for c in s.get("status", {}).get("conditions", []))
        )
        if ready_count == count and {sb["metadata"]["name"] for sb in sbs} == expected_names:
            break
        time.sleep(0.25)
    burst_s = time.perf_counter() - t0
    if ready_count != count or {sb["metadata"]["name"] for sb in sbs} != expected_names:
        raise RuntimeError("burst readiness did not match submitted sandboxes")
    assert ready_count == count, f"Only {ready_count}/{count} sandboxes Ready for {runtime_kind}"

    # Measure exact physical PSS & RSS across all newly spawned sandbox processes (delta vs baseline PIDs),
    # plus single runtime daemon VmRSS / VmHWM (excluding forked krun-sup supervisors).
    mem_script = f'''python3 - << "PY"
import json, os
base = set(x for x in "{base_pids_raw}".split(",") if x)
rt = "{runtime_kind}"
tot_pss = 0
tot_rss = 0
proc_cnt = 0
sup_pss = 0
sup_cnt = 0
tracked = []
missing = []
for pid in os.listdir("/proc"):
    matched = False
    if not pid.isdigit() or pid in base:
        continue
    try:
        comm = open(f"/proc/{{pid}}/comm").read().strip()
        cmd = open(f"/proc/{{pid}}/cmdline", "rb").read().decode("utf-8", "replace")
        if rt == "krun-knix":
            if comm not in ("krun-sup", "knix", "knix-bootstrap"):
                continue
        elif rt == "gvisor-runsc":
            if not (comm.startswith("runsc") or comm.startswith("containerd-shim") or comm in ("exe", "sleep", "sh", "pause")):
                continue
        else:
            if not (comm.startswith("containerd-shim") or comm in ("sleep", "sh", "pause")):
                continue
        matched = True
        stamp = int(open(f"/proc/{{pid}}/stat").read().rsplit(")", 1)[1].split()[19])
        pss = 0
        rss = 0
        for ln in open(f"/proc/{{pid}}/smaps_rollup"):
            if ln.startswith("Pss:"): pss = int(ln.split()[1])
            elif ln.startswith("Rss:"): rss = int(ln.split()[1])
        if stamp != int(open(f"/proc/{{pid}}/stat").read().rsplit(")", 1)[1].split()[19]) or min(pss,rss) <= 0:
            missing.append(int(pid))
            continue
        tracked.append([int(pid), stamp])
        tot_pss += pss
        tot_rss += rss
        proc_cnt += 1
        if comm == "krun-sup":
            sup_pss += pss
            sup_cnt += 1
    except (FileNotFoundError, ProcessLookupError):
        # A short-lived process can exit before classification.
        if matched:
            missing.append(int(pid))
    except (OSError, ValueError, IndexError):
        missing.append(int(pid))

daemon_rss = 0
daemon_hwm = 0
daemon_pss = 0
daemon_fds = -1
for pid in os.listdir("/proc"):
    if not pid.isdigit(): continue
    try:
        comm = open(f"/proc/{{pid}}/comm").read().strip()
        cmd = open(f"/proc/{{pid}}/cmdline", "rb").read().decode("utf-8", "replace")
        match = (rt == "krun-knix" and comm == "krun" and "/run/krun/cri.sock" in cmd) or (rt != "krun-knix" and comm == "containerd")
        if match:
            for ln in open(f"/proc/{{pid}}/status"):
                if ln.startswith("VmRSS:"): daemon_rss = int(ln.split()[1])
                elif ln.startswith("VmHWM:"): daemon_hwm = int(ln.split()[1])
            for ln in open(f"/proc/{{pid}}/smaps_rollup"):
                if ln.startswith("Pss:"): daemon_pss = int(ln.split()[1])
            daemon_fds = len(os.listdir(f"/proc/{{pid}}/fd"))
            break
    except Exception:
        pass
print(json.dumps({{
    "missing": missing, "tracked": tracked, "tot_pss_kb": tot_pss, "tot_rss_kb": tot_rss, "proc_cnt": proc_cnt,
    "sup_pss_kb": sup_pss, "sup_cnt": sup_cnt,
    "daemon_rss_kb": daemon_rss, "daemon_hwm_kb": daemon_hwm, "daemon_pss_kb": daemon_pss,
    "daemon_fds": daemon_fds
}}))
PY'''
    m = json.loads(vm_sudo(vm, mem_script))
    avg_pss_mib = round((m["tot_pss_kb"] / 1024.0) / count, 2)
    avg_rss_mib = round((m["tot_rss_kb"] / 1024.0) / count, 2)
    krun_open_fds_peak = m["daemon_fds"]

    # Tear down all burst sandboxes and verify 100% RAM, process, and FD reclaim!
    kubectl("delete", "sandbox", "-l", f"bench-run={runtime_kind}", "--wait=true", timeout=180)
    kubectl("delete", "sandboxtemplate", tpl_name, "--ignore-not-found")
    # Wait for pods to completely vanish
    t_td = time.perf_counter()
    p_rem = -1
    while time.perf_counter() - t_td < 60:
        p_rem = len(json.loads(kubectl("get", "pods", "-l", f"bench-run={runtime_kind}", "-o", "json").stdout)["items"])
        if p_rem == 0:
            break
        time.sleep(0.25)
    time.sleep(1.5)

    if runtime_kind == "krun-knix":
        orphans = int(vm_sudo(KRUN_VM, "ps -eo pid,comm,args | awk '($2==\"knix\" || $2==\"krun-sup\") && (/krun-k3s/ || /\\/run\\/krun\\/cri\\.sock/) {c++} END {print c+0}'"))
        krun_open_fds_after = int(vm_sudo(
            KRUN_VM,
            "p=$(ps -eo pid,comm,args | awk '$2==\"krun\" && /\\/run\\/krun\\/cri\\.sock/ {print $1}' | head -1); ls /proc/$p/fd 2>/dev/null | wc -l"
        ))
    elif runtime_kind == "gvisor-runsc":
        orphans = int(vm_sudo(SERVER_VM, "ps -eo pid,comm | awk '$2 ~ /^runsc/ {c++} END {print c+0}'"))
        krun_open_fds_after = int(vm_sudo(SERVER_VM, "p=$(pgrep -x containerd | head -1); ls /proc/$p/fd 2>/dev/null | wc -l"))
    else:
        orphans = int(vm_sudo(SERVER_VM, "ps -eo pid,comm,args | awk '$2==\"sleep\" && /300/ {c++} END {print c+0}'"))
        krun_open_fds_after = int(vm_sudo(SERVER_VM, "p=$(pgrep -x containerd | head -1); ls /proc/$p/fd 2>/dev/null | wc -l"))

    after_mem_kb = int(vm_sudo(vm, "awk '/MemAvailable:/ {print $2}' /proc/meminfo"))
    remaining = len(json.loads(kubectl("get", "sandboxes", "-l", f"bench-run={runtime_kind}",
                                      "-o", "json").stdout)["items"])
    after = runtime_sample(vm, runtime_kind, m["tracked"])
    reclaim_ok = (reclaimed(before, after, count, m["tracked"], orphans, p_rem, remaining)
                  and not m["missing"] and m["daemon_fds"] > 0 and m["tot_pss_kb"] > 0
                  and 0 < krun_open_fds_after <= before["fds"])
    res = {
        "runtime": runtime_kind,
        "concurrency": count,
        "total_ready_s": round(burst_s, 2),
        "sandboxes_per_sec": round(count / burst_s, 2),
        "total_workload_pss_mib": round(m["tot_pss_kb"] / 1024.0, 2),
        "avg_pss_per_sandbox_mib": avg_pss_mib,
        "total_workload_rss_mib": round(m["tot_rss_kb"] / 1024.0, 2),
        "avg_rss_per_sandbox_mib": avg_rss_mib,
        "sandbox_proc_count": m["proc_cnt"],
        "runtime_daemon_rss_mib": round(m["daemon_rss_kb"] / 1024.0, 2),
        "runtime_daemon_hwm_mib": round(m["daemon_hwm_kb"] / 1024.0, 2),
        "runtime_daemon_pss_mib": round(m["daemon_pss_kb"] / 1024.0, 2),
        "daemon_open_fds_peak": krun_open_fds_peak,
        "daemon_open_fds_after": krun_open_fds_after,
        "orphans_after_exit": orphans,
        "mem_delta_after_exit_mib": round((base_mem_kb - after_mem_kb) / 1024.0, 1),
        "missing_measurements": m["missing"],
        "runtime_before": before, "runtime_after": after, "tracked_processes": m["tracked"],
        "remaining_pods": p_rem, "remaining_sandboxes": remaining,
        "reclaim_100pct": reclaim_ok,
    }
    print(f"  {runtime_kind} {count}-burst: {res}")
    if not reclaim_ok:
        raise RuntimeError(f"Resource reclamation unverified after {count}-burst: {res}")
    assert reclaim_ok, f"Orphans leaked after {count}-burst: {res}"
    return res


def main():
    os.makedirs(os.path.dirname(OUT_JSONL), exist_ok=True)
    pool = ("sandboxwarmpool", "python-agent-warmpool")
    raw = kubectl("get", *pool, "--ignore-not-found", "-o", "json").stdout.strip()
    if not raw:
        return run_benchmarks()
    obj = json.loads(raw)
    replicas = obj["spec"]["replicas"]
    if type(replicas) is not int or replicas < 0:
        raise ValueError("invalid warm pool size")
    def resize(expected, target):
        patch = [{"op":"test", "path":"/metadata/uid", "value":obj["metadata"]["uid"]},
                 {"op":"test", "path":"/spec/replicas", "value":expected},
                 {"op":"replace", "path":"/spec/replicas", "value":target}]
        kubectl("patch", *pool, "--type=json", "-p", json.dumps(patch))
    resize(replicas, 0)
    try:
        time.sleep(3)
        run_benchmarks()
    finally:
        resize(0, replicas)


def run_benchmarks():
    records = []
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    for rt in ("krun-knix", "containerd-runc", "gvisor-runsc"):
        r_cold = bench_cold_start(rt, n=10)
        records.append({"ts": ts, "benchmark": "cold_start_sandbox_ready", "runtime": rt, **r_cold})

        r_wp = bench_warmpool_claim_and_exec(rt, n=8)
        records.append({"ts": ts, "benchmark": "warmpool_claim_and_exec", "runtime": rt, **r_wp})

    r_snap = bench_golden_snapshot_and_suspend_wake()
    records.append({"ts": ts, "benchmark": "golden_snapshot_and_wake", "runtime": "krun-knix", **r_snap})

    for cnt in (50, 100):
        for rt in ("krun-knix", "containerd-runc", "gvisor-runsc"):
            r_b = bench_concurrent_burst(rt, cnt)
            records.append({"ts": ts, "benchmark": f"concurrent_burst_{cnt}", **r_b})

    with open(OUT_JSONL, "w") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")

    print(f"\nWrote {len(records)} benchmark records to {OUT_JSONL}")
    print("ALL_BENCHMARKS_COMPLETED!")


if __name__ == "__main__":
    main()
