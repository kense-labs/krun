#!/usr/bin/env python3
"""Configurable multi-tenant soak & chaos harness for krun microVMs.

Profiles:
  --profile quick  : ~20s CI/pre-release smoke soak (2 concurrent VMs, 60 execs/VM, kill+recover + reclaim)
  --profile 24h    : 24-hour multi-VM soak (4 concurrent VMs, continuous exec/FUSE/reclaim/hard-kill chaos)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import platform
import secrets
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "sdks" / "python"))
from krun_client import BrokerClient, WsIoLeaseServer  # noqa: E402


def rss_mib(pid: int) -> float:
    if platform.system() == "Windows":
        try:
            out = subprocess.check_output(
                ["powershell", "-NoProfile", "-Command", f"(Get-Process -Id {pid}).WorkingSet64"],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
            return int(out) / (1024 * 1024)
        except Exception:
            return 0.0
    try:
        out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
        return int(out) / 1024.0
    except Exception:
        return 0.0


def build_soak_elf() -> bytes:
    """Emit a tiny static Linux ELF64 that writes 'SOAK_OK\\n' and exits 0 (macOS/Windows soak)."""
    arch = platform.machine().lower()
    is_arm64 = arch in ("arm64", "aarch64")
    machine = 183 if is_arm64 else 62
    if is_arm64:
        insns = [
            0xD2800020,  # movz x0, #1
            0x100000E1,  # adr  x1, +0x1c (0x401020)
            0xD2800102,  # movz x2, #8
            0xD2800808,  # movz x8, #64 (write)
            0xD4000001,  # svc  #0
            0xD2800000,  # movz x0, #0
            0xD2800BC8,  # movz x8, #94 (exit_group)
            0xD4000001,  # svc  #0
        ]
        code = b"".join(struct.pack("<I", w) for w in insns) + b"SOAK_OK\n"
    else:
        code = (
            b"\xb8\x01\x00\x00\x00"          # mov eax, 1 (write)
            b"\xbf\x01\x00\x00\x00"          # mov edi, 1
            b"\x48\x8d\x35\x1f\x00\x00\x00"  # lea rsi, [rip+0x1f] (0x401030)
            b"\xba\x08\x00\x00\x00"          # mov edx, 8
            b"\x0f\x05"                      # syscall
            b"\x31\xff"                      # xor edi, edi
            b"\xb8\xe7\x00\x00\x00"          # mov eax, 231 (exit_group)
            b"\x0f\x05\x0f\x0b"              # syscall; ud2
            + b"\x00" * 13
            + b"SOAK_OK\n"
        )
    ehdr_size, phdr_size, code_off, load_vaddr = 64, 56, 0x1000, 0x400000
    filesz = code_off + len(code)
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 2, machine, 1, load_vaddr + code_off, ehdr_size, 0, 0,
        ehdr_size, phdr_size, 1, 0, 0, 0,
    )
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, load_vaddr, load_vaddr, filesz, filesz, 0x10000)
    return ehdr + phdr + b"\x00" * (code_off - len(ehdr) - len(phdr)) + code


def run_vm_worker(
    idx: int,
    krun_vm: Path,
    image: Path,
    env: dict[str, str],
    deadline: float,
    work_dir: Path,
    kill_every: int,
    soak_elf: Path | None = None,
) -> dict[str, object]:
    vm = f"soak-vm-{idx}-{os.getpid()}"
    ws = work_dir / "workspaces" / f"ws-{idx}"
    ws.mkdir(parents=True, exist_ok=True)
    sock_dir = work_dir / "sockets" / f"s-{idx}"
    sock_dir.mkdir(parents=True, exist_ok=True)
    ws_sock = sock_dir / "ws.sock"
    execs = 0
    reclaims = 0
    recoveries = 0
    rss_samples: list[float] = []
    latencies_ms: list[float] = []

    def delete_vm() -> None:
        subprocess.run(
            [str(krun_vm), "machine", "delete", "--name", vm, "--force"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    delete_vm()
    try:
        with WsIoLeaseServer.start(ws_sock, krun_vm_bin=krun_vm, env=env) as ws_srv:
            token = secrets.token_hex(32)
            ack = ws_srv.add_lease(token, ws)
            if not ack.get("ok"):
                raise RuntimeError(f"add_lease rejected: {ack}")
            subprocess.run(
                [
                    str(krun_vm),
                    "machine",
                    "create",
                    "--name",
                    vm,
                    "--image",
                    str(image),
                    "--net",
                    "--block-private",
                    "--host-tools-endpoint",
                    str(ws_srv.endpoint),
                ],
                env=env,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            while time.monotonic() < deadline:
                with BrokerClient.connect(vm, krun_vm_bin=krun_vm, auto_start=True, env=env) as cli:
                    st = subprocess.check_output(
                        [str(krun_vm), "machine", "status", "--name", vm],
                        env=env,
                        text=True,
                    )
                    vm_pid = json.loads(st).get("pid")
                    cli.mount_workspace(f"soak_{idx}", "/mnt/r0", fuse_token=token)
                    batch = 0
                    while time.monotonic() < deadline and batch < kill_every:
                        t0 = time.perf_counter()
                        if soak_elf is not None:
                            res = cli.exec(
                                [str(soak_elf)],
                                network="offline",
                                mounts=[{"leaseId": f"soak_{idx}", "guestPath": "/mnt/r0"}],
                            )
                            expected_out = b"SOAK_OK"
                        else:
                            res = cli.exec(
                                ["/bin/sh", "-c", f"printf soak-{idx}-{execs} > /mnt/r0/hit.txt && cat /mnt/r0/hit.txt"],
                                network="offline",
                                mounts=[{"leaseId": f"soak_{idx}", "guestPath": "/mnt/r0"}],
                            )
                            expected_out = f"soak-{idx}-{execs}".encode()
                        dt_ms = (time.perf_counter() - t0) * 1000.0
                        if res.exit_code != 0 or expected_out not in res.stdout:
                            raise RuntimeError(f"soak exec mismatch: {res}")
                        latencies_ms.append(dt_ms)
                        execs += 1
                        batch += 1
                        if execs % 25 == 0:
                            cli.reclaim(drop_caches=True, gc_disk=True, fstrim=False)
                            reclaims += 1
                            if isinstance(vm_pid, int) and vm_pid > 0:
                                rss_samples.append(rss_mib(vm_pid))
                    cli.unmount_workspace(f"soak_{idx}")
                # Hard-kill chaos recovery between batches when time remains
                if time.monotonic() < deadline:
                    st = subprocess.check_output(
                        [str(krun_vm), "machine", "status", "--name", vm],
                        env=env,
                        text=True,
                    )
                    vm_pid = json.loads(st).get("pid")
                    if isinstance(vm_pid, int) and vm_pid > 0:
                        try:
                            if platform.system() == "Windows":
                                subprocess.run(["taskkill", "/F", "/PID", str(vm_pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                            else:
                                os.kill(vm_pid, signal.SIGKILL)
                        except OSError:
                            pass
                        time.sleep(0.15)
                        recoveries += 1
    finally:
        delete_vm()

    latencies_ms.sort()
    p50 = latencies_ms[len(latencies_ms) // 2] if latencies_ms else 0.0
    p99 = latencies_ms[int(len(latencies_ms) * 0.99)] if latencies_ms else 0.0
    return {
        "vm": vm,
        "execs": execs,
        "reclaims": reclaims,
        "recoveries": recoveries,
        "p50_ms": round(p50, 2),
        "p99_ms": round(p99, 2),
        "rss_first_mib": round(rss_samples[0], 1) if rss_samples else 0.0,
        "rss_last_mib": round(rss_samples[-1], 1) if rss_samples else 0.0,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="krun multi-tenant soak & chaos harness")
    ap.add_argument("--profile", choices=["quick", "24h"], default="quick")
    ap.add_argument("--duration-sec", type=int, default=0, help="Override profile duration in seconds")
    ap.add_argument("--vms", type=int, default=0, help="Override concurrent VM count")
    ap.add_argument("--runtime-dir", type=Path, default=Path(os.environ.get("KRUN_VM_RUNTIME_DIR", "target/native-runtime")))
    ap.add_argument("--krun-vm", type=Path, default=None)
    args = ap.parse_args()

    duration = args.duration_sec or (15 if args.profile == "quick" else 86400)
    vms = args.vms or (2 if args.profile == "quick" else 4)
    kill_every = 30 if args.profile == "quick" else 500

    rt = args.runtime_dir.resolve()
    exe = "krun-vm.exe" if platform.system() == "Windows" else "krun-vm"
    krun_vm = args.krun_vm or (rt / "bin" / exe if (rt / "bin" / exe).is_file() else rt / exe)
    if not krun_vm.is_file():
        print(f"FAIL: missing krun-vm ({krun_vm})", file=sys.stderr)
        return 1

    work_dir = Path(tempfile.mkdtemp(prefix="krun-soak-")).resolve()
    image = rt / ("rootfs.ext4" if platform.system() == "Windows" else "rootfs.tar.gz")
    if not image.is_file():
        image = work_dir / ("rootfs.ext4" if platform.system() == "Windows" else "rootfs.tar.gz")
        image.write_bytes(b"krun-zero-hv-placeholder\n")
    soak_elf: Path | None = None
    if platform.system() != "Linux":
        soak_elf = work_dir / "soak.elf"
        soak_elf.write_bytes(build_soak_elf())
    state_dir = work_dir / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["KRUN_VM_BACKEND"] = os.environ.get("KRUN_VM_BACKEND", "knix")
    env["KRUN_VM_RUNTIME_DIR"] = str(rt)
    env["KRUN_VM_BIN"] = str(krun_vm)
    env["KRUN_VM_IMAGE"] = str(image)
    env["KRUN_VM_STATE_DIR"] = str(state_dir)

    deadline = time.monotonic() + duration
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=vms) as pool:
            futs = [
                pool.submit(run_vm_worker, i, krun_vm, image, env, deadline, work_dir, kill_every, soak_elf)
                for i in range(vms)
            ]
            results = [f.result() for f in futs]
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

    summary = {
        "profile": args.profile,
        "duration_sec": duration,
        "vms": vms,
        "total_execs": sum(int(r["execs"]) for r in results),
        "total_recoveries": sum(int(r["recoveries"]) for r in results),
        "workers": results,
    }
    print(json.dumps(summary, indent=2))
    assert summary["total_execs"] >= vms * 10, f"too few soak execs: {summary}"
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
