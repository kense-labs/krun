#!/usr/bin/env python3
"""Cross-Repository Contract Gate: `krun` <-> `knix`.

Checks the runtime interfaces used by krun on supported hosts.
  1. `knix version --json` & `knix doctor --json` machine-readable schema
  2. Exit code contract: guest rc (42), timeout (124), sandbox fail (125), admission/lock deny (126), CLI usage (2)
  3. `--no-timeout` unbounded execution support
  4. `--net offline` / `--net loopback` / `--net online --block-private` CLI acceptance
  5. `--rw-exclusive` cross-instance flock conflict (returns 126 while another process holds exclusive lock)
  6. `knix worker` KNIXW1 binary protocol handshake (`KNIXW1\\n`) and clean EOF exit
  7. Linux CRI launch with a checkpoint destination, no timeout and explicit ELF
  8. Linux non-PTY live input via `--stdin -`, guest output and EOF
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
if sys.platform != "win32":
    import fcntl


def build_minimal_elf(code_exit: int = 42, sleep_loop: bool = False) -> bytes:
    """Emit a tiny static ELF64 matching the current host architecture."""
    arch = platform.machine().lower()
    is_arm64 = arch in ("arm64", "aarch64")
    machine = 183 if is_arm64 else 62
    if is_arm64:
        if sleep_loop:
            # b . (0x14000000): infinite tight loop to trigger --timeout 124
            insns = [0x14000000]
        else:
            insns = [
                0xD2800000 | ((code_exit & 0xFFFF) << 5) | 0,  # movz x0, #code_exit
                0xD2800000 | (94 << 5) | 8,                     # movz x8, #94 (exit_group)
                0xD4000001,                                     # svc #0
            ]
        code = b"".join(struct.pack("<I", w) for w in insns)
    else:
        if sleep_loop:
            code = b"\xeb\xfe"  # jmp .
        else:
            code = b"\xbf" + struct.pack("<I", code_exit) + b"\xb8" + struct.pack("<I", 231) + b"\x0f\x05\x0f\x0b"

    ehdr_size, phdr_size, code_off, load_vaddr = 64, 56, 0x1000, 0x400000
    if len(code) % 4 != 0:
        code += b"\x00" * (4 - len(code) % 4)
    filesz = code_off + len(code)
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 2, machine, 1, load_vaddr + code_off, ehdr_size, 0, 0,
        ehdr_size, phdr_size, 1, 0, 0, 0,
    )
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, load_vaddr, load_vaddr, filesz, filesz, 0x10000)
    return ehdr + phdr + b"\x00" * (code_off - len(ehdr) - len(phdr)) + code


def run_knix(knix: str, args: list[str], extra_env: dict[str, str] | None = None, timeout: float = 10.0) -> subprocess.CompletedProcess[bytes]:
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    return subprocess.run([knix, *args], capture_output=True, env=env, timeout=timeout)


def check_linux_launch(knix: str, tmp: Path) -> None:
    from _guest_elf import ensure_guest_tool_elf

    guest = ensure_guest_tool_elf(tmp)
    # Ordinary CRI launches reserve a checkpoint path even when nobody
    # requests a checkpoint. Only normal execution is expected here.
    cri = run_knix(knix, ["run", "--uid", "0", "--gid", "0", "--hostname", "guest",
                          "--checkpoint-out", str(tmp / "live.ksnap"), "--no-timeout",
                          "--net", "offline", "--elf", guest, "--", "/guest", "echo", "cri-ok"])
    # No newline. The guest must read the bytes and reach EOF to respond.
    live = subprocess.run([knix, "run", "--stdin", "-", "--net", "offline",
                           "--", guest, "stdin_echo"], input=b"session-ok",
                          capture_output=True, timeout=10)
    failures = []
    for label, proc, expected in [
        ("[CONTRACT-07] CRI --checkpoint-out", cri, b"cri-ok\n"),
        ("[CONTRACT-08] non-PTY --stdin - and EOF", live, b"WPTY_UP\nWGOT:session-ok\n"),
    ]:
        if proc.returncode != 0 or proc.stdout != expected:
            failures.append(f"{label} rc={proc.returncode} stdout={proc.stdout!r} stderr={proc.stderr[:200]!r}")
        else:
            print(label, "PASS")
    if failures:
        raise AssertionError("\n".join(failures))


def main() -> int:
    ap = argparse.ArgumentParser(description="krun <-> knix cross-repository contract gate")
    root = Path(__file__).resolve().parents[1]
    ap.add_argument("--knix", default=str(root.parent / "knix" / "build" / "knix"))
    args = ap.parse_args()
    knix = str(Path(args.knix).resolve())
    assert Path(knix).is_file(), f"knix binary not found: {knix}"

    # 1. version --json & doctor --json schema
    rv = run_knix(knix, ["version", "--json"])
    assert rv.returncode == 0, rv
    vj = json.loads(rv.stdout.decode("utf-8"))
    assert "version" in vj, f"missing version key: {vj}"
    rd = run_knix(knix, ["doctor", "--json"])
    assert rd.returncode == 0, rd
    dj = json.loads(rd.stdout.decode("utf-8"))
    assert isinstance(dj, dict) and len(dj) >= 2, f"unexpected doctor JSON: {dj}"
    print("[CONTRACT-01] PASS knix version --json & doctor --json schema")

    # 2. CLI usage error -> rc=2; missing ELF -> rc=126
    r_bad = run_knix(knix, ["run", "--definitely-unknown-flag"])
    assert r_bad.returncode == 2, f"expected rc=2 for unknown flag, got {r_bad}"
    r_miss = run_knix(knix, ["run", "--", "/no/such/elf/for/krun/contract"])
    assert r_miss.returncode == 126, f"expected rc=126 for missing ELF, got {r_miss}"
    print("[CONTRACT-02] PASS CLI usage (rc=2) & missing ELF admission deny (rc=126)")

    with tempfile.TemporaryDirectory(prefix="krun-knix-contract-") as td:
        tmp = Path(td)
        ok_elf = tmp / "ok42.elf"
        ok_elf.write_bytes(build_minimal_elf(42, sleep_loop=False))

        # 3. Guest exit propagation + --no-timeout + network mode flags
        r_ok = run_knix(knix, ["run", "--no-timeout", "--net", "offline", "--", str(ok_elf)])
        assert r_ok.returncode == 42, f"expected rc=42 with --no-timeout, got {r_ok}"
        for net_args in (["--net", "loopback"], ["--net", "online", "--block-private"]):
            rn = run_knix(knix, ["run", *net_args, "--", str(ok_elf)])
            assert rn.returncode == 42, f"failed for {net_args}: {rn}"
        print("[CONTRACT-03] PASS --no-timeout & --net offline|loopback|online --block-private")

        # 4. Timeout preemption -> rc=124 (or signal timeout on Darwin SIGALRM)
        loop_elf = tmp / "loop.elf"
        loop_elf.write_bytes(build_minimal_elf(0, sleep_loop=True))
        r_tmo = run_knix(knix, ["run", "--timeout", "300", "--net", "offline", "--", str(loop_elf)], timeout=8.0)
        assert r_tmo.returncode in (124, 142, -14), f"expected timeout rc 124/142/-14, got {r_tmo}"
        print(f"[CONTRACT-04] PASS --timeout 300 preemption (rc={r_tmo.returncode})")

        # 5. --rw-exclusive workspace flock conflict -> rc=126 (Unix)
        if sys.platform != "win32":
            ws = tmp / "ws-excl"
            ws.mkdir()
            # Open directory and hold LOCK_EX from host; knix --rw-exclusive MUST reject with 126
            dir_fd = os.open(str(ws), os.O_RDONLY)
            try:
                fcntl.flock(dir_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                r_lk = run_knix(knix, ["run", "--rw-exclusive", str(ws), "--net", "offline", "--", str(ok_elf)])
                assert r_lk.returncode == 126, f"expected rc=126 on locked --rw-exclusive, got {r_lk}"
            finally:
                os.close(dir_fd)
            # After unlock, --rw-exclusive succeeds
            r_unlk = run_knix(knix, ["run", "--rw-exclusive", str(ws), "--net", "offline", "--", str(ok_elf)])
            assert r_unlk.returncode == 42, f"expected rc=42 after unlock, got {r_unlk}"
            print("[CONTRACT-05] PASS --rw-exclusive flock conflict (rc=126) & release")

        # 6. KNIXW1 warm worker handshake & clean EOF teardown
        if sys.platform in ("darwin", "linux", "win32"):
            p = subprocess.Popen(
                [knix, "worker"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                banner = p.stdout.read(7)
                assert banner == b"KNIXW1\n", f"unexpected worker banner: {banner!r}"
                p.stdin.close()
                rc = p.wait(timeout=5.0)
                assert rc == 0, f"worker did not exit cleanly on EOF: rc={rc}"
            finally:
                if p.poll() is None:
                    p.kill()
            print("[CONTRACT-06] PASS `knix worker` KNIXW1 handshake & clean EOF shutdown")

        if sys.platform == "linux":
            check_linux_launch(knix, tmp)

    print("ALL_APPLICABLE_KRUN_KNIX_CONTRACT_GATES_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
