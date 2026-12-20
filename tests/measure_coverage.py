#!/usr/bin/env python3
"""
Measure exact Pure-K (.k) source-line E2E coverage across platforms:
  - macOS ARM64: Clang `-fprofile-instr-generate -fcoverage-mapping` (`llvm-cov export` + `#line` map)
  - Linux ARM64 / x86_64: GCC `--coverage` (`gcov -t -b` / `.gcov.json.gz` mapped via `#line`)
  - Windows 11 x64: real-hardware `.k` line hit traces (`--hit-trace`)
  - Multi-OS merge: `--merge-json cov-darwin.json cov-linux.json cov-windows.json`
"""
from __future__ import annotations

import argparse
import collections
import gzip
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LINE_RE = re.compile(r'^#line\s+(\d+)(?:\s+"([^"]+)")?')


def norm_k_path(raw: str) -> str | None:
    raw = raw.replace("\\", "/")
    for marker in ("/krun/src/", "/krun/cmd/"):
        idx = raw.find(marker)
        if idx >= 0:
            raw = raw[idx + 6:]
            break
    root_s = str(ROOT).replace("\\", "/") + "/"
    if raw.startswith(root_s):
        raw = raw[len(root_s):]
    if raw.startswith("src/") or raw.startswith("cmd/"):
        if raw == "src/infrastructure/abi_gen.k":
            return None
        return raw
    return None


def parse_line_map(c_path: Path) -> dict[int, tuple[str, int]]:
    line_map: dict[int, tuple[str, int]] = {}
    cur_file: str | None = None
    cur_line = 0
    with open(c_path, "r", errors="replace") as f:
        for idx, line in enumerate(f, 1):
            m = LINE_RE.match(line)
            if m:
                cur_line = int(m.group(1))
                if m.group(2):
                    cur_file = norm_k_path(m.group(2))
            else:
                if cur_file:
                    line_map[idx] = (cur_file, cur_line)
                cur_line += 1
    return line_map


def fmt_ranges(nums: list[int]) -> str:
    if not nums:
        return ""
    nums = sorted(nums)
    out = []
    a = b = nums[0]
    for x in nums[1:]:
        if x <= b + 2:
            b = x
        else:
            out.append(f"{a}" if a == b else f"{a}-{b}")
            a = b = x
    out.append(f"{a}" if a == b else f"{a}-{b}")
    return ", ".join(out)


def collect_llvm_cov(cov_dir: Path, profdata: Path) -> dict[str, dict[int, int]]:
    maps = {
        "krun.c": parse_line_map(cov_dir / "krun.c"),
        "krun_vm.c": parse_line_map(cov_dir / "krun_vm.c"),
    }
    llvm_cov = ["xcrun", "llvm-cov"] if sys.platform == "darwin" else ["llvm-cov"]
    cmd = llvm_cov + [
        "export",
        "-skip-expansions",
        "-skip-functions",
        str(cov_dir / "krun"),
        "-object",
        str(cov_dir / "krun-vm"),
    ]
    if (cov_dir / "domain_contracts").is_file() and (cov_dir / "domain_contracts.c").is_file():
        maps["domain_contracts.c"] = parse_line_map(cov_dir / "domain_contracts.c")
        cmd += ["-object", str(cov_dir / "domain_contracts")]
    cmd.append(f"-instr-profile={profdata}")
    raw = subprocess.check_output(cmd)
    data = json.loads(raw)

    k_lines: dict[str, dict[int, int]] = collections.defaultdict(lambda: collections.defaultdict(int))
    for entry in data["data"]:
        for fobj in entry["files"]:
            raw_fname = fobj["filename"]
            fname = Path(raw_fname).name
            direct_kf = norm_k_path(raw_fname)
            if fname not in maps and not direct_kf:
                continue
            lmap = maps.get(fname)
            segs = fobj.get("segments", [])
            for i, s in enumerate(segs):
                line, _col, count, has_count = s[0], s[1], s[2], s[3]
                if not has_count:
                    continue
                next_line = segs[i + 1][0] if i + 1 < len(segs) else line
                end_line = max(line, next_line - 1) if next_line > line else line
                for cl in range(line, end_line + 1):
                    if direct_kf:
                        if cl not in k_lines[direct_kf] or count > k_lines[direct_kf][cl]:
                            k_lines[direct_kf][cl] = count
                    elif lmap and cl in lmap:
                        kf, kl = lmap[cl]
                        if kl not in k_lines[kf] or count > k_lines[kf][kl]:
                            k_lines[kf][kl] = count
    return k_lines


def collect_gcov_json(gcov_dir: Path) -> dict[str, dict[int, int]]:
    k_lines: dict[str, dict[int, int]] = collections.defaultdict(lambda: collections.defaultdict(int))
    for jf in sorted(gcov_dir.glob("*.gcov.json.gz")):
        with gzip.open(jf, "rt", encoding="utf-8", errors="replace") as f:
            doc = json.load(f)
        for fobj in doc.get("files", []):
            kf = norm_k_path(fobj.get("file", ""))
            if not kf:
                continue
            for ln in fobj.get("lines", []):
                lno = int(ln["line_number"])
                cnt = int(ln["count"])
                if lno not in k_lines[kf] or cnt > k_lines[kf][lno]:
                    k_lines[kf][lno] = cnt
    return k_lines


def collect_hit_traces(trace_files: list[str]) -> dict[str, dict[int, int]]:
    k_lines: dict[str, dict[int, int]] = collections.defaultdict(lambda: collections.defaultdict(int))
    for tf in trace_files:
        p = Path(tf)
        if not p.is_file():
            continue
        for raw_ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
            raw_ln = raw_ln.strip()
            if not raw_ln or ":" not in raw_ln:
                continue
            fpart, lpart = raw_ln.rsplit(":", 1)
            kf = norm_k_path(fpart)
            if kf and lpart.isdigit():
                lno = int(lpart)
                k_lines[kf][lno] = k_lines[kf].get(lno, 0) + 1
    return k_lines


def merge_json_reports(paths: list[str]) -> dict[str, dict[int, int]]:
    k_lines: dict[str, dict[int, int]] = collections.defaultdict(lambda: collections.defaultdict(int))
    for p in paths:
        doc = json.loads(Path(p).read_text(encoding="utf-8"))
        for kf, info in doc.get("files", {}).items():
            # Preserve all known instrumented lines from baseline reports, OR-ing hit counts.
            if "lines" in info:
                for lno_s, cnt in info["lines"].items():
                    lno = int(lno_s)
                    if lno not in k_lines[kf] or cnt > k_lines[kf][lno]:
                        k_lines[kf][lno] = cnt
            else:
                for lno in info.get("missed", []):
                    k_lines[kf].setdefault(int(lno), 0)
    return k_lines


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cov-dir", default=str(ROOT / "build/cov"))
    ap.add_argument("--profdata", default="")
    ap.add_argument("--gcov-dir", default="")
    ap.add_argument("--hit-traces", nargs="*", default=[])
    ap.add_argument("--merge-json", nargs="*", default=[])
    ap.add_argument("--show-missed", action="store_true")
    ap.add_argument("--min-pct", type=float, default=0.0)
    ap.add_argument("--json-out", default="")
    args = ap.parse_args()

    if args.merge_json:
        k_lines = merge_json_reports(args.merge_json)
        if args.hit_traces:
            hits = collect_hit_traces(args.hit_traces)
            for kf, ld in hits.items():
                if kf in k_lines:
                    for lno, cnt in ld.items():
                        if lno in k_lines[kf] and cnt > k_lines[kf][lno]:
                            k_lines[kf][lno] = cnt
    elif args.gcov_dir:
        k_lines = collect_gcov_json(Path(args.gcov_dir).resolve())
    else:
        cov_dir = Path(args.cov_dir).resolve()
        profdata = Path(args.profdata) if args.profdata else cov_dir / "merged.profdata"
        k_lines = collect_llvm_cov(cov_dir, profdata)

    tot_cov = 0
    tot_all = 0
    per_file = {}
    for kf in sorted(k_lines):
        d = k_lines[kf]
        uncov = sorted([ln for ln, v in d.items() if v == 0])
        cov = len(d) - len(uncov)
        tot = len(d)
        pct = 100.0 * cov / tot if tot else 100.0
        tot_cov += cov
        tot_all += tot
        per_file[kf] = {
            "covered": cov,
            "total": tot,
            "pct": round(pct, 2),
            "missed": uncov,
            "lines": {str(k): int(v) for k, v in sorted(d.items())},
        }
        print(f"{kf:42s} {cov:4d}/{tot:4d} ({pct:5.1f}%)  missed={len(uncov)}")
        if args.show_missed and uncov:
            print(f"    missed lines: {fmt_ranges(uncov)}")

    total_pct = 100.0 * tot_cov / tot_all if tot_all else 0.0
    print("-" * 74)
    print(f"{'TOTAL (.k source lines)':42s} {tot_cov:4d}/{tot_all:4d} ({total_pct:5.2f}%)")

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(
                {"total_covered": tot_cov, "total_lines": tot_all, "total_pct": round(total_pct, 2), "files": per_file},
                indent=2,
            ),
            encoding="utf-8",
        )
    if total_pct < args.min_pct:
        print(f"FAIL: coverage {total_pct:.2f}% < required {args.min_pct:.2f}%", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
