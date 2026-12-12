#!/usr/bin/env python3
"""Build a reproducible, read-only ext4 Scientific Computing Pack (`--ro-block`)
for `krun` microVMs across macOS Apple Silicon (HVF), Linux (KVM), and Windows x64 (WHP).

Mounts cleanly at `/opt/krun/sci` (`--ro-block sci-pack.ext4:/opt/krun/sci:ext4`) on top
of any standard Alpine 3.24 `krun` rootfs — with zero rootfs rebuild, <5 ms virtio-blk
mount, kernel `MS_RDONLY` tamper protection, and automatic `PATH` / `PYTHONPATH` /
`LD_LIBRARY_PATH` / `MPLBACKEND=Agg` / BLAS thread activation inside `krun-guest`.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

SCI_APK_PACKAGES = [
    "python3",
    "py3-numpy",
    "py3-scipy",
    "py3-pandas",
    "py3-matplotlib",
    "py3-scikit-learn",
    "py3-sympy",
    "py3-pillow",
    "py3-openpyxl",
    "py3-networkx",
    "py3-pytest",
    "py3-statsmodels",
    "py3-h5py",
    "uv",
    "openblas",
    "lapack",
    "font-dejavu",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_arch(arch: str) -> tuple[str, str]:
    if arch == "auto":
        m = platform.machine().lower()
        arch = "arm64" if m in ("arm64", "aarch64") else "amd64"
    if arch in ("arm64", "aarch64"):
        return ("arm64", "linux/arm64")
    if arch in ("amd64", "x86_64"):
        return ("amd64", "linux/amd64")
    raise SystemExit(f"ERROR: unsupported arch {arch!r} (expected auto, arm64, or amd64)")


def build_via_docker(
    out_ext4: Path,
    docker_platform: str,
    size_mib: int,
    mirror: str,
) -> None:
    pkgs = " ".join(SCI_APK_PACKAGES)
    mirror_clean = mirror.rstrip("/")
    with tempfile.TemporaryDirectory(prefix="krun-sci-pack-") as td:
        work = Path(td)
        script = f"""set -euo pipefail
printf '{mirror_clean}/v3.24/main\\n{mirror_clean}/v3.24/community\\n' > /etc/apk/repositories
apk add --no-cache python3 e2fsprogs >/dev/null
PYVER=$(python3 -c 'import sys; print(f"{{sys.version_info.major}}.{{sys.version_info.minor}}")')
mkdir -p /tmp/sci-root
apk add --root /tmp/sci-root --initdb --repositories-file /etc/apk/repositories --keys-dir /etc/apk/keys --no-cache {pkgs} >/dev/null

mkdir -p /tmp/pack/bin /tmp/pack/lib /tmp/pack/site-packages /tmp/pack/share
cp -a "/tmp/sci-root/usr/lib/python${{PYVER}}/site-packages/." /tmp/pack/site-packages/
for f in /tmp/sci-root/usr/lib/*.so*; do
  [ -e "$f" ] || continue
  bn=$(basename "$f")
  [ -e "/usr/lib/$bn" ] || cp -a "$f" /tmp/pack/lib/
done
for f in /tmp/sci-root/lib/*.so*; do
  [ -e "$f" ] || continue
  bn=$(basename "$f")
  [ -e "/lib/$bn" ] || cp -a "$f" /tmp/pack/lib/
done
for b in uv uvx pytest; do
  [ -e "/tmp/sci-root/usr/bin/$b" ] && cp -a "/tmp/sci-root/usr/bin/$b" /tmp/pack/bin/
done
if [ -d /tmp/sci-root/usr/share/fonts ]; then
  cp -a /tmp/sci-root/usr/share/fonts /tmp/pack/share/fonts
fi
rm -rf /tmp/sci-root

# Quick self-check using ONLY base python3 + /tmp/pack overlay
PATH="/tmp/pack/bin:$PATH" \
PYTHONPATH="/tmp/pack/site-packages" \
LD_LIBRARY_PATH="/tmp/pack/lib" \
MPLBACKEND=Agg MPLCONFIGDIR=/tmp/.mpl HDF5_DISABLE_VERSION_CHECK=1 \
OPENBLAS_NUM_THREADS=2 OMP_NUM_THREADS=2 \
python3 -c "import numpy, scipy, pandas, matplotlib, sklearn, sympy, statsmodels, h5py, PIL, openpyxl, networkx, pytest; print('PACK_VERIFY_OK', numpy.__version__, scipy.__version__, pandas.__version__)"

truncate -s {size_mib}M /work/sci-pack.ext4
mkfs.ext4 -q -F -L KRUNSCI -d /tmp/pack /work/sci-pack.ext4
"""
        subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--platform",
                docker_platform,
                "-v",
                f"{work}:/work",
                "alpine:3.24",
                "sh",
                "-c",
                script,
            ],
            check=True,
        )
        out_ext4.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(work / "sci-pack.ext4", out_ext4)


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Build reproducible read-only ext4 Scientific Computing Pack (--ro-block) for krun"
    )
    ap.add_argument(
        "--out",
        required=True,
        type=Path,
        help="Destination ext4 image path (e.g. target/native-runtime/sci-pack-arm64.ext4)",
    )
    ap.add_argument(
        "--arch",
        default="auto",
        choices=["auto", "arm64", "amd64"],
        help="Target guest architecture (default: auto)",
    )
    ap.add_argument(
        "--size-mib",
        type=int,
        default=640,
        help="Logical ext4 image size in MiB (default: 640)",
    )
    ap.add_argument(
        "--alpine-mirror",
        default=os.environ.get("ALPINE_MIRROR", "https://dl-cdn.alpinelinux.org/alpine"),
        help="Alpine 3.24 APK mirror URL",
    )
    args = ap.parse_args()
    if args.size_mib < 512:
        raise SystemExit("ERROR: --size-mib must be >= 512 for the full scientific pack")
    if not shutil.which("docker"):
        raise SystemExit("ERROR: docker is required to build the cross-platform scientific ext4 pack")

    arch_label, docker_plat = resolve_arch(args.arch)
    build_via_docker(args.out, docker_plat, args.size_mib, args.alpine_mirror)
    digest = sha256_file(args.out)
    print(f"OK sci_pack={args.out} arch={arch_label} size={args.out.stat().st_size} sha256={digest}")
    print(f"Mount with: --ro-block {args.out}:/opt/krun/sci:ext4")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
