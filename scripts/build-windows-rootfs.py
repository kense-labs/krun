#!/usr/bin/env python3
"""Build a reproducible ext4 guest rootfs (and optional private-state.ext4.gz)
embedding a static Linux x86_64 musl `krun-guest` binary for Windows WHP.

Works natively on Linux (requires `mkfs.ext4` and optionally root `chroot` for
apk baking) or on macOS/Windows via Docker (`--use-docker`).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ALPINE_VERSION = "3.24.4"
ALPINE_SHA256_BY_ARCH = {
    "x86_64": "cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012",
    "aarch64": "4b14c18f7e90a063b61462ea1462a5732c154bf6adad594974fe6487cd98a8de",
}
DOCKER_PLATFORM_BY_ARCH = {
    "x86_64": "linux/amd64",
    "aarch64": "linux/arm64",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_pinned_alpine(cache_dir: Path, mirror: str, arch: str) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    expected = ALPINE_SHA256_BY_ARCH[arch]
    dst = cache_dir / f"alpine-minirootfs-{ALPINE_VERSION}-{arch}.tar.gz"
    if not dst.is_file():
        url = f"{mirror.rstrip('/')}/v3.24/releases/{arch}/{dst.name}"
        print(f"Downloading {url} ...", flush=True)
        tmp = dst.with_suffix(".partial")
        urllib.request.urlretrieve(url, tmp)
        tmp.replace(dst)
    got = sha256_file(dst)
    if got != expected:
        raise RuntimeError(f"Alpine rootfs SHA-256 mismatch ({arch}): got {got}, expected {expected}")
    return dst


BASE_HARNESS_PKGS = [
    "bash", "git", "openssh-client-default", "curl", "ca-certificates",
    "python3", "py3-pip", "nodejs", "npm", "sqlite-libs",
]
SCI_EXTRA_PKGS = [
    "py3-numpy", "py3-scipy", "py3-pandas", "py3-matplotlib",
    "py3-scikit-learn", "py3-sympy", "py3-pillow", "py3-openpyxl",
    "py3-networkx", "py3-pytest", "py3-statsmodels", "py3-h5py",
    "uv", "openblas", "lapack", "font-dejavu",
]


def build_via_docker(
    alpine_tar: Path,
    guest_bin: Path,
    out_rootfs: Path,
    size_mib: int,
    mirror: str,
    minimal: bool,
    sci: bool,
    out_private_gz: Path | None,
    private_mib: int,
    arch: str,
) -> None:
    with tempfile.TemporaryDirectory(prefix="krun-win-rootfs-") as td:
        work = Path(td)
        shutil.copy2(alpine_tar, work / "minirootfs.tar.gz")
        shutil.copy2(guest_bin, work / "krun-guest")
        if minimal:
            apk_pkgs = ""
        elif sci:
            apk_pkgs = " ".join(BASE_HARNESS_PKGS + SCI_EXTRA_PKGS)
        else:
            apk_pkgs = " ".join(BASE_HARNESS_PKGS)
        priv_cmd = ""
        if out_private_gz is not None:
            priv_cmd = (
                f"truncate -s {private_mib}M /work/private-state.ext4 && "
                "mkfs.ext4 -q -F -L CORESTATE /work/private-state.ext4 && "
                "gzip -n -9 -c /work/private-state.ext4 > /work/private-state.ext4.gz && "
                "rm -f /work/private-state.ext4"
            )
        script = f"""set -euo pipefail
apk add --no-cache e2fsprogs >/dev/null
mkdir -p /work/root
tar -xzf /work/minirootfs.tar.gz -C /work/root
printf '{mirror.rstrip('/')}/v3.24/main\\n{mirror.rstrip('/')}/v3.24/community\\n' > /work/root/etc/apk/repositories
if [ -n '{apk_pkgs}' ]; then
  apk add --root /work/root --no-cache {apk_pkgs} >/dev/null
fi
mkdir -p /work/root/usr/local/bin /work/root/mnt /work/root/opt /work/root/run /work/root/tmp /work/root/var/tmp /work/root/var/lib/krun/caches
install -m 0755 /work/krun-guest /work/root/usr/local/bin/krun-guest
grep -q '^sandbox:' /work/root/etc/passwd || echo 'sandbox:x:2000:2000:krun sandbox:/tmp:/bin/sh' >> /work/root/etc/passwd
grep -q '^sandbox:' /work/root/etc/group || echo 'sandbox:x:2000:' >> /work/root/etc/group
rm -rf /work/root/var/cache/apk/* /work/root/run/krun /work/root/run/krun-program.sock
truncate -s {size_mib}M /work/rootfs.ext4
mkfs.ext4 -q -F -L KRUNROOT -d /work/root /work/rootfs.ext4
{priv_cmd}
"""
        subprocess.run(
            ["docker", "run", "--rm", "--platform", DOCKER_PLATFORM_BY_ARCH[arch], "-v", f"{work}:/work", "alpine:3.24", "sh", "-c", script],
            check=True,
        )
        out_rootfs.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(work / "rootfs.ext4", out_rootfs)
        if out_private_gz is not None:
            out_private_gz.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(work / "private-state.ext4.gz", out_private_gz)


def build_native_linux(
    alpine_tar: Path,
    guest_bin: Path,
    out_rootfs: Path,
    size_mib: int,
    mirror: str,
    minimal: bool,
    sci: bool,
    out_private_gz: Path | None,
    private_mib: int,
) -> None:
    mkfs = shutil.which("mkfs.ext4") or (
        "/usr/sbin/mkfs.ext4" if Path("/usr/sbin/mkfs.ext4").is_file() else "/sbin/mkfs.ext4"
    )
    if not Path(mkfs).is_file():
        raise RuntimeError("mkfs.ext4 not found (install e2fsprogs or pass --use-docker)")
    with tempfile.TemporaryDirectory(prefix="krun-win-rootfs-") as td:
        work = Path(td)
        root = work / "root"
        root.mkdir(parents=True)
        subprocess.run(["tar", "-xzf", str(alpine_tar), "-C", str(root)], check=True)
        if not minimal:
            if os.geteuid() != 0:
                raise RuntimeError("native apk baking requires root (run with sudo, --minimal, or --use-docker)")
            (root / "etc/apk/repositories").write_text(
                f"{mirror.rstrip('/')}/v3.24/main\n{mirror.rstrip('/')}/v3.24/community\n",
                encoding="utf-8",
            )
            shutil.copy2("/etc/resolv.conf", root / "etc/resolv.conf")
            pkgs = BASE_HARNESS_PKGS + (SCI_EXTRA_PKGS if sci else [])
            subprocess.run(
                ["chroot", str(root), "/sbin/apk", "add", "--no-cache", *pkgs],
                check=True,
            )
            (root / "etc/resolv.conf").unlink(missing_ok=True)
            shutil.rmtree(root / "var/cache/apk", ignore_errors=True)
            (root / "var/cache/apk").mkdir(parents=True, exist_ok=True)

        for rel in ["usr/local/bin", "mnt", "opt", "run", "tmp", "var/tmp", "var/lib/krun/caches"]:
            (root / rel).mkdir(parents=True, exist_ok=True)
        dst_guest = root / "usr/local/bin/krun-guest"
        shutil.copy2(guest_bin, dst_guest)
        os.chmod(dst_guest, 0o755)
        passwd = root / "etc/passwd"
        if "sandbox:" not in passwd.read_text(encoding="utf-8"):
            with passwd.open("a", encoding="utf-8") as f:
                f.write("sandbox:x:2000:2000:krun sandbox:/tmp:/bin/sh\n")
        group = root / "etc/group"
        if "sandbox:" not in group.read_text(encoding="utf-8"):
            with group.open("a", encoding="utf-8") as f:
                f.write("sandbox:x:2000:\n")

        out_rootfs.parent.mkdir(parents=True, exist_ok=True)
        tmp_img = work / "rootfs.ext4"
        with tmp_img.open("wb") as f:
            f.truncate(size_mib * 1024 * 1024)
        subprocess.run([mkfs, "-q", "-F", "-L", "KRUNROOT", "-d", str(root), str(tmp_img)], check=True)
        shutil.copy2(tmp_img, out_rootfs)

        if out_private_gz is not None:
            priv_raw = work / "private-state.ext4"
            with priv_raw.open("wb") as f:
                f.truncate(private_mib * 1024 * 1024)
            subprocess.run([mkfs, "-q", "-F", "-L", "CORESTATE", str(priv_raw)], check=True)
            out_private_gz.parent.mkdir(parents=True, exist_ok=True)
            with priv_raw.open("rb") as src, gzip.GzipFile(out_private_gz, "wb", compresslevel=9, mtime=0) as gz:
                shutil.copyfileobj(src, gz, 1024 * 1024)


def main() -> int:
    ap = argparse.ArgumentParser(description="Build reproducible Windows WHP rootfs.ext4 embedding krun-guest")
    ap.add_argument("--guest-bin", required=True, type=Path, help="Path to static x86_64/aarch64-unknown-linux-musl krun-guest")
    ap.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64", help="Guest Linux architecture (default: x86_64)")
    ap.add_argument("--out", required=True, type=Path, help="Destination rootfs.ext4 path")
    ap.add_argument("--private-out-gz", type=Path, default=None, help="Optional destination private-state.ext4.gz path")
    ap.add_argument("--size-mib", type=int, default=None, help="Logical ext4 rootfs size in MiB (default: 256, 96 with --minimal, or 1024 with --sci)")
    ap.add_argument("--private-mib", type=int, default=2048, help="Logical private-state ext4 size in MiB (default: 2048)")
    ap.add_argument("--cache-dir", type=Path, default=Path(tempfile.gettempdir()) / "krun-rootfs-cache")
    ap.add_argument("--alpine-mirror", default=os.environ.get("ALPINE_MIRROR", "https://dl-cdn.alpinelinux.org/alpine"))
    ap.add_argument("--minimal", action="store_true", help="Skip installing python3 and nodejs")
    ap.add_argument("--sci", action="store_true", help="Include the full scientific Python stack (NumPy/SciPy/Pandas/Matplotlib/sklearn/SymPy/h5py/uv)")
    ap.add_argument("--use-docker", action="store_true", help="Force Docker container build (required on macOS/Windows)")
    args = ap.parse_args()

    if not args.guest_bin.is_file():
        raise SystemExit(f"ERROR: guest binary not found: {args.guest_bin}")
    size_mib = args.size_mib if args.size_mib is not None else (1024 if args.sci else (96 if args.minimal else 256))
    if size_mib < 64:
        raise SystemExit("ERROR: --size-mib must be >= 64")

    alpine_tar = fetch_pinned_alpine(args.cache_dir, args.alpine_mirror, args.arch)
    use_docker = args.use_docker or not sys.platform.startswith("linux")
    if use_docker:
        build_via_docker(
            alpine_tar, args.guest_bin, args.out, size_mib,
            args.alpine_mirror, args.minimal, args.sci, args.private_out_gz, args.private_mib,
            args.arch,
        )
    else:
        build_native_linux(
            alpine_tar, args.guest_bin, args.out, size_mib,
            args.alpine_mirror, args.minimal, args.sci, args.private_out_gz, args.private_mib,
        )

    print(f"OK rootfs={args.out} size={args.out.stat().st_size} sha256={sha256_file(args.out)}")
    if args.private_out_gz is not None:
        print(f"OK private={args.private_out_gz} size={args.private_out_gz.stat().st_size} sha256={sha256_file(args.private_out_gz)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
