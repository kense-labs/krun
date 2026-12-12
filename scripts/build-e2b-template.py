#!/usr/bin/env python3
"""Build and register a reusable E2B template for `krun` from a Dockerfile, Docker/OCI image, or rootfs tarball.

Injects `/usr/local/bin/krun-guest` (or keeps an existing one in the tarball), creates `/home/user`
(uid/gid 2000), seals a reproducible `rootfs.tar.gz`, and registers `<stateDir>/e2b-templates/<name>.json`
so `Sandbox.create("<name>")` works out of the box in both TypeScript and Python SDKs.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

VALID_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def default_state_dir() -> Path:
    if os.environ.get("KRUN_VM_STATE_DIR", "").strip():
        return Path(os.environ["KRUN_VM_STATE_DIR"]).resolve()
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "krun-vm"
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "krun-vm"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def export_docker_image_to_tar(image_ref: str, dest_tar: Path) -> None:
    """Flatten a local Docker/Podman image into a rootfs tarball via `docker create` + `docker export`."""
    cli = shutil.which("docker") or shutil.which("podman")
    if not cli:
        raise RuntimeError("Neither `docker` nor `podman` found on PATH (pass --from-tarball instead)")
    cid = subprocess.check_output([cli, "create", image_ref, "/bin/sh"], text=True).strip()
    try:
        with dest_tar.open("wb") as out:
            subprocess.check_call([cli, "export", cid], stdout=out)
    finally:
        subprocess.run([cli, "rm", "-f", cid], capture_output=True)


def build_dockerfile_to_tar(dockerfile: Path, context_dir: Path, tag: str, dest_tar: Path) -> None:
    cli = shutil.which("docker") or shutil.which("podman")
    if not cli:
        raise RuntimeError("Neither `docker` nor `podman` found on PATH for --dockerfile build")
    subprocess.check_call([cli, "build", "-f", str(dockerfile), "-t", tag, str(context_dir)])
    export_docker_image_to_tar(tag, dest_tar)


def augment_rootfs_tarball(
    source_tar: Path,
    output_tgz: Path,
    *,
    krun_guest_bin: Path | None = None,
    extra_files: list[tuple[str, bytes, int]] | None = None,
) -> None:
    """Copy a rootfs tar/tar.gz into a deterministic gzipped rootfs injecting `/home/user` and optional `krun-guest`."""
    output_tgz.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = output_tgz.with_suffix(".tgz.tmp")
    seen_names: set[str] = set()

    with tarfile.open(source_tar, mode="r:*") as src, tmp_out.open("wb") as raw_out, gzip.GzipFile(
        filename="", mode="wb", fileobj=raw_out, mtime=0
    ) as gz, tarfile.open(fileobj=gz, mode="w") as dst:
        for member in src.getmembers():
            norm = member.name.lstrip("./")
            if norm:
                seen_names.add(norm)
            if member.isfile():
                extracted = src.extractfile(member)
                dst.addfile(member, extracted)
            else:
                dst.addfile(member)

        if "home" not in seen_names:
            d = tarfile.TarInfo("home")
            d.type = tarfile.DIRTYPE
            d.mode = 0o755
            d.uid = 0
            d.gid = 0
            dst.addfile(d)
        if "home/user" not in seen_names:
            d = tarfile.TarInfo("home/user")
            d.type = tarfile.DIRTYPE
            d.mode = 0o755
            d.uid = 2000
            d.gid = 2000
            dst.addfile(d)

        if krun_guest_bin is not None:
            data = krun_guest_bin.read_bytes()
            for target_name in ("sbin/krun-guest", "usr/local/bin/krun-guest"):
                if target_name in seen_names:
                    continue
                ti = tarfile.TarInfo(target_name)
                ti.size = len(data)
                ti.mode = 0o755
                ti.uid = 0
                ti.gid = 0
                dst.addfile(ti, io.BytesIO(data))

        for rel_path, content, mode in extra_files or []:
            clean = rel_path.lstrip("/")
            ti = tarfile.TarInfo(clean)
            ti.size = len(content)
            ti.mode = mode
            ti.uid = 2000
            ti.gid = 2000
            dst.addfile(ti, io.BytesIO(content))

    tmp_out.replace(output_tgz)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build and register an E2B template for krun.")
    parser.add_argument("--name", required=True, help="Template ID (e.g. my-python-env)")
    src_group = parser.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--from-tarball", type=Path, help="Existing Linux rootfs .tar or .tar.gz")
    src_group.add_argument("--from-image-file", type=Path, help="Register an existing rootfs.ext4 or rootfs.tar.gz directly")
    src_group.add_argument("--from-image", help="Local Docker/Podman image reference (e.g. python:3.12-alpine)")
    src_group.add_argument("--dockerfile", type=Path, help="Path to Dockerfile to build and export")
    parser.add_argument("--context", type=Path, default=Path("."), help="Docker build context directory")
    parser.add_argument("--krun-guest", type=Path, default=None, help="Optional static musl krun-guest binary to inject")
    parser.add_argument("--sci-pack", type=Path, default=None, help="Optional read-only scientific Python ext4 pack")
    parser.add_argument("--env", action="append", default=[], help="Default template env KEY=VAL (repeatable)")
    parser.add_argument("--vcpus", type=int, default=None, help="Default vCPU count")
    parser.add_argument("--memory-mib", type=int, default=None, help="Default VM memory in MiB")
    parser.add_argument("--cwd", default="/home/user", help="Default working directory")
    parser.add_argument("--state-dir", type=Path, default=None, help="Override KRUN_VM_STATE_DIR")
    args = parser.parse_args(argv)

    if not VALID_NAME_RE.match(args.name) or ".." in args.name:
        parser.error(f"invalid template name: {args.name!r}")

    state_dir = args.state_dir.resolve() if args.state_dir else default_state_dir()
    tpl_dir = state_dir / "e2b-templates"
    img_dir = tpl_dir / "images"
    img_dir.mkdir(parents=True, exist_ok=True)
    out_img = img_dir / f"{args.name}.rootfs.tar.gz"

    envs: dict[str, str] = {}
    for item in args.env:
        if "=" not in item:
            parser.error(f"--env must be KEY=VAL, got {item!r}")
        k, v = item.split("=", 1)
        envs[k] = v

    if args.from_image_file:
        src_img = args.from_image_file.resolve()
        if not src_img.is_file():
            parser.error(f"image file not found: {src_img}")
        out_img = src_img
    else:
        with tempfile.TemporaryDirectory(prefix="krun-tpl-") as td:
            tmp_dir = Path(td)
            if args.from_tarball:
                raw_tar = args.from_tarball.resolve()
                if not raw_tar.is_file():
                    parser.error(f"tarball not found: {raw_tar}")
            elif args.from_image:
                raw_tar = tmp_dir / "exported.tar"
                export_docker_image_to_tar(args.from_image, raw_tar)
            else:
                raw_tar = tmp_dir / "exported.tar"
                build_dockerfile_to_tar(
                    args.dockerfile.resolve(),
                    args.context.resolve(),
                    f"krun-tpl-{args.name}:latest",
                    raw_tar,
                )

            augment_rootfs_tarball(raw_tar, out_img, krun_guest_bin=args.krun_guest)

    manifest: dict[str, object] = {
        "templateId": args.name,
        "image": str(out_img),
        "imageSha256": sha256_file(out_img),
        "cwd": args.cwd,
        "envs": envs,
        "updatedAt": datetime.now(timezone.utc).isoformat(),
    }
    if args.sci_pack:
        manifest["sciPack"] = str(args.sci_pack.resolve())
    if args.vcpus:
        manifest["vcpus"] = args.vcpus
    if args.memory_mib:
        manifest["vmMemoryMiB"] = args.memory_mib

    manifest_path = tpl_dir / f"{args.name}.json"
    tmp_manifest = manifest_path.with_suffix(".json.tmp")
    tmp_manifest.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    tmp_manifest.replace(manifest_path)

    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
