"""Bind the release tag, tested tree and archived source metadata."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import zipfile


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def check(tag, commit):
    if not re.fullmatch(r"v[0-9][0-9A-Za-z._+-]*", tag):
        raise SystemExit("invalid release tag")
    if git("rev-parse", "HEAD") != commit:
        raise SystemExit("checkout differs from the requested commit")
    if git("rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}") != commit:
        raise SystemExit("release tag differs from the tested commit")


def metadata(tag, commit, knix):
    if git("rev-parse", "HEAD") != commit:
        raise SystemExit("wrong source checkout")
    return {"tag": tag, "commit": commit, "knix": knix,
            "k_lock_sha256": hashlib.sha256(Path("k.lock").read_bytes()).hexdigest()}


def verify(path, expected):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            data = archive.read(path.stem + "/source.json")
    else:
        with tarfile.open(path) as archive:
            data = archive.extractfile(path.name.removesuffix(".tar.gz") + "/source.json").read()
    if json.loads(data) != expected:
        raise SystemExit(f"source mismatch in {path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("tag")
    parser.add_argument("commit")
    parser.add_argument("--knix")
    parser.add_argument("--stage", type=Path)
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args()
    if args.stage or args.archive:
        if not args.knix:
            parser.error("--knix required")
        expected = metadata(args.tag, args.commit, args.knix)
        if args.stage:
            if git("-C", "../knix", "rev-parse", "HEAD") != args.knix:
                raise SystemExit("wrong knix checkout")
            (args.stage / "source.json").write_text(json.dumps(expected, indent=2) + "\n")
        else:
            verify(args.archive, expected)
    else:
        check(args.tag, args.commit)
