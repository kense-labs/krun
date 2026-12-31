"""Run as an unprivileged user with the path to krun as argv[1]."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from oci_e2e import make_tar_bytes


def check(binary):
    assert os.geteuid() != 0, "this test exercises rootless layer extraction"
    with TemporaryDirectory() as folder:
        root = Path(folder)
        layers = [make_tar_bytes([("tools", "dir", b"", 0o555),
                                  ("tools/" + item, "file", item.encode(), 0o444)])
                  for item in ("first", "second")]
        config = json.dumps({"os": "linux", "architecture": "amd64", "config": {},
                             "rootfs": {"type": "layers", "diff_ids": [
                                 "sha256:" + hashlib.sha256(layer).hexdigest() for layer in layers]}}).encode()
        tag = "localhost/modes:1"
        manifest = [{"Config": "config.json", "RepoTags": [tag], "Layers": ["base.tar", "top.tar"]}]
        archive = root / "modes.tar"
        archive.write_bytes(make_tar_bytes([
            ("config.json", "file", config, 0o644),
            ("manifest.json", "file", json.dumps(manifest).encode(), 0o644),
            ("base.tar", "file", layers[0], 0o644), ("top.tar", "file", layers[1], 0o644)]))
        subprocess.run([binary, "cri", "load", archive, "--tag", tag,
                        "--state-dir", root / "state"], check=True, timeout=30)
        tools, = (root / "state/images/rootfs").rglob("tools")
        assert tools.stat().st_mode & 0o777 == 0o555
        for item in ("first", "second"):
            assert (tools / item).read_text() == item
        tools.chmod(0o700)


if __name__ == "__main__":
    check(sys.argv[1])
