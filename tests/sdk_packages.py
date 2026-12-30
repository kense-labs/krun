"""Build and consume the SDK archives offline outside of the source tree."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def verify(root, binary):
    env = dict(os.environ, KRUN_VM_BIN=str(Path(binary).resolve()), KRUN_VM_STATE_DIR=str(root / "state"))
    for name in ("PYTHONPATH", "NODE_PATH"):
        env.pop(name, None)

    def run(*cmd, cwd=root):
        subprocess.run(cmd, check=True, env=env, cwd=cwd, timeout=90)

    py = sys.executable
    wheels = root / "wheels"
    for package in ("sdks/python", "integrations/e2b/python"):
        src = root / package
        shutil.copytree(ROOT / package, src, ignore=shutil.ignore_patterns("*.egg-info", "build", "dist"))
        run(py, "-c", 'from setuptools.build_meta import build_sdist; build_sdist("dist")', cwd=src)
        archive, = (src / "dist").glob("*.tar.gz")
        run(py, "-m", "pip", "wheel", "--no-build-isolation", "--no-deps", "--no-index",
            "-w", wheels, archive)
    run(py, "-m", "pip", "install", "--no-index", "--ignore-installed", "--target", "installed",
        "--find-links", wheels, "krun-e2b")
    run(py, "-I", "-S", "-c", """
import sys
from pathlib import Path
sys.path.insert(0, str(Path("installed").resolve()))
import krun_client, krun_e2b
for module in (krun_client, krun_e2b):
    assert Path(module.__file__).with_name("py.typed").is_file()
with krun_e2b.Sandbox.create(allow_internet_access=False, cwd="/") as box:
    assert box.commands.run("echo installed").stdout.strip() == "installed"
""")
    for package in ("sdks/typescript", "integrations/e2b/typescript"):
        run("npm", "pack", "--ignore-scripts", "--pack-destination", root, cwd=ROOT / package)
    app = root / "consumer"
    app.mkdir()
    (app / "package.json").write_text('{"private":true}')
    run("npm", "install", "--ignore-scripts", "--offline", "--no-audit", "--no-fund",
        *sorted(root.glob("*.tgz")), cwd=app)
    modules = app / "node_modules/@kense-labs"
    dep = json.loads((modules / "e2b/package.json").read_text())["dependencies"]
    assert dep["@kense-labs/krun-client"]
    run("npm", "ls", "--all", cwd=app)
    run("node", "--input-type=module", "-e", """
import assert from "node:assert/strict";
import { Sandbox } from "@kense-labs/e2b";
const box = await Sandbox.create({allowInternetAccess: false, cwd: "/"});
try {
  assert.equal((await box.commands.run("echo installed")).stdout.trim(), "installed");
} finally {
  await box.kill();
}
""", cwd=app)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        verify(Path(tmp), sys.argv[1])
    print("PASS isolated sdist, wheel, npm installation and live commands")
