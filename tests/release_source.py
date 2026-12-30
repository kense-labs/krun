"""Offline release checks, including annotated tags and moved refs."""
import subprocess
import sys
import tempfile
from pathlib import Path
import shutil

script = Path(__file__).resolve().parents[1] / "scripts/release_source.py"
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    repo = root / "krun"

    def git(*args):
        return subprocess.check_output(["git", "-c", "user.name=test", "-c", "user.email=t@example.org",
                                       *args], cwd=repo, text=True).strip()

    for repo in [root / "knix", repo]:
        repo.mkdir()
        git("init", "-q")
        (repo / "k.lock").write_text(repo.name)
        git("add", "k.lock")
        git("commit", "-qm", "base")
    knix = git("-C", "../knix", "rev-parse", "HEAD")
    sha = git("rev-parse", "HEAD")
    git("tag", "-am", "release", "v1")

    def check(tag, *args, success=True):
        result = subprocess.run([sys.executable, script, tag, sha, *args], cwd=repo, capture_output=True)
        assert (result.returncode == 0) == success, result

    check("v1")
    check("v2", success=False)
    stage = repo / "krun-v1-test"
    stage.mkdir()
    check("v1", "--knix", knix, "--stage", stage)
    for fmt in ("zip", "gztar"):
        artifact = shutil.make_archive(str(stage), fmt, root_dir=repo, base_dir=stage.name)
        check("v1", "--knix", knix, "--archive", artifact)
        check("v1", "--knix", "wrong", "--archive", artifact, success=False)
    git("commit", "--allow-empty", "-qm", "different")
    check("v1", success=False)
    git("tag", "-f", "v1")
    git("checkout", "-q", "--detach", sha)
    check("v1", success=False)
print("PASS REL-01 release tag, commit, dependency and archive checks")
