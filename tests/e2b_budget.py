"""Long-running Linux regression, using the real broker and pinned knix."""
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "sdks/python"), str(ROOT / "integrations/e2b/python")]
from krun_client import BrokerClient
from krun_e2b import CommandExitException, Sandbox


def expect_stopped(handle):
    try:
        handle.wait(timeout=4)
    except CommandExitException as exc:
        assert exc.exit_code in (124, 137), exc
    else:
        raise AssertionError("process did not stop")


def main(binary):
    with tempfile.TemporaryDirectory() as state:
        env = dict(os.environ, KRUN_VM_STATE_DIR=state)
        with BrokerClient.connect("budgets", krun_vm_bin=binary, env=env, ephemeral=True) as client:
            with Sandbox.create(_broker=client, allow_internet_access=False, cwd="/", timeout=100) as box:
                assert box.run_code("n = 41\nn").text == "41"
                started = time.monotonic()
                long = box.commands.start("sleep 32; echo done", timeout=90)
                expect_stopped(box.commands.start("sleep 10", timeout=0.25))
                cancel = box.commands.start("sleep 10", timeout=90)
                assert cancel.kill()
                expect_stopped(cancel)
                assert long.wait(timeout=45).stdout.strip() == "done"
                time.sleep(max(0, started + 35 - time.monotonic()))
                assert box.run_code("n + 1").text == "42"


if __name__ == "__main__":
    main(sys.argv[1])
    print("PASS 90s budget, short timeout, cancellation, 35s interpreter reuse")
