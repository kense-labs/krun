"""E2B startup failures must release acquired resources and preserve other machines."""
import asyncio
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "sdks/python"), str(ROOT / "integrations/e2b/python")]
from krun_client import AsyncBrokerClient, BrokerClient
from krun_e2b import AsyncSandbox, Sandbox, SandboxException


def sync_checks(root, opts):
    captured = []
    def fail(client, *args, **kwargs):
        captured.append((client, client._proc))
        raise ValueError("mount failed")

    with patch.object(BrokerClient, "connect") as connect:
        try:
            Sandbox.create(workspace_dir=root / "absent", **opts)
        except FileNotFoundError:
            pass
        else:
            raise AssertionError("missing workspace accepted")
        connect.assert_not_called()

    with patch.object(BrokerClient, "mount_workspace", fail):
        for persistent in (False, True):
            try:
                Sandbox.create(workspace_dir=root, persistent=persistent, **opts)
            except ValueError as exc:
                assert str(exc) == "mount failed"
            else:
                raise AssertionError("mount failure ignored")
            assert captured[-1][0].is_closed and captured[-1][1].poll() is not None
    # Creating the same persistent machine again must not destroy the first.
    with Sandbox.create(machine_name="owned", persistent=True, **opts) as box:
        try:
            Sandbox.create(machine_name="owned", persistent=True, **opts)
        except SandboxException:
            pass
        else:
            raise AssertionError("overwrote a running machine")
        assert box.commands.run("echo alive").stdout.strip() == "alive"


async def async_checks(root, opts):
    mounted = asyncio.Event()
    captured = []
    async def block(client, *args, **kwargs):
        captured.append((client, client._proc))
        mounted.set()
        await asyncio.Event().wait()

    with patch.object(AsyncBrokerClient, "mount_workspace", block):
        task = asyncio.create_task(AsyncSandbox.create(workspace_dir=root, **opts))
        await asyncio.wait_for(mounted.wait(), timeout=10)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        else:
            raise AssertionError("cancellation lost")
        assert captured[0][0].is_closed and captured[0][1].returncode is not None

    started = asyncio.Event()
    spawn = asyncio.create_subprocess_exec
    children = []
    async def wait_ready(*args, **kwargs):
        proc = await spawn(sys.executable, "-c", "import time; time.sleep(10)", **kwargs)
        children.append(proc)
        started.set()
        return proc

    with patch("asyncio.create_subprocess_exec", wait_ready):
        task = asyncio.create_task(AsyncBrokerClient.connect("wait"))
        await asyncio.wait_for(started.wait(), timeout=3)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        assert children[0].returncode is not None


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        root = Path(tmp)
        opts = dict(krun_vm_bin=sys.argv[1], state_dir=root / "state", allow_internet_access=False)
        with patch("krun_e2b.sandbox.make_short_temp_dir",
                   lambda prefix: tempfile.mkdtemp(prefix=prefix, dir=tmp)):
            sync_checks(root, opts)
            asyncio.run(async_checks(root, opts))
        assert not list(root.glob("ke2b-*"))
        print("PASS E2B startup rollback, cancellation and ownership")
