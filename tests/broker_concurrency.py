"""A pending readyPort must not starve other broker requests (Linux + knix)."""
import os
import socket
import sys
import tempfile
import time
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdks/python"))
from krun_client import BrokerClient


def main(binary):
    with tempfile.TemporaryDirectory() as state, socket.socket() as anchor:
        anchor.bind(("127.0.0.1", 0))  # Reserve a port without accepting connections.
        env = dict(os.environ, KRUN_VM_STATE_DIR=state)
        with BrokerClient.connect("readiness", krun_vm_bin=binary, env=env, ephemeral=True,
                                  inline_workspace_io=True) as client, ThreadPoolExecutor(2) as pool:
            opts = dict(network="loopback", ready_port=anchor.getsockname()[1], ready_timeout_ms=900)
            for memory in (268435456, None):  # spawned process and warm worker
                short = pool.submit(client.exec, ["/bin/sh", "-c", "sleep 0.15; echo completed"],
                                    timeout_ms=500, memory_max_bytes=memory)
                time.sleep(0.025)
                pending = pool.submit(client.service_start, "svc", ["/bin/sleep", "2"], **opts)
                time.sleep(0.1)
                assert "openFds" in client.health()
                result = short.result(timeout=1)
                assert not pending.done() and result.exit_code == 0 and not result.timed_out, result
                assert result.stdout == b"completed\n"
                cancel = threading.Event()
                cancelled = pool.submit(client.exec, ["/bin/sleep", "3"], cancel_event=cancel,
                                        memory_max_bytes=memory)
                cancel.set()
                assert cancelled.result(timeout=1).cancelled and not pending.done()
                if memory is None:
                    client.service_stop("svc")
                reason = "failed to become ready" if memory else "stopped before readyPort"
                assert reason in str(pending.exception(timeout=3))
            early = pool.submit(client.service_start, "early", ["/bin/true"], **opts)
            assert "exited before readyPort" in str(early.exception(timeout=2))
            anchor.listen()
            assert client.service_start("ready", ["/bin/sleep", "2"], **opts)["ok"]
            client.service_stop("ready")
            assert "openFds" in client.health()


if __name__ == "__main__":
    main(sys.argv[1])
    print("PASS concurrent exec and health during service readiness")
