"""A stale overlay manifest must not claim or remove built-in proxy sockets."""
import os
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

from service_source_peer import start_cri_daemon, wait_for


def check(root, binary, dns):
    state = root / "state"
    state.mkdir()
    with patch.dict(os.environ, KRUN_DNS_PROXY=f"10.43.0.{dns}:15353",
                    KRUN_API_PROXY="10.43.0.1:16443"):
        daemon, _ = start_cri_daemon(binary, str(root / "cri.sock"), str(state))
    try:
        wait_for(lambda: (state / "network_id").exists())
        net = Path("/tmp/knix-pod-" + (state / "network_id").read_text().strip())
        sockets = [net / "0a2b0001/t443", net / "0a2b000a/t53", net / "0a2b000a/u53"]
        wait_for(lambda: all(p.is_socket() for p in sockets))
        before = [p.stat().st_ino for p in sockets]
        routes = state / "overlay-routes.txt"
        routes.write_text("10.43.0.1 443 127.0.0.1 11443\n"
                          "10.43.0.10 53 127.0.0.1 11053 udp\n"
                          "10.43.0.10 53 127.0.0.1 11053\n"
                          "10.43.0.1 8080 127.0.0.1 18080\n"
                          "10.43.0.99 8080 127.0.0.1 18080\n")
        unrelated = net / "0a2b0063/t8080"
        wait_for(unrelated.is_socket)
        assert not (net / "0a2b0001/t8080").exists()
        assert [p.stat().st_ino for p in sockets] == before
        routes.unlink()
        wait_for(lambda: not unrelated.exists())
        assert [p.stat().st_ino for p in sockets] == before
        assert daemon.poll() is None
    finally:
        daemon.terminate()
        daemon.wait(5)


if __name__ == "__main__":
    for address in (10, 2):
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            check(Path(directory), sys.argv[1], address)
    print("PASS DNS, legacy DNS alias and API ownership across overlay reload")
