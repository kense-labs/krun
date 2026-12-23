"""Linux CRI Service source selection, real UDP precedence and cleanup."""
import errno
import os
from pathlib import Path
import platform
import socket
import sys
import tempfile
import time

from cri_soak_chaos import start_cri_daemon


def wait_for(condition):
    for _ in range(150):
        if condition():
            return
        time.sleep(.04)
    raise AssertionError("overlay update timed out")


def exercise(root, binary):
    state = root / "state"
    state.mkdir()
    daemon, _ = start_cri_daemon(binary, str(root / "cri.sock"), str(state))
    try:
        def publish(text):
            temp = state / "next"
            temp.write_text(text)
            temp.replace(state / "overlay-routes.txt")

        tcp = "10.96.0.99 8080 127.0.0.1 18080 src\n"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as backend:
            backend.bind(("127.0.0.1", 0))
            backend.settimeout(2)
            udp = f"10.96.0.99 8080 127.0.0.1 {backend.getsockname()[1]} udp\n"
            publish(tcp)
            wait_for(lambda: (state / "network_id").exists())
            network = (state / "network_id").read_text().strip()
            assert len(network) == 24 and network.isalnum()
            vip = Path("/tmp/knix-pod-" + network) / "0a600063"
            peer = vip / "u8080"
            wait_for(peer.is_socket)
            assert (vip / "t8080").is_socket()
            def denied():
                with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as probe:
                    probe.settimeout(2)
                    probe.connect(str(peer))
                    try:
                        probe.send(b"must not cross the TCP route")
                    except BrokenPipeError as error:
                        assert error.errno == errno.EPIPE
                    else:
                        raise AssertionError("TCP-only route received a datagram")

            denied()
            proc = Path("/proc") / str(daemon.pid)
            def resources():
                return tuple(len(list((proc / name).iterdir())) for name in ("fd", "task"))
            baseline = resources()
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as client:
                client.settimeout(3)
                client.bind(str(root / "udp"))
                # Hold a reference to the old inode while the owner changes.
                with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as held:
                    held.connect(str(peer))
                    publish(tcp + udp)
                    def sent():
                        try:
                            client.sendto(b"active", str(peer))
                            return True
                        except (BrokenPipeError, ConnectionRefusedError, FileNotFoundError):
                            return False
                    wait_for(sent)
                    packet, caller = backend.recvfrom(128)
                    assert packet == b"active"
                    backend.sendto(b"reply", caller)
                    assert client.recv(128) == b"reply"
                # Neither direction may deliver a truncated datagram.
                client.sendto(b"x" * 4097, str(peer))
                client.sendto(b"y" * 4096, str(peer))
                packet, caller = backend.recvfrom(8192)
                assert packet == b"y" * 4096
                backend.sendto(b"z" * 4097, caller)
                client.sendto(b"", str(peer))
                packet, caller = backend.recvfrom(128)
                assert packet == b""
                backend.sendto(b"zero", caller)
                assert client.recv(8192) == b"zero"
                # Leave one upstream request unanswered and seven queued.
                for i in range(8):
                    client.sendto(bytes([i]), str(peer))
                assert backend.recvfrom(128)[0] == bytes([0])
            # Hold its inode so the replacement cannot reuse it.
            previous = os.open(peer, os.O_PATH)
            try:
                old = os.fstat(previous).st_ino
                started = time.monotonic()
                publish(tcp)
                def replaced():
                    try:
                        return peer.stat().st_ino != old
                    except FileNotFoundError:
                        return False
                wait_for(replaced)
                elapsed = time.monotonic() - started
                print("UDP withdrawal seconds", elapsed, flush=True)
                assert elapsed < 1.5
                backend.settimeout(.3)
                try:
                    stale = backend.recvfrom(128)
                except socket.timeout:
                    pass
                else:
                    raise AssertionError(f"forwarded after withdrawal: {stale}")
                denied()
                wait_for(lambda: resources() == baseline)
                print("TCP-only baseline and recovered FD/thread counts", baseline)
            finally:
                os.close(previous)
            publish("")
            wait_for(lambda: not vip.exists())
            assert daemon.poll() is None
    finally:
        daemon.terminate()
        try:
            daemon.wait(10)
        finally:
            if daemon.poll() is None:
                daemon.kill()
                daemon.wait(5)

    print("PASS TCP-only Service source selection, denied sends, live UDP replacement and removal")


if __name__ == "__main__" and platform.system() == "Linux":
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="route-") as tmp:
        exercise(Path(tmp), sys.argv[1])
