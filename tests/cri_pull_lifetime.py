"""Exercise registry reads and HTTPS helpers while the owning CRI daemon exits."""
import argparse
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import threading
import time

from cri_soak_chaos import H2GrpcClient, pb_bytes, pb_str


def interrupted_pull(binary, https, crash):
    with tempfile.TemporaryDirectory(prefix="pull-life-", dir="/tmp") as state, socket.socket() as registry:
        registry.bind(("127.0.0.1", 0))
        registry.listen()
        registry.settimeout(6)
        port = registry.getsockname()[1]
        local = f"127.0.0.1:{port}"
        proxy = "http://"+local
        env = dict(os.environ, HTTPS_PROXY=proxy, https_proxy=proxy, NO_PROXY="", no_proxy="",
                   CURL_HOME=state, KRUN_CRI_PARENT=str(os.getpid()))
        sock = Path(state)/"cri.sock"
        image = ("registry.invalid" if https else local)+"/demo/image:v1"
        with subprocess.Popen([binary,"cri","serve","--socket",sock,"--state-dir",state],
                              env=env, stdout=subprocess.PIPE, start_new_session=True) as gateway:
            try:
                assert select.select([gateway.stdout],[],[],6)[0], "gateway startup timeout"
                assert gateway.stdout.readline()==b"krun-cri-v1\n"
                request = H2GrpcClient(str(sock),timeout=8)

                def pull():
                    try:
                        request.call("/runtime.v1.ImageService/PullImage",pb_bytes(1,pb_str(1,image)))
                    except (OSError,EOFError):
                        # The pending RPC is disconnected by shutdown.
                        pass
                    finally:
                        request.close()

                thread = threading.Thread(target=pull,daemon=True)
                thread.start()
                connection,_ = registry.accept()
                with connection:
                    connection.settimeout(3)
                    data = b""
                    while not data.endswith(b"\r\n\r\n"):
                        block = connection.recv(4096)
                        assert block and len(data)<16384
                        data += block
                    assert data.startswith(b"CONNECT registry.invalid:" if https else b"GET /v2/")
                    start = time.monotonic()
                    if crash:
                        gateway.kill()
                    else:
                        gateway.terminate()
                    rc = gateway.wait(4)
                    assert rc==(-9 if crash else 0),rc
                    assert connection.recv(1)==b"", "registry connection survived gateway exit"
                    thread.join(2)
                    assert not thread.is_alive()
                    assert not select.select([registry],[],[],.15)[0], "new request after gateway exit"
                    processes = subprocess.check_output(["ps","-axo","command="])
                    assert state.encode() not in processes, "pull worker survived gateway exit"
                    assert not list(Path(state).rglob("*.tmp"))
                    print("PASS", "HTTPS" if https else "HTTP", "SIGKILL" if crash else "SIGTERM",
                          "during PullImage",round((time.monotonic()-start)*1000,1),"ms")
            finally:
                if gateway.poll() is None:
                    gateway.kill()
                    gateway.wait()


if __name__=="__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--krun",required=True)
    args = parser.parse_args()
    for https in (False,True):
        for crash in (False,True):
            interrupted_pull(args.krun,https,crash)
