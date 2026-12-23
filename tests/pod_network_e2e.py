"""Two simultaneous sandboxes, identical TCP/UDP ports, real knix guest clients."""
import argparse
import json
from contextlib import ExitStack
from pathlib import Path
import platform
import shutil
import socket
import subprocess
import tempfile
import time

from cri_gateway_e2e import build_minimal_oci_tar, fields
from cri_soak_chaos import H2GrpcClient, pb_bytes, pb_str, pb_int, start_cri_daemon, ws_connect_and_exchange


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--krun", required=True)
    parser.add_argument("--guest-elf", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="pod-", dir="/tmp") as folder, ExitStack() as stack:
        base = Path(folder)
        sock, state = str(base/"cri.sock"), base/"state"
        elf = base/"net.elf"
        if args.guest_elf:
            shutil.copyfile(args.guest_elf, elf)
        else:
            from _guest_elf import compile_static_linux_elf
            compile_static_linux_elf(Path(__file__).parent / "fixtures/pod_net.c", elf)
        tag = "net:test"
        build_minimal_oci_tar(base/"net.tar", tag)
        subprocess.run([args.krun,"cri","load",base/"net.tar","--tag",tag,"--state-dir",state],check=True)
        srv, _ = start_cri_daemon(args.krun,sock,str(state))
        stack.callback(srv.wait,5)
        stack.callback(srv.terminate)
        client = H2GrpcClient(sock)
        stack.callback(client.close)

        def rpc(method, data=b""):
            status, reply = client.call("/runtime.v1.RuntimeService/"+method,data)
            assert status == 0, (method,status,reply)
            return fields(reply)

        def execute(cid, *args):
            command = b"".join(pb_str(2,v) for v in ("/bin/hello",*args))
            result = rpc("ExecSync",pb_bytes(1,cid)+command+pb_int(3,4))
            assert result.get(3,0)==0,(args,result)
            return result.get(1,b"").strip()

        def free_port(kind):
            with socket.socket(socket.AF_INET,kind) as s:
                s.bind(("127.0.0.1",0))
                return s.getsockname()[1]

        routes = {}
        def remove(sid):
            rpc("RemovePodSandbox",pb_bytes(1,sid))
            assert not routes[sid].exists()

        pods = []
        host = stack.enter_context(socket.socket())
        host.bind(("127.0.0.1",0))
        host.listen()
        def launch(name, fork_tcp=False, defer_ports=False):
            config = pb_bytes(1,pb_str(1,name)+pb_str(2,name)+pb_str(3,"default")) + pb_str(3,str(base/"logs"))
            ports = [free_port(socket.SOCK_STREAM),free_port(socket.SOCK_DGRAM)]
            for proto,port in enumerate(ports):
                config += pb_bytes(5,pb_int(1,proto)+pb_int(2,9090)+pb_int(3,port)+pb_str(4,"127.0.0.1"))
            if defer_ports:
                config += pb_bytes(7,pb_str(1,"krun.io/host-port-mode")+pb_str(2,"after-commit"))
            sid = rpc("RunPodSandbox",pb_bytes(1,config))[1]
            ip = fields(fields(rpc("PodSandboxStatus",pb_bytes(1,sid))[1])[5])[1].decode()
            key = json.loads((state/"sandboxes"/(sid.decode()+".json")).read_text())["route"]
            routes[sid] = Path("/tmp/knix-pod-"+key[:24])/key[24:]
            stack.callback(remove,sid)
            assert routes[sid].is_dir()
            assert (routes[sid].parent/socket.inet_aton(ip).hex()).resolve()==routes[sid].resolve()
            containers = []
            for proto in ("tcp","udp"):
                log = name+"-"+proto+".log"
                cfg = pb_bytes(1,pb_str(1,proto))+pb_bytes(2,pb_str(1,tag))+pb_str(11,log)
                cfg += b"".join(pb_str(4,arg) for arg in ["listen",proto,name])
                if fork_tcp and proto == "tcp":
                    cfg += pb_str(4, "fork")
                cid = rpc("CreateContainer",pb_bytes(1,sid)+pb_bytes(2,cfg)+pb_bytes(3,config))[1]
                containers.append(cid)
                rpc("StartContainer",pb_bytes(1,cid))
                path = base/"logs"/log
                for _ in range(250):
                    if path.exists() and "listening" in path.read_text():
                        break
                    time.sleep(.02)
                else:
                    raise AssertionError((name,proto,path.read_text() if path.exists() else "no logs"))
            return name,sid,ports,containers,ip

        pods = [launch("alpha"),launch("beta")]
        assert pods[0][4] != pods[1][4]
        for src,dst in (pods,pods[::-1]):
            for index,proto in enumerate(("tcp","udp")):
                cid = src[3][1-index]
                execute(cid,"private",proto,src[0])
                execute(cid,"private",proto,dst[0],dst[4])
                execute(cid,"foreign",proto,dst[0],dst[4])
                assert execute(cid,"request",proto,dst[0],dst[4])==dst[0].encode()
                if index:
                    assert execute(cid,"sendto",proto,dst[0],dst[4])==dst[0].encode()
        for name,sid,ports,containers,ip in reversed(pods):
            for index,proto in enumerate(("tcp","udp")):
                with socket.socket(socket.AF_INET,[socket.SOCK_STREAM,socket.SOCK_DGRAM][index]) as s:
                    s.settimeout(5)
                    s.connect(("127.0.0.1",ports[index]))
                    s.sendall(b"hello")
                    assert s.recv(256)==name.encode()
                for mode in ("zero","request"):
                    execute(containers[1-index],"occupied",proto,name)
                    assert execute(containers[1-index],mode,proto,name)==name.encode()
                if index:
                    assert execute(containers[0],"sendto",proto,name)==name.encode()
            execute(containers[0],"deny","tcp",str(host.getsockname()[1]))
            url = rpc("PortForward",pb_bytes(1,sid)+pb_int(2,9090))[1].decode()
            status,frames = ws_connect_and_exchange(url,[b"\0hello"],timeout=3)
            assert status==101 and b"\0"+name.encode() in frames,(status,frames)
            rpc("StopContainer",pb_bytes(1,containers[0]))
            for _ in range(2):
                execute(containers[1],"rebind","tcp",name)
        old = pods[0][1]
        stale = rpc("PortForward",pb_bytes(1,old)+pb_int(2,9090))[1].decode()
        rpc("StopPodSandbox",pb_bytes(1,old))
        replacement = launch("gamma")
        assert replacement[4] == pods[0][4] and replacement[1]!=old
        remove(old)
        status,frames = ws_connect_and_exchange(stale,[b"\0hello"],timeout=3)
        assert not any(b"gamma" in frame for frame in frames)
        for proto in ("tcp","udp"):
            assert execute(pods[1][3][1],"request",proto,"gamma",replacement[4])==b"gamma"
        for _,sid,_,_,_ in [pods[1],replacement]:
            for _ in range(2):
                rpc("StopPodSandbox",pb_bytes(1,sid))
                assert not routes[sid].exists()
            remove(sid)
        if platform.system() == "Linux":
            # A worker must reply while its parent is blocked on the next accept.
            _,sid,ports,_,_ = launch("workers",fork_tcp=True)
            for _ in range(3):
                with socket.create_connection(("127.0.0.1",ports[0]),timeout=3) as sock:
                    sock.sendall(b"hello")
                    assert sock.recv(256) == b"workers"
            remove(sid)
        name,sid,ports,containers,ip = launch("gated",defer_ports=True)
        alias = routes[sid].parent/(routes[sid].name[:8]+chr(103+int(sid[:1],16))+sid[1:].decode())
        def publish(data,expected):
            status,_ = client.call("/krun.v1.PortService/Publish",data)
            assert status == expected,(status,expected)
        owner = pb_bytes(1,sid)+pb_bytes(2,containers[0])
        ack = owner+pb_str(3,name)
        publish(owner,3)
        publish(ack+pb_str(3,name),3)
        publish(owner+pb_str(3,"stale"),9)
        publish(pb_bytes(1,sid[:12])+pb_bytes(2,containers[0])+pb_str(3,name),3)
        assert not alias.is_symlink()
        for index,kind in enumerate((socket.SOCK_STREAM,socket.SOCK_DGRAM)):
            assert execute(containers[1-index],"request",("tcp","udp")[index],name)==name.encode()
            with socket.socket(socket.AF_INET,kind) as s:
                s.settimeout(.3)
                s.connect(("127.0.0.1",ports[index]))
                try:
                    s.sendall(b"hello")
                    assert not s.recv(256)
                except (socket.timeout,TimeoutError,ConnectionResetError,BrokenPipeError):
                    pass
        for _ in range(2):
            publish(ack,0)
            assert alias.is_symlink() and alias.resolve(strict=True)==routes[sid].resolve()
        for index,kind in enumerate((socket.SOCK_STREAM,socket.SOCK_DGRAM)):
            with socket.socket(socket.AF_INET,kind) as s:
                s.settimeout(3)
                s.connect(("127.0.0.1",ports[index]))
                s.sendall(b"hello")
                assert s.recv(256)==name.encode()
        rpc("StopPodSandbox",pb_bytes(1,sid))
        assert not alias.is_symlink()
        publish(ack,9)
        remove(sid)
        publish(ack,5)
        print("PASS deferred TCP/UDP hostPort, stale UID refusal, idempotent publish and retirement")
        assert not routes[old].parent.exists()
        assert not rpc("ListContainers") and not rpc("ListPodSandbox")
    print("PASS cross-Pod IP TCP/UDP, generation reuse, private loopback, same-port isolation, host denial, TCP/UDP hostPort and PortForward")


if __name__ == "__main__":
    main()
