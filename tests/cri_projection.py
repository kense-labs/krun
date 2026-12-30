"""Real CRI create timings and per-file projection write failures."""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import statistics
import subprocess
import tempfile
import time

from _guest_elf import ensure_guest_tool_elf
from cri_gateway_e2e import build_minimal_oci_tar, fields
from cri_soak_chaos import H2GrpcClient, pb_bytes, pb_str, pb_int, start_cri_daemon


def verify(root, krun, guest, count, faults):
    state = root / 'state'
    image = root / 'guest.tar'
    tag = 'projection:1'
    (root / 'guest.elf').write_bytes(guest.read_bytes())
    build_minimal_oci_tar(image, tag)
    subprocess.run([krun,'cri','load',image,'--tag',tag,'--state-dir',state],
                   timeout=30,check=True,stdout=subprocess.DEVNULL)
    broken = []
    if faults:
        for i, name in enumerate(('hosts', 'resolv.conf')):
            bad = f'blocked-{i}:1'
            build_minimal_oci_tar(image, bad, name)
            subprocess.run([krun,'cri','load',image,'--tag',bad,'--state-dir',state],
                           timeout=30,check=True,stdout=subprocess.DEVNULL)
            broken.append(bad)
    sock = str(root / 'cri.sock')
    server, _ = start_cri_daemon(str(krun),sock,str(state))

    def rpc(method, data, expected=0):
        with closing(H2GrpcClient(sock)) as client:
            code, body = client.call('/runtime.v1.RuntimeService/'+method,data)
            if code != expected:
                raise RuntimeError((method,code,expected))
            if not expected:
                return fields(body)

    try:
        cfg = pb_bytes(1,pb_str(1,'projection')+pb_str(2,'uid')+pb_str(3,'default'))
        if faults:
            cfg += pb_str(2,'projection')+pb_bytes(4,pb_str(1,'10.43.0.10'))
        sid = pb_str(1,rpc('RunPodSandbox',pb_bytes(1,cfg))[1].decode())
        for bad in broken:
            cc = pb_bytes(1,pb_str(1,'bad'))+pb_bytes(2,pb_str(1,bad))
            rpc('CreateContainer',sid+pb_bytes(2,cc)+pb_bytes(3,cfg),13)
            assert not rpc('ListContainers',b'')
            assert not list((state/'containers').glob('*'))
            assert not list((state/'containers_meta').glob('*.json'))
            assert not any(json.loads(line)['event']=='CreateContainer'
                           for line in (state/'audit.jsonl').read_text().splitlines())
        times = []
        for i in range(count):
            cc = pb_bytes(1,pb_str(1,f'guest-{i}'))+pb_bytes(2,pb_str(1,tag))
            data = sid+pb_bytes(2,cc)+pb_bytes(3,cfg)
            start = time.monotonic_ns()
            cid = rpc('CreateContainer',data)[1].decode()
            times.append(time.monotonic_ns()-start)
            key = pb_str(1,cid)
            cg = state/'containers'/cid/'cgroup'
            if faults:
                etc = cg.parent/'rootfs'/'etc'
                assert (etc/'resolv.conf').read_text() == 'nameserver 10.43.0.10\n'
                assert '\tprojection\n' in (etc/'hosts').read_text()
            expected = {'cgroup.controllers':'cpu memory pids','cpu.max':'max 100000',
                        'cpu.weight':'39','memory.max':'max','cpu/cpu.cfs_quota_us':'-1',
                        'cpu/cpu.cfs_period_us':'100000','cpu/cpu.shares':'1024',
                        'memory/memory.limit_in_bytes':'9223372036854771712'}

            def check():
                for path, value in expected.items():
                    assert (cg/path).read_text() == value+'\n', (path,(cg/path).read_text(),value)
            check()
            if faults and i == 0:
                for j, name in enumerate(expected):
                    block = cg/name
                    block.unlink()
                    block.mkdir()
                    shares = [2,262144,1024,3,2048,4096,512,256][j]
                    update = key+pb_bytes(2,pb_int(3,shares)+pb_int(4,134217728))
                    record = state/'containers_meta'/(cid+'.json')
                    limits = cg.parent/'limits'

                    def committed():
                        return (record.read_bytes(), limits.read_bytes() if limits.exists() else None,
                                {f: (cg/f).read_bytes() for f in expected if f != name})

                    before = committed()
                    rpc('UpdateContainerResources',update,13)
                    assert committed() == before, name
                    block.rmdir()
                    rpc('UpdateContainerResources',update)
                    expected['memory.max'] = expected['memory/memory.limit_in_bytes'] = '134217728'
                    expected['cpu/cpu.shares'] = str(shares)
                    expected['cpu.weight'] = str(1+(shares-2)*9999//262142)
                    check()
                events = [json.loads(line) for line in (state/'audit.jsonl').read_text().splitlines()]
                assert sum(e['event']=='UpdateContainerResources' for e in events)==8
            rpc('RemoveContainer',key)
            assert not cg.parent.exists()
        rpc('StopPodSandbox',sid)
        rpc('RemovePodSandbox',sid)
        assert not list((state/'containers').iterdir())
        print(json.dumps(dict(sha256=hashlib.sha256(krun.read_bytes()).hexdigest(),
                              guest_sha256=hashlib.sha256(guest.read_bytes()).hexdigest(),
                              network_faults=len(broken),faults=8 if faults else 0,median_ns=statistics.median(times),create_ns=times)))
    finally:
        server.terminate()
        try:
            server.wait(10)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
            raise


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('enable assertions')
    parser = argparse.ArgumentParser()
    parser.add_argument('krun',type=Path)
    parser.add_argument('guest',type=Path,nargs='?')
    parser.add_argument('--count',type=int,default=20)
    parser.add_argument('--faults',action='store_true')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir='/tmp',prefix='projection-') as tmp:
        guest = args.guest or Path(ensure_guest_tool_elf(tmp))
        verify(Path(tmp),args.krun.resolve(),guest,args.count,args.faults)
