"""Exercise real CRI inventory failures in a disposable state directory."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from contextlib import closing

from cri_sandbox_race import (gateway, ensure_guest_tool_elf, build_minimal_oci_tar,
                              H2GrpcClient, fields, pb_str, pb_bytes)
from cri_soak_chaos import pb_int


def check(krun, root):
    state = root / 'state'
    sock = str(root / 'cri.sock')
    for tag, payload in [('app:1', Path(ensure_guest_tool_elf(root)).read_bytes()), ('vol:1', b'dataset')]:
        (root / 'guest.elf').write_bytes(payload)
        image = root / 'guest.tar'
        build_minimal_oci_tar(image, tag)
        subprocess.run([krun, 'cri', 'load', image, '--tag', tag, '--state-dir', state],
                       timeout=20, check=True)

    def rpc(method, data, expected=0):
        with closing(H2GrpcClient(sock)) as client:
            service = 'ImageService' if method == 'RemoveImage' else 'RuntimeService'
            code, result = client.call('/runtime.v1.' + service + '/' + method, data)
            assert code == expected, (method, code, expected)
            return fields(result) if result and not code else {}

    def gc(ok=True):
        proc = subprocess.run([krun, 'cri', 'gc', '--state-dir', state], capture_output=True, timeout=15)
        assert (proc.returncode == 0) == ok, proc

    cfg = pb_bytes(1, pb_str(1, 'sample') + pb_str(2, 'uid') + pb_str(3, 'default'))
    volume = pb_bytes(1, pb_str(1, 'vol:1'))
    with gateway(krun, sock, state):
        sid = pb_str(1, rpc('RunPodSandbox', pb_bytes(1, cfg))[1].decode())
        records = []
        for n in range(3):
            config = pb_bytes(1, pb_str(1, f'app{n}')) + pb_bytes(2, pb_str(1, 'app:1'))
            config += pb_bytes(7, pb_str(1, '/data') + pb_str(2, 'image://vol:1') + pb_int(3, 1))
            cid = rpc('CreateContainer', sid + pb_bytes(2, config) + pb_bytes(3, cfg))[1].decode()
            records.append(state / 'containers_meta' / (cid + '.json'))
        first, legacy, last = records
        rec = json.loads(legacy.read_text())
        data = Path(rec['binds'][0].split('\t')[0])
        assert rec.pop('volume_ids') == [data.name]
        legacy.write_text(json.dumps(rec))
        rpc('RemoveImage', volume, 9)
        gc()
        assert (data / 'bin/hello').read_bytes() == b'dataset'
        corrupt = first.parent / ('a' * 32 + '.json')
        corrupt.write_text('{')
        rpc('RemoveImage', volume, 13)
        gc(False)
        corrupt.unlink()
        key = pb_str(1, first.stem)
        if os.geteuid() != 0:
            try:
                first.parent.chmod(0o500)
                rpc('RemoveContainer', key, 13)
                assert first.exists()
            finally:
                first.parent.chmod(0o700)
            # Force a failure after the durable removal intent, then restart.
            snapshots = state / "containers"
            try:
                snapshots.chmod(0o500)
                rpc('RemoveContainer', key, 13)
                assert json.loads(first.read_text())["state"] == 4
            finally:
                snapshots.chmod(0o700)
        # Simulate interruption between rotating the cgroup and committing metadata.
        last_dir = state / "containers" / last.stem
        rpc('UpdateContainerResources', pb_str(1, last.stem) + pb_bytes(2, pb_int(4, 134217728)))
        before = (last_dir / "limits").read_bytes()
        txn = last_dir / ".resources"
        txn.mkdir()
        (last_dir / "cgroup").rename(txn / "previous")
        (last_dir / "limits").write_text("0 0\n")
    with gateway(krun, sock, state):
        assert not txn.exists() and (last_dir / "limits").read_bytes() == before
        assert (last_dir / "cgroup/memory.max").read_text().strip() == "134217728"
        rpc('RemoveContainer', key)
        rpc('RemoveContainer', key)
        # Old partial cleanup lost the complete snapshot directory.
        shutil.rmtree(state / 'containers' / legacy.stem)
        shutil.rmtree(state / 'containers' / last.stem)
    with gateway(krun, sock, state):
        rpc('RemoveContainer', pb_str(1, last.stem[:14]))
        rpc('RemoveImage', volume, 9)
        gc()
        assert data.is_dir()
        rpc('RemovePodSandbox', sid)
        assert not any(path.exists() for path in records)
        if os.geteuid() != 0:
            try:
                data.parent.chmod(0o500)
                rpc('RemoveImage', volume, 13)
                assert data.is_dir()
            finally:
                data.parent.chmod(0o700)
        rpc('RemoveImage', volume)
        assert not data.exists()
        gc()
        assert not list((state / 'images/meta').glob('*.json'))
    print('PASS CRI-02/05 retry, restart, image volume references and GC')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='cri-inv-', dir='/tmp') as tmp:
        check(sys.argv[1], Path(tmp))
