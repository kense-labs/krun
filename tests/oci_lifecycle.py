"""OCI-01..05 using disposable state, local ELF and multi-member gzip."""
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import io
import json
import os
import signal
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import time

from _guest_elf import ensure_guest_tool_elf


def check(krun, vm, root):
    env = dict(os.environ, HOME=str(root), KRUN_VM_STATE_DIR=str(root/'state'), KRUN_DATA_DIR=str(root/'data'))

    def oci(*args, ok=True):
        proc = subprocess.run([krun, 'oci', *args], env=env, timeout=12, capture_output=True)
        if ok is not None:
            assert (proc.returncode == 0) == ok, (args, proc)
        return proc

    def state(cid):
        return json.loads(oci('state', cid).stdout)

    bundle = root/'bundle'
    (bundle/'rootfs/bin').mkdir(parents=True)
    spec = bundle/'config.json'
    (bundle/'rootfs/bin/app').write_bytes(Path(ensure_guest_tool_elf(root)).read_bytes())

    def configure(*args):
        spec.write_text(json.dumps({'ociVersion': '1.0.2', 'root': {'path': 'rootfs'},
                                    'process': {'args': list(args), 'cwd': '/'}}))

    configure('/bin/missing')
    oci('create', 'taken', '--bundle', bundle)
    old = state('taken'), spec.read_bytes()
    oci('run', 'taken', '--bundle', bundle, ok=False)
    assert (state('taken'), spec.read_bytes()) == old
    oci('start', 'taken', '--detach', ok=False)
    assert state('taken')['exitCode'] != 0 and state('taken')['status'] == 'stopped'
    assert json.loads(oci('list').stdout) == [state('taken')]
    oci('delete', 'taken')
    for cmd, code in [('true', 0), ('false', 1)]:
        configure('/bin/app', cmd)
        oci('create', cmd, '--bundle', bundle)
        oci('start', cmd, '--detach')
        for _ in range(200):
            record = state(cmd)
            if record['status'] == 'stopped':
                break
            time.sleep(.01)
        assert record['status'] == 'stopped' and record['exitCode'] == code, record
        oci('delete', cmd)
    configure('/bin/app', 'sleep', '8000')
    for action in ('kill', 'delete'):
        with subprocess.Popen([krun, 'oci', 'run', 'one-shot', '--bundle', bundle], env=env) as owner:
            for _ in range(200):
                response = oci('state', 'one-shot', ok=None)
                if response.returncode == 0 and json.loads(response.stdout)['status'] == 'running':
                    break
                time.sleep(.01)
            else:
                raise AssertionError("one-shot owner never reached running")
            oci('create', 'one-shot', '--bundle', bundle, ok=False)
            oci(action, 'one-shot', *(['--force'] if action == 'delete' else ['TERM']))
            assert owner.wait(timeout=3) != 0
            oci('state', 'one-shot', ok=False)
    # Suspend this test's owner to force the control deadline. The caller
    # must return an error and retain the record for a later retry.
    configure('/bin/app', 'sleep', '15000')
    oci('create', 'slow', '--bundle', bundle)
    oci('start', 'slow', '--detach', '--timeout', '20000')
    original = state('slow')
    os.kill(original['pid'], signal.SIGSTOP)
    try:
        oci('delete', 'slow', '--force', ok=False)
        assert state('slow') == original
    finally:
        os.kill(original['pid'], signal.SIGCONT)
    oci('delete', 'slow', '--force')
    for sig in ('TERM', 'INT', 'KILL', 'force'):
        oci('create', sig, '--bundle', bundle)
        with ThreadPoolExecutor(2) as pool:
            codes = list(pool.map(lambda _: oci('start', sig, '--detach', ok=None).returncode, range(2)))
        assert codes.count(0) == 1, codes
        assert state(sig)['status'] == 'running'
        oci('kill', sig, 'INVALID', ok=False)
        oci('delete', sig, ok=False)
        if sig == 'force':
            oci('delete', sig, '--force')
        else:
            oci('kill', sig, sig)
            rec = state(sig)
            assert rec['status'] == 'stopped' and rec['pid'] == 0 and rec['exitCode'] != 0, rec
            assert rec['signalSent'] == {'TERM': 15, 'INT': 2, 'KILL': 9}[sig]
            oci('delete', sig)
        oci('state', sig, ok=False)
    print('PASS OCI-01/02/03 exclusive start, detach, immediate exit, signals and force delete')

    src, dst = root/'source.gz', root/'sparse'
    for parts in [[b'one'], [b'a', bytes(100000), b'last'], [b'', b'abc', bytes(65536)]]:
        data = b''.join(gzip.compress(chunk, mtime=0) for chunk in parts)
        src.write_bytes(data)
        cmd = [vm, 'native-unpack-sparse', '--src', src, '--dst', dst]
        subprocess.run(cmd, check=True, env=env, timeout=10)
        assert dst.read_bytes() == gzip.decompress(data)
        for end in (-8, -4):
            bad = bytearray(data)
            bad[end] ^= 1
            src.write_bytes(bad)
            assert subprocess.run(cmd, env=env, capture_output=True, timeout=10).returncode != 0
            assert dst.read_bytes() == gzip.decompress(data)
        src.write_bytes(data[:-1])
        assert subprocess.run(cmd, env=env, capture_output=True, timeout=10).returncode != 0
        assert dst.read_bytes() == gzip.decompress(data)

    layout = root/'layout'
    blobs = layout/'blobs/sha256'
    blobs.mkdir(parents=True)
    (layout/'oci-layout').write_text('{"imageLayoutVersion":"1.0.0"}')

    def blob(data, media):
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        digest = hashlib.sha256(raw).hexdigest()
        (blobs/digest).write_bytes(raw)
        return {'digest': 'sha256:'+digest, 'size': len(raw), 'mediaType': 'application/vnd.oci.image.'+media}

    layers = []
    for name in ('one', 'two'):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w') as archive:
            entry = tarfile.TarInfo(name)
            entry.size = 3
            archive.addfile(entry, io.BytesIO(name.encode()))
        tar = buf.getvalue()
        layers.append(blob(gzip.compress(tar[:512])+gzip.compress(tar[512:]), 'layer.v1.tar+gzip'))
    cfg = blob({'config': {'Cmd': ['/bin/app']}}, 'config.v1+json')
    manifest = blob({'schemaVersion': 2, 'config': cfg, 'layers': layers}, 'manifest.v1+json')
    (layout/'index.json').write_text(json.dumps({'schemaVersion': 2, 'manifests': [manifest]}))
    missing = blobs/layers[1]['digest'][7:]
    payload = missing.read_bytes()
    missing.unlink()
    old = spec.read_bytes()
    unpack = ['unpack', '--layout', layout, '--bundle']
    oci(*unpack, bundle, ok=False)
    assert spec.read_bytes() == old and (bundle/'rootfs/bin/app').is_file()
    target = root/'new'
    oci(*unpack, target, ok=False)
    assert not target.exists()
    missing.write_bytes(payload)
    oci(*unpack, target)
    assert all((target/'rootfs'/name).read_text() == name for name in ('one', 'two'))
    print('PASS OCI-04/05 clean bundle publication and checked multi-member gzip')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        check(sys.argv[1], sys.argv[2], Path(tmp))
