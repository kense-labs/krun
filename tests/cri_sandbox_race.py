"""Race real CRI clients against Pod teardown, then reopen the same inventory."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import fcntl
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from _guest_elf import ensure_guest_tool_elf
from cri_gateway_e2e import build_minimal_oci_tar, fields
from cri_soak_chaos import H2GrpcClient, pb_bytes, pb_str, start_cri_daemon


@contextmanager
def gateway(krun, sock, state):
    server, _ = start_cri_daemon(krun, sock, str(state))
    try:
        yield
    finally:
        server.terminate()
        try:
            server.wait(10)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
            raise


def check(krun, root):
    state, sock = root / 'state', str(root / 'cri.sock')
    (root / 'guest.elf').write_bytes(Path(ensure_guest_tool_elf(root)).read_bytes())
    image = root / 'guest.tar'
    build_minimal_oci_tar(image, 'race:1')
    subprocess.run([krun, 'cri', 'load', image, '--tag', 'race:1', '--state-dir', state],
                   check=True, timeout=30)

    def rpc(method, data):
        with closing(H2GrpcClient(sock)) as client:
            return client.call('/runtime.v1.RuntimeService/' + method, data)

    def success(method, data):
        code, result = rpc(method, data)
        assert code == 0, (method, code)
        return fields(result)

    def pod(name):
        cfg = pb_bytes(1, pb_str(1, name) + pb_str(2, name) + pb_str(3, 'default'))
        sid = success('RunPodSandbox', pb_bytes(1, cfg))[1].decode()
        cc = pb_bytes(1, pb_str(1, name)) + pb_bytes(2, pb_str(1, 'race:1'))
        return sid, pb_str(1, sid) + pb_bytes(2, cc) + pb_bytes(3, cfg)

    with gateway(krun, sock, state), ThreadPoolExecutor(1) as pool:
        keep, req = pod('unrelated')
        keep_cid = success('CreateContainer', req)[1].decode()
        meta = state / 'containers_meta'
        snapshots = state / 'containers'
        keep_record = meta / (keep_cid + '.json')
        original = keep_record.read_bytes()

        # Creation wins. A short Pod ID must refer to the same parent.
        sid, req = pod('serial')
        success('CreateContainer', req)
        success('RemovePodSandbox', pb_str(1, sid[:16]))
        assert set(snapshots.iterdir()) == {snapshots / keep_cid}

        for i, method in enumerate(('RemovePodSandbox', 'StopPodSandbox') * 3):
            sid, req = pod(f'pod-{i}')
            key = pb_str(1, sid if i % 2 else sid[:16])
            pending = pool.submit(rpc, 'CreateContainer', req)
            # Wait for the new snapshot, not an arbitrary sleep or the other Pod.
            deadline = time.monotonic() + 5
            while not pending.done() and not any(p.name != keep_cid for p in snapshots.iterdir()):
                assert time.monotonic() < deadline, 'snapshot preparation stalled'
                time.sleep(.0005)
            success(method, key)
            code, response = pending.result(10)
            # Either the publication won and teardown saw the child, or the
            # parent ceased to be Ready before the worker could publish.
            assert code in (0, 9), (method, code)
            if code == 0:
                cid = fields(response)[1].decode()
                events = [json.loads(line) for line in (state / 'audit.jsonl').read_text().splitlines()]
                order = [(event['event'], event['resource_id']) for event in events]
                assert order.index(('CreateContainer', cid)) < order.index(('StopPodSandbox', sid))
            else:
                assert set(meta.glob('*.json')) == {keep_record}
                assert set(snapshots.iterdir()) == {snapshots / keep_cid}
            if method == 'StopPodSandbox':
                if code == 0:
                    assert json.loads((meta / (cid + '.json')).read_bytes())['sandbox_id'] == sid
                stopped = rpc('CreateContainer', req)
                assert stopped[0] == 9, stopped
            success('RemovePodSandbox', key)
            assert not (state / 'sandboxes' / (sid + '.json')).exists()
            assert set(meta.glob('*.json')) == {keep_record}, 'orphaned child metadata'
            assert set(snapshots.iterdir()) == {snapshots / keep_cid}, 'leaked snapshot'
            assert keep_record.read_bytes() == original
            success('PodSandboxStatus', pb_str(1, keep))

        # A request issued after removal must see NOT_FOUND.
        assert rpc('CreateContainer', req)[0] == 5

        # Hold the same POSIX lock from outside the server. Neither path may
        # bypass a busy lock, even when the caller uses a short alias.
        sid, req = pod('contended')
        key = pb_str(1, sid[:16])
        parent = state / 'sandboxes' / (sid + '.json')
        before = parent.read_bytes()
        with (parent.parent / f'.commit-{sid[:2]}.lock').open('ab') as lock:
            fcntl.lockf(lock, fcntl.LOCK_EX)
            assert rpc('CreateContainer', req)[0] == 13
            assert rpc('RemovePodSandbox', key)[0] == 13
            assert parent.read_bytes() == before
            assert set(meta.glob('*.json')) == {keep_record}
            assert set(snapshots.iterdir()) == {snapshots / keep_cid}
        success('RemovePodSandbox', key)

    with gateway(krun, sock, state):
        success('PodSandboxStatus', pb_str(1, keep))
        success('ContainerStatus', pb_str(1, keep_cid))
        assert keep_record.read_bytes() == original
        # Build the persisted inventory left by an old Create that finished
        # after Remove. Retire the Pod's routes before taking the server down.
        sid, req = pod('legacy')
        cid = success('CreateContainer', req)[1].decode()
        success('StopPodSandbox', pb_str(1, sid))

    legacy = meta / (cid + '.json')
    saved = legacy.read_bytes()
    (state / 'sandboxes' / (sid + '.json')).rename(root / 'legacy-parent.json')
    failed = subprocess.run([krun, 'cri', 'serve', '--socket', sock, '--state-dir', state,
                             '--cidr', '10.88.0.0/16'], capture_output=True, text=True, timeout=10)
    assert failed.returncode == 1 and 'cannot establish container ownership' in failed.stderr, failed
    assert cid in failed.stderr and sid in failed.stderr, failed.stderr
    assert legacy.read_bytes() == saved and keep_record.read_bytes() == original

    # Operator-confirmed offline quarantine preserves both the record and data.
    quarantine = root / 'quarantine'
    quarantine.mkdir()
    legacy.rename(quarantine / legacy.name)
    with gateway(krun, sock, state):
        success('PodSandboxStatus', pb_str(1, keep))
        success('ContainerStatus', pb_str(1, keep_cid))
        assert keep_record.read_bytes() == original
        success('RemovePodSandbox', pb_str(1, keep))
        assert not list(meta.glob('*.json'))
        assert (quarantine / legacy.name).read_bytes() == saved
        assert set(snapshots.iterdir()) == {snapshots / cid}
    print('PASS concurrent Pod removal/stop, lock contention, restart and offline recovery')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('enable assertions')
    with tempfile.TemporaryDirectory(prefix='cri-parent-', dir='/tmp') as tmp:
        check(sys.argv[1], Path(tmp))
