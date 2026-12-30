"""VM-01/02. Local machine state and audit consistency."""
import concurrent.futures
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    audit = root / 'audit.jsonl'
    env = dict(os.environ, KRUN_VM_STATE_DIR=work, KRUN_DATA_DIR=work + '/data',
               HOME=work, KRUN_AUDIT_LOG=str(audit))

    def call(op, *args):
        return subprocess.run([sys.argv[1], 'machine', op, '--name', 'vm-test', *args],
                              env=env, capture_output=True, timeout=15)

    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        codes = list(pool.map(lambda _: call('create').returncode, range(6)))
    assert codes.count(0) == 1, codes
    record = next(root.rglob('machine.json'))
    for op, state in [('start', 'running'), ('stop', 'stopped'), ('delete', None)]:
        before = record.read_bytes(), audit.read_bytes()
        if os.geteuid() != 0:
            try:
                record.parent.chmod(0o500)
                failed = call(op, '--force') if op == 'delete' else call(op)
                assert failed.returncode != 0, failed
                assert (record.read_bytes(), audit.read_bytes()) == before
            finally:
                record.parent.chmod(0o700)
        assert call(op).returncode == 0, op
        if state:
            assert json.loads(call('status').stdout)['state'] == state
            before = record.read_bytes(), audit.read_bytes()
            assert call('create', '--vcpus', '1').returncode != 0
            conflict = subprocess.run([sys.argv[1], 'machine', 'broker', '--name', 'vm-test', '--ephemeral'],
                                      input=b'', env=env, capture_output=True, timeout=15)
            assert conflict.returncode != 0 and b'already exists' in conflict.stdout
            assert (record.read_bytes(), audit.read_bytes()) == before
        else:
            assert not record.exists()
    assert [json.loads(line)['event'] for line in audit.read_text().splitlines()] == [
        'machine_create', 'machine_start', 'machine_stop', 'machine_delete']
print('PASS VM-01/02 machine persistence, exclusive creation and audit')
