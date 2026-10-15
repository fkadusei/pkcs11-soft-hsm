#!/usr/bin/env python3
"""Live local-lab lifecycle/reconnect proof. Always restore the workload on exit."""
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('lab', ROOT / 'scripts/lab.py')
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
ctx = lab.context()
ctl = ROOT / 'scripts/labctl'

def command(*args, timeout=210):
    p = subprocess.run([str(ctl), *args, '--context', ctx], capture_output=True, text=True, timeout=timeout)
    if p.returncode:
        raise RuntimeError(p.stderr or p.stdout)
    return p.stdout

def tokens():
    if lab.credential_file(ctx):
        return sorted((t['serial'], t['label']) for t in lab.host_management(ctx, 'tokens') if t['initialized'])
    rc, out, err = lab.run(lab.ns(ctx, 'exec', 'deployment/hsm-lab', '-c', 'hsm', '--', 'hsmctl', '--token-file', '/data/bootstrap-admin.key', 'tokens'))
    if rc:
        raise RuntimeError(err)
    return sorted((t['serial'], t['label']) for t in json.loads(out) if t['initialized'])

before = lab.snapshot(ctx, 8084)
assert before['state'] == 'ready', before
initial_tokens = tokens()
original = lab.read_json(lab.CONTROL)
assert lab.owned(original)
command('start')
assert lab.read_json(lab.CONTROL)['pid'] == original['pid'], 'repeat start created a second supervisor'
print('PASS repeated start retains one owned supervisor', flush=True)

# Test only our currently recorded child; never kill an arbitrary listener or PID.
forward = lab.read_json(lab.FORWARD)
assert forward['owner'] == original['owner'] and forward['supervisor_pid'] == original['pid']
rc, args, err = lab.run(['ps', '-p', str(forward['pid']), '-o', 'args='])
assert rc == 0 and 'kubectl' in args and ctx in args and 'port-forward' in args and 'hsm-lab' in args and '8084:8080' in args
os.kill(forward['pid'], signal.SIGTERM)
end = time.monotonic() + 30
while time.monotonic() < end:
    current = lab.read_json(lab.FORWARD)
    if current.get('pid') != forward['pid'] and current.get('owner') == original['owner'] and lab.health(8084):
        break
    time.sleep(.5)
else:
    raise RuntimeError('supervisor did not recover its terminated child')
print('PASS terminated port-forward child automatically reconnects', flush=True)

try:
    command('stop')
    stopped = lab.snapshot(ctx, 8084, detail=False)
    assert stopped['state'] == 'stopped' and not stopped['website_reachable'], stopped
    assert stopped['storage_uid'] == before['storage_uid'] and stopped['storage_bound']
    print('PASS stop removes website/workload while preserving the Bound PVC', flush=True)
finally:
    command('start')

after = lab.snapshot(ctx, 8084)
assert after['state'] == 'ready'
assert after['storage_uid'] == before['storage_uid']
assert tokens() == initial_tokens
result = {'context': ctx, 'namespace': 'hsm-lab', 'storage_uid_preserved': True, 'token_identities_preserved': True,
          'token_count': len(initial_tokens), 'checks': ['idempotent start', 'owned port-forward recovery', 'data-preserving stop', 'restart with same PVC/tokens'], 'final_state': after['state']}
(ROOT / 'outputs/lifecycle-smoke.json').write_text(json.dumps(result, indent=2) + '\n')
print('PASS start restores ready service and the same token identities/credential access', flush=True)
