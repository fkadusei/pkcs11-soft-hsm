#!/usr/bin/env python3
"""Create a private disposable cluster for real stateful signing/recovery qualification."""
import argparse
import datetime
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import tempfile

import qualify_witness_recovery as common

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hsm-image', default='hsm-lab/server:stateful-qualification')
    parser.add_argument('--client-image', default='hsm-lab/client:stateful-qualification')
    parser.add_argument('--witness-image', default='hsm-lab/witness:stateful-qualification')
    parser.add_argument('--node-image', default='kindest/node:v1.36.1')
    parser.add_argument('--output', type=Path, default=ROOT/'outputs/stateful-qualification.json')
    args = parser.parse_args()
    if args.output.exists() or args.output.is_symlink():
        parser.error('output must be a new path; retain earlier evidence')
    os.umask(0o077)
    original = common.current_context()
    name = 'hsm-stateful-' + secrets.token_hex(5)
    intent = False
    child = None
    receipt = {'version': 1, 'profile': 'stateful-hbs-signing-recovery-v1', 'verdict': 'FAIL',
               'working_lab_modified': False, 'live_enrollment_performed': False,
               'off_device_custody_confirmed': False,
               'started_at': datetime.datetime.now(datetime.timezone.utc).isoformat()}
    paths = [Path(__file__), ROOT/'tests/qualify_audit.py', ROOT/'tests/stateful_qualification.py', ROOT/'tests/stateful_native.py', ROOT/'internal/control/stateful.go', ROOT/'gateway/HSMStateful.h', ROOT/'gateway/HSMStatefulGenerate.inc', ROOT/'gateway/hbs_crypto.cpp', ROOT/'scripts/patch_softhsm_stateful.py']
    receipt['source_inventory'] = {str(p.relative_to(ROOT)): common.digest(p) for p in paths}
    def interrupted(*_):
        raise RuntimeError('isolated stateful qualification interrupted')
    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    with tempfile.TemporaryDirectory(prefix='hsm-stateful-') as temporary:
        directory = Path(temporary)
        env = {**os.environ, 'KUBECONFIG': str(directory/'kubeconfig')}
        try:
            if name in common.run(['kind', 'get', 'clusters']).stdout.decode().split():
                raise RuntimeError('random fixture name already exists')
            intent = True
            common.run(['kind', 'create', 'cluster', '--name', name, '--image', args.node_image,
                        '--kubeconfig', directory/'kubeconfig', '--wait', '120s'], env=env, timeout=240)
            common.run(['kind', 'load', 'docker-image', args.hsm_image, args.client_image,
                        args.witness_image, '--name', name], env=env, timeout=240)
            # Arguments cannot select a working context or namespace; only this newly created cluster.
            child = subprocess.Popen(['python3', str(ROOT/'tests/qualify_audit.py'),
                                     '--context', 'kind-' + name, '--stateful',
                                     '--hsm-image', args.hsm_image, '--client-image', args.client_image,
                                     '--witness-image', args.witness_image,
                                     '--output', str(directory/'inner.json')], env=env, cwd=ROOT)
            try:
                child.wait(timeout=1500)
            except subprocess.TimeoutExpired:
                child.terminate()
                child.wait(timeout=150)
                raise RuntimeError('qualification deadline; owned child cleanup requested') from None
            if (directory/'inner.json').exists():
                receipt['qualification'] = json.loads((directory/'inner.json').read_text())
            if child.returncode or receipt.get('qualification', {}).get('verdict') != 'PASS':
                raise RuntimeError('disposable stateful qualification failed; see bounded receipt')
            receipt['verdict'] = 'PASS'
        except Exception as error:
            receipt['failure'] = str(error) if type(error) in (RuntimeError, common.QualificationError) else type(error).__name__
        finally:
            if child is not None and child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=150)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=10)
                    receipt['verdict'] = 'FAIL'
                    receipt['child_cleanup_deadline_exceeded'] = True
            if intent:
                cleanup = common.run(['kind', 'delete', 'cluster', '--name', name], env=env,
                                     check=False, timeout=180)
                receipt['owned_cluster_cleaned'] = cleanup.returncode == 0
                if cleanup.returncode:
                    receipt['verdict'] = 'FAIL'
            receipt['default_context_preserved'] = common.current_context() == original
            if not receipt['default_context_preserved']:
                receipt['verdict'] = 'FAIL'
            receipt['source_base'] = common.run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip()
            receipt['qualification_sources_unchanged_during_run'] = receipt['source_inventory'] == {
                str(p.relative_to(ROOT)): common.digest(p) for p in paths}
            if not receipt['qualification_sources_unchanged_during_run']:
                receipt['verdict'] = 'FAIL'
            receipt['finished_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            args.output.parent.mkdir(parents=True, exist_ok=True)
            common.save(args.output, receipt)
    print(receipt['verdict'] + ' isolated stateful signing and recovery. Receipt: ' + str(args.output))
    return 0 if receipt['verdict'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
