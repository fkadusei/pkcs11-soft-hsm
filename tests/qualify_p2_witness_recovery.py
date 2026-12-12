#!/usr/bin/env python3
"""Run the combined P2/witnessed profile in an owned private kind cluster."""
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

ROOT=Path(__file__).resolve().parents[1]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--hsm-image',default='hsm-lab/server:p2-witnessed')
    p.add_argument('--client-image',default='hsm-lab/client:p2-witnessed')
    p.add_argument('--witness-image',default='hsm-lab/witness:p2-witnessed')
    p.add_argument('--node-image',default='kindest/node:v1.36.1')
    p.add_argument('--output',type=Path,default=ROOT/'outputs/p2-witnessed-qualification.json')
    a=p.parse_args()
    if a.output.exists() or a.output.is_symlink():p.error('output must be a new path; retain earlier evidence')
    os.umask(0o077)
    original=common.current_context();name='hsm-p2-wr-'+secrets.token_hex(5)
    paths=[ROOT/x for x in ('tests/qualify_p2_witness_recovery.py','tests/p2_witnessed_runtime.py','tests/qualify_keys.py','internal/auditlog/protocol.go','internal/control/audit_trail.go','internal/control/audit_partition.go','internal/control/audit_platform.go','internal/control/audit_adoption.go','internal/control/platform_restore.go','internal/control/key_policy.go','cmd/hsm-server/main.go','Dockerfile')]
    inventory={str(path.relative_to(ROOT)):common.digest(path) for path in paths}
    receipt={'version':1,'profile':'p2-witnessed-recovery-v1','verdict':'FAIL','working_lab_modified':False,'live_enrollment_performed':False,'off_device_custody_confirmed':False,'source_inventory':inventory,'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat()}
    def interrupted(*_):raise RuntimeError('owned P2 qualification interrupted')
    signal.signal(signal.SIGINT,interrupted);signal.signal(signal.SIGTERM,interrupted)
    owned=False;child=None
    with tempfile.TemporaryDirectory(prefix='hsm-p2-wr-') as temporary:
        directory=Path(temporary);config=directory/'kubeconfig';env={**os.environ,'KUBECONFIG':str(config)}
        try:
            owned=True
            common.run(['kind','create','cluster','--name',name,'--image',a.node_image,'--kubeconfig',config,'--wait','120s'],env=env,timeout=240)
            common.run(['kind','load','docker-image',a.hsm_image,a.client_image,a.witness_image,'--name',name],env=env,timeout=240)
            child=subprocess.Popen(['python3',str(ROOT/'tests/qualify_keys.py'),'--context','kind-'+name,'--witnessed-recovery','--hsm-image',a.hsm_image,'--client-image',a.client_image,'--witness-image',a.witness_image,'--output',str(directory/'inner.json')],cwd=ROOT,env=env,stderr=subprocess.DEVNULL)
            child.wait(timeout=1500)
            if (directory/'inner.json').exists():receipt['qualification']=json.loads((directory/'inner.json').read_text())
            if child.returncode or len(receipt.get('qualification',{}).get('passed',[]))<13:raise RuntimeError('isolated P2 witnessed qualification failed; inspect bounded receipt')
            receipt['verdict']='PASS'
        except Exception as error:
            receipt['failure']=str(error) if type(error) in (RuntimeError,common.QualificationError) else type(error).__name__
        finally:
            if child and child.poll() is None:
                child.terminate()
                try:child.wait(timeout=90)
                except subprocess.TimeoutExpired:child.kill();child.wait(timeout=10)
            if owned:receipt['owned_cluster_cleaned']=common.run(['kind','delete','cluster','--name',name,'--kubeconfig',config],env=env,check=False,timeout=180).returncode==0
            receipt['default_context_preserved']=common.current_context()==original
            receipt['sources_unchanged_during_run']=inventory=={str(path.relative_to(ROOT)):common.digest(path) for path in paths}
            if not all(receipt.get(k) for k in ('owned_cluster_cleaned','default_context_preserved','sources_unchanged_during_run')):receipt['verdict']='FAIL'
            receipt['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();a.output.parent.mkdir(parents=True,exist_ok=True);common.save(a.output,receipt)
    print(receipt['verdict']+' isolated P2 witnessed recovery. Receipt: '+str(a.output))
    return 0 if receipt['verdict']=='PASS' else 1

if __name__=='__main__':raise SystemExit(main())
