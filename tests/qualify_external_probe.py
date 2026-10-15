#!/usr/bin/env python3
"""External-host client qualification: existing authenticated API, no new identities.
The helper uses the saved management profile, an explicit private file, or an unconfigured lab bootstrap credential.
The standalone client itself depends only on HTTP(S) and its credential input.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import urllib.request
from urllib.parse import urlparse
import ipaddress
import importlib.util
import stat

root=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--url',default=os.environ.get('HSM_URL','http://127.0.0.1:8084'))
parser.add_argument('--credential-file',type=Path)
parser.add_argument('--token')
parser.add_argument('--pin-file')
args=parser.parse_args()
address=urlparse(args.url)
try:local=address.hostname=='localhost' or ipaddress.ip_address(address.hostname).is_loopback
except ValueError:local=False
if address.scheme not in ('http','https') or not local:parser.error('qualification helper sends the existing lab credential only to a loopback API URL')
if bool(args.token)!=bool(args.pin_file):parser.error('--token and --pin-file must be supplied together')
context=os.environ.get('HSM_KUBE_CONTEXT',(root/'.lab/kube-context').read_text().strip())
spec=importlib.util.spec_from_file_location('lab',root/'scripts/lab.py');lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)
credential_path=args.credential_file or lab.credential_file(context)
if credential_path:
 fd=os.open(credential_path,os.O_RDONLY|os.O_NOFOLLOW)
 with os.fdopen(fd) as f:
  info=os.fstat(f.fileno())
  if not stat.S_ISREG(info.st_mode) or info.st_mode&0o077:parser.error('private regular credential file required')
  credential=f.read(8193).strip()
 if len(credential)!=64:parser.error('invalid credential file')
else:
 credential=subprocess.check_output(['kubectl','--context',context,'-n','hsm-lab','exec','deployment/hsm-lab','-c','hsm','--','cat','/data/bootstrap-admin.key'],text=True).strip()
checks=[]
def passed(name):checks.append(name);print('PASS',name,flush=True)
with tempfile.TemporaryDirectory(prefix='external-hsm-probe-') as tmp:
 directory=Path(tmp)
 # Build from a copy containing ONLY the independent module source.
 source=directory/'source';source.mkdir()
 for p in (root/'clients/hsm-probe').iterdir():
  if p.suffix=='.go' or p.name=='go.mod':shutil.copyfile(p,source/p.name)
 binary=directory/'hsm-probe'
 subprocess.run(['go','build','-trimpath','-o',str(binary),'.'],cwd=source,env=dict(os.environ,CGO_ENABLED='0'),check=True,capture_output=True)
 deps=subprocess.check_output(['go','list','-deps','-f','{{if not .Standard}}{{.ImportPath}}{{end}}','.'],cwd=source,env=dict(os.environ,CGO_ENABLED='0'),text=True).split()
 assert deps==['example.com/hsm-probe'],deps
 passed('build outside the project from standalone source; CGO disabled and standard library only')
 public_path=directory/'public.json'
 command=[str(binary),'--url',args.url,'--credential-stdin','--json','--output',str(public_path)]
 run=subprocess.run(command,input=credential+'\n',capture_output=True,text=True,timeout=130)
 assert run.returncode==0,run.stderr
 public=json.loads(public_path.read_text());report=public['report']
 assert public_path.stat().st_mode&0o077==0
 assert credential not in public_path.read_text()
 assert public['inventory_request']=='public token key objects' and report['version']==1
 assert all(k['class']=='public' for t in report['tokens'] for k in t['keys'])
 expected={15:'CKM_ML_KEM_KEY_PAIR_GEN',23:'CKM_ML_KEM',28:'CKM_ML_DSA_KEY_PAIR_GEN',29:'CKM_ML_DSA'}
 live={m['id']:m['pkcs11'] for t in report['tokens'] for m in t['mechanisms']}
 assert all(live.get(id)==name for id,name in expected.items())
 passed('host binary consumes authenticated HTTP API with named classical/PQC mechanisms and explicit public scope')
 request=urllib.request.Request(args.url.rstrip('/')+'/api/v1/probe',headers={'Authorization':'Bearer '+credential})
 with urllib.request.urlopen(request,timeout=100) as response:direct=json.load(response)
 shape=lambda r:{t['serial']:sorted(m['id'] for m in t['mechanisms']) for t in r['tokens']}
 assert shape(report)==shape(direct)
 assert report['usage']['retained_records']>250
 passed('external report matches direct live API capability IDs and retains full-history evidence')
 bad=subprocess.run([str(binary),'--url',args.url,'--credential-stdin','--json'],input='external-verification-invalid-credential\n',capture_output=True,text=True,timeout=130)
 assert bad.returncode!=0 and 'HTTP 401' in bad.stderr and not bad.stdout
 assert 'external-verification-invalid-credential' not in bad.stderr
 passed('invalid management credential fails with HTTP 401 and no report or credential disclosure')
 human=subprocess.run([str(binary),'--url',args.url,'--credential-stdin'],input=credential+'\n',capture_output=True,text=True,timeout=130)
 assert human.returncode==0 and 'ML-KEM' in human.stdout and 'ML-DSA' in human.stdout
 assert 'historical unclassified' in human.stdout and credential not in human.stdout
 passed('readable output preserves named PQC, inventory scopes and historical ambiguity')
 authenticated=None
 if args.token:
  key=directory/'credential';key.write_text(credential+'\n');key.chmod(0o600)
  output=directory/'authenticated.json'
  run=subprocess.run([str(binary),'--url',args.url,'--credential-file',str(key),'--token',args.token,'--pin-file',str(Path(args.pin_file).resolve()),'--json','--output',str(output)],capture_output=True,text=True,timeout=130)
  assert run.returncode==0,run.stderr
  authenticated=json.loads(output.read_text())
  target=next(t for t in authenticated['report']['tokens'] if t['serial']==args.token)
  assert target['inventory_scope'].startswith('authenticated')
  assert Path(args.pin_file).read_text().rstrip('\r\n') not in output.read_text()
  passed('external POST reads selected-token private metadata using existing credential/PIN files without exposing inputs')
 evidence={'client_version':public['client_version'],'api_report_version':report['version'],'target':public['target'],'client_platform':platform.system()+'/'+platform.machine(),'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'api_snapshot':report['generated_at'],'initialized_tokens':len(report['tokens']),'supported_mechanisms':len(live),'named_pqc':list(expected.values()),'retained_audit_records':report['usage']['retained_records'],'authenticated_inventory_tested':authenticated is not None,'checks':checks}
 (root/'outputs').mkdir(exist_ok=True)
 (root/'outputs/external-probe-qualification.json').write_text(json.dumps(evidence,indent=2)+'\n')
 # Export only validated metadata, never setup files or credentials.
 for source_data,name in [(public,'external-probe-verified-public.json'),(authenticated,'external-probe-verified-authenticated.json')]:
  if source_data is not None:
   target=root/'outputs'/name;target.write_text(json.dumps(source_data,indent=2)+'\n');target.chmod(0o600)
print(f'{len(checks)} external client checks passed',flush=True)
