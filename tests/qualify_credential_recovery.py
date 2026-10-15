#!/usr/bin/env python3
"""Disposable Kubernetes qualification for bootstrap retirement and offline recovery."""
import argparse,json,os,pathlib,secrets,socket,subprocess,tempfile,time,urllib.request,urllib.error
ROOT=pathlib.Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--context',required=True);p.add_argument('--crypto-regression',action='store_true');p.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/credential-recovery-qualification.json');a=p.parse_args()
namespace='hsm-credentials-qualification-'+secrets.token_hex(3)
base=['kubectl','--context',a.context,'-n',namespace]
def kube(*args,stdin=None):return subprocess.run(base+list(args),input=stdin,capture_output=True,check=True,timeout=180).stdout
forward=None;created=False
with tempfile.TemporaryDirectory(prefix='hsm-offline-recovery-') as tmp:
 tmp=pathlib.Path(tmp);os.chmod(tmp,0o700)
 def connect():
  global forward
  if forward:forward.terminate();forward.wait(timeout=10)
  with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
  forward=subprocess.Popen(base+['port-forward','--address','127.0.0.1','service/hsm-lab',f'{port}:8080'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  url=f'http://127.0.0.1:{port}'
  for _ in range(100):
   try:
    with urllib.request.urlopen(url+'/healthz',timeout=1) as r:
     if r.status==200:return url
   except OSError:pass
   time.sleep(.2)
  raise RuntimeError('temporary loopback connection failed')
 def api(secret,method,path,body=None,expect=200):
  request=urllib.request.Request(url+'/api/v1/'+path,data=None if body is None else json.dumps(body).encode(),method=method,headers={'Authorization':'Bearer '+secret,'Content-Type':'application/json'})
  try:
   with urllib.request.urlopen(request,timeout=90) as res:status=res.status;raw=res.read()
  except urllib.error.HTTPError as e:status=e.code;raw=e.read()
  if status!=expect:raise RuntimeError(f'{path} status {status} expected {expect}')
  return json.loads(raw)
 try:
  manifest=(ROOT/'deploy/kubernetes.yaml').read_text().replace('namespace: hsm-lab','namespace: '+namespace).replace('kind: Namespace\nmetadata:\n  name: hsm-lab','kind: Namespace\nmetadata:\n  name: '+namespace)
  if kube('get','namespace',namespace,'--ignore-not-found').strip():raise RuntimeError('refusing to reuse a namespace')
  kube('create','-f','-',stdin=manifest.encode());created=True
  kube('rollout','status','deployment/hsm-lab','--timeout=120s');url=connect()
  pvc=json.loads(kube('get','pvc','hsm-data','-o','json'))['metadata']['uid']
  bootstrap=kube('exec','deployment/hsm-lab','-c','hsm','--','cat','/data/bootstrap-admin.key').decode().strip()
  admin=tmp/'bootstrap.key'
  result=subprocess.run([str(ROOT/'bin/hsmctl'),'--url',url,'--token-stdin','credential','save','--output',str(admin)],input=bootstrap+'\n',capture_output=True,text=True,timeout=60)
  if result.returncode:raise RuntimeError('bootstrap saving failed')
  if a.crypto_regression:
   env=dict(os.environ,HSM_KUBE_CONTEXT=a.context,HSM_NAMESPACE=namespace)
   for script in ('qualify-k8s.sh','qualify-pqc-k8s.sh','qualify-probe-k8s.sh'):
    with (ROOT/'outputs'/('credential-regression-'+script+'.log')).open('w') as log:
     subprocess.run([str(ROOT/'scripts'/script)],env=env,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=240)
  # A real key demonstrates that offline management recovery preserves engine objects.
  pin=secrets.token_hex(12);token=api(bootstrap,'POST','tokens',{'label':'recovery-proof','pin':pin,'so_pin':secrets.token_hex(12)})
  key=api(bootstrap,'POST',f'tokens/{token["serial"]}/keys',{'pin':pin,'label':'recovery-proof','algorithm':'RSA','bits':2048})
  before=api(bootstrap,'POST',f'tokens/{token["serial"]}/keys/inventory',{'pin':pin})
  report=tmp/'lifecycle.json'
  result=subprocess.run(['python3',str(ROOT/'tests/qualify_credentials.py'),'--url',url,'--credential-file',str(admin),'--context',a.context,'--namespace',namespace,'--isolated-onboarding','--output',str(report)],capture_output=True,text=True,timeout=120)
  if result.returncode:raise RuntimeError('isolated lifecycle qualification failed; credential-bearing output suppressed')
  lifecycle=json.loads(report.read_text());name=lifecycle['offline_recovery_identity']
  refused=subprocess.run(base+['exec','deployment/hsm-lab','-c','hsm','--','hsm-server','recover-management','--name',name,'--output','/run/private/refused.key'],capture_output=True,text=True,timeout=30)
  if refused.returncode==0 or 'data store is in use' not in refused.stderr:raise RuntimeError('online recovery failed lock exclusion')
  recovered=tmp/'recovered.key'
  result=subprocess.run(['python3',str(ROOT/'scripts/recover-management.py'),'--context',a.context,'--namespace',namespace,'--name',name,'--confirm',name,'--output',str(recovered)],capture_output=True,text=True,timeout=240)
  if result.returncode:raise RuntimeError('offline recovery script failed; inspect isolated pod and logs')
  url=connect();secret=recovered.read_text().strip()
  meta=api(secret,'GET','credentials')
  if meta['name']!=name or meta['role']!='administrator' or meta['status']!='active' or not 86300<=meta['expires_at']-time.time()<=86400:raise RuntimeError('recovered identity or expiry mismatch')
  api(bootstrap,'GET','me',expect=401)
  after=api(secret,'POST',f'tokens/{token["serial"]}/keys/inventory',{'pin':pin})
  shape=lambda keys:sorted((k['id'],k['class'],k['type'],k['sensitive'],k['extractable']) for k in keys)
  if shape(before)!=shape(after) or len(after)!=2:raise RuntimeError('key objects changed during recovery')
  if json.loads(kube('get','pvc','hsm-data','-o','json'))['metadata']['uid']!=pvc:raise RuntimeError('PVC replaced')
  events=api(secret,'GET','audit')
  if not any(e['function']=='management:offline-credential-recovery' and e['status']=='completed' and e['rv']==200 for e in events):raise RuntimeError('recovery audit missing')
  if any(s in json.dumps(events) for s in (secret,bootstrap,pin)):raise RuntimeError('secret in audit')
  result={'namespace':namespace,'context':a.context,'image_ids':json.loads(kube('get','pods','-l','app=hsm-lab','-o','json'))['items'][0]['status']['containerStatuses'],
   'lifecycle':lifecycle,'passed':['fresh 24h bootstrap saved privately','isolated staged onboarding, expiry, rotation, role checks and retirement','running daemon excludes offline recovery','all-administrator recovery through stopped-service Kubernetes workflow','recovered administrator verifies with 24h expiry; retired bootstrap stays invalid','RSA public/private objects, protected attributes, user PIN and PVC preserved','offline recovery intent/completion retained without secrets','temporary recovery pod removed'],'key_id':key['id'],'cleanup':'only the created disposable namespace deleted'}
  a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2)+'\n');print(f'PASS offline recovery qualification; evidence: {a.output}')
 finally:
  if forward:forward.terminate();forward.wait(timeout=10)
  if created:kube('delete','namespace',namespace,'--wait=true','--timeout=120s')
