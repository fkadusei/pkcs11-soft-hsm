#!/usr/bin/env python3
"""Offline administrator recovery. Uses the selected local context, preserves PVC and tokens."""
import argparse,json,os,pathlib,secrets,subprocess,sys,time
ROOT=pathlib.Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--name',required=True);p.add_argument('--confirm',required=True)
p.add_argument('--output',type=pathlib.Path,required=True)
p.add_argument('--namespace',default='hsm-lab');p.add_argument('--context')
a=p.parse_args()
if a.confirm!=a.name: p.error('--confirm must exactly match --name')
if not a.name or len(a.name)>64 or any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-' for c in a.name):p.error('invalid name')
if a.output.exists() or a.output.is_symlink():p.error('choose a new output path')
context=a.context or (ROOT/'.lab/kube-context').read_text().strip()
base=['kubectl','--context',context,'-n',a.namespace]
def run(*args,stdin=None):
 return subprocess.run(base+list(args),input=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=180).stdout
job='credential-recovery-'+secrets.token_hex(4)
created=False;stopped=False
try:
 deploy=json.loads(run('get','deployment','hsm-lab','-o','json'))
 if deploy['spec']['replicas'] not in (0,1):raise RuntimeError('expected a single-instance lab')
 replicas=deploy['spec']['replicas']
 image=next(c['image'] for c in deploy['spec']['template']['spec']['containers'] if c['name']=='hsm')
 run('scale','deployment/hsm-lab','--replicas=0');stopped=True
 run('wait','--for=delete','pod','-l','app=hsm-lab','--timeout=120s')
 manifest={'apiVersion':'v1','kind':'Pod','metadata':{'name':job,'namespace':a.namespace},'spec':{
  'restartPolicy':'Never','automountServiceAccountToken':False,'terminationGracePeriodSeconds':1,
  'securityContext':{'runAsNonRoot':True,'runAsUser':10001,'runAsGroup':10001,'fsGroup':10001,'seccompProfile':{'type':'RuntimeDefault'}},
  'containers':[{'name':'recovery','image':image,'imagePullPolicy':'Never',
   'command':['sh','-c','hsm-server recover-management --name "$1" --output /run/recovery/credential.key && touch /run/recovery/ready; sleep 86400','recovery',a.name],
   'securityContext':{'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'capabilities':{'drop':['ALL']}},
   'volumeMounts':[{'name':'data','mountPath':'/data'},{'name':'recovery','mountPath':'/run/recovery'}]}],
  'volumes':[{'name':'data','persistentVolumeClaim':{'claimName':'hsm-data'}},{'name':'recovery','emptyDir':{'medium':'Memory'}}]}}
 run('create','-f','-',stdin=json.dumps(manifest).encode());created=True
 run('wait','--for=condition=Ready','pod/'+job,'--timeout=120s')
 deadline=time.monotonic()+60
 while time.monotonic()<deadline:
  if subprocess.run(base+['exec',job,'--','test','-f','/run/recovery/ready'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0:break
  time.sleep(1)
 else:raise RuntimeError('recovery did not finish; inspect recovery pod logs')
 secret=run('exec',job,'--','cat','/run/recovery/credential.key')
 if len(secret.strip())!=64:raise RuntimeError('invalid recovery output')
 fd=os.open(a.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
 with os.fdopen(fd,'wb') as f:f.write(secret);f.flush();os.fsync(f.fileno())
 if a.output.read_bytes()!=secret:raise RuntimeError('credential file verification failed')
 run('scale','deployment/hsm-lab',f'--replicas={replicas}')
 if replicas:run('rollout','status','deployment/hsm-lab','--timeout=120s')
 run('delete','pod',job,'--wait=true');created=False
 print(f'Administrator {a.name} recovered. Credential saved privately to {a.output}. Lifetime: 24h. Rotate after login. Token keys and PINs preserved.')
except (Exception,KeyboardInterrupt) as e:
 print(f'Recovery incomplete: {type(e).__name__}. No credential values were printed.',file=sys.stderr)
 if created:print(f'Recovery pod retained: {job}. Keep it until the private credential is saved; see the recovery guide.',file=sys.stderr)
 if stopped:print('Check deployment replicas and credential status before resuming the lab.',file=sys.stderr)
 sys.exit(1)
