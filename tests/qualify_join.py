#!/usr/bin/env python3
"""Execute the joining guide's marked commands in a disposable Kubernetes lab."""
import argparse,datetime,hashlib,json,os,re,secrets,shutil,signal,socket,subprocess,tempfile,time,urllib.error,urllib.request
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--context',required=True)
p.add_argument('--output',type=Path,default=ROOT/'outputs/join-qualification.json')
a=p.parse_args()
source=(ROOT/'docs/content/join-existing-lab.md').read_text()
fixtures=re.findall(r'<!-- verify: ([a-z-]+) -->\s*```sh\n(.*?)\n```',source,re.S)
blocks=dict(fixtures)
expected={'admin-issue','connection','recipient-directory','delivered-status','recipient-rotate','old-handoff-rejected','first-probe','signing'}
if set(blocks)!=expected or len(fixtures)!=len(expected):raise SystemExit('Joining guide command fixtures missing or duplicated')
namespace='hsm-join-qualification-'+secrets.token_hex(4)
kube_base=['kubectl','--context',a.context,'-n',namespace]
forward=None;created=False;checks=[];sensitive=[]
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*args,**kwargs):return None
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
def kube(*args,stdin=None):return subprocess.run(kube_base+list(args),input=stdin,capture_output=True,check=True,timeout=180).stdout

def api(secret,method,path,body=None,cookie=None,expect=200):
 headers={'Content-Type':'application/json','Origin':url}
 if cookie:headers['Cookie']=cookie
 else:headers['Authorization']='Bearer '+secret
 req=urllib.request.Request(url+'/api/v1/'+path,data=None if body is None else json.dumps(body).encode(),method=method,headers=headers)
 try:
  with opener.open(req,timeout=90) as res:status=res.status;data=res.read();new_cookie=res.headers.get('Set-Cookie','').split(';')[0]
 except urllib.error.HTTPError as e:status=e.code;data=e.read();new_cookie=''
 if status!=expect:raise RuntimeError(f'{method} {path}: HTTP {status}, expected {expect}')
 return json.loads(data),new_cookie

def shell(block,env,expect=0):
 r=subprocess.run(['bash','-ec',block],cwd=ROOT,env=env,capture_output=True,text=True,timeout=120)
 if r.returncode!=expect:raise RuntimeError(f'Guide command failed (exit {r.returncode}, expected {expect}); secret-bearing output suppressed')
 if any(v and v in r.stdout+r.stderr for v in sensitive):raise RuntimeError('Guide command exposed a credential/PIN')
 return r.stdout

def passed(label):checks.append(label);print('PASS '+label,flush=True)

with tempfile.TemporaryDirectory(prefix='hsm-join-') as tmp:
 tmp=Path(tmp);tmp.chmod(0o700)
 try:
  if kube('get','namespace',namespace,'--ignore-not-found').strip():raise RuntimeError('Refusing existing qualification namespace')
  manifest=(ROOT/'deploy/kubernetes.yaml').read_text().replace('namespace: hsm-lab','namespace: '+namespace).replace('kind: Namespace\nmetadata:\n  name: hsm-lab','kind: Namespace\nmetadata:\n  name: '+namespace)
  namespace_doc,_,resources=manifest.partition('\n---\n')
  kube('create','-f','-',stdin=namespace_doc.encode());created=True
  kube('create','-f','-',stdin=resources.encode())
  kube('rollout','status','deployment/hsm-lab','--timeout=120s')
  with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
  url=f'http://127.0.0.1:{port}'
  env=dict(os.environ,HSM_CONTEXT=a.context,HSM_NAMESPACE=namespace,JOIN_PORT=str(port),HSM_URL=url)
  with (tmp/'forward.log').open('wb') as log:
   forward=subprocess.Popen(['bash','-ec',blocks['connection']],env=env,cwd=ROOT,stdout=log,stderr=log,start_new_session=True)
  for _ in range(100):
   try:
    with opener.open(url+'/healthz',timeout=1) as res:
     if res.status==200:break
   except OSError:pass
   time.sleep(.2)
  else:raise RuntimeError('Documented loopback forwarding did not become ready')
  passed('documented Kubernetes connection binds loopback and reaches the isolated service')
  admin_secret=kube('exec','deployment/hsm-lab','-c','hsm','--','cat','/data/bootstrap-admin.key').decode().strip();sensitive.append(admin_secret)
  admin=tmp/'admin.key';fd=os.open(admin,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
  with os.fdopen(fd,'w') as f:f.write(admin_secret+'\n')
  pin=secrets.token_hex(12);sensitive.append(pin)
  label='join-training-'+secrets.token_hex(4)
  token,_=api(admin_secret,'POST','tokens',{'label':label,'pin':pin,'so_pin':secrets.token_hex(12)})
  serial=token['serial']
  for role in ('operator','auditor'):
   recipient=tmp/'new-recipient-homes'/role/'hsm-lab'
   assert not recipient.exists()
   name='join-'+role+'-'+secrets.token_hex(4)
   env.update(ADMIN_CREDENTIAL_FILE=str(admin),JOIN_NAME=name,JOIN_HANDOFF_DIR=str(tmp/(role+'-handoff')),JOIN_DIR=str(recipient))
   shell(blocks['recipient-directory'],env)
   assert recipient.is_dir() and recipient.stat().st_mode&0o777==0o700
   issue=blocks['admin-issue'].replace('--role operator','--role '+role)
   shell(issue,env)
   handoff=Path(env['JOIN_HANDOFF_DIR'])/'initial.key';first=handoff.read_text().strip();sensitive.append(first)
   # Simulate an approved transfer locally; no third-party service is contacted.
   delivered=recipient/'delivered.key';fd=os.open(delivered,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
   with os.fdopen(fd,'wb') as f:f.write(handoff.read_bytes())
   status=json.loads(shell(blocks['delivered-status'],env));assert status['name']==name and status['role']==role and status['status']=='active'
   assert 86000<status['expires_at']-time.time()<=86400
   shell(blocks['recipient-rotate'],env)
   member=recipient/'member.key';current=member.read_text().strip();sensitive.append(current)
   assert member.stat().st_mode&0o077==0 and handoff.stat().st_mode&0o077==0
   rejected=shell(blocks['old-handoff-rejected'],env,expect=1)
   api(first,'GET','me',expect=401)
   metadata,_=api(current,'GET','credentials');assert metadata['role']==role and metadata['status']=='active'
   _,cookie=api(current,'POST','session',{'token':current});assert cookie
   identity,_=api('', 'GET','me',cookie=cookie);assert identity['name']==name and identity['role']==role
   api(current,'POST','credentials/issues',{'name':'not-permitted','role':'administrator'},expect=403)
   shell(blocks['first-probe'],env)
   public=json.loads((recipient/'first-probe.json').read_text());assert public['report']['tokens']
   assert all(k['class']=='public' for t in public['report']['tokens'] for k in t['keys'])
   passed(f'{role}: private handoff, recipient rotation, old credential rejection, session login, discovery and administrator denial')
   if role=='auditor':
    api(current,'POST','probe',{'token':serial,'pin':pin},expect=403)
    passed('auditor private API inventory denied; no PIN or client-shell access granted')
   else:
    # Execute the exact marked signing block with the documented input prompt.
    signing=blocks['signing']
    common=['exec','-i','deployment/hsm-lab','-c','client','--','env','HSM_TOKEN_LABEL='+label,'HSM_TOKEN_SERIAL='+serial]
    bad=common.copy();bad[-1]='HSM_TOKEN_SERIAL=wrong-serial'
    refused=subprocess.run(kube_base+bad+['bash','-ec',signing],input=pin+'\n',capture_output=True,text=True,timeout=90)
    assert refused.returncode and 'PASS Python PKCS#11 signing' not in refused.stdout
    for _ in range(2):
     signed=subprocess.run(kube_base+common+['bash','-ec',signing],input=pin+'\n',capture_output=True,text=True,timeout=90)
     if signed.returncode or 'PASS Python PKCS#11 signing; independent verification and modified-message rejection' not in signed.stdout:raise RuntimeError('Documented signing failed; PIN-bearing output suppressed')
     assert not any(v in signed.stdout+signed.stderr for v in sensitive)
    keys,_=api(current,'POST',f'tokens/{serial}/keys/inventory',{'pin':pin});assert keys==[]
    leftover=kube('exec','deployment/hsm-lab','-c','client','--','python3','-c',"import pathlib;print(len(list(pathlib.Path('/tmp').glob('hsm-join.*'))))").decode().strip();assert leftover=='0'
    passed('operator: selector mismatch stops before signing; two independent signature/rejection runs succeed')
    passed('operator: temporary PIN files and RSA session objects removed after each signing run')
   events,_=api(admin_secret,'GET','audit');encoded=json.dumps(events)
   assert not any(v in encoded for v in sensitive)
   response=subprocess.run([str(ROOT/'bin/hsmctl'),'--url',url,'--token-file',str(admin),'credential','revoke','--name',name,'--confirm',name],capture_output=True,text=True,timeout=60);assert response.returncode==0
   api(current,'GET','me',expect=401);api('', 'GET','me',cookie=cookie,expect=401)
   api(admin_secret,'DELETE','identities/'+name)
   passed(f'{role}: administrator revocation rejects bearer and session; temporary identity removed')
  report={'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'context':a.context,'namespace':namespace,'platform':'Linux container clients; native host CLI','guide_sha256':hashlib.sha256(source.encode()).hexdigest(),'marked_commands':sorted(blocks),'passed':checks,'delivery_scope':'private local file-transfer simulation; no real delivery system or remote machine qualified','image_ids':{c['name']:c['imageID'] for c in json.loads(kube('get','pods','-l','app=hsm-lab','-o','json'))['items'][0]['status']['containerStatuses']},'working_lab_mutations':False}
  a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(report,indent=2)+'\n')
  print(f'{len(checks)} joining checks passed; report: {a.output}',flush=True)
 finally:
  if forward:
   try:os.killpg(forward.pid,signal.SIGTERM)
   except ProcessLookupError:pass
   forward.wait(timeout=10)
  if created:kube('delete','namespace',namespace,'--wait=true','--timeout=120s')
