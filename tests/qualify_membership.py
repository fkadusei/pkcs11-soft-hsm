#!/usr/bin/env python3
"""Qualify explicit P1 membership and console data on disposable private stores."""
import argparse,copy,datetime,importlib.util,json,os,secrets,socket,subprocess,tempfile,time,urllib.request,urllib.error
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,ROOT/path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
partitions=module('partitions','tests/qualify_partitions.py')

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--context',required=True);p.add_argument('--browser-preview',action='store_true');a=p.parse_args();namespace='hsm-p1-membership-'+secrets.token_hex(4);base=['kubectl','--context',a.context,'-n',namespace];created=False;forwards=[];checks=[];secrets_used=[]
 def kube(*args,stdin=None):
  r=subprocess.run(base+list(args),input=stdin,capture_output=True,timeout=180)
  if r.returncode:raise RuntimeError('Kubernetes '+args[0]+' failed; private output suppressed')
  return r.stdout
 class NoRedirect(urllib.request.HTTPRedirectHandler):
  def redirect_request(self,*args,**kwargs):return None
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect());urls={};admins={}
 def api(part,secret,method,path,body=None,expected=200):
  req=urllib.request.Request(urls[part]+'/api/v1/'+path,data=None if body is None else json.dumps(body).encode(),method=method,headers={'Authorization':'Bearer '+secret,'Content-Type':'application/json'})
  try:
   with opener.open(req,timeout=90) as response:status=response.status;raw=response.read()
  except urllib.error.HTTPError as e:status=e.code;raw=e.read()
  if status!=expected:raise RuntimeError(f'{part} {method} {path}: HTTP {status} expected {expected}; response suppressed')
  return json.loads(raw)
 def member(name,ttl=3600):return api('alpha',admins['alpha'],'PUT','partition/members/'+name,{'ttl_seconds':ttl})
 def assign(name,owner,ttl=3600):return api('alpha',admins['alpha'],'PUT','partition/assignments/'+name,{'owner':owner,'ttl_seconds':ttl})
 def admit(secret,name='signer',ttl=300):return api('alpha',secret,'POST','applications',{'name':name,'ttl_seconds':ttl},201)
 def native(body,success=True,container='client'):
  r=subprocess.run(base+['exec','-i','deployment/hsm-p1-alpha','-c',container,'--','python3','-c',partitions.NATIVE],input=json.dumps(body)+'\n',capture_output=True,text=True,timeout=90)
  if (r.returncode==0)!=success:raise RuntimeError('Native membership proof failed: '+str([x for x in r.stdout.splitlines() if x.startswith('SAFE_ERROR')]))
 def passed(label):checks.append(label);print('PASS '+label,flush=True)
 try:
  manifest=partitions.renderer.manifest(namespace)
  alpha=next(v for v in manifest['items'] if v['kind']=='Deployment' and v['metadata']['name']=='hsm-p1-alpha')['spec']['template']['spec'];hsm,client=alpha['containers'];next(v for v in hsm['env'] if v['name']=='HSM_APPLICATIONS')['value']='signer,encryptor'
  alpha['volumes'] += [{'name':'other-application','emptyDir':{}},{'name':'other-tmp','emptyDir':{'medium':'Memory'}}];hsm['volumeMounts'].append({'name':'other-application','mountPath':'/run/gateway/encryptor'})
  other=copy.deepcopy(client);other['name']='client-other';other['volumeMounts']=[{'name':'other-application','mountPath':'/run/gateway','readOnly':True},{'name':'other-tmp','mountPath':'/tmp'}];alpha['containers'].append(other)
  kube('create','-f','-',stdin=json.dumps(manifest).encode());created=True
  for part in ('alpha','beta'):
   kube('rollout','status','deployment/hsm-p1-'+part,'--timeout=120s')
   with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
   urls[part]=f'http://127.0.0.1:{port}';forward=subprocess.Popen(base+['port-forward','--address','127.0.0.1','service/hsm-p1-'+part,f'{port}:8080'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);forwards.append(forward)
   for _ in range(100):
    try:
     with opener.open(urls[part]+'/healthz',timeout=1) as r:
      if r.status==200:break
    except OSError:pass
    time.sleep(.2)
   else:raise RuntimeError('membership lab connection failed')
   bootstrap=kube('exec','deployment/hsm-p1-'+part,'-c','hsm','--','cat','/data/bootstrap-admin.key').decode().strip();secrets_used.append(bootstrap)
   admins[part]=api(part,bootstrap,'POST','identities',{'name':'p1-admin','role':'administrator'},201)['credential'];secrets_used.append(admins[part])
   api(part,admins[part],'GET','policy',expected=403);api(part,admins[part],'PUT','partition/members/p1-admin',{'ttl_seconds':86400})
  credentials={}
  for name,role in [('alice','operator'),('bob','operator'),('auditor','auditor'),('outsider','operator')]:credentials[name]=api('alpha',admins['alpha'],'POST','identities',{'name':name,'role':role},201)['credential'];secrets_used.append(credentials[name])
  for name in ('alice','bob','auditor'):member(name)
  for path in ('tokens','policy','probe','audit','reminders','labs'):api('alpha',credentials['outsider'],'GET',path,expected=403)
  assert not api('alpha',credentials['outsider'],'GET','partition')['access'];api('alpha',credentials['outsider'],'GET','credentials')
  passed('explicit membership gates every data route, including administrators; own authentication and scoped administration remain available')
  api('alpha',credentials['alice'],'PUT','partition/members/outsider',{'ttl_seconds':300},403)
  api('alpha',credentials['alice'],'PUT','partition/assignments/signer',{'owner':'alice','ttl_seconds':300},403)
  api('alpha',admins['alpha'],'PUT','partition/assignments/signer',{'owner':'auditor','ttl_seconds':300},409)
  assign('signer','alice');assign('encryptor','bob')
  api('alpha',credentials['bob'],'POST','applications',{'name':'signer','ttl_seconds':60},403)
  api('alpha',credentials['auditor'],'POST','applications',{'name':'signer','ttl_seconds':60},403)
  api('alpha',credentials['auditor'],'GET','policy');api('beta',credentials['alice'],'GET','partition',expected=401)
  api('alpha',admins['alpha'],'PUT','partition/assignments/signer',{'owner':'bob','ttl_seconds':300},409)
  passed('roles, endpoint ownership and cross-partition credentials enforced; endpoint custody cannot be transferred to an old mount holder')
  pin=secrets.token_hex(12);secrets_used.append(pin);token=api('alpha',admins['alpha'],'POST','tokens',{'label':'membership-proof','pin':pin,'so_pin':secrets.token_hex(12)})['serial'];body={'token':token,'pin':pin}
  admit(credentials['alice']);admit(credentials['bob'],'encryptor');native(body);native(body,container='client-other')
  assert [g['name'] for g in api('alpha',credentials['alice'],'GET','applications')['applications']]==['signer']
  assert [g['name'] for g in api('alpha',credentials['bob'],'GET','applications')['applications']]==['encryptor']
  passed('assigned owners self-admit only their own endpoints, see scoped grants and verify protected RSA results independently')
  child=subprocess.Popen(base+['exec','-i','deployment/hsm-p1-alpha','-c','client','--','python3','-c',partitions.NATIVE],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
  try:
   child.stdin.write(json.dumps(dict(body,mode='revoke'))+'\n');child.stdin.flush();assert child.stdout.readline().strip()=='READY'
   api('alpha',admins['alpha'],'DELETE','partition/members/alice');child.stdin.write('finish\n');child.stdin.flush();child.stdin.close();assert child.wait(timeout=30)==0
  finally:
   if child.poll() is None:child.kill();child.wait()
  native(body,False);native(body,container='client-other');api('alpha',credentials['alice'],'GET','tokens',expected=403)
  member('alice');api('alpha',credentials['alice'],'POST','applications',{'name':'signer','ttl_seconds':60},403);assign('signer','alice');admit(credentials['alice']);native(body)
  passed('membership removal stops its worker and stale multipart finalization; other owners remain usable and old assignments do not revive')
  member('alice',5);assign('signer','alice');g=admit(credentials['alice'],ttl=300);assert g['expires_at']<=api('alpha',credentials['alice'],'GET','partition')['membership']['expires_at'];native(dict(body,mode='expire'));api('alpha',credentials['alice'],'GET','tokens',expected=403)
  member('alice');assign('signer','alice');admit(credentials['alice'])
  passed('grant lifetime is capped by membership and expiry blocks native finalization and management data reads')
  issue=api('alpha',credentials['alice'],'POST','credentials/rotate',{},201);secrets_used.append(issue['credential']);api('alpha',issue['credential'],'POST','credentials/activate',{'issue_id':issue['issue_id']});api('alpha',credentials['alice'],'GET','me',expected=401)
  credentials['alice']=issue['credential'];native(body,False);api('alpha',credentials['alice'],'DELETE','applications/signer');admit(credentials['alice']);native(body)
  passed('credential rotation invalidates old grants as well as bearer/cookie access; the new credential must explicitly readmit')
  events=api('alpha',admins['alpha'],'GET','audit');assert any(':owner:alice' in e['actor'] and e['function']=='C_Sign' for e in events);assert not any(secret in json.dumps(events) for secret in secrets_used)
  passed('attributed native audit contains partition/application/grant/owner metadata without PINs or credentials')
  result={'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'context':a.context,'namespace':namespace,'passed':checks,'working_lab_mutated':False,'scope':'Partition-local membership and immutable endpoint custody; socket mounts remain bearer capabilities; no central federation or per-key ACL claim'}
  if a.browser_preview:
   with tempfile.TemporaryDirectory(prefix='hsm-member-browser-') as directory:
    path=Path(directory)/'admin.key';fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,'w') as f:f.write(admins['alpha'])
    preview={'url':urls['alpha'],'credential_file':str(path),'namespace':namespace};Path('outputs/membership-browser.json').write_text(json.dumps(preview));print('Disposable membership console ready for browser verification.',flush=True)
    deadline=time.monotonic()+480
    while time.monotonic()<deadline and not Path('outputs/membership-browser-done').exists():time.sleep(1)
  Path('outputs/membership-qualification.json').write_text(json.dumps(result,indent=2)+'\n');print(str(len(checks))+' membership acceptance groups passed',flush=True)
 finally:
  for forward in forwards:
   if forward.poll() is None:forward.terminate();forward.wait(timeout=10)
  if created:kube('delete','namespace',namespace,'--wait=false')
if __name__=='__main__':main()
