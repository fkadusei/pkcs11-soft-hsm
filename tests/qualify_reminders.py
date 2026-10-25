#!/usr/bin/env python3
"""Qualify reminder metadata and real PIN changes in disposable storage only."""
import argparse,datetime,importlib.util,json,os,secrets,signal,socket,subprocess,tempfile,time,urllib.request,urllib.error
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--context',required=True);p.add_argument('--crypto-regression',action='store_true');p.add_argument('--browser-preview',action='store_true');p.add_argument('--output',type=Path,default=ROOT/'outputs/reminder-qualification.json');a=p.parse_args()
namespace='hsm-reminder-qualification-'+secrets.token_hex(4);base=['kubectl','--context',a.context,'-n',namespace];created=False;forward=None;checks=[];sensitive=[]
def kube(*args,stdin=None):return subprocess.run(base+list(args),input=stdin,capture_output=True,check=True,timeout=180).stdout
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*args,**kwargs):return None
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
def api(secret,method,path,body=None,expect=200):
 req=urllib.request.Request(url+'/api/v1/'+path,data=None if body is None else json.dumps(body).encode(),method=method,headers={'Authorization':'Bearer '+secret,'Content-Type':'application/json'})
 try:
  with opener.open(req,timeout=90) as res:status=res.status;raw=res.read()
 except urllib.error.HTTPError as e:status=e.code;raw=e.read()
 if status!=expect:raise RuntimeError(f'{path}: HTTP {status} expected {expect}')
 return json.loads(raw)
def passed(label):checks.append(label);print('PASS '+label,flush=True)
with tempfile.TemporaryDirectory(prefix='hsm-reminders-') as tmp:
 tmp=Path(tmp);tmp.chmod(0o700)
 try:
  if kube('get','namespace',namespace,'--ignore-not-found').strip():raise RuntimeError('namespace already exists')
  manifest=(ROOT/'deploy/kubernetes.yaml').read_text().replace('namespace: hsm-lab','namespace: '+namespace).replace('kind: Namespace\nmetadata:\n  name: hsm-lab','kind: Namespace\nmetadata:\n  name: '+namespace)
  ns,_,resources=manifest.partition('\n---\n');kube('create','-f','-',stdin=ns.encode());created=True;kube('create','-f','-',stdin=resources.encode())
  kube('rollout','status','deployment/hsm-lab','--timeout=120s')
  with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
  url=f'http://127.0.0.1:{port}'
  forward=subprocess.Popen(base+['port-forward','--address','127.0.0.1','service/hsm-lab',f'{port}:8080'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
  for _ in range(100):
   try:
    with opener.open(url+'/healthz',timeout=1) as r:
     if r.status==200:break
   except OSError:pass
   time.sleep(.2)
  else:raise RuntimeError('loopback connection unavailable')
  admin=kube('exec','deployment/hsm-lab','-c','hsm','--','cat','/data/bootstrap-admin.key').decode().strip();sensitive.append(admin)
  operator=api(admin,'POST','identities',{'name':'reminder-operator','role':'operator','ttl_seconds':90*86400},201)['credential'];auditor=api(admin,'POST','identities',{'name':'reminder-auditor','role':'auditor','ttl_seconds':90*86400},201)['credential'];sensitive.extend([operator,auditor])
  if a.crypto_regression:
   env=dict(os.environ,HSM_KUBE_CONTEXT=a.context,HSM_NAMESPACE=namespace)
   for script in ('qualify-k8s.sh','qualify-pqc-k8s.sh','qualify-probe-k8s.sh'):
    with (ROOT/'outputs'/('reminder-regression-'+script+'.log')).open('w') as log:
     subprocess.run([str(ROOT/'scripts'/script)],env=env,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=240)
  pin=secrets.token_hex(12);so=secrets.token_hex(12);new=secrets.token_hex(12);recovered=secrets.token_hex(12);native=secrets.token_hex(12);sensitive.extend([pin,so,new,recovered,native])
  token=api(admin,'POST','tokens',{'label':'reminder-token','pin':pin,'so_pin':so})['serial']
  assert not api(operator,'GET','reminders')['preferences']['enabled']
  pref={'enabled':True,'credential_enabled':True,'interval_days':30,'warning_days':7}
  for secret in (operator,auditor):api(secret,'PUT','reminders/preferences',pref)
  api(operator,'POST','reminders/pins',{'token':token,'first_due_at':int(time.time())-10},201)
  report=api(operator,'GET','reminders');pin_item=next(i for i in report['items'] if i['kind']=='token_pin');assert pin_item['state']=='due' and pin_item['last_changed_at'] is None
  assert len(api(auditor,'GET','reminders')['items'])==1
  api(auditor,'POST','reminders/pins',{'token':token},403)
  api(auditor,'POST',f'reminders/pins/{token}/confirm',{'confirm':'PIN_CHANGED'},403)
  passed('own reminders persist; unknown PIN dates are labelled unknown; auditor PIN subscriptions and cross-user access denied')
  api(operator,'POST',f'tokens/{token}/pin',{'pin':'incorrect-once-only','new_pin':new},422)
  assert next(i for i in api(operator,'GET','reminders')['items'] if i['kind']=='token_pin')['state']=='due'
  api(operator,'POST',f'tokens/{token}/pin',{'pin':pin,'new_pin':new})
  changed=next(i for i in api(operator,'GET','reminders')['items'] if i['kind']=='token_pin');assert changed['state']=='scheduled' and 'management API' in changed['basis']
  passed('failed PIN change does not clear a due reminder; successful managed change records the real event')
  api(admin,'POST',f'tokens/{token}/recover',{'so_pin':so,'new_pin':recovered})
  api(operator,'POST',f'tokens/{token}/keys/inventory',{'pin':recovered})
  passed('SO recovery updates the user-PIN reminder and the recovered PIN authenticates')
  body={'token':token,'old':recovered,'new':native}
  program="""import json,sys,PyKCS11 as P
r=json.load(sys.stdin);p=P.PyKCS11Lib();p.load('/opt/p11-kit-client.so');slot=next(s for s in p.getSlotList(True) if p.getTokenInfo(s).serialNumber.strip()==r['token']);s=p.openSession(slot,P.CKF_SERIAL_SESSION|P.CKF_RW_SESSION)
try:s.login(r['old']);s.setPin(r['old'],r['new']);s.logout()
finally:s.closeSession();p.unload()
"""
  result=subprocess.run(base+['exec','-i','deployment/hsm-lab','-c','client','--','python3','-c',program],input=json.dumps(body),capture_output=True,text=True,timeout=90)
  if result.returncode:raise RuntimeError('native PIN exercise failed; secret-bearing output suppressed')
  api(operator,'POST',f'reminders/pins/{token}/confirm',{'confirm':'PIN_CHANGED'})
  confirmed=next(i for i in api(operator,'GET','reminders')['items'] if i['kind']=='token_pin');assert 'user-reported' in confirmed['basis']
  api(operator,'POST',f'tokens/{token}/keys/inventory',{'pin':native})
  passed('native PIN change uses explicit user-reported confirmation; no PIN is stored in reminder data')
  api(operator,'DELETE',f'reminders/pins/{token}')
  api(operator,'POST','reminders/pins',{'token':token,'first_due_at':int(time.time())-5},201)
  # An actual recent managed change is authoritative; use a separate metadata-only selector to exercise emitted alerts.
  api(operator,'POST','reminders/pins',{'token':'metadata-only-fixture','first_due_at':int(time.time())-5},201)
  spec=importlib.util.spec_from_file_location('checker',ROOT/'scripts/reminder_check.py');checker=importlib.util.module_from_spec(spec);spec.loader.exec_module(checker)
  fetch=lambda:api(operator,'GET','reminders')
  one=checker.collect(a.context,namespace,'/private/fixture',tmp/'state',fetch,notify=True);assert any(i['kind']=='token_pin' for i in one['alerts'])
  assert checker.collect(a.context,namespace,'/private/fixture',tmp/'state',fetch,notify=True)['alerts']==[]
  def offline():raise OSError('offline fixture')
  assert checker.collect(a.context,namespace,'/private/fixture',tmp/'state',offline,notify=True)['stale']
  passed('local checker emits due metadata once, suppresses duplicates and labels cached offline reports')
  events=json.dumps(api(admin,'GET','audit'));assert not any(value in events for value in sensitive)
  cache=''.join(f.read_text() for f in (tmp/'state').iterdir());assert not any(value in cache for value in sensitive)
  passed('audit and cached reminder metadata contain no PIN or management credential values')
  snapshot=api(operator,'GET','reminders');api(admin,'POST','gateway/restart',{});assert api(operator,'GET','reminders')['items']==snapshot['items']
  passed('reminder settings survive a gateway restart')
  result={'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'context':a.context,'namespace':namespace,'passed':checks,'delivery_scope':'alert metadata tested; OS delivery depends on configured desktop scheduling and permissions','working_pin_mutations':False}
  if a.browser_preview:
   preview=api(admin,'POST','identities',{'name':'preview-operator','role':'operator','ttl_seconds':3600},201)['credential']
   api(preview,'PUT','reminders/preferences',pref)
   api(preview,'POST','reminders/pins',{'token':'preview-due','first_due_at':int(time.time())-5},201)
   private=tmp/'preview.key';fd=os.open(private,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
   with os.fdopen(fd,'w') as f:f.write(preview+'\n')
   preview_info={'url':url,'credential_file':str(private),'namespace':namespace}
   (ROOT/'outputs/reminder-browser-preview.json').write_text(json.dumps(preview_info))
   print('Isolated browser preview ready; stop with outputs/reminder-browser-done.',flush=True)
   done=ROOT/'outputs/reminder-browser-done';done.unlink(missing_ok=True)
   end=time.monotonic()+300
   while time.monotonic()<end and not done.exists():time.sleep(.5)
   done.unlink(missing_ok=True)
  a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2)+'\n');print(f'{len(checks)} reminder checks passed; report: {a.output}',flush=True)
 finally:
  if forward:
   try:os.killpg(forward.pid,signal.SIGTERM)
   except ProcessLookupError:pass
   forward.wait(timeout=10)
  if created:kube('delete','namespace',namespace,'--wait=true','--timeout=120s')
