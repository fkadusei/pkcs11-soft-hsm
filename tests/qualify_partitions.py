#!/usr/bin/env python3
"""Qualify P1 admission in two private disposable partitions. Never mounts working lab state."""
import argparse,datetime,importlib.util,json,os,secrets,signal,socket,subprocess,tempfile,time,urllib.request,urllib.error
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('partition_lab',ROOT/'scripts/partition_lab.py');renderer=importlib.util.module_from_spec(spec);spec.loader.exec_module(renderer)

NATIVE_SOURCE=r'''
import json,sys,time,pathlib,PyKCS11 as P
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa,padding
r=json.loads(sys.stdin.readline());p=P.PyKCS11Lib();p.load('/opt/p11-kit-client.so')
slots=p.getSlotList(True);tokens={p.getTokenInfo(x).serialNumber.strip():x for x in slots if p.getTokenInfo(x).flags&P.CKF_TOKEN_INITIALIZED}
assert r['token'] in tokens and r.get('foreign','not-a-token') not in tokens
assert not pathlib.Path('/data').exists() and not pathlib.Path('/run/private/policy.sock').exists() and not pathlib.Path('/opt/softhsm').exists()
s=p.openSession(tokens[r['token']],P.CKF_SERIAL_SESSION|P.CKF_RW_SESSION);s.login(r['pin'])
if r.get('foreign_id'):assert not s.findObjects([(P.CKA_ID,bytes.fromhex(r['foreign_id']))])
pub,priv=s.generateKeyPair([(P.CKA_TOKEN,False),(P.CKA_VERIFY,True),(P.CKA_MODULUS_BITS,2048),(P.CKA_PUBLIC_EXPONENT,(1,0,1))],[(P.CKA_TOKEN,False),(P.CKA_SIGN,True)],P.Mechanism(P.CKM_RSA_PKCS_KEY_PAIR_GEN,None))
assert s.getAttributeValue(priv,[P.CKA_SENSITIVE,P.CKA_EXTRACTABLE])==[True,False]
message=b'partition proof';sig=bytes(s.sign(priv,message,P.Mechanism(P.CKM_SHA256_RSA_PKCS,None)));n,e=s.getAttributeValue(pub,[P.CKA_MODULUS,P.CKA_PUBLIC_EXPONENT]);key=rsa.RSAPublicNumbers(int.from_bytes(bytes(e),'big'),int.from_bytes(bytes(n),'big')).public_key();key.verify(sig,message,padding.PKCS1v15(),hashes.SHA256())
if r.get('mode') in ('expire','revoke'):
 assert s.lib.C_SignInit(s.session,P.Mechanism(P.CKM_SHA256_RSA_PKCS,None).to_native(),priv)==0
 assert s.lib.C_SignUpdate(s.session,P.ckbytelist(b'pending'))==0
 print('READY',flush=True)
 if r['mode']=='expire':time.sleep(6)
 else:sys.stdin.readline()
 assert s.lib.C_SignFinal(s.session,P.ckbytelist())!=0,'stale operation completed'
else:
 invalid=P.CK_OBJECT_HANDLE(s);invalid.assign(0xfffffffe)
 assert s.lib.C_SignInit(s.session,P.Mechanism(P.CKM_SHA256_RSA_PKCS,None).to_native(),invalid)!=0
try:s.logout();s.closeSession();p.unload()
except P.PyKCS11Error:pass
print('PASS native partition proof',flush=True)
'''

NATIVE = 'import sys\ntry:\n exec('+repr(NATIVE_SOURCE)+')\nexcept Exception as e:\n t=e.__traceback__\n while t.tb_next:t=t.tb_next\n print("SAFE_ERROR",type(e).__name__,t.tb_lineno,getattr(e,"value",None) if isinstance(getattr(e,"value",None),int) else "",flush=True)\n sys.exit(1)\n'

def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--context',required=True);parser.add_argument('--crypto-regression',action='store_true');parser.add_argument('--output',type=Path,default=ROOT/'outputs/partition-qualification.json');a=parser.parse_args()
 namespace='hsm-p1-qualification-'+secrets.token_hex(4);base=['kubectl','--context',a.context,'-n',namespace];created=False;forwards=[];checks=[];sensitive=[];start=time.monotonic()
 def kube(*args,stdin=None):
  r=subprocess.run(base+list(args),input=stdin,capture_output=True,timeout=180)
  if r.returncode:raise RuntimeError('Kubernetes command failed: '+args[0]+'; output suppressed')
  return r.stdout
 class NoRedirect(urllib.request.HTTPRedirectHandler):
  def redirect_request(self,*args,**kwargs):return None
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
 urls={};admins={};tokens={};pins={};keys={}
 def api(part,secret,method,path,body=None,expected=200):
  req=urllib.request.Request(urls[part]+'/api/v1/'+path,data=None if body is None else json.dumps(body).encode(),method=method,headers={'Authorization':'Bearer '+secret,'Content-Type':'application/json'})
  try:
   with opener.open(req,timeout=90) as response:status=response.status;raw=response.read()
  except urllib.error.HTTPError as e:status=e.code;raw=e.read()
  if status!=expected:raise RuntimeError(f'{part} {path}: HTTP {status}, expected {expected}; response suppressed')
  return json.loads(raw)
 def admit(part,ttl=3600):return api(part,admins[part],'POST','applications',{'name':'signer','ttl_seconds':ttl},201)
 def native(part,body,ok=True):
  r=subprocess.run(base+['exec','-i','deployment/hsm-p1-'+part,'-c','client','--','python3','-c',NATIVE],input=json.dumps(body)+'\n',text=True,capture_output=True,timeout=90)
  if (r.returncode==0)!=ok:raise RuntimeError('native '+part+' result unexpected: '+str([line for line in r.stdout.splitlines() if line.startswith('SAFE_ERROR')]))
  return r
 def passed(label):checks.append(label);print('PASS '+label,flush=True)
 try:
  if kube('get','namespace',namespace,'--ignore-not-found').strip():raise RuntimeError('namespace already exists')
  kube('create','-f','-',stdin=json.dumps(renderer.manifest(namespace)).encode());created=True
  for part in ('alpha','beta'):
   deployment='deployment/hsm-p1-'+part;kube('rollout','status',deployment,'--timeout=120s')
   with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
   urls[part]=f'http://127.0.0.1:{port}'
   forward=subprocess.Popen(base+['port-forward','--address','127.0.0.1','service/hsm-p1-'+part,f'{port}:8080'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True);forwards.append(forward)
   for _ in range(100):
    try:
     with opener.open(urls[part]+'/healthz',timeout=1) as r:
      if r.status==200:break
    except OSError:pass
    time.sleep(.2)
   else:raise RuntimeError('prototype loopback forward unavailable')
   admins[part]=kube('exec',deployment,'-c','hsm','--','cat','/data/bootstrap-admin.key').decode().strip();sensitive.append(admins[part]);pins[part]=secrets.token_hex(12);sensitive.append(pins[part])
   api(part,admins[part],'PUT','partition/members/admin',{'ttl_seconds':86400})
   owner=api(part,admins[part],'POST','identities',{'name':'application-owner','role':'operator'},201)['credential'];sensitive.append(owner)
   api(part,admins[part],'PUT','partition/members/application-owner',{'ttl_seconds':86400})
   api(part,admins[part],'PUT','partition/assignments/signer',{'owner':'application-owner','ttl_seconds':86400})
   tokens[part]=api(part,admins[part],'POST','tokens',{'label':'partition-'+part,'pin':pins[part],'so_pin':secrets.token_hex(12)})['serial']
   keys[part]=api(part,admins[part],'POST',f'tokens/{tokens[part]}/keys',{'label':'persistent-proof','pin':pins[part],'algorithm':'RSA','bits':2048})['id']
   assert api(part,admins[part],'GET','applications')['applications']==[]
   native(part,{'token':tokens[part],'pin':pins[part]},ok=False)
   admit(part)
  passed('two private stores start without a broad endpoint; native calls require explicit admission')
  for part,foreign in (('alpha','beta'),('beta','alpha')):
   own={'token':tokens[part],'pin':pins[part],'foreign':tokens[foreign],'foreign_id':keys[foreign]}
   native(part,own)
   inventory=api(part,admins[part],'GET','tokens');assert tokens[foreign] not in json.dumps(inventory)
   api(part,admins[foreign],'GET','tokens',expected=401)
   api(part,admins[part],'POST',f'tokens/{tokens[foreign]}/keys/inventory',{'pin':pins[foreign]},422)
   api(part,admins[part],'POST','applications',{'name':'unknown','ttl_seconds':60},403)
   api(part,admins[part],'POST','applications',{'name':'signer','ttl_seconds':0},409)
  passed('cross-partition discovery, object-ID use and management credential reuse denied; protected RSA results independently verified')
  operator=api('alpha',admins['alpha'],'POST','identities',{'name':'partition-operator','role':'operator'},201)['credential'];sensitive.append(operator)
  api('alpha',operator,'POST','applications',{'name':'signer','ttl_seconds':60},403)
  # A trusted-platform test process has no controller admission, even if it forges labels.
  env=['env','HSM_MODULE=/opt/hsm/libhsm-gateway.so','HSM_ENGINE=/opt/softhsm/lib/softhsm/libsofthsm2.so','HSM_POLICY_SOCKET=/run/private/policy.sock','SOFTHSM2_CONF=/data/softhsm2.conf','HSM_CALLER=application','HSM_PARTITION=alpha','HSM_APPLICATION=signer','HSM_ADMISSION='+'0'*64,'hsm-server','worker']
  result=json.loads(kube('exec','-i','deployment/hsm-p1-alpha','-c','hsm','--',*env,stdin=b'{"action":"tokens"}'))
  assert result.get('error')
  passed('operator cannot admit workers; forged application metadata and unregistered process rejected')
  # Exercise the guide's hsmctl request workflow with an ephemeral private file.
  cli_program="""import json,sys,tempfile,pathlib,os,subprocess
r=json.load(sys.stdin)
with tempfile.TemporaryDirectory() as directory:
 path=pathlib.Path(directory)/'credential';fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
 with os.fdopen(fd,'w') as f:f.write(r['credential'])
 for method,route,body in [('GET','/api/v1/applications',None),('DELETE','/api/v1/applications/signer',None),('POST','/api/v1/applications',{'name':'signer','ttl_seconds':3600})]:
  args=['hsmctl','--token-file',str(path),'request',method,route]+(['-'] if body is not None else [])
  result=subprocess.run(args,input=None if body is None else json.dumps(body),capture_output=True,text=True)
  assert result.returncode==0,'CLI request rejected'
print('PASS private-file CLI admission workflow')
"""
  kube('exec','-i','deployment/hsm-p1-alpha','-c','client','--','python3','-c',cli_program,stdin=json.dumps({'credential':admins['alpha']}).encode())
  passed('documented CLI list, revoke and admit requests work with an ephemeral private credential file')
  # Revoke an already initialized multipart operation, then try to finalize it.
  body={'token':tokens['alpha'],'pin':pins['alpha'],'mode':'revoke'}
  child=subprocess.Popen(base+['exec','-i','deployment/hsm-p1-alpha','-c','client','--','python3','-c',NATIVE],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
  try:
   child.stdin.write(json.dumps(body)+'\n');child.stdin.flush()
   assert child.stdout.readline().strip()=='READY'
   api('alpha',admins['alpha'],'DELETE','applications/signer')
   child.stdin.write('finish\n');child.stdin.flush();child.stdin.close()
   if child.wait(timeout=30)!=0:raise RuntimeError('revoked multipart check failed')
  finally:
   if child.poll() is None:child.kill();child.wait()
  native('alpha',{'token':tokens['alpha'],'pin':pins['alpha']},ok=False)
  admit('alpha',5);native('alpha',{'token':tokens['alpha'],'pin':pins['alpha'],'mode':'expire'})
  assert api('alpha',admins['alpha'],'GET','applications')['applications'][0]['state']=='expired'
  admit('alpha')
  passed('revocation and expiry block new calls and finalization of previously initialized operations; readmission is explicit')
  api('alpha',admins['alpha'],'PUT','exercises',{'audit_unavailable':True})
  try:native('alpha',{'token':tokens['alpha'],'pin':pins['alpha']},ok=False)
  finally:api('alpha',admins['alpha'],'PUT','exercises',{})
  api('alpha',admins['alpha'],'POST','gateway/restart',{})
  native('alpha',{'token':tokens['alpha'],'pin':pins['alpha']},ok=False)
  assert api('alpha',admins['alpha'],'GET','applications')['applications'][0]['state']=='revoked'
  admit('alpha');native('alpha',{'token':tokens['alpha'],'pin':pins['alpha']})
  passed('audit outage fails closed; maintenance invalidates grants without losing persistent keys')
  events=api('alpha',admins['alpha'],'GET','audit')
  assert any(e['actor'].startswith('partition:alpha:application:signer:grant:') and e['function']=='C_Sign' for e in events)
  assert not any(value in json.dumps(events) for value in sensitive)
  passed('native audit attributes partition/application and excludes credentials and PINs')
  recipient=kube('exec','deployment/hsm-p1-alpha','-c','client','--','hsmctl','recovery-key','/tmp/partition-recovery.key').decode().strip()
  recovery=kube('exec','deployment/hsm-p1-alpha','-c','client','--','cat','/tmp/partition-recovery.key').decode().strip();sensitive.append(recovery)
  archive=api('alpha',admins['alpha'],'POST','backups',{'recipient':recipient})['archive'];admit('alpha')
  api('beta',admins['beta'],'POST','restores',{'archive':archive,'identity':recovery,'confirm':'RESTORE'},422)
  assert any(k['id']==keys['beta'] for k in api('beta',admins['beta'],'POST',"tokens/"+tokens["beta"]+"/keys/inventory",{'pin':pins['beta']}))
  passed('authenticated backup from another partition is rejected before replacing live state')
  if a.crypto_regression:
   for script in ('qualify.py','qualify_pqc.py'):
    r=kube('exec','-i','deployment/hsm-p1-alpha','-c','client','--','env','HSM_TEST_APPLICATION=signer','python3','/opt/tests/'+script,stdin=admins['alpha'].encode())
    (ROOT/'outputs'/('partition-'+script+'.log')).write_bytes(r)
   passed('full classical and PQC groups including encrypted backup/restore pass in partition mode with explicit test readmission')
  # Unlink only the disposable broker endpoint, demonstrate no bypass, then recover via full pod restart.
  kube('exec','deployment/hsm-p1-beta','-c','hsm','--','rm','/run/private/policy.sock')
  native('beta',{'token':tokens['beta'],'pin':pins['beta']},ok=False)
  kube('rollout','restart','deployment/hsm-p1-beta');kube('rollout','status','deployment/hsm-p1-beta','--timeout=120s')
  # The former pod's port-forward ends; replace only this owned forward.
  old=forwards[1];old.terminate();old.wait(timeout=10)
  port=int(urls['beta'].rsplit(':',1)[1]);forwards[1]=subprocess.Popen(base+['port-forward','--address','127.0.0.1','service/hsm-p1-beta',f'{port}:8080'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
  for _ in range(60):
   try:
    if api('beta',admins['beta'],'GET','applications')['applications'][0]['state']=='revoked':break
   except OSError:pass
   time.sleep(.3)
  else:raise RuntimeError('partition did not recover')
  native('beta',{'token':tokens['beta'],'pin':pins['beta']},ok=False);admit('beta');native('beta',{'token':tokens['beta'],'pin':pins['beta']})
  passed('policy endpoint outage has no engine fallback; full restart preserves objects and requires fresh application admission')
  result={'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'context':a.context,'namespace':namespace,'passed':checks,'elapsed_seconds':round(time.monotonic()-start,2),'working_lab_mutated':False,'scope':'P1 feasibility prototype; per-partition authority databases, deployment-issued socket capabilities; no central membership, per-key ACL or remote native authentication claim'}
  a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2)+'\n')
  print(f'{len(checks)} partition acceptance groups passed',flush=True)
 finally:
  for child in forwards:
   if child.poll() is None:child.terminate();child.wait(timeout=10)
  if created:kube('delete','namespace',namespace,'--wait=false')
if __name__=='__main__':main()
