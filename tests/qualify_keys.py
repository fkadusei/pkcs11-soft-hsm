#!/usr/bin/env python3
"""P2 sign-only qualification on a new, explicitly opted-in private partition."""
import argparse,copy,importlib.util,json,os,secrets,socket,subprocess,tempfile,time,urllib.request,urllib.error,datetime
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('partitions',ROOT/'tests/qualify_partitions.py');old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
NATIVE=r'''
import json,sys,PyKCS11 as P
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa,padding
r=json.loads(sys.stdin.readline());p=P.PyKCS11Lib();p.load('/opt/p11-kit-client.so');slot=next(x for x in p.getSlotList(True) if p.getTokenInfo(x).serialNumber.strip()==r['token']);s=p.openSession(slot,P.CKF_SERIAL_SESSION|P.CKF_RW_SESSION);s.login(r['pin'])
keys=s.findObjects();ids={bytes(s.getAttributeValue(k,[P.CKA_ID])[0]).hex() for k in keys};assert ids==set(r['visible']),'unrelated discovery'
if r.get('rsa'):
 pub=s.findObjects([(P.CKA_ID,bytes.fromhex(r['rsa'])),(P.CKA_CLASS,P.CKO_PUBLIC_KEY)])[0];priv=s.findObjects([(P.CKA_ID,bytes.fromhex(r['rsa'])),(P.CKA_CLASS,P.CKO_PRIVATE_KEY)])[0]
 message=b'P2 independently verified sign-only operation';sig=bytes(s.sign(priv,message,P.Mechanism(P.CKM_SHA256_RSA_PKCS,None)));n,e=s.getAttributeValue(pub,[P.CKA_MODULUS,P.CKA_PUBLIC_EXPONENT]);rsa.RSAPublicNumbers(int.from_bytes(bytes(e),'big'),int.from_bytes(bytes(n),'big')).public_key().verify(sig,message,padding.PKCS1v15(),hashes.SHA256())
 assert s.getAttributeValue(priv,[P.CKA_DECRYPT,P.CKA_UNWRAP])==[False,False]
 assert s.getAttributeValue(priv,[P.CKA_SENSITIVE,P.CKA_EXTRACTABLE,P.CKA_MODIFIABLE,P.CKA_COPYABLE])==[True,False,False,False]
 try:assert s.getAttributeValue(priv,[P.CKA_PRIVATE_EXPONENT])==[None],'private exponent readable'
 except P.PyKCS11Error as error:assert error.value==P.CKR_ATTRIBUTE_SENSITIVE
 for function in [lambda:s.setAttributeValue(priv,[(P.CKA_ID,b'forged')]),lambda:s.setAttributeValue(priv,[(P.CKA_LABEL,'renamed')]),lambda:s.destroyObject(priv),lambda:s.createObject([(P.CKA_CLASS,P.CKO_SECRET_KEY),(P.CKA_KEY_TYPE,P.CKK_AES),(P.CKA_VALUE,b'x'*32),(P.CKA_ID,bytes.fromhex(r['rsa']))]),lambda:s.wrapKey(pub,priv,P.Mechanism(P.CKM_RSA_PKCS,None)),lambda:s.unwrapKey(priv,b'x'*256,[(P.CKA_CLASS,P.CKO_SECRET_KEY),(P.CKA_KEY_TYPE,P.CKK_AES)],P.Mechanism(P.CKM_RSA_PKCS,None)),lambda:s.deriveKey(priv,[(P.CKA_CLASS,P.CKO_SECRET_KEY),(P.CKA_KEY_TYPE,P.CKK_GENERIC_SECRET),(P.CKA_VALUE_LEN,32)],P.ECDH1_DERIVE_Mechanism(b'\x04'+b'\x01'*64))]:
  try:function()
  except P.PyKCS11Error as error:assert error.value==0x1b
  else:raise AssertionError('sign-only lifecycle escaped')
 if r.get('hold'):
  assert s.lib.C_SignInit(s.session,P.Mechanism(P.CKM_SHA256_RSA_PKCS,None).to_native(),priv)==0;assert s.lib.C_SignUpdate(s.session,P.ckbytelist(message))==0;print('READY',flush=True);sys.stdin.readline();assert s.lib.C_SignFinal(s.session,P.ckbytelist())!=0,'stale key lease revived'
s.logout();s.closeSession();p.unload()
if not r.get('hold') and (r.get('mldsa') or r.get('rsa')):
 sys.path.insert(0,'/opt/examples/pqc');from p11 import Client,U,P,template,Error;import ctypes as C;from demo import public_der,openssl
 import tempfile,pathlib
 with Client(r['token'],r['pin'],serial=True) as c:
  assert set(c.mechanisms())=={0x40,0x1d},'P2 mechanism discovery escaped sign-only profile'
  if r.get('rsa'):
   private=c.find(bytes.fromhex(r['rsa']),3);attrs,keep=template([(0x102,bytes.fromhex(r['rsa']))]);copied=U()
   try:c.call('CopyObject',[U,U,P,U,C.POINTER(U)],c.session,private,attrs,len(attrs),C.byref(copied))
   except Error as e:assert e.code==0x1b
   else:raise AssertionError('copy escaped policy')
  if r.get('mldsa'):
   pub,priv=c.find(bytes.fromhex(r['mldsa']),2),c.find(bytes.fromhex(r['mldsa']),3);message=b'P2 ML-DSA proof';signature=c.sign(priv,message)
   with tempfile.TemporaryDirectory() as d:
    root=pathlib.Path(d);(root/'key.der').write_bytes(public_der(c.attribute(pub,0x11),'ML-DSA',65));(root/'message').write_bytes(message);(root/'signature').write_bytes(signature)
    openssl(['pkeyutl','-verify','-rawin','-pubin','-keyform','DER','-inkey',str(root/'key.der'),'-in',str(root/'message'),'-sigfile',str(root/'signature')])
    (root/'message').write_bytes(message+b'changed');openssl(['pkeyutl','-verify','-rawin','-pubin','-keyform','DER','-inkey',str(root/'key.der'),'-in',str(root/'message'),'-sigfile',str(root/'signature')],success=False)
print('PASS native P2 sign-only proof',flush=True)
'''
WRAPPED='import sys\ntry:\n exec('+repr(NATIVE)+')\nexcept Exception as e:\n t=e.__traceback__\n while t.tb_next:t=t.tb_next\n print("SAFE_ERROR",type(e).__name__,t.tb_lineno,getattr(e,"value",None) if isinstance(getattr(e,"value",None),int) else "",flush=True)\n sys.exit(1)\n'
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--context',required=True);p.add_argument('--browser-preview',action='store_true');p.add_argument('--witnessed-recovery',action='store_true');p.add_argument('--hsm-image',default='hsm-lab/server:local');p.add_argument('--client-image',default='hsm-lab/client:local');p.add_argument('--witness-image',default='hsm-lab/witness:local');p.add_argument('--output',type=Path,default=ROOT/'outputs/p2-qualification.json');a=p.parse_args();namespace='hsm-p1-keys-'+secrets.token_hex(4);base=['kubectl','--context',a.context,'-n',namespace];created=False;forward=None;checks=[];sensitive=[];extra_namespaces=[];deployment='hsm-p1-alpha'
 if a.browser_preview and a.witnessed_recovery:p.error('browser preview and witnessed recovery are separate profiles')
 def kube(*args,stdin=None):
  r=subprocess.run(base+list(args),input=stdin,capture_output=True,timeout=180)
  if r.returncode:raise RuntimeError('Kubernetes '+args[0]+' failed; private diagnostics suppressed')
  return r.stdout
 class NoRedirect(urllib.request.HTTPRedirectHandler):
  def redirect_request(self,*args,**kwargs):return None
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect());admin='';url=''
 def api(method,path,body=None,secret=None,expected=200):
  req=urllib.request.Request(url+'/api/v1/'+path,data=None if body is None else json.dumps(body).encode(),method=method,headers={'Authorization':'Bearer '+(secret or admin),'Content-Type':'application/json'})
  try:
   with opener.open(req,timeout=90) as r:status=r.status;raw=r.read()
  except urllib.error.HTTPError as e:status=e.code;raw=e.read()
  if status!=expected:raise RuntimeError(f'{method} {path}: HTTP {status}, expected {expected}; response suppressed')
  return json.loads(raw)
 def native(body,container='client'):
  r=subprocess.run(base+['exec','-i','deployment/'+deployment,'-c',container,'--','python3','-c',WRAPPED],input=json.dumps(body)+'\n',capture_output=True,text=True,timeout=90)
  if r.returncode:raise RuntimeError('native P2 failure '+str([x for x in r.stdout.splitlines() if x.startswith('SAFE_ERROR')]))
 def connect():
  nonlocal url,forward
  if forward and forward.poll() is None:forward.terminate();forward.wait(timeout=10)
  with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
  url=f'http://127.0.0.1:{port}';forward=subprocess.Popen(base+['port-forward','--address','127.0.0.1','service/'+deployment,f'{port}:8080'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  for _ in range(100):
   try:
    with opener.open(url+'/healthz',timeout=1) as r:
     if r.status==200:break
   except OSError:pass
   time.sleep(.2)
  else:raise RuntimeError('P2 connection unavailable')
 def held_sign(body,change):
  child=subprocess.Popen(base+['exec','-i','deployment/'+deployment,'-c','client','--','python3','-c',WRAPPED],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
  try:
   child.stdin.write(json.dumps(dict(body,hold=True,mldsa=None))+'\n');child.stdin.flush();assert child.stdout.readline().strip()=='READY';change();child.stdin.write('finish\n');child.stdin.flush();child.stdin.close();assert child.wait(timeout=30)==0
  finally:
   if child.poll() is None:child.kill();child.wait()
 def passed(label):checks.append(label);print('PASS '+label,flush=True)
 try:
  m=old.renderer.manifest(namespace);m['items']=[x for x in m['items'] if x['kind']=='Namespace' or x['metadata']['name']=='hsm-p1-alpha'];pod=next(x for x in m['items'] if x['kind']=='Deployment')['spec']['template']['spec'];hsm,client=pod['containers'];hsm['image']=a.hsm_image;client['image']=a.client_image;hsm['env'].append({'name':'HSM_KEY_POLICY','value':'sign-only-v1'});next(x for x in hsm['env'] if x['name']=='HSM_APPLICATIONS')['value']='signer,other'
  pod['volumes'] += [{'name':'other','emptyDir':{}},{'name':'other-tmp','emptyDir':{'medium':'Memory'}}];hsm['volumeMounts'].append({'name':'other','mountPath':'/run/gateway/other'});other=copy.deepcopy(client);other['name']='client-other';other['volumeMounts']=[{'name':'other','mountPath':'/run/gateway','readOnly':True},{'name':'other-tmp','mountPath':'/tmp'}];pod['containers'].append(other)
  kube('create','-f','-',stdin=json.dumps(m).encode());created=True;kube('rollout','status','deployment/hsm-p1-alpha','--timeout=120s')
  connect()
  bootstrap=kube('exec','deployment/hsm-p1-alpha','-c','hsm','--','cat','/data/bootstrap-admin.key').decode().strip();sensitive.append(bootstrap);admin=api('POST','identities',{'name':'key-admin','role':'administrator'},secret=bootstrap,expected=201)['credential'];sensitive.append(admin);api('PUT','partition/members/key-admin',{'ttl_seconds':86400})
  users={}
  for name in ('alice','bob'):
   users[name]=api('POST','identities',{'name':name,'role':'operator'},expected=201)['credential'];sensitive.append(users[name]);api('PUT','partition/members/'+name,{'ttl_seconds':86400})
  for app,owner in [('signer','alice'),('other','bob')]:api('PUT','partition/assignments/'+app,{'owner':owner,'ttl_seconds':86400})
  pin=secrets.token_hex(12);sensitive.append(pin);token=api('POST','tokens',{'label':'P2-private-token','pin':pin,'so_pin':secrets.token_hex(12)})['serial']
  rsa_key=api('POST','key-policy/keys',{'token':token,'pin':pin,'owner':'alice','algorithm':'RSA','label':'same-readable-label'},expected=201)
  mldsa=api('POST','key-policy/keys',{'token':token,'pin':pin,'owner':'alice','algorithm':'ML-DSA','label':'same-readable-label'},expected=201)
  unrelated=api('POST','key-policy/keys',{'token':token,'pin':pin,'owner':'bob','algorithm':'RSA','label':'same-readable-label'},expected=201)
  assert len({rsa_key['id'],mldsa['id'],unrelated['id']})==3 and all(k['id']!=k['object_id'] for k in (rsa_key,mldsa,unrelated));passed('server-owned logical identities are distinct from repeated labels and PKCS object selectors')
  for app in ('signer','other'):api('POST','applications',{'name':app,'ttl_seconds':3600},expected=201)
  native({'token':token,'pin':pin,'visible':[]});native({'token':token,'pin':pin,'visible':[]},'client-other')
  api('PUT',f'key-policy/keys/{rsa_key["id"]}/grants/signer',{'ttl_seconds':3600},secret=users['bob'],expected=409)
  api('PUT',f'key-policy/keys/{rsa_key["id"]}/grants/signer',{'ttl_seconds':3600},secret=users['alice']);api('PUT',f'key-policy/keys/{mldsa["id"]}/grants/signer',{'ttl_seconds':3600},secret=users['alice'])
  body={'token':token,'pin':pin,'visible':[rsa_key['object_id'],mldsa['object_id']],'rsa':rsa_key['object_id'],'mldsa':mldsa['object_id']};native(body);native({'token':token,'pin':pin,'visible':[]},'client-other');passed('RSA/ML-DSA signing verifies independently; unrelated objects are hidden even with the same token PIN')
  example=subprocess.run(base+['exec','-i','deployment/'+deployment,'-c','client','--','python3','-c',(ROOT/'examples/key-policy/sign.py').read_text()],input=json.dumps({'token':token,'pin':pin,'object_id':rsa_key['object_id']})+'\n',capture_output=True,text=True,timeout=60);assert example.returncode==0,'documented RSA example failed'
  api('PUT','key-policy/keys/'+('0'*64)+'/grants/signer',{'ttl_seconds':3600},secret=users['alice'],expected=409)
  assert any(e['actor']=='alice:operator' and e['rv']==409 and not e.get('logical_key_id') for e in api('GET','audit',secret=users['alice'])),'unknown-key denial hidden from API audit'
  visible=api('GET','key-policy/keys',secret=users['alice']);assert {k['id'] for k in visible}=={rsa_key['id'],mldsa['id']};api('POST',f'tokens/{token}/keys/{rsa_key["object_id"]}/destroy',{'pin':pin,'confirm':rsa_key['object_id']},secret=users['alice'],expected=422);passed('management discovery is scoped; legacy deletion is denied; unknown-key denials remain visible')
  def revoke_reissue():
   api('DELETE',f'key-policy/keys/{rsa_key["id"]}/grants/signer',secret=users['alice']);api('PUT',f'key-policy/keys/{rsa_key["id"]}/grants/signer',{'ttl_seconds':3600},secret=users['alice'])
  held_sign(body,revoke_reissue)
  native(body);passed('revoke/reissue does not revive an initialized operation; a new initialization is required')
  api('PUT',f'key-policy/keys/{rsa_key["id"]}/grants/other',{'ttl_seconds':3600},secret=users['alice'])
  native({'token':token,'pin':pin,'visible':[rsa_key['object_id']],'rsa':rsa_key['object_id']},'client-other')
  assert {k['id'] for k in api('GET','key-policy/keys',secret=users['bob'])}=={rsa_key['id'],unrelated['id']}
  api('DELETE',f'key-policy/keys/{rsa_key["id"]}/grants/signer',secret=users['bob'],expected=403)
  api('DELETE',f'key-policy/keys/{rsa_key["id"]}/grants/other',secret=users['alice'])
  expiring=api('PUT',f'key-policy/keys/{rsa_key["id"]}/grants/signer',{'ttl_seconds':15},secret=users['alice']);held_sign(body,lambda:time.sleep(max(0,expiring['expires_at']-time.time()+.2)))
  native({'token':token,'pin':pin,'visible':[mldsa['object_id']],'mldsa':mldsa['object_id']})
  api('PUT',f'key-policy/keys/{rsa_key["id"]}/grants/signer',{'ttl_seconds':3600},secret=users['alice']);native(body)
  passed('sharing grants only one selected key; recipients cannot administer it; expired grants hide and deny use')
  api('POST','backups',{'recipient':'invalid'},expected=403)
  api('POST','restores',{'archive':'invalid','identity':'invalid'},expected=403)
  api('PUT',f'key-policy/keys/{unrelated["id"]}/grants/signer',{'ttl_seconds':3600},secret=users['bob'])
  held_sign(dict(body,rsa=unrelated['object_id'],visible=body['visible']+[unrelated['object_id']]),lambda:api('DELETE',f'key-policy/keys/{unrelated["id"]}',secret=users['bob']))
  native(body)
  assert next(k for k in api('GET','key-policy/keys') if k['id']==unrelated['id'])['state']=='retired'
  passed('retirement removes native visibility while preserving objects; token-only restore is rejected')
  before={k['id']:(k['object_id'],k['public_fingerprint'],k['state']) for k in api('GET','key-policy/keys')}
  kube('rollout','restart','deployment/'+deployment);kube('rollout','status','deployment/'+deployment,'--timeout=120s');connect()
  assert {k['id']:(k['object_id'],k['public_fingerprint'],k['state']) for k in api('GET','key-policy/keys')}==before
  for app in ('signer','other'):api('POST','applications',{'name':app,'ttl_seconds':3600},expected=201)
  native(body);passed('persistent logical identities, backend bindings and fingerprints survive pod restart with explicit P1 readmission')
  events=api('GET','audit');assert any(e.get('logical_key_id')==rsa_key['id'] for e in events);assert {e['function'] for e in events if e['rv']==0x1b}>={'C_CopyObject','C_CreateObject','C_WrapKey','C_UnwrapKey','C_DeriveKey','C_SetAttributeValue','C_DestroyObject'};assert not any(secret in json.dumps(events) for secret in sensitive);passed('logical key audit attribution excludes PINs and credential values')
  if a.witnessed_recovery:
   from p2_witnessed_runtime import qualify
   qualify(kube,base,namespace,{'hsm':a.hsm_image,'client':a.client_image,'witness':a.witness_image},admin,users,token,pin,{'rsa':rsa_key['id'],'mldsa':mldsa['id'],'unrelated':unrelated['id']},body,before,WRAPPED,passed,sensitive)
  elif not a.browser_preview:
   spec=importlib.util.spec_from_file_location('recovery',ROOT/'scripts/platform-recovery.py');recovery=importlib.util.module_from_spec(spec);spec.loader.exec_module(recovery)
   def wrapper(*args):
    r=subprocess.run(['python3',str(ROOT/'scripts/platform-recovery.py'),*map(str,args)],capture_output=True,text=True,timeout=480)
    if r.returncode:raise RuntimeError('P2 cold recovery failed: '+r.stderr[-800:])
    return json.loads(r.stdout)
   with tempfile.TemporaryDirectory(prefix='p2-recovery-') as d:
    private=Path(d);private.chmod(0o700)
    recipient=kube('exec','deployment/'+deployment,'-c','client','--','hsmctl','recovery-key','/tmp/p2-identity.key').decode().strip()
    identity=kube('exec','deployment/'+deployment,'-c','client','--','cat','/tmp/p2-identity.key');sensitive.append(identity.decode().strip())
    recovery.save_private(private/'identity.key',identity);recovery.save_private(private/'recipient',(recipient+'\n').encode())
    wrapper('backup','--context',a.context,'--namespace',namespace,'--confirm',namespace,'--deployment',deployment,'--recipient-file',private/'recipient','--output',private/'platform.age','--receipt',private/'backup.json')
    target='hsm-recovery-keys-'+secrets.token_hex(4);extra_namespaces.append(target)
    wrapper('restore','--context',a.context,'--namespace',target,'--confirm',target,'--archive',private/'platform.age','--backup-receipt',private/'backup.json','--identity-file',private/'identity.key','--administrator','key-admin','--credential-output',private/'admin.key','--receipt',private/'restore.json')
    base=['kubectl','--context',a.context,'-n',target];deployment='hsm-lab';old_admin=admin;admin=recovery.private_read(private/'admin.key').decode().strip();sensitive.append(admin);connect()
    api('GET','me',secret=old_admin,expected=401);api('PUT','partition/members/key-admin',{'ttl_seconds':86400});assert api('GET','key-policy')['enabled']
    assert {k['id']:(k['object_id'],k['public_fingerprint'],k['state']) for k in api('GET','key-policy/keys')}==before
    assert all(g['state']=='revoked' for g in api('GET',f'key-policy/keys/{rsa_key["id"]}/grants'))
    # Revoked recipient credentials and memberships require explicit operator recovery.
    # The selected recovered administrator can explicitly take endpoint authority only
    # through the original custody identity, so recover that identity's credential.
    issue=api('POST','identities/alice/credentials/recover',{'ttl_seconds':3600},expected=201);new_alice=issue['credential'];sensitive.append(new_alice);api('POST','credentials/activate',{'issue_id':issue['issue_id']},secret=new_alice)
    api('PUT','partition/members/alice',{'ttl_seconds':86400});api('PUT','partition/assignments/signer',{'owner':'alice','ttl_seconds':86400});api('POST','applications',{'name':'signer','ttl_seconds':3600},expected=201)
    api('PUT',f'key-policy/keys/{rsa_key["id"]}/grants/signer',{'ttl_seconds':3600});api('PUT',f'key-policy/keys/{mldsa["id"]}/grants/signer',{'ttl_seconds':3600});native(body)
    passed('full cold recovery preserves keys, registry and retirement; revokes archived credentials and key grants; explicit authority reissue restores verified signing')
  result={'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'context':a.context,'passed':checks,'working_lab_mutated':False,'scope':'P2 RSA-2048/ML-DSA-65 sign-only prototype; witnessed strict recovery' if a.witnessed_recovery else 'P2 RSA-2048/ML-DSA-65 sign-only prototype; fresh P1 store; lifecycle default-deny; host administrators trusted'}
  if a.browser_preview:
   with tempfile.TemporaryDirectory(prefix='p2-browser-') as d:
    path=Path(d)/'admin.key';fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,'w') as f:f.write(admin)
    Path('outputs/p2-browser.json').write_text(json.dumps({'url':url,'credential_file':str(path),'namespace':namespace}));print('P2 browser fixture ready.',flush=True);deadline=time.monotonic()+480
    while time.monotonic()<deadline and not Path('outputs/p2-browser-done').exists():time.sleep(1)
  target=ROOT/'outputs/p2-browser-qualification.json' if a.browser_preview else a.output
  target.parent.mkdir(parents=True,exist_ok=True);target.write_text(json.dumps(result,indent=2)+'\n');print(str(len(checks))+' P2 groups passed',flush=True)
 finally:
  if forward and forward.poll() is None:forward.terminate();forward.wait(timeout=10)
  for owned in ([namespace] if created else [])+extra_namespaces:
   subprocess.run(['kubectl','--context',a.context,'delete','namespace',owned,'--wait=false'],capture_output=True,timeout=60)
if __name__=='__main__':main()
