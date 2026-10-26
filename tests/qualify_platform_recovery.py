#!/usr/bin/env python3
"""Rehearse full-platform recovery on fresh legacy and P1 Kubernetes storage only."""
import argparse,copy,datetime,importlib.util,json,os,secrets,signal,socket,subprocess,tempfile,time,urllib.request,urllib.error
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('platform_recovery',ROOT/'scripts/platform-recovery.py');helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)

PROOF=r'''
import base64,hashlib,json,os,sys,tempfile,pathlib,PyKCS11 as P
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa,ec,padding,utils
r=json.loads(sys.stdin.readline());p=P.PyKCS11Lib();p.load('/opt/p11-kit-client.so');slot=next(x for x in p.getSlotList(True) if p.getTokenInfo(x).serialNumber.strip()==r['token']);s=p.openSession(slot,P.CKF_SERIAL_SESSION|P.CKF_RW_SESSION);s.login(r['pin']);message=b'complete platform continuity';result={'public':{}}
def find(name,klass):return s.findObjects([(P.CKA_ID,bytes.fromhex(r['keys'][name])),(P.CKA_CLASS,klass)])[0]
for name in ('RSA','EC'):
 pub,priv=find(name,P.CKO_PUBLIC_KEY),find(name,P.CKO_PRIVATE_KEY)
 assert s.getAttributeValue(priv,[P.CKA_SENSITIVE,P.CKA_EXTRACTABLE])==[True,False]
 if name=='RSA':
  n,e=s.getAttributeValue(pub,[P.CKA_MODULUS,P.CKA_PUBLIC_EXPONENT]);public=rsa.RSAPublicNumbers(int.from_bytes(bytes(e),'big'),int.from_bytes(bytes(n),'big')).public_key();sig=bytes(s.sign(priv,message,P.Mechanism(P.CKM_SHA256_RSA_PKCS,None)));public.verify(sig,message,padding.PKCS1v15(),hashes.SHA256())
  try:public.verify(sig,message+b'changed',padding.PKCS1v15(),hashes.SHA256())
  except InvalidSignature:pass
  else:raise AssertionError('modified RSA message accepted')
 else:
  point=bytes(s.getAttributeValue(pub,[P.CKA_EC_POINT])[0])[2:];public=ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),point);digest=hashlib.sha256(message).digest();raw=bytes(s.sign(priv,digest,P.Mechanism(P.CKM_ECDSA,None)));n=len(raw)//2;public.verify(utils.encode_dss_signature(int.from_bytes(raw[:n],'big'),int.from_bytes(raw[n:],'big')),digest,ec.ECDSA(utils.Prehashed(hashes.SHA256())))
 result['public'][name]=hashlib.sha256(public.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
aes=find('AES',P.CKO_SECRET_KEY);mac=find('HMAC',P.CKO_SECRET_KEY)
for key in (aes,mac):assert s.getAttributeValue(key,[P.CKA_SENSITIVE,P.CKA_EXTRACTABLE])==[True,False]
result['hmac']=bytes(s.sign(mac,message,P.Mechanism(P.CKM_SHA256_HMAC,None))).hex()
if r.get('previous'):
 nonce=bytes.fromhex(r['previous']['nonce']);cipher=bytes.fromhex(r['previous']['cipher'])
 assert bytes(s.decrypt(aes,cipher,P.AES_GCM_Mechanism(nonce,b'platform',128)))==message
 try:s.decrypt(aes,cipher[:-1]+bytes([cipher[-1]^1]),P.AES_GCM_Mechanism(nonce,b'platform',128))
 except P.PyKCS11Error:pass
 else:raise AssertionError('modified GCM data accepted')
 result['nonce']=nonce.hex();result['cipher']=cipher.hex()
else:
 nonce=os.urandom(12);result['nonce']=nonce.hex();result['cipher']=bytes(s.encrypt(aes,message,P.AES_GCM_Mechanism(nonce,b'platform',128))).hex()
s.logout();s.closeSession();p.unload()
sys.path.insert(0,'/opt/examples/pqc');from p11 import Client;from demo import signing,protected,kem
with Client(r['token'],r['pin'],serial=True) as c:
 pair=(c.find(bytes.fromhex(r['keys']['ML-DSA']),2),c.find(bytes.fromhex(r['keys']['ML-DSA']),3));protected(c,pair[1]);signing(c,65,pair);result['public']['ML-DSA']=hashlib.sha256(c.attribute(pair[0],0x11)).hexdigest()
 pub,priv=c.find(bytes.fromhex(r['keys']['ML-KEM']),2),c.find(bytes.fromhex(r['keys']['ML-KEM']),3);protected(c,priv);result['public']['ML-KEM']=hashlib.sha256(c.attribute(pub,0x11)).hexdigest()
 if r.get('previous'):
  ct=bytes.fromhex(r['previous']['kem_cipher']);key=c.decapsulate(priv,ct)
 else:ct,key=c.encapsulate(pub)
 result['kem_cipher']=ct.hex();result['kem_confirmation']=c.sign(key,message,0x251).hex();protected(c,key)
 if r.get('previous'):assert result==r['previous'],'key continuity differs'
 kem(c,768,(pub,priv))
print(json.dumps(result),flush=True)
'''
PROOF_WRAPPED='import sys\ntry:\n exec('+repr(PROOF)+')\nexcept Exception as e:\n t=e.__traceback__\n while t.tb_next:t=t.tb_next\n print("SAFE_ERROR",type(e).__name__,t.tb_lineno,getattr(e,"value",None) if isinstance(getattr(e,"value",None),int) else "",flush=True)\n sys.exit(1)\n'
LOCKOUT=r'''
import json,sys,PyKCS11 as P
r=json.load(sys.stdin);p=P.PyKCS11Lib();p.load('/opt/p11-kit-client.so');slot=next(x for x in p.getSlotList(True) if p.getTokenInfo(x).serialNumber.strip()==r['token']);s=p.openSession(slot,P.CKF_SERIAL_SESSION|P.CKF_RW_SESSION)
for _ in range(r['failures']):
 try:s.login('incorrect-fixture-pin')
 except P.PyKCS11Error as e:assert e.value==P.CKR_PIN_INCORRECT
 else:raise AssertionError('incorrect PIN accepted')
if r.get('locked'):
 try:s.login(r['pin'])
 except P.PyKCS11Error as e:assert e.value==P.CKR_PIN_LOCKED
 else:raise AssertionError('restored lockout was lost')
s.closeSession();p.unload();print('PASS persisted lockout')
'''

def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--context',required=True);parser.add_argument('--output',type=Path,default=ROOT/'outputs/platform-recovery-qualification.json');a=parser.parse_args();checks=[];namespaces=[];forwards=[];sensitive=[]
 class NoRedirect(urllib.request.HTTPRedirectHandler):
  def redirect_request(self,*args,**kwargs):return None
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
 def kube(namespace,*args,stdin=None):
  result=subprocess.run(['kubectl','--context',a.context,'-n',namespace,*args],input=stdin,capture_output=True,timeout=240)
  if result.returncode:raise RuntimeError('Kubernetes '+args[0]+' failed; private output suppressed')
  return result.stdout
 def connect(namespace):
  with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
  child=subprocess.Popen(['kubectl','--context',a.context,'-n',namespace,'port-forward','--address','127.0.0.1','service/hsm-lab',f'{port}:8080'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True);forwards.append(child);url=f'http://127.0.0.1:{port}'
  for _ in range(100):
   try:
    with opener.open(url+'/healthz',timeout=1) as r:
     if r.status==200:return url
   except OSError:pass
   time.sleep(.2)
  raise RuntimeError('Recovery lab connection unavailable')
 def api(url,secret,method,path,body=None,expected=200,cookie=None,session=False):
  headers={'Content-Type':'application/json'}
  if secret:headers['Authorization']='Bearer '+secret
  if cookie:headers['Cookie']=cookie
  if session:headers['Origin']=url
  req=urllib.request.Request(url+'/api/v1/'+path,data=None if body is None else json.dumps(body).encode(),method=method,headers=headers)
  try:
   with opener.open(req,timeout=90) as res:status=res.status;raw=res.read();response_headers=res.headers
  except urllib.error.HTTPError as e:status=e.code;raw=e.read();response_headers=e.headers
  if status!=expected:raise RuntimeError(f'{method} {path}: HTTP {status} expected {expected}; response suppressed')
  return response_headers.get('Set-Cookie').split(';')[0] if session else json.loads(raw)
 def native(namespace,program,body,success=True):
  r=subprocess.run(['kubectl','--context',a.context,'-n',namespace,'exec','-i','deployment/hsm-lab','-c','client','--','python3','-c',program],input=json.dumps(body)+'\n',text=True,capture_output=True,timeout=120)
  if (r.returncode==0)!=success:raise RuntimeError('Native proof failed: '+str([v for v in r.stdout.splitlines() if v.startswith('SAFE_ERROR')]))
  return r.stdout
 def passed(mode,label):checks.append(mode+': '+label);print('PASS '+checks[-1],flush=True)
 def wrapper(*args):
  r=subprocess.run(['python3',str(ROOT/'scripts/platform-recovery.py'),*map(str,args)],capture_output=True,text=True,timeout=480)
  if r.returncode:raise RuntimeError('Recovery wrapper failed: '+r.stderr[-1200:])
  return json.loads(r.stdout)
 try:
  parsed=subprocess.run(['kubectl','--context',a.context,'create','--dry-run=client','--validate=false','-f',str(ROOT/'deploy/kubernetes.yaml'),'-o','json'],capture_output=True,check=True,timeout=60);stock=helper.decode_resources(parsed.stdout)
  with tempfile.TemporaryDirectory(prefix='hsm-platform-') as temporary:
   private=Path(temporary);private.chmod(0o700)
   for mode in ('legacy','partition'):
    suffix=secrets.token_hex(4);source='hsm-platform-qualification-'+suffix;target='hsm-recovery-qualification-'+suffix;namespaces.append(source)
    fixture=copy.deepcopy(stock)
    for item in fixture['items']:
     if item['kind']=='Namespace':item['metadata']['name']=source
     else:item['metadata']['namespace']=source
    if mode=='partition':
     resources=helper.recovered_resources(stock,source,{'partition':'alpha','applications':['signer']});fixture['items']=[item for item in fixture['items'] if item['kind'] in ('Namespace','PersistentVolumeClaim')]+resources['items']
    kube(source,'create','-f','-',stdin=json.dumps(fixture).encode());kube(source,'rollout','status','deployment/hsm-lab','--timeout=120s');url=connect(source)
    data='/data' if mode=='legacy' else '/data/recovered';bootstrap=kube(source,'exec','deployment/hsm-lab','-c','hsm','--','cat',data+'/bootstrap-admin.key').decode().strip();sensitive.append(bootstrap)
    admin=api(url,bootstrap,'POST','identities',{'name':'recovery-admin','role':'administrator'},201)['credential'];operator=api(url,admin,'POST','identities',{'name':'recovery-operator','role':'operator'},201)['credential'];sensitive.extend([admin,operator])
    if mode=='partition':api(url,admin,'PUT','partition/members/recovery-admin',{'ttl_seconds':86400})
    api(url,admin,'POST','onboarding/complete',{'retire_bootstrap':True});api(url,bootstrap,'GET','me',expected=401)
    pending=api(url,admin,'POST','credentials/rotate',{},201);sensitive.append(pending['credential'])
    cookie=api(url,None,'POST','session',{'token':admin},session=True);sensitive.append(cookie.split('=',1)[1])
    pin=secrets.token_hex(12);newpin=secrets.token_hex(12);so=secrets.token_hex(12);sensitive.extend([pin,newpin,so])
    token=api(url,admin,'POST','tokens',{'label':'full-platform-proof','pin':pin,'so_pin':so})['serial'];api(url,admin,'POST',f'tokens/{token}/pin',{'pin':pin,'new_pin':newpin});pin=newpin
    lockedpin=secrets.token_hex(12);sensitive.append(lockedpin);locked=api(url,admin,'POST','tokens',{'label':'lockout-proof','pin':lockedpin,'so_pin':so})['serial']
    keys={}
    for algorithm,parameters in [('RSA',{'bits':2048}),('EC',{'bits':256}),('AES',{'bits':256}),('HMAC',{'bits':256}),('ML-DSA',{'parameter_set':'65'}),('ML-KEM',{'parameter_set':'768'})]:keys[algorithm]=api(url,admin,'POST',f'tokens/{token}/keys',{'pin':pin,'label':'recover-'+algorithm,'algorithm':algorithm,**parameters})['id']
    if mode=='partition':
     api(url,admin,'PUT','partition/assignments/signer',{'owner':'recovery-admin','ttl_seconds':86400})
     api(url,admin,'POST','applications',{'name':'signer','ttl_seconds':3600},201)
    body={'token':token,'pin':pin,'keys':keys};before=json.loads(native(source,PROOF_WRAPPED,body).splitlines()[-1]);inventory=api(url,admin,'POST',f'tokens/{token}/keys/inventory',{'pin':pin})
    native(source,LOCKOUT,{'token':locked,'pin':lockedpin,'failures':1})
    preferences={'enabled':True,'credential_enabled':True,'interval_days':30,'warning_days':7};api(url,admin,'PUT','reminders/preferences',preferences);api(url,admin,'POST','reminders/pins',{'token':token},201);pin_before=next(v for v in api(url,admin,'GET','reminders')['items'] if v['kind']=='token_pin')
    api(url,admin,'PUT','labs/platform-recovery-proof',{})
    old_event=next(e for e in api(url,admin,'GET','audit') if e['status']=='completed')
    refusal=subprocess.run(['kubectl','--context',a.context,'-n',source,'exec','deployment/hsm-lab','-c','hsm','--','hsm-server','platform-backup','--data-dir',data,'--recipient','invalid','--output','/tmp/refused.age'],capture_output=True,text=True,timeout=30)
    # Generate recovery material privately in disposable memory, then save it outside the checkout.
    recipient=kube(source,'exec','deployment/hsm-lab','-c','client','--','hsmctl','recovery-key','/tmp/platform-identity.key').decode().strip();identity=kube(source,'exec','deployment/hsm-lab','-c','client','--','cat','/tmp/platform-identity.key');sensitive.append(identity.decode().strip())
    prefix=private/mode;prefix.mkdir(mode=0o700);identity_path=prefix/'identity.key';recipient_path=prefix/'recipient';archive=prefix/'platform.age';receipt=prefix/'backup.json';helper.save_private(identity_path,identity);helper.save_private(recipient_path,(recipient+'\n').encode())
    refusal=subprocess.run(['kubectl','--context',a.context,'-n',source,'exec','deployment/hsm-lab','-c','hsm','--','hsm-server','platform-backup','--data-dir',data,'--recipient',recipient,'--output','/tmp/refused.age'],capture_output=True,text=True,timeout=30)
    assert refusal.returncode and 'data store is in use' in refusal.stderr
    passed(mode,'online full backup is refused by the exclusive data lock')
    pvc=json.loads(kube(source,'get','pvc','hsm-data','-o','json'))['metadata']['uid']
    wrapper('backup','--context',a.context,'--namespace',source,'--confirm',source,'--recipient-file',recipient_path,'--output',archive,'--receipt',receipt)
    url=connect(source);api(url,admin,'GET','me');api(url,None,'GET','me',cookie=cookie)
    assert json.loads(kube(source,'get','pvc','hsm-data','-o','json'))['metadata']['uid']==pvc
    passed(mode,'encrypted full snapshot exported; original PVC and individual access preserved after restart')
    output=prefix/'restored-admin.key';restore_receipt=prefix/'restored.json';namespaces.append(target)
    wrapper('restore','--context',a.context,'--namespace',target,'--confirm',target,'--archive',archive,'--backup-receipt',receipt,'--identity-file',identity_path,'--administrator','recovery-admin','--credential-output',output,'--receipt',restore_receipt)
    recovered=helper.private_read(output).decode().strip();sensitive.append(recovered);restored=connect(target);meta=api(restored,recovered,'GET','credentials');assert meta['role']=='administrator' and meta['name']=='recovery-admin'
    for secret in (bootstrap,admin,operator):api(restored,secret,'GET','me',expected=401)
    api(restored,None,'GET','me',cookie=cookie,expected=401);api(restored,pending['credential'],'POST','credentials/activate',{'issue_id':pending['issue_id']},401)
    identities=api(restored,recovered,'GET','identities');assert next(v for v in identities if v['name']=='recovery-operator')['status']=='revoked';assert next(v for v in identities if v['name']=='admin')['status']=='revoked'
    passed(mode,'fresh recovery administrator authenticates; archived credentials, bootstrap, cookie and pending issue cannot authenticate')
    if mode=='partition':
     assert all(m['state']=='revoked' for m in api(restored,recovered,'GET','partition/members'))
     api(restored,recovered,'PUT','partition/members/recovery-admin',{'ttl_seconds':86400})
    history=api(restored,recovered,'GET','audit');assert any(e['id']==old_event['id'] and e['function']==old_event['function'] and e['status']==old_event['status'] for e in history);assert any(e['function']=='platform:cold-restore' for e in history)
    saved=json.loads(receipt.read_text());new=json.loads(restore_receipt.read_text());assert saved['manifest']['audit_through']==new['snapshot_audit_through']
    if mode=='partition':
     assert new['partition_uid']==saved['manifest']['partition_uid'];assert api(restored,recovered,'GET','applications')['applications'][0]['state']=='revoked'
     native(target,PROOF_WRAPPED,body,success=False);api(restored,recovered,'PUT','partition/assignments/signer',{'owner':'recovery-admin','ttl_seconds':86400});api(restored,recovered,'POST','applications',{'name':'signer','ttl_seconds':3600},201)
     passed(mode,'partition UID and application configuration restored; native access requires fresh explicit admission')
    actual=api(restored,recovered,'POST',f'tokens/{token}/keys/inventory',{'pin':pin})
    shape=lambda values:sorted((v['id'],v['class'],v['type'],v['sensitive'],v['extractable'],v.get('parameter_set')) for v in values)
    assert shape(actual)==shape(inventory)
    native(target,PROOF_WRAPPED,dict(body,previous=before));passed(mode,'RSA, EC, AES, HMAC, ML-DSA and ML-KEM keys retain attributes and pass continuity/independent verification')
    restored_pin=next(v for v in api(restored,recovered,'GET','reminders')['items'] if v['kind']=='token_pin');assert restored_pin==pin_before
    assert 'platform-recovery-proof' in api(restored,recovered,'GET','labs')
    native(target,LOCKOUT,{'token':locked,'pin':lockedpin,'failures':4,'locked':True});passed(mode,'PIN timestamps, reminder preferences, learning progress and persistent lockout survive recovery')
    history=api(restored,recovered,'GET','audit');assert not any(secret in json.dumps(history) for secret in sensitive)
    passed(mode,'archived audit boundary retained with explicit recovery evidence; secret material absent from audit')
    # Corruption fails before even creating a new target; an existing live target is never replaced.
    changed=bytearray(archive.read_bytes());changed[-1]^=1
    for path,raw in [('/tmp/corrupted-platform.age',changed),('/tmp/platform-test-identity.key',identity)]:kube(target,'exec','-i','deployment/hsm-lab','-c','hsm','--','sh','-c','umask 077; cat > "$1"','upload',path,stdin=bytes(raw))
    for target_dir in ('/tmp/refused-platform','/data/recovered'):
     r=subprocess.run(['kubectl','--context',a.context,'-n',target,'exec','deployment/hsm-lab','-c','hsm','--','hsm-server','platform-restore','--archive','/tmp/corrupted-platform.age','--identity-file','/tmp/platform-test-identity.key','--target-dir',target_dir,'--administrator','recovery-admin','--credential-output','/tmp/refused-platform.key','--confirm','RESTORE_PLATFORM'],capture_output=True,timeout=60);assert r.returncode
    api(restored,recovered,'GET','me');assert shape(api(restored,recovered,'POST',f'tokens/{token}/keys/inventory',{'pin':pin}))==shape(inventory)
    passed(mode,'corrupted archives and existing target stores are rejected without replacing recovered state')
    for path in prefix.iterdir():assert path.stat().st_mode&0o077==0
   result={'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'context':a.context,'passed':checks,'working_lab_mutated':False,'scope':'Cold recovery into new private legacy and P1 stores; six representative algorithm profiles; source credentials/PVC preserved; historical credentials invalidated only in recovered stores'}
   a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2)+'\n');print(str(len(checks))+' platform recovery acceptance groups passed',flush=True)
 finally:
  for forward in forwards:
   if forward.poll() is None:forward.terminate();forward.wait(timeout=10)
  for namespace in namespaces:
   subprocess.run(['kubectl','--context',a.context,'delete','namespace',namespace,'--ignore-not-found','--wait=false'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60)
if __name__=='__main__':main()
