#!/usr/bin/env python3
"""Qualify P1 witnessed enrollment and cold recovery in a private kind cluster.

All stores, witnesses, keys, PINs and credentials are synthetic. Working-lab
continuity reads are opt-in and never enroll or restore its source or witness.
"""
import argparse,base64,copy,datetime,hashlib,io,json,os,re,secrets,signal,socket,subprocess,sys,tarfile,tempfile,time,urllib.request,urllib.error
from pathlib import Path
import qualify_witness_recovery as common
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import partition_lab
import qualify_platform_recovery as platform_proof
import qualify_partitions as partition_proof
ROOT=Path(__file__).resolve().parents[1]
PARTS=('alpha','beta')
class QualificationError(Exception):pass
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*a,**kw):return None

def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--hsm-image',default='hsm-lab/server:p1-witness-qualification');parser.add_argument('--client-image',default='hsm-lab/client:local');parser.add_argument('--witness-image',default='hsm-lab/witness:recovery-qualification');parser.add_argument('--node-image',default='kindest/node:v1.36.1');parser.add_argument('--working-context');parser.add_argument('--working-staging',type=Path);parser.add_argument('--output',type=Path,default=ROOT/'outputs/p1-witness-recovery-qualification.json');a=parser.parse_args()
 if bool(a.working_context)!=bool(a.working_staging):parser.error('working continuity requires both explicit context and staging reference')
 os.umask(0o077);checks=[];forwards={};before=None;owned=False;intent=False;name='hsm-p1-wr-'+secrets.token_hex(4);ns=name;original=common.current_context();sensitive=[];source_files=[Path(__file__).resolve(),ROOT/'internal/control/audit_partition.go',ROOT/'internal/control/audit_platform.go',ROOT/'internal/control/audit_adoption.go',ROOT/'internal/control/platform.go',ROOT/'internal/control/platform_restore.go',ROOT/'internal/control/partitions.go',ROOT/'cmd/hsm-server/main.go',ROOT/'cmd/hsm-server/audit_commands.go',ROOT/'tests/qualify_platform_recovery.py',ROOT/'tests/qualify_partitions.py',ROOT/'scripts/partition_lab.py',ROOT/'Dockerfile',ROOT/'go.mod',ROOT/'go.sum'];inventory={str(p.relative_to(ROOT)):common.digest(p) for p in source_files}
 receipt={'version':1,'profile':'p1-witnessed-recovery-v1','verdict':'FAIL','checks':checks,'scope':'synthetic independent P1 partitions and original per-partition witness streams; no P2','working_lab_modified':False,'live_enrollment_performed':False,'off_device_custody_confirmed':False,'trust_boundary':'local shared host/cluster administrators remain trusted','started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'source_inventory':inventory}
 def passed(label):checks.append(label);print('PASS '+label,flush=True)
 def interrupted(signum,frame):raise QualificationError('qualification interrupted')
 signal.signal(signal.SIGINT,interrupted);signal.signal(signal.SIGTERM,interrupted)
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
 with tempfile.TemporaryDirectory(prefix='hsm-p1-witness-') as temporary:
  d=Path(temporary);d.chmod(0o700);env={**os.environ,'KUBECONFIG':str(d/'kubeconfig')};base=['kubectl','--kubeconfig',d/'kubeconfig','--context','kind-'+name,'--request-timeout=20s','-n',ns]
  def k(*args,body=None,check=True,timeout=180):return common.run(base+list(args),body=body,check=check,timeout=timeout,env=env)
  def obj(*args):return json.loads(k(*args,'-o','json').stdout)
  def create(value):k('create','-f','-',body=json.dumps(value).encode())
  def forward(key,resource,port):
   old=forwards.pop(key,None)
   if old and old[0].poll() is None:old[0].terminate();old[0].wait(timeout=5)
   with socket.socket() as s:s.bind(('127.0.0.1',0));local=s.getsockname()[1]
   process=subprocess.Popen(list(map(str,base+['port-forward','--address','127.0.0.1',resource,f'{local}:{port}'])),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=env);forwards[key]=(process,local);return local
  def connect(key,deployment):
   port=forward(key,'service/'+deployment,8080);url=f'http://127.0.0.1:{port}'
   for _ in range(100):
    try:
     with opener.open(url+'/healthz',timeout=1) as r:
      if r.status==200:return url
    except OSError:pass
    time.sleep(.2)
   raise QualificationError('owned management endpoint not ready')
  def api(url,key,method,path,body=None,expected=200,cookie=None,want_cookie=False):
   headers={'Content-Type':'application/json'}
   if key:headers['Authorization']='Bearer '+key
   if cookie:headers['Cookie']=cookie
   if want_cookie:headers['Origin']=url
   req=urllib.request.Request(url+'/api/v1/'+path,data=json.dumps(body).encode() if body is not None else None,method=method,headers=headers)
   try:r=opener.open(req,timeout=90)
   except urllib.error.HTTPError as e:r=e
   with r:
    raw=r.read();code=r.status;cookie_value=r.headers.get('Set-Cookie','').split(';')[0]
   if code!=expected:raise QualificationError(f'fixture API {method} {path.split("/")[0]} status {code} expected {expected}; body suppressed')
   if want_cookie:return cookie_value
   return json.loads(raw) if raw else None
  def native(deployment,program,body,success=True):
   p=k('exec','-i','deployment/'+deployment,'-c','client','--','python3','-c',program,body=(json.dumps(body)+'\n').encode(),check=False,timeout=180)
   if (p.returncode==0)!=success:
    safe=[line for line in p.stdout.decode(errors='replace').splitlines() if line.startswith('SAFE_ERROR')]
    receipt['native_error']=safe[:1];raise QualificationError('native partition proof failed; only bounded error class/code retained')
   return p.stdout
  def proof(deployment,body,previous=None):
   data=dict(body)
   if previous:data['previous']=previous
   return json.loads(native(deployment,platform_proof.PROOF_WRAPPED,data).splitlines()[-1])
  def secret(label,files):create({'apiVersion':'v1','kind':'Secret','metadata':{'name':label},'type':'Opaque','data':{n:base64.b64encode(v).decode() for n,v in files.items()}})
  sc={'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'capabilities':{'drop':['ALL']}}
  podsc={'runAsNonRoot':True,'runAsUser':10001,'runAsGroup':10001,'fsGroup':10001,'seccompProfile':{'type':'RuntimeDefault'}}
  def helper(part):
   h='offline-'+part
   mounts=[{'name':'source','mountPath':'/data'},{'name':'custody','mountPath':'/recovery'},{'name':'target','mountPath':'/restored'},{'name':'trust','mountPath':'/bootstrap','readOnly':True},{'name':'other-trust','mountPath':'/foreign','readOnly':True},{'name':'private-trust','mountPath':'/run/witness'},{'name':'tmp','mountPath':'/tmp'}]
   init={'name':'prepare-trust','image':a.hsm_image,'imagePullPolicy':'Never','command':['sh','-c'],'args':['umask 077; cp /bootstrap/config.json /bootstrap/writer.key /bootstrap/ca.pem /run/witness/; chmod 600 /run/witness/*'],'securityContext':sc,'volumeMounts':mounts}
   containers=[{'name':'offline','image':a.hsm_image,'imagePullPolicy':'Never','command':['sleep','infinity'],'securityContext':sc,'volumeMounts':mounts,'resources':{'requests':{'cpu':'50m','memory':'64Mi'},'limits':{'cpu':'2','memory':'512Mi'}}},{'name':'inspector','image':a.client_image,'imagePullPolicy':'Never','command':['sleep','infinity'],'securityContext':sc,'volumeMounts':mounts,'resources':{'requests':{'cpu':'25m','memory':'32Mi'},'limits':{'cpu':'1','memory':'256Mi'}}}]
   other='beta' if part=='alpha' else 'alpha'
   create({'apiVersion':'v1','kind':'Pod','metadata':{'name':h,'labels':{'role':'offline-'+part}},'spec':{'serviceAccountName':'qualification','automountServiceAccountToken':False,'enableServiceLinks':False,'terminationGracePeriodSeconds':1,'securityContext':podsc,'initContainers':[init],'containers':containers,'volumes':[{'name':'source','persistentVolumeClaim':{'claimName':'hsm-p1-'+part}},{'name':'custody','persistentVolumeClaim':{'claimName':'custody-'+part}},{'name':'target','persistentVolumeClaim':{'claimName':'recovered-'+part}},{'name':'trust','secret':{'secretName':'client-'+part,'defaultMode':0o440}},{'name':'other-trust','secret':{'secretName':'client-'+other,'defaultMode':0o440}},{'name':'private-trust','emptyDir':{'medium':'Memory'}},{'name':'tmp','emptyDir':{'medium':'Memory'}}]}})
   k('wait','--for=condition=Ready','pod/'+h,'--timeout=120s');return h
  def offline(h,*args,ok=True):
   result=k('exec',h,'-c','offline','--','hsm-server',*args,check=False,timeout=180)
   if ok and result.returncode:
    # Retain only source-defined static error labels, never raw private CLI output.
    patterns={'connection refused','context deadline exceeded','i/o timeout','no such host','no space left on device','permission denied','database is locked','signal: killed'}
    for folder in ('internal/control','internal/auditlog'):
     for path in (ROOT/folder).glob('*.go'):
      if not path.name.endswith('_test.go'):patterns.update(re.findall(r'errors\.New\("([^"\n]+)"\)',path.read_text()))
    stderr=result.stderr.decode(errors='replace')
    receipt['offline_failure']={'operation':args[0],'exit_code':result.returncode,'error_labels':sorted(p for p in patterns if p in stderr)[:8]}
    raise QualificationError('owned offline command failed; source-defined error labels retained, private output suppressed')
   return result
  def witness_ready(h,part):
   # Pod/TCP readiness does not prove this caller's DNS/policy/TLS path has
   # converged after an outage. Retry only a read, never a recovery mutation.
   deadline=time.monotonic()+45
   while time.monotonic()<deadline:
    result=k('exec',h,'-c','offline','--','hsm-audit','--head','--witness-config','/run/witness/config.json',check=False,timeout=10)
    if not result.returncode:
     receipt.setdefault('authenticated_post_outage_witness_ready',[]).append(part)
     return
    time.sleep(.5)
   raise QualificationError('original authenticated witness path did not become ready after fixture outage; restore not attempted')
  def stopped(part):
   dep='hsm-p1-'+part;k('scale','deployment/'+dep,'--replicas=0');k('wait','--for=delete','pod','-l','app='+dep,'--timeout=120s')
  def resumed(part):
   dep='hsm-p1-'+part;k('scale','deployment/'+dep,'--replicas=1');k('rollout','status','deployment/'+dep,'--timeout=120s');return connect(part,dep)
  def export_verify(part,url,admin,label):
   path=d/(label+'.jsonl');req=urllib.request.Request(url+'/api/v1/audit/export',headers={'Authorization':'Bearer '+admin})
   with opener.open(req,timeout=90) as r:content=r.read()
   common.save(path,content);cp=d/(label+'.checkpoint.json');r=common.run([d/'hsm-audit','--witness-config',d/(part+'-observer.json'),'--input',path,'--checkpoint-output',cp]);result=json.loads(r.stdout)
   if result['verdict']!='PASS' or not result['fresh_witness_head']:raise QualificationError('independent journal verification failed')
   if any(value in content.decode() for value in sensitive):raise QualificationError('secret found in fixture journal')
   return result
  try:
   if a.working_context:before,_=common.source_guard(a.working_context,a.working_staging)
   for binary in ('hsm-witness','hsm-audit'):common.run(['go','build','-trimpath','-o',d/binary,'./cmd/'+binary])
   if name in common.run(['kind','get','clusters']).stdout.decode().split():raise QualificationError('random fixture name already exists')
   intent=True
   common.run(['kind','create','cluster','--name',name,'--image',a.node_image,'--kubeconfig',d/'kubeconfig','--wait','120s'],env=env,timeout=240);owned=True;intent=True
   common.run(['kind','load','docker-image',a.hsm_image,a.client_image,a.witness_image,'--name',name],env=env,timeout=240)
   receipt['images']=[{'reference':v,'id':common.run(['docker','image','inspect',v,'--format','{{.Id}}']).stdout.decode().strip()} for v in (a.hsm_image,a.client_image,a.witness_image)]
   stock=partition_lab.manifest(ns);create(stock['items'][0]);create({'apiVersion':'v1','kind':'ServiceAccount','metadata':{'name':'qualification'},'automountServiceAccountToken':False})
   configs={};observers={};identities={}
   for part in PARTS:
    identity=d/(part+'-identity');common.run([d/'hsm-witness','init','--directory',identity]);identities[part]=identity;stream=(identity/'stream.id').read_text().strip();pin=(identity/'public.key').read_text().strip();cert=d/(part+'.crt');tlskey=d/(part+'.key')
    common.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',tlskey,'-out',cert,'-days','2','-subj','/CN=witness-'+part,'-addext',f'subjectAltName=DNS:witness-{part},DNS:witness-{part}.{ns}.svc,IP:127.0.0.1']);tlskey.chmod(0o600)
    config={'url':f'https://witness-{part}:8443','stream':stream,'public_key':pin,'credential_file':'/run/witness/writer.key','ca_file':'/run/witness/ca.pem','timeout_ms':1500};configs[part]=config
    secret('client-'+part,{'config.json':json.dumps(config).encode(),'writer.key':(identity/'writer.key').read_bytes(),'ca.pem':cert.read_bytes()})
    secret('identity-'+part,{**{n:(identity/n).read_bytes() for n in ('signing.seed','reader.key','writer.key','public.key','stream.id')},'tls.crt':cert.read_bytes(),'tls.key':tlskey.read_bytes()})
    for claim in ('witness-'+part,'custody-'+part,'recovered-'+part):create({'apiVersion':'v1','kind':'PersistentVolumeClaim','metadata':{'name':claim},'spec':{'accessModes':['ReadWriteOnce'],'resources':{'requests':{'storage':'256Mi'}}}})
    mounts=[{'name':'data','mountPath':'/state'},{'name':'bootstrap','mountPath':'/bootstrap','readOnly':True}]
    init={'name':'init','image':a.witness_image,'imagePullPolicy':'Never','command':['sh','-c'],'args':['umask 077; mkdir -p /state/identity; for n in signing.seed reader.key writer.key public.key stream.id; do test -e /state/identity/$n || cp /bootstrap/$n /state/identity/$n; done; chmod 600 /state/identity/*'],'securityContext':sc,'volumeMounts':mounts}
    container={'name':'witness','image':a.witness_image,'imagePullPolicy':'Never','args':['serve','--directory','/state/identity','--listen',':8443','--tls-cert','/bootstrap/tls.crt','--tls-key','/bootstrap/tls.key'],'securityContext':sc,'volumeMounts':mounts,'resources':{'requests':{'cpu':'25m','memory':'32Mi'},'limits':{'cpu':'500m','memory':'256Mi'}},'readinessProbe':{'tcpSocket':{'port':8443},'periodSeconds':1}}
    create({'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':'witness-'+part},'spec':{'replicas':1,'strategy':{'type':'Recreate'},'selector':{'matchLabels':{'app':'witness-'+part}},'template':{'metadata':{'labels':{'app':'witness-'+part}},'spec':{'serviceAccountName':'qualification','automountServiceAccountToken':False,'securityContext':podsc,'initContainers':[init],'containers':[container],'volumes':[{'name':'data','persistentVolumeClaim':{'claimName':'witness-'+part}},{'name':'bootstrap','secret':{'secretName':'identity-'+part,'defaultMode':0o440}}]}}}})
    create({'apiVersion':'v1','kind':'Service','metadata':{'name':'witness-'+part},'spec':{'selector':{'app':'witness-'+part},'ports':[{'port':8443,'targetPort':8443}]}})
    k('rollout','status','deployment/witness-'+part,'--timeout=120s')
    port=forward('witness-'+part,'service/witness-'+part,8443);observer={**config,'url':f'https://127.0.0.1:{port}','credential_file':str(identity/'reader.key'),'ca_file':str(cert)};observers[part]=observer;common.save(d/(part+'-observer.json'),observer)
   for item in stock['items'][1:]:
    item=copy.deepcopy(item);part='alpha' if item['metadata']['name'].endswith('alpha') else 'beta'
    if item['kind']=='Deployment':
     pod=item['spec']['template']['spec'];pod['serviceAccountName']='qualification';pod['enableServiceLinks']=False
     pod['containers'][0]['image']=a.hsm_image;pod['containers'][1]['image']=a.client_image
     pod['volumes'] += [{'name':'witness-bootstrap','secret':{'secretName':'client-'+part,'defaultMode':0o440}},{'name':'witness-config','emptyDir':{'medium':'Memory'}}]
     mounts=[{'name':'witness-bootstrap','mountPath':'/bootstrap','readOnly':True},{'name':'witness-config','mountPath':'/run/witness'}];pod['containers'][0]['volumeMounts'].append(mounts[1])
     pod['initContainers']=[{'name':'copy-witness-config','image':a.hsm_image,'imagePullPolicy':'Never','command':['sh','-c'],'args':['umask 077; cp /bootstrap/* /run/witness/; chmod 600 /run/witness/*'],'securityContext':sc,'volumeMounts':mounts}]
    if item['kind']=='NetworkPolicy':
     item['spec']['egress']=[{'to':[{'podSelector':{'matchLabels':{'app':'witness-'+part}}}],'ports':[{'protocol':'TCP','port':8443}]},{'to':[{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'kube-system'}},'podSelector':{'matchLabels':{'k8s-app':'kube-dns'}}}],'ports':[{'protocol':'UDP','port':53},{'protocol':'TCP','port':53}]}]
    create(item)
   source={};bodies={};proofs={};inventories={};manifests={};fresh={};restored_urls={};uids={}
   for part in PARTS:
    dep='hsm-p1-'+part;k('rollout','status','deployment/'+dep,'--timeout=120s');url=connect(part,dep);bootstrap=k('exec','deployment/'+dep,'-c','hsm','--','cat','/data/bootstrap-admin.key').stdout.decode().strip();admin=api(url,bootstrap,'POST','identities',{'name':'realm-admin','role':'administrator','ttl_seconds':86400},201)['credential'];operator=api(url,admin,'POST','identities',{'name':'realm-owner','role':'operator','ttl_seconds':86400},201)['credential'];sensitive +=[bootstrap,admin,operator]
    api(url,admin,'PUT','partition/members/realm-admin',{'ttl_seconds':86400});api(url,admin,'PUT','partition/members/realm-owner',{'ttl_seconds':86400});api(url,admin,'PUT','partition/assignments/signer',{'owner':'realm-owner','ttl_seconds':86400});api(url,admin,'POST','onboarding/complete',{'retire_bootstrap':True});cookie=api(url,None,'POST','session',{'token':admin},want_cookie=True)
    pin=secrets.token_hex(12);so=secrets.token_hex(12);sensitive +=[pin,so,cookie.split('=',1)[1]];token=api(url,admin,'POST','tokens',{'label':'realm-'+part,'pin':pin,'so_pin':so})['serial'];keys={}
    for algorithm,params in [('RSA',{'bits':2048}),('EC',{'bits':256}),('AES',{'bits':256}),('HMAC',{'bits':256}),('ML-DSA',{'parameter_set':'65'}),('ML-KEM',{'parameter_set':'768'})]:keys[algorithm]=api(url,admin,'POST',f'tokens/{token}/keys',{'pin':pin,'label':'realm-'+algorithm,'algorithm':algorithm,**params})['id']
    lockedpin=secrets.token_hex(12);sensitive.append(lockedpin);locked=api(url,admin,'POST','tokens',{'label':'lockout-'+part,'pin':lockedpin,'so_pin':so})['serial'];api(url,admin,'POST','applications',{'name':'signer','ttl_seconds':3600},201)
    body={'token':token,'pin':pin,'keys':keys};before_proof=proof(dep,body);native(dep,platform_proof.LOCKOUT,{'token':locked,'pin':lockedpin,'failures':1});inventories[part]=api(url,admin,'POST',f'tokens/{token}/keys/inventory',{'pin':pin});pinmeta=api(url,admin,'POST','reminders/pins',{'token':token},201);uid=api(url,admin,'GET','partition')['partition_uid'];uids[part]=uid
    source[part]={'url':url,'admin':admin,'operator':operator,'bootstrap':bootstrap,'cookie':cookie,'locked':locked,'lockedpin':lockedpin,'pinmeta':pinmeta};bodies[part]=body;proofs[part]=before_proof
   for part,other in (('alpha','beta'),('beta','alpha')):
    native('hsm-p1-'+part,partition_proof.NATIVE,{'token':bodies[part]['token'],'pin':bodies[part]['pin'],'foreign':bodies[other]['token'],'foreign_id':bodies[other]['keys']['RSA']})
    api(source[part]['url'],source[other]['admin'],'GET','me',expected=401)
   passed('two synthetic P1 realms retain independent stores, credentials and application sockets; foreign token/object identifiers and credentials cannot cross the boundary')
   for part in PARTS:
    stopped(part);h=helper(part);offline(h,'audit-inspect','--data-dir','/data','--witness-config','/run/witness/config.json','--output','/recovery/enrollment.json')
    plan=json.loads(k('exec',h,'-c','inspector','--','cat','/recovery/enrollment.json').stdout)
    if plan['version']!=2 or plan['partition']!=part or plan['partition_uid']!=uids[part] or plan['applications']!=['signer']:raise QualificationError('reviewed P1 enrollment binding missing')
    offline(h,'audit-enroll','--data-dir','/data','--witness-config','/run/witness/config.json','--plan-file','/recovery/enrollment.json','--output','/recovery/enrolled.json','--confirm','ENROLL_WITNESSED_AUDIT')
    k('delete','pod',h,'--wait=true','--timeout=60s');k('set','env','deployment/hsm-p1-'+part,'HSM_AUDIT_WITNESS_CONFIG=/run/witness/config.json');source[part]['url']=resumed(part);api(source[part]['url'],source[part]['admin'],'POST','applications',{'name':'signer','ttl_seconds':3600},201);proof('hsm-p1-'+part,bodies[part],proofs[part]);verification=export_verify(part,source[part]['url'],source[part]['admin'],part+'-enrolled')
    if verification['legacy_baseline_records']<1:raise QualificationError('legacy baseline assurance not preserved')
   passed('offline version-2 enrollment binds each original ID/UID/application set to a separate witness, preserves existing cryptographic operation and labels legacy history as baseline')
   for part in PARTS:
    stopped(part);h=helper(part);recipient=k('exec',h,'-c','inspector','--','hsmctl','recovery-key','/recovery/identity.key').stdout.decode().strip()
    manifest=json.loads(offline(h,'platform-backup','--data-dir','/data','--recipient',recipient,'--output','/recovery/platform.age','--witness-config','/run/witness/config.json','--journal-output','/recovery/backup.jsonl').stdout);manifests[part]=manifest
    if manifest['format']!=2 or manifest['partition']!=part or manifest['partition_uid']!=uids[part] or manifest['applications']!=['signer']:raise QualificationError('witnessed P1 snapshot lost identity')
    k('delete','pod',h,'--wait=true','--timeout=60s');source[part]['url']=resumed(part);api(source[part]['url'],source[part]['admin'],'POST','applications',{'name':'signer','ttl_seconds':3600},201);proof('hsm-p1-'+part,bodies[part],proofs[part])
   passed('quiesced format-2 encrypted backups retain immutable partition UIDs/application configuration, publication records and representative protected keys; source restart needs fresh native admission')
   for part,other in (('alpha','beta'),('beta','alpha')):
    stopped(part);h=helper(part);offline(h,'audit-export','--data-dir','/data','--output','/recovery/latest.jsonl','--witness-config','/run/witness/config.json')
    k('exec',h,'-c','inspector','--','python3','-c',"from pathlib import Path;import json;p=Path('/recovery/foreign');p.mkdir(mode=0o700);[(p/n).write_bytes((Path('/foreign')/n).read_bytes()) for n in ('config.json','writer.key','ca.pem')];[(p/n).chmod(0o600) for n in ('config.json','writer.key','ca.pem')];c=json.loads((p/'config.json').read_bytes());c['credential_file']=str(p/'writer.key');c['ca_file']=str(p/'ca.pem');(p/'config.json').write_text(json.dumps(c))")
    def restore(target,partition=part,uid=None,journal='/recovery/latest.jsonl',config='/run/witness/config.json',archive='/recovery/platform.age',ok=False):
     receipt['recovery_case']={'realm':part,'case':target.rsplit('/',1)[-1]}
     args=['platform-restore','--archive',archive,'--identity-file','/recovery/identity.key','--audit-journal',journal,'--target-dir',target,'--administrator','realm-admin','--credential-output','/recovery/new-admin.key','--witness-config',config,'--confirm','RESTORE_PLATFORM']
     if partition:args+=['--partition',partition,'--partition-uid',uid or uids[part]]
     return offline(h,*args,ok=ok)
    for label,kwargs in [('missing-binding',{'partition':''}),('wrong-partition',{'partition':other,'uid':uids[other]}),('wrong-uid',{'uid':uids[other]}),('wrong-witness',{'config':'/recovery/foreign/config.json'}),('missing-journal',{'journal':'/recovery/missing.jsonl'}),('stale-journal',{'journal':'/recovery/backup.jsonl'})]:
     target='/restored/rejected-'+label;p=restore(target,**kwargs)
     if not p.returncode:raise QualificationError('invalid P1 recovery evidence admitted: '+label)
     k('exec',h,'-c','inspector','--','python3','-c',"import sys;from pathlib import Path;assert not Path(sys.argv[1]).exists();assert not Path('/recovery/new-admin.key').exists()",target)
    k('scale','deployment/witness-'+part,'--replicas=0');k('wait','--for=delete','pod','-l','app=witness-'+part,'--timeout=60s')
    if not restore('/restored/rejected-outage').returncode:raise QualificationError('unavailable witness accepted')
    k('scale','deployment/witness-'+part,'--replicas=1');k('rollout','status','deployment/witness-'+part,'--timeout=120s');port=forward('witness-'+part,'service/witness-'+part,8443);observers[part]['url']=f'https://127.0.0.1:{port}';(d/(part+'-observer.json')).write_text(json.dumps(observers[part]));(d/(part+'-observer.json')).chmod(0o600)
    witness_ready(h,part)
    result=json.loads(restore('/restored/instance',ok=True).stdout)
    if result['partition_uid']!=uids[part] or result['partition']!=part or not result['grants_revoked']:raise QualificationError('recovered receipt differs from reviewed realm')
    fresh[part]=k('exec',h,'-c','inspector','--','cat','/recovery/new-admin.key').stdout.decode().strip();sensitive.append(fresh[part]);k('delete','pod',h,'--wait=true','--timeout=60s')
    # Publish a distinct recovered endpoint on only the new target claim.
    original_dep=obj('get','deployment','hsm-p1-'+part);rest=copy.deepcopy(original_dep);rest['metadata']={'name':'recovered-'+part};rest.pop('status',None);rest['spec']['replicas']=1;rest['spec']['selector']['matchLabels']={'app':'recovered-'+part};rest['spec']['template']['metadata']['labels']={'app':'recovered-'+part};pod=rest['spec']['template']['spec'];hsm=pod['containers'][0];hsm['env'].append({'name':'HSM_DATA','value':'/data/instance'})
    next(v for v in pod['volumes'] if v['name']=='data')['persistentVolumeClaim']['claimName']='recovered-'+part
    create(rest);create({'apiVersion':'v1','kind':'Service','metadata':{'name':'recovered-'+part},'spec':{'selector':{'app':'recovered-'+part},'ports':[{'port':8080,'targetPort':8080}]}})
    # The recovered endpoint gets the original stream egress permission, and no other realm's witness.
    create({'apiVersion':'networking.k8s.io/v1','kind':'NetworkPolicy','metadata':{'name':'recovered-'+part},'spec':{'podSelector':{'matchLabels':{'app':'recovered-'+part}},'policyTypes':['Ingress','Egress'],'ingress':[],'egress':[{'to':[{'podSelector':{'matchLabels':{'app':'witness-'+part}}}],'ports':[{'protocol':'TCP','port':8443}]},{'to':[{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'kube-system'}},'podSelector':{'matchLabels':{'k8s-app':'kube-dns'}}}],'ports':[{'protocol':'UDP','port':53},{'protocol':'TCP','port':53}]}]}})
    k('rollout','status','deployment/recovered-'+part,'--timeout=120s');url=connect('recovered-'+part,'recovered-'+part);restored_urls[part]=url
    api(url,fresh[part],'GET','me')
    for old in (source[part]['bootstrap'],source[part]['admin'],source[part]['operator']):api(url,old,'GET','me',expected=401)
    api(url,None,'GET','me',cookie=source[part]['cookie'],expected=401)
    if any(m['state']!='revoked' for m in api(url,fresh[part],'GET','partition/members')) or any(x['state']!='revoked' for x in api(url,fresh[part],'GET','partition/assignments')):raise QualificationError('archived partition authority revived')
    native('recovered-'+part,platform_proof.PROOF_WRAPPED,bodies[part],success=False)
    api(url,fresh[part],'PUT','partition/members/realm-admin',{'ttl_seconds':86400});api(url,fresh[part],'POST',f'tokens/{bodies[part]["token"]}/keys/inventory',{'pin':bodies[part]['pin']})
    api(url,fresh[part],'PUT','partition/assignments/signer',{'owner':'realm-admin','ttl_seconds':3600},409)
    issue=api(url,fresh[part],'POST','identities/realm-owner/credentials/recover',{'ttl_seconds':3600},201);sensitive.append(issue['credential'])
    api(url,issue['credential'],'POST','credentials/activate',{'issue_id':issue['issue_id']})
    api(url,fresh[part],'PUT','partition/members/realm-owner',{'ttl_seconds':3600})
    api(url,fresh[part],'PUT','partition/assignments/signer',{'owner':'realm-owner','ttl_seconds':3600});api(url,fresh[part],'POST','applications',{'name':'signer','ttl_seconds':3600},201)
    proof('recovered-'+part,bodies[part],proofs[part]);native('recovered-'+part,platform_proof.LOCKOUT,{'token':source[part]['locked'],'pin':source[part]['lockedpin'],'failures':4,'locked':True})
    after=api(url,fresh[part],'POST',f'tokens/{bodies[part]["token"]}/keys/inventory',{'pin':bodies[part]['pin']});shape=lambda keys:sorted((x['id'],x['class'],x['type'],x['sensitive'],x['extractable'],x.get('parameter_set')) for x in keys)
    if shape(after)!=shape(inventories[part]):raise QualificationError('protected key attributes changed during recovery')
    export_verify(part,url,fresh[part],part+'-recovered')
    # Only the obsolete fixture source is fenced; original working services are never addressed.
    k('scale','deployment/hsm-p1-'+part,'--replicas=1')
    for _ in range(60):
     pods=obj('get','pods','-l','app=hsm-p1-'+part)['items']
     if pods and any(c.get('lastState',{}).get('terminated',{}).get('exitCode',0)!=0 or c.get('state',{}).get('waiting',{}).get('reason')=='CrashLoopBackOff' for c in pods[0].get('status',{}).get('containerStatuses',[]) if c['name']=='hsm'):break
     time.sleep(.5)
    else:raise QualificationError('obsolete partition writer was not fenced at startup')
    k('scale','deployment/hsm-p1-'+part,'--replicas=0');passed(part+': wrong/missing realm, witness, journal and outage evidence reject before access; recovered identity/keys/PIN/lockout survive with fresh explicit membership/admission and stale source fencing')
   for part,other in (('alpha','beta'),('beta','alpha')):
    native('recovered-'+part,partition_proof.NATIVE,{'token':bodies[part]['token'],'pin':bodies[part]['pin'],'foreign':bodies[other]['token'],'foreign_id':bodies[other]['keys']['RSA']})
    api(restored_urls[part],fresh[other],'GET','me',expected=401)
   passed('both recovered realms retain cross-partition native and management denial even with valid foreign credentials/PINs and known object identifiers')
   # A recovered process restart retains data and witness binding but requires renewed native admission.
   for part in PARTS:
    dep='recovered-'+part;old_pvc=obj('get','pvc','recovered-'+part)['metadata']['uid'];k('rollout','restart','deployment/'+dep);k('rollout','status','deployment/'+dep,'--timeout=120s');url=connect(dep,dep);restored_urls[part]=url
    if obj('get','pvc','recovered-'+part)['metadata']['uid']!=old_pvc:raise QualificationError('recovered PVC replaced')
    native(dep,platform_proof.PROOF_WRAPPED,bodies[part],success=False);api(url,fresh[part],'POST','applications',{'name':'signer','ttl_seconds':3600},201);proof(dep,bodies[part],proofs[part]);export_verify(part,url,fresh[part],part+'-restart')
   passed('recovered process restart preserves immutable realms, protected-key continuity and independently verified witness history; native leases do not survive restart')
   receipt.update(verdict='PASS',algorithm_profiles=['RSA-2048/SHA256-PKCS1','EC-P256/ECDSA','AES-256-GCM','HMAC-SHA256','ML-DSA-65','ML-KEM-768'],partition_count=2,realm_confirmation_required=True,source_base=common.run(['git','rev-parse','HEAD']).stdout.decode().strip(),working_tree_dirty=bool(common.run(['git','status','--porcelain']).stdout))
   if inventory!={str(p.relative_to(ROOT)):common.digest(p) for p in source_files}:raise QualificationError('qualification sources changed while running')
  except Exception as error:
   receipt['verdict']='FAIL';receipt['failure_category']=type(error).__name__
   if isinstance(error,(QualificationError,common.QualificationError)):receipt['failure_reason']=str(error)
   import traceback;receipt['failure_trace']=[{'file':Path(f.filename).name,'line':f.lineno} for f in traceback.extract_tb(error.__traceback__)[-4:]];print('FAIL P1 witnessed recovery; private diagnostics suppressed',flush=True)
  finally:
   for process,_ in forwards.values():
    if process.poll() is None:process.terminate();process.wait(timeout=5)
   clean=False
   try:
    if owned or intent:
     removed=common.run(['kind','delete','cluster','--name',name,'--kubeconfig',d/'kubeconfig'],env=env,check=False,timeout=120);remaining=common.run(['docker','ps','-aq','--filter','label=io.x-k8s.kind.cluster='+name],check=False);clean=removed.returncode==0 and not remaining.stdout.strip()
    else:clean=True
   except Exception:pass
   receipt['fixture_cluster_and_volumes_cleaned']=clean;receipt['original_context_preserved']=common.current_context()==original
   if before:
    try:after,_=common.source_guard(a.working_context,a.working_staging);receipt['working_source_and_witness_continuity_verified']=before==after
    except Exception:receipt['working_source_and_witness_continuity_verified']=False
   if not clean or not receipt['original_context_preserved'] or before and not receipt.get('working_source_and_witness_continuity_verified'):receipt['verdict']='FAIL'
 receipt['private_temporary_files_removed']=not d.exists();receipt['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(receipt,indent=2)+'\n');print(receipt['verdict']+' P1 witnessed recovery; owned fixtures cleaned='+str(receipt['fixture_cluster_and_volumes_cleaned']))
 return 0 if receipt['verdict']=='PASS' else 1
if __name__=='__main__':raise SystemExit(main())
