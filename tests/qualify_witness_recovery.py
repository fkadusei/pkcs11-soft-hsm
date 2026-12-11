#!/usr/bin/env python3
"""Witness-only cold recovery in an owned private-kubeconfig kind cluster.

No original witness is restored in place, no HSM is deployed, and no commits are
permitted by the recovered listener. Working custody inputs are opt-in.
"""
import argparse,datetime,hashlib,io,json,os,secrets,signal,socket,sqlite3,subprocess,sys,tarfile,tempfile,time,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
NAMES=('public.key','reader.key','signing.seed','stream.id','witness.sqlite','writer.key')
ZERO='0'*64
RECOVERED_NAMES=NAMES+('observer-only-recovery.flag',)

class QualificationError(Exception):pass

def run(args,body=None,timeout=180,env=None,check=True):
 try:p=subprocess.run(list(map(str,args)),input=body,capture_output=True,timeout=timeout,env=env)
 except (OSError,subprocess.TimeoutExpired):raise QualificationError('bounded '+Path(str(args[0])).name+' operation failed; private output suppressed') from None
 if check and p.returncode:raise QualificationError('controlled '+Path(str(args[0])).name+' operation failed; private output suppressed')
 return p

def digest(path):
 with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def save(path,value):
 raw=value if isinstance(value,bytes) else (json.dumps(value,indent=2)+'\n').encode()
 with Path(path).open('xb') as f:f.write(raw)
 Path(path).chmod(0o600)

def current_context():return run(['kubectl','config','current-context'],check=False).stdout.decode().strip()

def source_guard(context,staging):
 sys.path.insert(0,str(ROOT/'scripts'));import lab,operations
 ref=operations.private_json(staging);p,_=operations.load_profile(ref['profile'],lab.operations_host(),context)
 def k(ns,*args):return json.loads(run(['kubectl','--context',context,'--request-timeout=10s','-n',ns,*args,'-o','json']).stdout)
 def hash_value(v):return hashlib.sha256(json.dumps(v,sort_keys=True).encode()).hexdigest()
 status=lab.host_management(context,'status')
 if status['audit_profile']!='local' or not status['gateway_ready'] or (ROOT/'.lab/supervision-profile.json').exists():raise QualificationError('working source must remain healthy, local and unenrolled')
 dep=k('hsm-lab','get','deployment','hsm-lab');pvc=k('hsm-lab','get','pvc','hsm-data');w=p['witness']
 if pvc['metadata']['uid']!=p['source_pvc_uid']:raise QualificationError('source PVC differs from reviewed staging selection')
 witness=k(w['namespace'],'get','deployment',w['deployment']);wpvc=k(w['namespace'],'get','pvc',w['pvc'])
 if wpvc['metadata']['uid']!=w['pvc_uid']:raise QualificationError('original witness PVC differs')
 head=operations.witness_head(lab.operations_host(),p)
 if head['sequence']!=0 or head['head']!=ZERO:raise QualificationError('working pre-enrollment witness must remain at genesis')
 pods=k(w['namespace'],'get','pods','-l','app=witness')['items']
 sourcepods=k('hsm-lab','get','pods','-l','app=hsm-lab')['items']
 if len(pods)!=1 or len(sourcepods)!=1:raise QualificationError('one original source and witness pod required for continuity')
 state={'source_pvc':pvc['metadata']['uid'],'source_spec':dep['spec'],'source_pods':[(x['metadata']['uid'],[(y['name'],y['restartCount']) for y in x.get('status',{}).get('containerStatuses',[])]) for x in sourcepods],'tokens':lab.host_management(context,'tokens'),'identities':lab.host_management(context,'identities'),'policy':status['policy'],'faults':status['faults'],'partition':lab.host_management(context,'partition'),'pin_reminders':[x for x in lab.host_management(context,'reminders').get('items',[]) if x.get('kind')=='token_pin'],'witness_pvc':wpvc['metadata']['uid'],'witness_spec':witness['spec'],'witness_pods':[(x['metadata']['uid'],[(y['name'],y['restartCount']) for y in x.get('status',{}).get('containerStatuses',[])]) for x in pods],'witness_head':{x:head[x] for x in ('stream','sequence','head')},'profile_sha256':digest(ref['profile'])}
 return hash_value(state),p

def synthetic_inputs(d,witness,audit,age,keygen):
 identity=d/'synthetic-source';run([witness,'init','--directory',identity])
 stream=(identity/'stream.id').read_text().strip();pin=(identity/'public.key').read_text().strip()
 db=sqlite3.connect(identity/'witness.sqlite');db.executescript('CREATE TABLE identity(id INTEGER PRIMARY KEY CHECK(id=1),stream TEXT NOT NULL,public_key TEXT NOT NULL);CREATE TABLE checkpoints(sequence INTEGER PRIMARY KEY,previous TEXT NOT NULL,head TEXT NOT NULL);');db.execute('INSERT INTO identity VALUES(1,?,?)',(stream,pin));previous=ZERO
 for n in (1,2):
  head=hashlib.sha256(('synthetic checkpoint '+str(n)).encode()).hexdigest();db.execute('INSERT INTO checkpoints VALUES(?,?,?)',(n,previous,head));previous=head
 db.commit()
 snapshot=d/'snapshot.sqlite';copy=sqlite3.connect(snapshot);db.backup(copy);db.close();copy.close()
 with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
 cfg={'url':f'http://127.0.0.1:{port}','stream':stream,'public_key':pin,'credential_file':str(identity/'reader.key'),'timeout_ms':1000,'allow_loopback_http':True};save(d/'fixture-observer.json',cfg)
 proc=subprocess.Popen([str(witness),'serve','--directory',str(identity),'--listen',f'127.0.0.1:{port}','--allow-loopback-http'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 try:
  for _ in range(40):
   p=run([audit,'--head','--witness-config',d/'fixture-observer.json'],check=False,timeout=5)
   if not p.returncode:break
   time.sleep(.1)
  else:raise QualificationError('synthetic checkpoint service did not become ready')
  checkpoint=json.loads(p.stdout)['checkpoint'];save(d/'checkpoint.json',checkpoint)
 finally:
  proc.terminate();proc.wait(timeout=10)
 files={name:(snapshot if name=='witness.sqlite' else identity/name).read_bytes() for name in NAMES}
 manifest={'kind':'hsm-lab-witness-custody','version':1,'stream':stream,'public_key':pin,'sequence':2,'head':previous,'sqlite_integrity':'ok','sqlite_backup_api':True,'files':[{'path':n,'size':len(b),'sha256':hashlib.sha256(b).hexdigest()} for n,b in files.items()]}
 raw=io.BytesIO()
 with tarfile.open(fileobj=raw,mode='w') as tar:
  for name,b in [('manifest.json',json.dumps(manifest).encode()),*files.items()]:
   h=tarfile.TarInfo(name);h.size=len(b);h.mode=0o600;tar.addfile(h,io.BytesIO(b))
 run([keygen,'--output',d/'age.key']);public=run([keygen,'-y',d/'age.key']).stdout;save(d/'recipient.txt',public)
 p=run([age,'--encrypt','--recipients-file',d/'recipient.txt'],body=raw.getvalue());save(d/'witness.age',p.stdout)
 return {'archive':d/'witness.age','key':d/'age.key','checkpoint':d/'checkpoint.json','pin':pin,'stream':stream,'sha256':digest(d/'witness.age'),'sequence':2}

LOAD="""import io,os,sys,tarfile
from pathlib import Path
os.umask(0o077);root=Path('/state');identity=root/'identity';identity.mkdir(mode=0o700)
allowed=set(('public.key','reader.key','signing.seed','stream.id','witness.sqlite','writer.key','tls.crt','tls.key','hsm-audit','observer-only-recovery.flag'));seen=set()
with tarfile.open(fileobj=sys.stdin.buffer,mode='r|') as tar:
 for h in tar:
  assert h.name in allowed and h.name not in seen and h.isfile() and not h.issym() and not h.islnk() and 0<=h.size<=16777216
  seen.add(h.name);p=(root if h.name.startswith('tls.') or h.name=='hsm-audit' else identity)/h.name
  with p.open('xb') as f:f.write(tar.extractfile(h).read())
  p.chmod(0o700 if h.name=='hsm-audit' else 0o600)
assert seen==allowed
(root/'start').touch(mode=0o600)
print('loaded private recovered state')
"""
QUERY="""import json,ssl,sys,urllib.request,urllib.error
from pathlib import Path
q=json.load(sys.stdin);ctx=ssl.create_default_context(cafile='/state/tls.crt');opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx))
key=(Path('/state/identity')/q['credential']).read_text().strip() if q['credential']!='invalid' else 'invalid'
r=urllib.request.Request('https://127.0.0.1:8443'+q['path'],data=json.dumps(q['body']).encode(),headers={'Authorization':'Bearer '+key,'Content-Type':'application/json'},method='POST')
try:p=opener.open(r,timeout=3)
except urllib.error.HTTPError as e:p=e
with p:print(json.dumps({'status':p.code}))
"""
DB_HASH="""import hashlib,json,sqlite3
c=sqlite3.connect('file:/state/identity/witness.sqlite?mode=ro',uri=True);r=[c.execute('SELECT * FROM identity ORDER BY id').fetchall(),c.execute('SELECT * FROM checkpoints ORDER BY sequence').fetchall()];print(hashlib.sha256(json.dumps(r,sort_keys=True).encode()).hexdigest())
"""


def await_denial(probe, target_ready, timeout=30, clock=time.monotonic, sleep=time.sleep):
 """Admit only after two consecutive denies against a still-live canary."""
 deadline=clock()+timeout;attempts=0;consecutive=0;allowed=0
 while True:
  state=probe();attempts+=1
  if state not in ('blocked','connected'):raise QualificationError('invalid network admission result')
  if state=='blocked':consecutive+=1
  else:consecutive=0;allowed+=1
  if consecutive>=2:
   if not target_ready():raise QualificationError('network denial canary unavailable')
   return {'attempts':attempts,'connections_before_admission':allowed,'consecutive_denied':consecutive}
  if clock()>=deadline:raise QualificationError('default-deny egress not enforced before admission')
  sleep(.25)


def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--witness-image',default='hsm-lab/witness:recovery-qualification');parser.add_argument('--client-image',default='hsm-lab/client:local');parser.add_argument('--node-image',default='kindest/node:v1.36.1');parser.add_argument('--age',type=Path);parser.add_argument('--age-keygen',type=Path);parser.add_argument('--custody-selection',type=Path);parser.add_argument('--original-config',action='store_true',help='also restore original TLS/service archive with independently anchored certificates');parser.add_argument('--working-context');parser.add_argument('--working-staging',type=Path);parser.add_argument('--output',type=Path,default=ROOT/'outputs/witness-recovery-qualification.json');a=parser.parse_args()
 if any((a.custody_selection,a.working_context,a.working_staging)) and not all((a.custody_selection,a.working_context,a.working_staging)):parser.error('custody selection requires explicit working context and staging reference; synthetic CI omits all three')
 if not a.age_keygen or not a.custody_selection and not a.age:parser.error('pinned age-keygen required; synthetic mode also requires age')
 source_paths=[Path(__file__).resolve(),ROOT/'Dockerfile.witness',ROOT/'cmd/hsm-witness/main.go',ROOT/'cmd/hsm-witness/recovery.go',ROOT/'internal/auditwitness/recovery.go',ROOT/'internal/auditwitness/server.go',ROOT/'cmd/hsm-audit/main.go',ROOT/'internal/auditlog/client.go',ROOT/'internal/auditlog/protocol.go',ROOT/'internal/privatefile/file.go',ROOT/'go.mod',ROOT/'go.sum',ROOT/'internal/auditwitness/config_recovery.go',ROOT/'internal/retentionbudget/settings.go',ROOT/'tests/witness_configuration.py',ROOT/'cmd/hsm-retain/main.go',*sorted((ROOT/'internal/auditretention').glob('*.go'))];source_inventory={str(p.relative_to(ROOT)):digest(p) for p in source_paths}
 def interrupted(signum,frame):raise QualificationError('qualification interrupted; cleanup required')
 signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
 checks=[];cluster='hsm-wr-'+secrets.token_hex(5);owned=False;intent=False;before=None;profile=None;state=None;original=current_context();receipt={'version':1,'profile':'witness-tls-config-recovery-v1' if a.original_config else 'witness-recovery-v1','verdict':'FAIL','checks':checks,'input_scope':'working retained genesis archive' if a.custody_selection else 'synthetic two-checkpoint archive','working_lab_modified':False,'source_audit_profile':'not contacted','live_enrollment_performed':False,'off_device_custody_confirmed':False,'original_tls_configuration_recovery_qualified':False,'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat()}
 receipt.update(source_inventory=source_inventory,source_base=run(['git','rev-parse','HEAD']).stdout.decode().strip(),working_tree_dirty=bool(run(['git','status','--porcelain']).stdout))
 def passed(s):checks.append(s);print('PASS '+s,flush=True)
 os.umask(0o077)
 with tempfile.TemporaryDirectory(prefix='hsm-witness-recovery-') as temporary:
  d=Path(temporary);d.chmod(0o700);env={**os.environ,'KUBECONFIG':str(d/'kubeconfig')};base=['kubectl','--kubeconfig',d/'kubeconfig','--context','kind-'+cluster,'--request-timeout=15s','-n','witness-recovery']
  def k(*args,body=None,check=True,timeout=180):return run(base+list(args),body,timeout,env,check)
  def create(v):k('create','-f','-',body=json.dumps(v).encode())
  try:
   if run([a.age_keygen,'--version']).stdout.decode().strip()!='v1.3.2':raise QualificationError('pinned age-keygen v1.3.2 required')
   for binary in ('hsm-witness','hsm-audit'):run(['go','build','-trimpath','-o',d/binary,'./cmd/'+binary])
   arch=run(['docker','image','inspect',a.witness_image,'--format','{{.Architecture}}']).stdout.decode().strip()
   if arch not in ('arm64','amd64'):raise QualificationError('qualified image architecture required')
   run(['go','build','-trimpath','-o',d/'audit-linux','./cmd/hsm-audit'],env={**os.environ,'GOOS':'linux','GOARCH':arch,'CGO_ENABLED':'0'})
   receipt['audit_verifier_sha256']=digest(d/'audit-linux')
   configuration=None;configuration_inputs=None;configuration_hashes=None
   if a.original_config:
    import witness_configuration as configuration
    run(['go','build','-trimpath','-o',d/'retain-linux','./cmd/hsm-retain'],env={**os.environ,'GOOS':'linux','GOARCH':arch,'CGO_ENABLED':'0'})
    receipt['retainer_check_sha256']=digest(d/'retain-linux')
   if a.custody_selection:
    sys.path.insert(0,str(ROOT/'scripts'));import operations,verify_custody
    before,profile=source_guard(a.working_context,a.working_staging);receipt['source_audit_profile']='local'
    selection=operations.private_json(a.custody_selection);payload=Path(selection['payload_directory']);verify_custody.verify(payload,selection['expected_inventory_sha256'])
    inventory=json.loads((payload/'inventory.json').read_bytes());versions=json.loads((payload/'versions.json').read_bytes());checkpoint=payload/'witness-observer-checkpoint.json';cp=json.loads(checkpoint.read_bytes())
    if versions['witness_public_key']!=profile['witness']['public_key'] or versions['witness_stream']!=profile['witness']['stream'] or cp['sequence']!=0:raise QualificationError('custody identity differs from original reviewed genesis')
    state={'archive':payload/'witness-state.age','key':Path(selection['recovery_identity_source']),'checkpoint':checkpoint,'pin':versions['witness_public_key'],'stream':versions['witness_stream'],'sha256':next(x['sha256'] for x in inventory['files'] if x['path']=='witness-state.age'),'sequence':0}
    if configuration:configuration_inputs=configuration.working_inputs(payload,inventory,profile,operations)
    passed('independently anchored immutable custody inventory and original working genesis identity verified; original source remains local')
   else:
    state=synthetic_inputs(d,d/'hsm-witness',d/'hsm-audit',a.age,a.age_keygen);passed('synthetic consistent SQLite snapshot and independently signed two-checkpoint boundary prepared')
   if configuration and not a.custody_selection:configuration_inputs=configuration.synthetic_archive(d,state,a,run,save)
   receipt['archive_sha256']=state['sha256'];receipt['restored_sequence']=state['sequence']
   def recover(archive,target,key=None,sha=None):return run([d/'hsm-witness','recover','--archive',archive,'--identity-file',key or state['key'],'--archive-sha256',sha or state['sha256'],'--public-key',state['pin'],'--checkpoint',state['checkpoint'],'--target-dir',target],check=False)
   result=recover(state['archive'],d/'restored')
   if result.returncode or json.loads(result.stdout)['verdict']!='PASS':raise QualificationError('retained witness archive did not recover')
   passed('full age authentication, exact manifest/member digests, signing identity, SQLite integrity/history and independently signed boundary validated before new target publication')
   if configuration:
    configuration_target,configuration_hashes=configuration.prepare(d,configuration_inputs,state,run,receipt,passed)
    if a.custody_selection:receipt['archived_source_auditor_state']=configuration.original_auditor_state(configuration_target,configuration_inputs['source_url'])
   original_files={n:digest(d/'restored'/n) for n in NAMES}
   if not recover(state['archive'],d/'restored').returncode or original_files!={n:digest(d/'restored'/n) for n in NAMES}:raise QualificationError('existing recovery target was replaced')
   passed('existing restored target refuses replacement and all recovered bytes stay unchanged')
   # A malformed age identity and modified ciphertext are local negative fixtures;
   # neither replaces the anchored archive or changes the real custody inventory.
   run([a.age_keygen,'--output',d/'wrong.key'])
   if not recover(state['archive'],d/'wrong-target',d/'wrong.key').returncode or (d/'wrong-target').exists():raise QualificationError('wrong recovery identity admitted')
   data=bytearray(Path(state['archive']).read_bytes());data[-1]^=1;save(d/'corrupt.age',bytes(data))
   if not recover(d/'corrupt.age',d/'corrupt-target',sha=digest(d/'corrupt.age')).returncode or (d/'corrupt-target').exists():raise QualificationError('corrupt authenticated payload admitted')
   passed('wrong identity and corrupt ciphertext reject without target publication; real archive stays immutable')
   existing=run(['kind','get','clusters']).stdout.decode().split()
   if cluster in existing:raise QualificationError('random fixture name unexpectedly exists')
   config='kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nnetworking:\n  podSubnet: "10.245.0.0/16"\n  serviceSubnet: "10.97.0.0/16"\nnodes:\n- role: control-plane\n';save(d/'kind.yaml',config.encode());intent=True
   run(['kind','create','cluster','--name',cluster,'--image',a.node_image,'--config',d/'kind.yaml','--kubeconfig',d/'kubeconfig','--wait','120s'],env=env,timeout=240);owned=True
   run(['kind','load','docker-image',a.witness_image,a.client_image,'--name',cluster],env=env,timeout=180)
   receipt['images']=[{'reference':name,'id':run(['docker','image','inspect',name,'--format','{{.Id}}']).stdout.decode().strip()} for name in (a.witness_image,a.client_image)]
   create({'apiVersion':'v1','kind':'Namespace','metadata':{'name':'witness-recovery','labels':{'pod-security.kubernetes.io/enforce':'restricted'}}})
   create({'apiVersion':'v1','kind':'PersistentVolumeClaim','metadata':{'name':'restored-witness'},'spec':{'accessModes':['ReadWriteOnce'],'resources':{'requests':{'storage':'64Mi'}}}})
   sc={'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'capabilities':{'drop':['ALL']}}
   podsc={'runAsNonRoot':True,'runAsUser':10001,'runAsGroup':10001,'fsGroup':10001,'seccompProfile':{'type':'RuntimeDefault'}}
   def container(name,image,command,args,mount=False):
    c={'name':name,'image':image,'imagePullPolicy':'Never','command':command,'args':args,'securityContext':sc,'resources':{'requests':{'cpu':'25m','memory':'32Mi'},'limits':{'cpu':'500m','memory':'256Mi'}}}
    if mount:c['volumeMounts']=[{'name':'state','mountPath':'/state'}]
    return c
   witness_command='while [ ! -f /state/start ]; do sleep 1; done; exec hsm-witness serve --directory /state/identity --listen 127.0.0.1:8443 --tls-cert /state/tls.crt --tls-key /state/tls.key'
   pod={'apiVersion':'v1','kind':'Pod','metadata':{'name':'recovered','labels':{'role':'recovery'}},'spec':{'automountServiceAccountToken':False,'enableServiceLinks':False,'terminationGracePeriodSeconds':5,'securityContext':podsc,'containers':[container('witness',a.witness_image,['sh','-c'],[witness_command],True),container('inspector',a.client_image,['sleep'],['infinity'],True)],'volumes':[{'name':'state','persistentVolumeClaim':{'claimName':'restored-witness'}}]}}
   create(pod)
   canary='import socketserver\nclass S(socketserver.BaseRequestHandler):\n def handle(self): self.request.sendall(b"fixture")\nsocketserver.TCPServer(("0.0.0.0",9000),S).serve_forever()'
   create({'apiVersion':'v1','kind':'Pod','metadata':{'name':'canary'},'spec':{'automountServiceAccountToken':False,'securityContext':podsc,'containers':[container('canary',a.client_image,['python3','-c'],[canary])]}})
   k('wait','--for=condition=Ready','pod/recovered','pod/canary','--timeout=120s')
   canary_ip=json.loads(k('get','pod','canary','-o','json').stdout)['status']['podIP']
   probe='import socket,sys\ntry:\n s=socket.create_connection((sys.argv[1],9000),timeout=2);s.close();print("connected")\nexcept OSError:print("blocked")'
   def connect():return k('exec','recovered','-c','inspector','--','python3','-c',probe,canary_ip).stdout.decode().strip()
   for _ in range(20):
    if connect()=='connected':break
    time.sleep(.2)
   else:raise QualificationError('network positive control unavailable')
   create({'apiVersion':'networking.k8s.io/v1','kind':'NetworkPolicy','metadata':{'name':'deny-recovery-network'},'spec':{'podSelector':{'matchLabels':{'role':'recovery'}},'policyTypes':['Ingress','Egress'],'ingress':[],'egress':[]}})
   def canary_ready():return k('exec','canary','--','python3','-c',probe,canary_ip).stdout.decode().strip()=='connected'
   receipt['network_admission']=await_denial(connect,canary_ready)
   receipt['network_egress_denial_observed']=True;passed('fresh private kubeconfig/cluster/PVC and measured default-deny egress verified before recovered authority enters the pod')
   if configuration:
    save(d/'tls.crt',(configuration_target/'issuer/server.crt').read_bytes());save(d/'tls.key',(configuration_target/'issuer/server.key').read_bytes())
   else:
    run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',d/'tls.key','-out',d/'tls.crt','-days','2','-subj','/CN=isolated-recovery-fixture','-addext','subjectAltName=IP:127.0.0.1']);(d/'tls.key').chmod(0o600)
   bundle=io.BytesIO()
   with tarfile.open(fileobj=bundle,mode='w') as tar:
    for n,path in [(n,d/'restored'/n) for n in RECOVERED_NAMES]+[('tls.crt',d/'tls.crt'),('tls.key',d/'tls.key'),('hsm-audit',d/'audit-linux')]:
     b=path.read_bytes();h=tarfile.TarInfo(n);h.size=len(b);h.mode=0o600;tar.addfile(h,io.BytesIO(b))
    if configuration:
     extras={**configuration.relocated(configuration_target),'trust.pem':(configuration_target/'issuer/ca.pem').read_bytes(),'hsm-retain-check':(d/'retain-linux').read_bytes()}
     for n,b in extras.items():
      h=tarfile.TarInfo(n);h.size=len(b);h.mode=0o600;tar.addfile(h,io.BytesIO(b))
   k('exec','-i','recovered','-c','inspector','--','python3','-c',configuration.loader_script(RECOVERED_NAMES) if configuration else LOAD,body=bundle.getvalue())
   cfg={'url':'https://127.0.0.1:8443','stream':state['stream'],'public_key':state['pin'],'credential_file':'/state/identity/reader.key','ca_file':'/state/tls.crt','timeout_ms':1500}
   if configuration:cfg=json.loads(configuration.relocated(configuration_target)['config/observer/config.json'])
   k('exec','-i','recovered','-c','inspector','--','python3','-c',"import sys;from pathlib import Path;p=Path('/state/observer.json');p.write_bytes(sys.stdin.buffer.read());p.chmod(0o600)",body=json.dumps(cfg).encode())
   k('exec','-i','recovered','-c','inspector','--','python3','-c',"import sys;from pathlib import Path;p=Path('/state/retained.json');p.write_bytes(sys.stdin.buffer.read());p.chmod(0o600)",body=Path(state['checkpoint']).read_bytes())
   def head():
    p=k('exec','recovered','-c','inspector','--','/state/hsm-audit','--head','--witness-config','/state/observer.json','--previous-checkpoint','/state/retained.json',check=False)
    return json.loads(p.stdout) if not p.returncode else None
   for _ in range(60):
    first=head()
    if first:break
    time.sleep(.5)
   else:raise QualificationError('restored observer-only TLS witness did not become ready')
   if first['checkpoint']['sequence']!=state['sequence'] or first['public_key']!=state['pin']:raise QualificationError('restored witness differs from retained boundary')
   second=head()
   if first['checkpoint']['nonce']==second['checkpoint']['nonce']:raise QualificationError('fresh recovery challenge reused')
   passed('restored observer-only service answers fresh nonce-bound signed heads with original public pin, stream and exact retained checkpoint under '+('original TLS trust' if configuration else 'fixture TLS trust'))
   query_program=QUERY.replace("cafile='/state/tls.crt'","cafile='/state/trust.pem'") if configuration else QUERY
   if configuration:configuration.configuration_checks(k,configuration_target,receipt,passed)
   db_before=k('exec','recovered','-c','inspector','--','python3','-c',DB_HASH).stdout
   link={'stream':state['stream'],'sequence':state['sequence']+1,'previous':first['checkpoint']['head'],'head':hashlib.sha256(b'never commit this recovery fixture').hexdigest()}
   for cred in ('reader.key','writer.key','invalid'):
    q={'path':'/v1/commit','credential':cred,'body':link};result=json.loads(k('exec','-i','recovered','-c','inspector','--','python3','-c',query_program,body=json.dumps(q).encode()).stdout)
    if result['status']!=405:raise QualificationError('recovery listener did not refuse every commit')
   if k('exec','recovered','-c','inspector','--','python3','-c',DB_HASH).stdout!=db_before:raise QualificationError('checkpoint database changed during observer-only requests')
   passed('reader, writer and invalid credentials cannot commit; logical identity/checkpoint database remains unchanged')
   # Use altered copies of observer metadata, never the original pin or credentials.
   wrong={**cfg,'public_key':ZERO};k('exec','-i','recovered','-c','inspector','--','python3','-c',"import sys;from pathlib import Path;p=Path('/state/wrong-pin.json');p.write_bytes(sys.stdin.buffer.read());p.chmod(0o600)",body=json.dumps(wrong).encode())
   if not k('exec','recovered','-c','inspector','--','/state/hsm-audit','--head','--witness-config','/state/wrong-pin.json',check=False).returncode:raise QualificationError('wrong signing pin accepted')
   q={'path':'/v1/head','credential':'invalid','body':{'stream':state['stream'],'nonce':hashlib.sha256(b'bad auth fixture').hexdigest()}};bad=json.loads(k('exec','-i','recovered','-c','inspector','--','python3','-c',query_program,body=json.dumps(q).encode()).stdout)
   if bad['status']!=401:raise QualificationError('incorrect observer credential accepted')
   run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',d/'untrusted.key','-out',d/'untrusted.crt','-days','2','-subj','/CN=wrong-recovery-ca'])
   k('exec','-i','recovered','-c','inspector','--','python3','-c',"import sys;from pathlib import Path;p=Path('/state/untrusted.crt');p.write_bytes(sys.stdin.buffer.read());p.chmod(0o600)",body=(d/'untrusted.crt').read_bytes())
   bad_tls={**cfg,'ca_file':'/state/untrusted.crt'}
   k('exec','-i','recovered','-c','inspector','--','python3','-c',"import sys;from pathlib import Path;p=Path('/state/wrong-ca.json');p.write_bytes(sys.stdin.buffer.read());p.chmod(0o600)",body=json.dumps(bad_tls).encode())
   if not k('exec','recovered','-c','inspector','--','/state/hsm-audit','--head','--witness-config','/state/wrong-ca.json',check=False).returncode:raise QualificationError('untrusted TLS issuer accepted')
   passed('incorrect signing pin, observer credential and TLS trust reject against the recovered service')
   # Pod replacement uses only the fresh recovery claim; the original services
   # are not selected by this private kubeconfig or namespace.
   pvc_before=json.loads(k('get','pvc','restored-witness','-o','json').stdout)['metadata']['uid'];pod_before=json.loads(k('get','pod','recovered','-o','json').stdout)['metadata']['uid']
   k('exec','recovered','-c','inspector','--','python3','-c',"from pathlib import Path;Path('/state/start').unlink()")
   k('delete','pod','recovered','--wait=true','--timeout=60s');create(pod);k('wait','--for=condition=Ready','pod/recovered','--timeout=120s')
   receipt['restart_network_admission']=await_denial(connect,canary_ready)
   k('exec','recovered','-c','inspector','--','python3','-c',"from pathlib import Path;Path('/state/start').touch(mode=0o600)")
   for _ in range(40):
    restarted=head()
    if restarted:break
    time.sleep(.5)
   else:raise QualificationError('restored service did not survive fixture pod replacement')
   if json.loads(k('get','pod','recovered','-o','json').stdout)['metadata']['uid']==pod_before or json.loads(k('get','pvc','restored-witness','-o','json').stdout)['metadata']['uid']!=pvc_before or restarted['checkpoint']['sequence']!=state['sequence'] or k('exec','recovered','-c','inspector','--','python3','-c',DB_HASH).stdout!=db_before:raise QualificationError('recovered authority/state lost across pod replacement')
   if any(connect()!='blocked' for _ in range(2)) or not canary_ready():raise QualificationError('replacement pod egress denial lost')
   passed('recovered pod replacement preserves the same private PVC, signing identity, exact checkpoint database and enforced egress denial')
   if configuration:configuration.configuration_checks(k,configuration_target,receipt,passed,after_restart=True)
   if digest(state['archive'])!=state['sha256'] or original_files!={n:digest(d/'restored'/n) for n in NAMES}:raise QualificationError('original ciphertext or retained host recovery files changed')
   if configuration:
    if configuration_hashes!={n:digest(configuration_target/n) for n in configuration.CONFIG_NAMES} or digest(configuration_inputs['archive'])!=configuration_inputs['sha256']:raise QualificationError('original configuration bytes or ciphertext changed')
    receipt['original_tls_configuration_recovery_qualified']=True;receipt['ready_for_live_collection']=False
   receipt['source_inventory']=source_inventory
   if source_inventory!={str(p.relative_to(ROOT)):digest(p) for p in source_paths}:raise QualificationError('qualification source changed during execution')
   receipt['source_base']=run(['git','rev-parse','HEAD']).stdout.decode().strip();receipt['working_tree_dirty']=bool(run(['git','status','--porcelain']).stdout)
   receipt['verdict']='PASS'
  except Exception as error:
   # Do not print exception messages from tools, credential/config parsers or SQL.
   receipt['failure_category']=type(error).__name__
   if isinstance(error,QualificationError) or configuration and isinstance(error,configuration.ConfigurationError):receipt['failure_reason']=str(error)
   receipt['failure_trace']=[{'file':Path(f.filename).name,'line':f.lineno} for f in traceback.extract_tb(error.__traceback__)[-4:]]
   print('FAIL witness recovery qualification; sensitive diagnostics suppressed',flush=True)
  finally:
   clean=False
   try:
    if intent:
     nodes=run(['docker','ps','-aq','--filter','label=io.x-k8s.kind.cluster='+cluster],check=False).stdout.decode().split()
     if owned or nodes:
      deleted=run(['kind','delete','cluster','--name',cluster,'--kubeconfig',d/'kubeconfig'],env=env,check=False,timeout=120)
      remaining=run(['docker','ps','-aq','--filter','label=io.x-k8s.kind.cluster='+cluster],check=False)
      clean=deleted.returncode==0 and not remaining.stdout.strip()
     else:clean=True
    else:clean=True
   except Exception as cleanup_error:
    receipt['fixture_cleanup_error_category']=type(cleanup_error).__name__
   receipt['fixture_cluster_and_volumes_cleaned']=clean
   try:receipt['original_context_preserved']=current_context()==original
   except Exception:receipt['original_context_preserved']=False
   if before:
    try:
     after,_=source_guard(a.working_context,a.working_staging);receipt['working_source_and_witness_continuity_verified']=before==after
    except Exception:receipt['working_source_and_witness_continuity_verified']=False
   if not clean or not receipt['original_context_preserved'] or before and not receipt.get('working_source_and_witness_continuity_verified'):receipt['verdict']='FAIL'
 receipt['private_temporary_files_removed']=not d.exists();receipt['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(receipt,indent=2)+'\n');print(receipt['verdict']+' witness recovery qualification; owned fixture cleanup='+str(receipt['fixture_cluster_and_volumes_cleaned']))
 return 0 if receipt['verdict']=='PASS' else 1
if __name__=='__main__':raise SystemExit(main())
