#!/usr/bin/env python3
"""Offline platform backup and cold recovery on explicitly selected Kubernetes storage."""
import argparse,copy,json,os,re,secrets,stat,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

class RecoveryError(Exception):pass

def available(path):
 if path.exists() or path.is_symlink():raise RecoveryError('Output already exists; choose a new path.')

def private_parent(path):
 info=path.parent.stat()
 if not stat.S_ISDIR(info.st_mode) or info.st_mode&0o077 or info.st_uid!=os.getuid():raise RecoveryError('Create an owner-only output directory (chmod 700) first.')

def private_read(path,limit=8192):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
 with os.fdopen(fd,'rb') as f:
  info=os.fstat(f.fileno())
  if not stat.S_ISREG(info.st_mode) or info.st_mode&0o077 or info.st_uid!=os.getuid():raise RecoveryError('Private owner-only regular input required.')
  raw=f.read(limit+1)
 if len(raw)>limit:raise RecoveryError('Private input exceeds size limit.')
 return raw

def save_private(path,raw):
 available(path);private_parent(path)
 fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600)
 try:
  with os.fdopen(fd,'w+b') as f:
   f.write(raw);f.flush();os.fsync(f.fileno());f.seek(0)
   if f.read()!=raw:raise RecoveryError('Private output read-back failed.')
  parent=os.open(path.parent,os.O_RDONLY)
  try:os.fsync(parent)
  finally:os.close(parent)
 except BaseException:
  path.unlink(missing_ok=True);raise

def helper_pod(namespace,name,pvc,image):
 return {'apiVersion':'v1','kind':'Pod','metadata':{'name':name,'namespace':namespace,'labels':{'hsm-lab/role':'offline-platform-recovery'}},'spec':{
  'restartPolicy':'Never','automountServiceAccountToken':False,'terminationGracePeriodSeconds':1,
  'securityContext':{'runAsNonRoot':True,'runAsUser':10001,'runAsGroup':10001,'fsGroup':10001,'seccompProfile':{'type':'RuntimeDefault'}},
  'containers':[{'name':'recovery','image':image,'imagePullPolicy':'Never','command':['sleep','86400'],
   'resources':{'requests':{'cpu':'100m','memory':'128Mi'},'limits':{'cpu':'2','memory':'512Mi'}},
   'securityContext':{'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'capabilities':{'drop':['ALL']}},
   'volumeMounts':[{'name':'data','mountPath':'/data'},{'name':'recovery','mountPath':'/run/recovery'},{'name':'tmp','mountPath':'/tmp'}]}],
  'volumes':[{'name':'data','persistentVolumeClaim':{'claimName':pvc}},{'name':'recovery','emptyDir':{'medium':'Memory'}},{'name':'tmp','emptyDir':{'medium':'Memory'}}]}}

def decode_resources(raw):
 text=raw.decode() if isinstance(raw,bytes) else raw;decoder=json.JSONDecoder();items=[]
 while text.strip():
  text=text.lstrip();value,end=decoder.raw_decode(text);text=text[end:]
  items.extend(value['items'] if value.get('kind')=='List' else [value])
 return {'apiVersion':'v1','kind':'List','items':items}

def recovered_resources(base,namespace,receipt,store_marker=None):
 resources=[]
 for original in base['items']:
  if original['kind'] in ('Namespace','PersistentVolumeClaim'):continue
  item=copy.deepcopy(original);item['metadata']['namespace']=namespace
  if item['kind']=='Deployment':
   pod=item['spec']['template']['spec'];hsm,client=pod['containers'];hsm['env']=[{'name':'HSM_DATA','value':'/data/recovered'}]
   if store_marker:
    pod['initContainers']=[{'name':'verify-restored-store','image':hsm['image'],'imagePullPolicy':'Never',
      'command':['sh','-c','test -f /data/recovered/management.sqlite && test -d /data/recovered/live/tokens && test "$(cat /data/recovered/.hsm-store-id)" = "$1"','guard',store_marker],
      'securityContext':{'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'runAsNonRoot':True,'runAsUser':10001,'runAsGroup':10001,'capabilities':{'drop':['ALL']}},
      'volumeMounts':[{'name':'data','mountPath':'/data','readOnly':True}]}]
   if receipt.get('key_policy'):hsm['env'].append({'name':'HSM_KEY_POLICY','value':receipt['key_policy']})
   if receipt.get('partition'):
    apps=receipt['applications']
    hsm['env'] += [{'name':'HSM_PARTITION','value':receipt['partition']},{'name':'HSM_APPLICATIONS','value':','.join(apps)}]
    hsm['volumeMounts']=[v for v in hsm['volumeMounts'] if v['name']!='gateway']
    pod['volumes']=[v for v in pod['volumes'] if v['name'] not in ('gateway','client-tmp')]
    clients=[]
    for number,name in enumerate(apps):
     volume='application-'+str(number);temporary='client-tmp-'+str(number)
     pod['volumes'] += [{'name':volume,'emptyDir':{}},{'name':temporary,'emptyDir':{'medium':'Memory'}}]
     hsm['volumeMounts'].append({'name':volume,'mountPath':'/run/gateway/'+name})
     application=copy.deepcopy(client);application['name']='client' if number==0 else 'client-'+str(number)
     application['volumeMounts']=[{'name':volume,'mountPath':'/run/gateway','readOnly':True},{'name':temporary,'mountPath':'/tmp'}];clients.append(application)
    pod['containers']=[hsm]+clients
  resources.append(item)
 return {'apiVersion':'v1','kind':'List','items':resources}

class Cluster:
 def __init__(self,context,namespace):self.context=context;self.namespace=namespace;self.base=['kubectl','--context',context,'-n',namespace]
 def run(self,*args,stdin=None,file=None,timeout=240):
  result=subprocess.run(self.base+list(args),input=stdin,stdin=file,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
  if result.returncode:raise RecoveryError('Kubernetes operation failed: '+args[0]+'; command output suppressed to protect recovery inputs.')
  return result.stdout
 def create(self,value):return self.run('create','-f','-',stdin=json.dumps(value).encode())
 def helper(self,pvc,image):
  name='platform-recovery-'+secrets.token_hex(4);self.create(helper_pod(self.namespace,name,pvc,image));self.run('wait','--for=condition=Ready','pod/'+name,'--timeout=120s');return name
 def upload(self,pod,path,raw=None,file=None):
  if path not in ('/run/recovery/platform.age','/run/recovery/identity.key'):raise RecoveryError('Unsupported private upload path.')
  return self.run('exec','-i',pod,'--','sh','-c','umask 077; cat > "$1"','upload',path,stdin=raw,file=file)

def require_images(context,images):
 # Read-only local image preflight must complete before source scale-down.
 import importlib.util,types
 spec=importlib.util.spec_from_file_location('recovery_operations',ROOT/'scripts/operations.py');operations=importlib.util.module_from_spec(spec);spec.loader.exec_module(operations)
 def execute(args,timeout=15):
  try:
   result=subprocess.run(args,capture_output=True,text=True,timeout=timeout);return result.returncode,result.stdout.strip(),result.stderr.strip()
  except (OSError,subprocess.TimeoutExpired):return 1,'',''
 host=types.SimpleNamespace(run=execute,kube=lambda ctx,*args:['kubectl','--context',ctx,'--request-timeout=10s',*args])
 ready,missing,unknown=operations.image_cache(host,context,images)
 if not ready:raise RecoveryError('Required image cache is missing or unverifiable; preload the selected image on all Ready nodes before maintenance. Source was not stopped.')

def backup(a):
 cluster=Cluster(a.context,a.namespace);available(a.output);available(a.receipt);private_parent(a.output);private_parent(a.receipt)
 recipient=a.recipient_file.read_text().strip()
 if not re.fullmatch(r'age1[0-9a-z]{50,100}',recipient):raise RecoveryError('A single public age X25519 recipient is required.')
 deployment=json.loads(cluster.run('get','deployment',a.deployment,'-o','json'));pod=deployment['spec']['template']['spec'];replicas=deployment['spec']['replicas']
 if replicas not in (0,1):raise RecoveryError('Only the single-writer deployment profile is supported.')
 hsm=next(c for c in pod['containers'] if c['name']=='hsm');image=a.image or hsm['image'];env={v['name']:v.get('value') for v in hsm.get('env',[])}
 for key in ('HSM_MODULE','HSM_ENGINE','HSM_POLICY_SOCKET','HSM_GATEWAY_SOCKET','HSM_LISTEN'):
  if key in env:raise RecoveryError('Custom runtime paths require an explicitly qualified manual recovery profile.')
 data=env.get('HSM_DATA','/data')
 if not data or not data.startswith('/data') or '..' in data.split('/') or not (data=='/data' or data.startswith('/data/')):raise RecoveryError('Unsupported data directory.')
 mount=next(v for v in hsm['volumeMounts'] if v['mountPath']=='/data');volume=next(v for v in pod['volumes'] if v['name']==mount['name']);pvc=volume['persistentVolumeClaim']['claimName']
 uid=json.loads(cluster.run('get','pvc',pvc,'-o','json'))['metadata']['uid'];require_images(a.context,[image]);helper=None;stopped=False
 try:
  print('Stopping the selected single-writer deployment for a consistent platform snapshot.',file=sys.stderr)
  cluster.run('scale','deployment/'+a.deployment,'--replicas=0');stopped=True
  # Match the actual deployment selector rather than assuming a shared app label.
  selector=','.join(k+'='+v for k,v in deployment['spec']['selector']['matchLabels'].items())
  cluster.run('wait','--for=delete','pod','-l',selector,'--timeout=120s')
  helper=cluster.helper(pvc,image)
  manifest=json.loads(cluster.run('exec',helper,'--','hsm-server','platform-backup','--data-dir',data,'--recipient',recipient,'--output','/run/recovery/platform.age'))
  # Transfer only ciphertext. No host process receives raw engine or database files.
  fd=os.open(a.output,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
  try:
   with os.fdopen(fd,'wb') as destination:
    result=subprocess.run(cluster.base+['exec',helper,'--','cat','/run/recovery/platform.age'],stdout=destination,stderr=subprocess.PIPE,timeout=240)
    if result.returncode:raise RecoveryError('Encrypted archive transfer failed.')
    destination.flush();os.fsync(destination.fileno())
   remote=cluster.run('exec',helper,'--','sha256sum','/run/recovery/platform.age').decode().split()[0]
   import hashlib
   with a.output.open('rb') as f:local=hashlib.file_digest(f,'sha256').hexdigest()
   if local!=remote:raise RecoveryError('Ciphertext transfer digest mismatch.')
   parent=os.open(a.output.parent,os.O_RDONLY)
   try:os.fsync(parent)
   finally:os.close(parent)
  except BaseException:a.output.unlink(missing_ok=True);raise
  result={'archive_id':manifest['id'],'archive_sha256':local,'archive':str(a.output),'context':a.context,'namespace':a.namespace,'deployment':a.deployment,'pvc_uid':uid,'image':image,'manifest':manifest}
  save_private(a.receipt,(json.dumps(result,indent=2)+'\n').encode())
  cluster.run('delete','pod',helper,'--wait=true');helper=None
  cluster.run('scale','deployment/'+a.deployment,'--replicas='+str(replicas));stopped=False
  if replicas:cluster.run('rollout','status','deployment/'+a.deployment,'--timeout=120s')
  current=json.loads(cluster.run('get','pvc',pvc,'-o','json'))['metadata']['uid']
  if current!=uid:raise RecoveryError('Source PVC identity changed unexpectedly.')
  return {'archive_id':manifest['id'],'archive_sha256':local,'archive':str(a.output),'receipt':str(a.receipt),'source_resumed':bool(replicas),'source_pvc_preserved':True}
 except BaseException:
  if helper:
   print('Offline helper retained: '+helper+' in '+a.namespace+'. Export/check the archive before deleting it.',file=sys.stderr)
  if stopped:print('The selected source is stopped. Inspect the helper and resume explicitly; no store was replaced.',file=sys.stderr)
  raise

def restore(a):
 if not re.fullmatch(r'hsm-recovery-[a-z0-9][a-z0-9-]{0,40}',a.namespace):raise RecoveryError('Cold recovery requires a new hsm-recovery-* namespace.')
 for path in (a.credential_output,Path(str(a.credential_output)+'.pending.json'),a.receipt):available(path);private_parent(path)
 if (a.credential_output.parent.resolve()/a.credential_output.name).is_relative_to(ROOT.resolve()):raise RecoveryError('Save recovered credentials outside the checkout.')
 saved=json.loads(private_read(a.backup_receipt,5*1024*1024))
 expected=saved.get('archive_sha256')
 if not isinstance(expected,str) or not re.fullmatch(r'[0-9a-f]{64}',expected):raise RecoveryError('Invalid trusted backup receipt.')
 key=private_read(a.identity_file)
 # Validate and stream a private regular archive; refuse symlinks and exposed metadata.
 archive_fd=os.open(a.archive,os.O_RDONLY|os.O_NOFOLLOW);archive=os.fdopen(archive_fd,'rb');info=os.fstat(archive.fileno())
 if not stat.S_ISREG(info.st_mode) or info.st_mode&0o077 or info.st_size>257*1024*1024:archive.close();raise RecoveryError('Private bounded encrypted archive required.')
 import hashlib
 digest=hashlib.file_digest(archive,'sha256').hexdigest();archive.seek(0)
 if digest!=expected:archive.close();raise RecoveryError('Archive digest differs from the trusted backup receipt; no namespace was created.')
 cluster=Cluster(a.context,a.namespace)
 if cluster.run('get','namespace',a.namespace,'--ignore-not-found').strip():archive.close();raise RecoveryError('Cold recovery namespace already exists; it will not be reused.')
 volume_name=getattr(a,'volume_name',None)
 store_marker=getattr(a,'store_marker',None)
 if bool(volume_name)!=bool(store_marker):archive.close();raise RecoveryError('Retained recovery requires both --volume-name and --store-marker.')
 if volume_name:
  if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}',volume_name) or not re.fullmatch(r'[0-9a-f]{32}',store_marker):archive.close();raise RecoveryError('Invalid retained volume or store marker.')
  pv=json.loads(cluster.run('get','pv',volume_name,'-o','json'))
  spec=pv.get('spec',{});claim=spec.get('claimRef',{})
  if (spec.get('persistentVolumeReclaimPolicy')!='Retain' or spec.get('storageClassName','')!='' or
      spec.get('hostPath',{}).get('type')!='Directory' or not spec.get('hostPath',{}).get('path','').startswith('/hsm-host/') or
      claim.get('namespace')!=a.namespace or claim.get('name')!='hsm-data' or
      pv.get('status',{}).get('phase') not in ('Available','Pending')):
   archive.close();raise RecoveryError('Retained volume is not a prebound host-backed recovery volume.')
 require_images(a.context,[a.image or 'hsm-lab/server:local']);created=False;helper=None
 try:
  cluster.create({'apiVersion':'v1','kind':'Namespace','metadata':{'name':a.namespace,'labels':{'pod-security.kubernetes.io/enforce':'restricted','hsm-lab/profile':'platform-recovery'}}});created=True
  claim_spec={'accessModes':['ReadWriteOnce'],'resources':{'requests':{'storage':'1Gi'}}}
  if volume_name:claim_spec.update({'storageClassName':'','volumeName':volume_name})
  cluster.create({'apiVersion':'v1','kind':'PersistentVolumeClaim','metadata':{'name':'hsm-data','namespace':a.namespace},'spec':claim_spec})
  helper=cluster.helper('hsm-data',a.image or 'hsm-lab/server:local')
  cluster.upload(helper,'/run/recovery/platform.age',file=archive)
  remote=cluster.run('exec',helper,'--','sha256sum','/run/recovery/platform.age').decode().split()[0]
  if remote!=expected:raise RecoveryError('Transferred archive differs from trusted receipt.')
  cluster.upload(helper,'/run/recovery/identity.key',raw=key)
  receipt=json.loads(cluster.run('exec',helper,'--','hsm-server','platform-restore','--archive','/run/recovery/platform.age','--identity-file','/run/recovery/identity.key','--target-dir','/data/recovered','--administrator',a.administrator,'--credential-output','/run/recovery/administrator.key','--confirm','RESTORE_PLATFORM'))
  if receipt.get('archive_sha256')!=expected or receipt.get('archive_id')!=saved.get('archive_id'):raise RecoveryError('Recovery receipt differs from trusted backup selection.')
  secret=cluster.run('exec',helper,'--','cat','/run/recovery/administrator.key')
  if not re.fullmatch(b'[0-9a-f]{64}\n',secret):raise RecoveryError('Invalid private recovery credential output.')
  save_private(a.credential_output,secret)
  ticket=cluster.run('exec',helper,'--','cat','/run/recovery/administrator.key.pending.json');save_private(Path(str(a.credential_output)+'.pending.json'),ticket)
  receipt.update(context=a.context,namespace=a.namespace,credential_file=str(a.credential_output))
  save_private(a.receipt,(json.dumps(receipt,indent=2)+'\n').encode())
  if store_marker:
   cluster.run('exec',helper,'--','sh','-c','set -eu; umask 077; test ! -e /data/recovered/.hsm-store-id; printf "%s\\n" "$1" > /data/recovered/.hsm-store-id; sync','marker',store_marker)
  # Remove all helper copies of recovery identities and credentials before serving.
  cluster.run('delete','pod',helper,'--wait=true');helper=None
  parsed=subprocess.run(['kubectl','--context',a.context,'create','--dry-run=client','--validate=false','-f',str(ROOT/'deploy/kubernetes.yaml'),'-o','json'],capture_output=True,timeout=60)
  if parsed.returncode:raise RecoveryError('Cannot render the standard recovery deployment.')
  base=decode_resources(parsed.stdout)
  resources=recovered_resources(base,a.namespace,receipt,store_marker)
  if a.image:
   for item in resources['items']:
    if item['kind']=='Deployment':
     item['spec']['template']['spec']['containers'][0]['image']=a.image
     for container in item['spec']['template']['spec'].get('initContainers',[]):container['image']=a.image
  cluster.create(resources);cluster.run('rollout','status','deployment/hsm-lab','--timeout=120s')
  return {'restored':True,'namespace':a.namespace,'receipt':str(a.receipt),'credential_file':str(a.credential_output),'old_credentials_invalidated':True,'application_readmission_required':bool(receipt.get('partition'))}
 except BaseException:
  if created:print('Cold-recovery namespace retained for inspection: '+a.namespace+'. The working namespace was not modified.',file=sys.stderr)
  if helper:print('Private recovery helper retained: '+helper+'. Save/inspect outputs before removing it.',file=sys.stderr)
  raise
 finally:archive.close()

def main():
 p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
 b=sub.add_parser('backup');b.add_argument('--namespace',default='hsm-lab');b.add_argument('--deployment',default='hsm-lab');b.add_argument('--recipient-file',type=Path,required=True);b.add_argument('--output',type=Path,required=True);b.add_argument('--receipt',type=Path,required=True)
 r=sub.add_parser('restore');r.add_argument('--namespace',required=True);r.add_argument('--archive',type=Path,required=True);r.add_argument('--backup-receipt',type=Path,required=True);r.add_argument('--identity-file',type=Path,required=True);r.add_argument('--administrator',required=True);r.add_argument('--credential-output',type=Path,required=True);r.add_argument('--receipt',type=Path,required=True);r.add_argument('--volume-name');r.add_argument('--store-marker')
 for parser in (b,r):parser.add_argument('--context');parser.add_argument('--image');parser.add_argument('--confirm',required=True,help='exact namespace name')
 a=p.parse_args()
 if a.confirm!=a.namespace:p.error('--confirm must exactly match --namespace')
 if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}',a.namespace):p.error('invalid namespace')
 a.context=a.context or (ROOT/'.lab/kube-context').read_text().strip()
 for name in ('recipient_file','output','receipt','archive','backup_receipt','identity_file','credential_output'):
  if hasattr(a,name):setattr(a,name,getattr(a,name).expanduser().absolute())
 outputs=[a.receipt,a.output] if a.command=='backup' else [a.receipt,a.credential_output,Path(str(a.credential_output)+'.pending.json')]
 if len(set(outputs))!=len(outputs):p.error('choose distinct output paths')
 try:print(json.dumps(backup(a) if a.command=='backup' else restore(a),indent=2))
 except (Exception,KeyboardInterrupt) as error:
  print('Platform operation incomplete: '+type(error).__name__+'. '+(str(error) if isinstance(error,RecoveryError) else 'Inspect the selected helper/receipt; secret-bearing command output suppressed.'),file=sys.stderr);return 1
 return 0
if __name__=='__main__':raise SystemExit(main())
