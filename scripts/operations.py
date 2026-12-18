"""Read-only activation/startup checks and owned optional dependency children."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time
import urllib.request

class OperationsError(Exception):pass
NAME=re.compile(r'^[a-z0-9][a-z0-9-]{0,62}$')

def private_file(path,limit=65536):
 path=Path(path)
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
 with os.fdopen(fd,'rb') as f:
  info=os.fstat(f.fileno())
  if not stat.S_ISREG(info.st_mode) or info.st_mode&0o077 or info.st_uid!=os.getuid():raise OperationsError('private owner-only regular metadata required')
  raw=f.read(limit+1)
 if len(raw)>limit:raise OperationsError('metadata budget exceeded')
 return raw

def private_json(path,limit=65536):return json.loads(private_file(path,limit))
def absolute(value):return isinstance(value,str) and Path(value).is_absolute() and '\x00' not in value
def valid_name(value):return isinstance(value,str) and bool(NAME.fullmatch(value))
def port(value):return type(value)is int and 1024<=value<=65535

def load_profile(path,lab,ctx):
 try:
  raw=private_file(path);p=json.loads(raw)
  if set(p)!= {'version','context','namespace','source_pvc_uid','witness','collector','custody'} or p['version']!=1 or p['context']!=ctx or p['namespace']!=lab.NAMESPACE:raise ValueError()
  if not isinstance(p['source_pvc_uid'],str) or not p['source_pvc_uid']:raise ValueError()
  w=p['witness'];c=p['collector'];custody=p['custody']
  if set(w)!= {'namespace','deployment','pvc','pvc_uid','observer_config','local_port','remote_port','stream','public_key'}:raise ValueError()
  if not all(valid_name(w[k]) for k in ('namespace','deployment','pvc')) or not w['pvc_uid'] or not absolute(w['observer_config']) or not port(w['local_port']) or type(w['remote_port'])is not int or not 1<=w['remote_port']<=65535:raise ValueError()
  if not all(isinstance(w[k],str) and re.fullmatch('[0-9a-f]{64}',w[k]) for k in ('stream','public_key')):raise ValueError()
  if set(c)!= {'config','data_dir','health_port'} or not absolute(c['config']) or not absolute(c['data_dir']) or not port(c['health_port']):raise ValueError()
  if set(custody)!= {'reviewed','off_device_confirmed','selection_file'} or type(custody['reviewed'])is not bool or type(custody['off_device_confirmed'])is not bool or not absolute(custody['selection_file']):raise ValueError()
  if len({w['local_port'],c['health_port']})!=2 or w['pvc_uid']==p['source_pvc_uid'] or w['namespace']==p['namespace'] and w['deployment']==lab.DEPLOYMENT:raise ValueError()
  return p,hashlib.sha256(raw).hexdigest()
 except (OSError,ValueError,TypeError,KeyError,AttributeError):raise OperationsError('invalid/private supervision profile or target mismatch') from None

def selected_profile(args,lab,ctx):
 path=getattr(args,'profile',None)
 if not path:
  reference=lab.STATE/'supervision-profile.json'
  if not reference.exists() and not reference.is_symlink():return None,None,None
  try:
   record=private_json(reference)
   if record.get('version')!=1 or record.get('context')!=ctx or not absolute(record.get('profile_file')):raise ValueError()
   path=record['profile_file']
  except (OSError,ValueError,OperationsError):raise OperationsError('saved supervision selection invalid; no fallback') from None
 p,digest=load_profile(path,lab,ctx)
 if not getattr(args,'profile',None) and record.get('profile_sha256')!=digest:raise OperationsError('saved supervision profile changed; review and configure again')
 return p,digest,str(Path(path).absolute())

def object_json(lab,ctx,namespace,kind,name):
 rc,out,_=lab.run(lab.kube(ctx,'-n',namespace,'get',kind,name,'-o','json'),15)
 if rc:raise OperationsError('dependency metadata unavailable')
 try:return json.loads(out)
 except ValueError:raise OperationsError('dependency metadata invalid') from None

def normalize_image(name):
 if name.startswith('docker.io/'):name=name[len('docker.io/'):]
 if '/' not in name:name='library/'+name
 return name

def image_cache(lab,ctx,images):
 rc,out,_=lab.run(lab.kube(ctx,'get','nodes','-o','json'),15)
 if rc:return False,[],True
 try:nodes=json.loads(out)['items']
 except (ValueError,KeyError,TypeError):return False,[],True
 if not nodes:return False,[],True
 missing=[];unknown=False
 for node in nodes:
  if not any(c.get('type')=='Ready' and c.get('status')=='True' for c in node.get('status',{}).get('conditions',[])):unknown=True;continue
  names={normalize_image(name) for image in node.get('status',{}).get('images') or [] for name in image.get('names') or []}
  if ctx.startswith('kind-'):
   name=node['metadata']['name'];rc,metadata,_=lab.run(['docker','inspect','--format','{{ index .Config.Labels "io.x-k8s.kind.cluster" }}',name],8)
   if rc or metadata!=ctx.removeprefix('kind-'):unknown=True;continue
   rc,listing,_=lab.run(['docker','exec',name,'ctr','--namespace','k8s.io','images','list','-q'],10)
   if rc:unknown=True;continue
   names.update(normalize_image(value) for value in listing.splitlines())
  elif not names:unknown=True;continue
  for image in images:
   if normalize_image(image) not in names:missing.append({'node':node['metadata']['name'],'image':image})
 return not missing and not unknown,missing,unknown

def images_of(deployment):
 return [c['image'] for c in deployment['spec']['template']['spec'].get('initContainers',[])+deployment['spec']['template']['spec']['containers']]

def collector_settings(p,lab,port_number):
 c=private_json(p['collector']['config']);w=private_json(p['witness']['observer_config'])
 if c.get('source_url','').rstrip('/')!='http://127.0.0.1:'+str(port_number):raise OperationsError('collector source must match selected loopback website')
 if c.get('witness_config')!=p['witness']['observer_config']:raise OperationsError('collector observer reference differs')
 if w.get('url','').rstrip('/')!='https://127.0.0.1:'+str(p['witness']['local_port']) or w.get('stream')!=p['witness']['stream'] or w.get('public_key')!=p['witness']['public_key']:raise OperationsError('observer target or independently selected pin differs')
 return c

def binary_json(lab,name,args,timeout=20):
 rc,out,_=lab.run([str(getattr(lab,'BIN',lab.ROOT/'bin')/name),*map(str,args)],timeout)
 if rc:raise OperationsError('verified readiness probe failed')
 try:return json.loads(out)
 except ValueError:raise OperationsError('readiness probe output invalid') from None

def witness_head(lab,p):
 out=binary_json(lab,'hsm-audit',['--head','--witness-config',p['witness']['observer_config']])
 cp=out.get('checkpoint',{})
 if out.get('verdict')!='PASS' or not out.get('fresh_witness_head') or out.get('public_key')!=p['witness']['public_key'] or cp.get('stream')!=p['witness']['stream']:raise OperationsError('fresh witness identity mismatch')
 return cp

def recovery_material(p):
 try:
  selected=private_json(p['custody']['selection_file']);receipt=private_json(selected['backup_receipt'],5<<20)
  archive=Path(selected['archive']);info=archive.lstat();key=Path(selected['recovery_identity']).lstat()
  if not stat.S_ISREG(info.st_mode) or info.st_mode&0o077 or info.st_uid!=os.getuid() or info.st_size>257<<20:raise ValueError()
  if not stat.S_ISREG(key.st_mode) or key.st_mode&0o077 or key.st_uid!=os.getuid():raise ValueError()
  if selected['source_context']!=p['context'] or selected['source_namespace']!=p['namespace'] or selected['source_pvc_uid']!=p['source_pvc_uid']:raise ValueError()
  fd=os.open(archive,os.O_RDONLY|os.O_NOFOLLOW)
  with os.fdopen(fd,'rb') as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
  return digest==receipt.get('archive_sha256')
 except (OSError,KeyError,ValueError,TypeError,OperationsError):return False

def collector_http(profile):
 request=urllib.request.Request('http://127.0.0.1:'+str(profile['collector']['health_port'])+'/status')
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
 with opener.open(request,timeout=2) as response:
  raw=response.read(8193)
 if len(raw)>8192:raise OperationsError('collector health response invalid')
 value=json.loads(raw)
 if not isinstance(value,dict) or value.get('version')!=1 or type(value.get('ready'))is not bool:raise OperationsError('collector health schema invalid')
 return value

def collector_owned(lab,ctx,profile):
 try:
  control=lab.read_json(lab.CONTROL);state=lab.read_json(lab.STATE/'dependency-state.json')
  age=(dt.datetime.now(dt.timezone.utc)-dt.datetime.fromisoformat(state['checked_at'])).total_seconds()
  if not lab.owned(control) or state.get('context')!=ctx or state.get('owner')!=control.get('owner') or state.get('supervisor_pid')!=control.get('pid') or state.get('profile_sha256')!=control.get('profile_sha256') or not 0<=age<=30:return False
  pid=state.get('children',{}).get('collector')
  if type(pid)is not int or pid<=1:return False
  rc,args,_=lab.run(['ps','-p',str(pid),'-o','args='],3)
  return rc==0 and str(getattr(lab,'BIN',lab.ROOT/'bin')/'hsm-retain') in args and profile['collector']['config'] in args and profile['collector']['data_dir'] in args
 except (KeyError,ValueError,TypeError,OSError,AttributeError):return False

def preflight(lab,ctx,port_number,profile=None,helper_images=(),startup_only=False):
 r={'version':1,'checked_at':dt.datetime.now(dt.timezone.utc).isoformat(),'context':ctx,'namespace':lab.NAMESPACE,'activation_performed':False,'metadata_audit_may_advance':True,'ready_for_startup':False,'ready_for_enrollment':False,'ready_for_operations':False,'checks':[],'blockers':[]}
 def check(name,ok,code=None):
  r['checks'].append({'check':name,'status':'pass' if ok else 'blocked','code':code or ('verified' if ok else 'not_verified')})
  if not ok:r['blockers'].append(name)
  return ok
 docker_ok=lab.docker_ready() if hasattr(lab,'docker_ready') else lab.run(['docker','info','--format','{{.OSType}}'],15)[0]==0
 if not check('docker',docker_ok):return r
 if not check('cluster',lab.run(lab.kube(ctx,'get','--raw=/readyz'),12)[0]==0):return r
 try:
  deployment=object_json(lab,ctx,lab.NAMESPACE,'deployment',lab.DEPLOYMENT);claim=object_json(lab,ctx,lab.NAMESPACE,'pvc','hsm-data')
  env={v['name']:v.get('value') for c in deployment['spec']['template']['spec']['containers'] if c['name']=='hsm' for v in c.get('env',[])}
  witnessed='HSM_AUDIT_WITNESS_CONFIG' in env;partitioned='HSM_PARTITION' in env
 except (OperationsError,KeyError,TypeError):check('source_metadata',False);return r
 r['deployed_profile']='witnessed-audit-v1' if witnessed else 'local'
 storage=check('source_storage',claim.get('status',{}).get('phase')=='Bound' and (not profile or claim['metadata']['uid']==profile['source_pvc_uid']))
 images_ok,missing,unknown=image_cache(lab,ctx,images_of(deployment)+list(helper_images));check('source_images',images_ok,'cache_unknown' if unknown else 'image_not_loaded' if missing else 'verified');r['missing_images']=missing
 source_startup=storage and images_ok
 witness_ok=False;witness_genesis=False;collector_stage=False;collector_ready=False
 if profile:
  try:
   w=profile['witness'];wd=object_json(lab,ctx,w['namespace'],'deployment',w['deployment']);wc=object_json(lab,ctx,w['namespace'],'pvc',w['pvc']);bound=wc['metadata']['uid']==w['pvc_uid'] and wc.get('status',{}).get('phase')=='Bound';check('witness_storage',bound)
   wi,wm,wu=image_cache(lab,ctx,images_of(wd));check('witness_images',wi);r['missing_images']+=wm
   workload=check('witness_workload',wd.get('spec',{}).get('replicas')==1 and wd.get('status',{}).get('availableReplicas',0)>=1)
   collector_settings(profile,lab,port_number);check('dependency_configuration',True)
   try:cp=witness_head(lab,profile);witness_ok=True;witness_genesis=cp.get('sequence')==0 and cp.get('head')=='0'*64;check('fresh_pinned_witness',True);r['witness_sequence']=cp['sequence']
   except OperationsError:check('fresh_pinned_witness',False)
   witness_ok=witness_ok and bound and wi and workload
  except (OperationsError,KeyError,ValueError,OSError,TypeError):check('dependency_configuration',False)
  if startup_only:
   r['ready_for_startup']=source_startup and not partitioned and witnessed and witness_ok
   return r
 elif witnessed:
  check('supervision_profile',False,'witnessed_store_requires_explicit_profile');source_startup=False
 r['ready_for_startup']=source_startup and (not witnessed or witness_ok)
 if startup_only:return r
 try:
  app=lab.host_management(ctx,'status',port=port_number);identity=lab.host_management(ctx,'credentials',port=port_number)
  management_ok=check('management_access',identity.get('status')=='active' and identity.get('role')=='administrator')
  operational=app.get('gateway_ready') and not app.get('maintenance') and not any(app.get('faults',{}).get(k) for k in ('unavailable','audit_unavailable'))
  check('source_health',bool(operational));idle=check('source_idle',app.get('sessions')==0 and app.get('active_calls')==0)
  actual=app.get('audit_profile');check('profile_consistency',actual==r['deployed_profile'])
 except Exception:check('management_access',False);app={};operational=False;idle=False;actual=None;management_ok=False
 if not profile:
  check('activation_profile',False,'not_configured');r['ready_for_operations']=bool(r['ready_for_startup'] and operational and management_ok);return r
 try:
  settings=collector_settings(profile,lab,port_number)
  directory=Path(profile['collector']['data_dir']);info=directory.lstat();space=os.statvfs(directory)
  writable=stat.S_ISDIR(info.st_mode) and not directory.is_symlink() and info.st_mode&0o077==0 and info.st_uid==os.getuid() and os.access(directory,os.W_OK|os.X_OK) and space.f_bavail*space.f_frsize>=1<<20
  check('collector_storage',writable)
  args=['check','--config',profile['collector']['config']]
  if actual=='local':args.append('--unbound-source')
  probe=binary_json(lab,'hsm-retain',args)
  collector_stage=writable and probe.get('credentials_valid') and probe.get('public_key')==profile['witness']['public_key'] and probe.get('checkpoint',{}).get('stream')==profile['witness']['stream']
  check('collector_credentials_and_network',bool(collector_stage))
  if actual=='witnessed-audit-v1':
   retained=binary_json(lab,'hsm-retain',['status','--config',profile['collector']['config'],'--data-dir',directory])
   running=collector_owned(lab,ctx,profile) and collector_http(profile).get('ready') is True
   check('owned_collector_process',running)
   collector_ready=bool(running and retained.get('ready') and max(0,probe.get('checkpoint',{}).get('sequence',0)-retained.get('retained_sequence',-1))<=settings.get('max_lag_records',128) and probe.get('source_prefix_verified'))
   check('collector_verified_catchup',collector_ready)
  else:check('collector_verified_catchup',False,'requires_future_enrollment')
 except (OperationsError,OSError,ValueError,KeyError,TypeError):check('collector_credentials_and_network',False)
 if actual=='local':check('fresh_genesis_for_enrollment',witness_genesis)
 r['recovery_identity_contents_opened']=False
 backup=check('recovery_material_metadata',recovery_material(profile));review=check('custody_review',profile['custody']['reviewed'] and profile['custody']['off_device_confirmed'])
 r['ready_for_enrollment']=bool(actual=='local' and source_startup and idle and operational and management_ok and witness_ok and witness_genesis and collector_stage and backup and review and not partitioned)
 r['ready_for_operations']=bool(actual=='witnessed-audit-v1' and r['ready_for_startup'] and operational and management_ok and collector_ready)
 return r

class Children:
 """Only Popen objects created by this live supervisor authorize termination."""
 def __init__(self,lab,ctx,profile,digest,profile_path,owner,port_number):
  self.lab=lab;self.ctx=ctx;self.profile=profile;self.digest=digest;self.path=profile_path;self.owner=owner;self.port=port_number;self.children={};self.logs={};self.last_check=0
 def spawn(self,name,args):
  log=self.lab.STATE/(name+'.log')
  if log.exists() and log.stat().st_size>2<<20:os.replace(log,log.with_suffix('.previous.log'))
  f=log.open('a');os.chmod(log,0o600)
  child=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
  self.children[name]=child;self.logs[name]=f
 def terminate(self,name):
  child=self.children.pop(name,None)
  if child:self.lab.terminate_child(child)
  log=self.logs.pop(name,None)
  if log:log.close()
 def stop(self):
  self.terminate('collector');self.terminate('witness-forward')
 def tick(self):
  # A changed profile must be reviewed through a new explicit start. Never retarget.
  _,digest=load_profile(self.path,self.lab,self.ctx)
  if digest!=self.digest:raise OperationsError('supervision profile changed; stop and review before restarting')
  for name,child in list(self.children.items()):
   if child.poll() is not None:self.terminate(name)
  w=self.profile['witness'];c=self.profile['collector'];ready=False;code='dependencies_starting'
  try:
   deployment=object_json(self.lab,self.ctx,w['namespace'],'deployment',w['deployment'])
   claim=object_json(self.lab,self.ctx,w['namespace'],'pvc',w['pvc'])
   if claim['metadata']['uid']!=w['pvc_uid'] or claim.get('status',{}).get('phase')!='Bound':raise OperationsError('witness storage differs')
   if deployment.get('status',{}).get('availableReplicas',0)<1:raise OperationsError('witness unavailable')
   if 'witness-forward' not in self.children:
    if self.lab.port_busy(w['local_port']):raise OperationsError('unmanaged witness listener')
    self.spawn('witness-forward',['kubectl','--context',self.ctx,'-n',w['namespace'],'port-forward','--address','127.0.0.1','deployment/'+w['deployment'],str(w['local_port'])+':'+str(w['remote_port'])])
   witness_head(self.lab,self.profile)
   if self.lab.health(self.port) and 'collector' not in self.children:
    if self.lab.port_busy(c['health_port']):raise OperationsError('unmanaged collector listener')
    self.spawn('collector',[str(getattr(self.lab,'BIN',self.lab.ROOT/'bin')/'hsm-retain'),'serve','--config',c['config'],'--data-dir',c['data_dir'],'--listen','127.0.0.1:'+str(c['health_port'])])
   if 'collector' in self.children:
    health=binary_json(self.lab,'hsm-retain',['status','--config',c['config'],'--data-dir',c['data_dir']])
    ready=health.get('ready') is True and collector_http(self.profile).get('ready') is True
   code='verified' if ready else 'collector_not_ready'
  except (OperationsError,OSError,KeyError,ValueError):code='dependency_not_ready'
  self.lab.write_json(self.lab.STATE/'dependency-state.json',{'version':1,'owner':self.owner,'supervisor_pid':os.getpid(),'context':self.ctx,'profile_sha256':self.digest,'checked_at':dt.datetime.now(dt.timezone.utc).isoformat(),'ready':ready,'code':code,'children':{name:child.pid for name,child in self.children.items()}})
  return ready

def startup_witness(lab,ctx,profile):
 w=profile['witness'];deployment=object_json(lab,ctx,w['namespace'],'deployment',w['deployment']);claim=object_json(lab,ctx,w['namespace'],'pvc',w['pvc'])
 if claim['metadata']['uid']!=w['pvc_uid'] or claim.get('status',{}).get('phase')!='Bound':raise OperationsError('witness PVC differs; startup refused')
 ok,_,_=image_cache(lab,ctx,images_of(deployment))
 if not ok:raise OperationsError('witness images missing; preload before startup')
 if deployment['spec'].get('replicas') not in (0,1):raise OperationsError('single-writer witness required')
 if lab.run(lab.kube(ctx,'-n',w['namespace'],'scale','deployment/'+w['deployment'],'--replicas=1'),15)[0]:raise OperationsError('witness startup failed')
 if lab.run(['kubectl','--context',ctx,'-n',w['namespace'],'rollout','status','deployment/'+w['deployment'],'--timeout=120s'],135)[0]:raise OperationsError('witness not ready')
