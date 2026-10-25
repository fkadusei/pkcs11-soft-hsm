"""Private metadata snapshots and deduplicated rotation alerts; never handles PINs."""
import fcntl,hashlib,json,os,re,stat,tempfile,time
from pathlib import Path

class ReminderError(Exception):pass

def load_private(path):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
 with os.fdopen(fd) as f:
  info=os.fstat(f.fileno())
  if not stat.S_ISREG(info.st_mode) or info.st_mode&0o077:raise ReminderError('Reminder state must be a private regular file (chmod 600).')
  raw=f.read(1_000_001)
 if len(raw)>1_000_000:raise ReminderError('Reminder state exceeds its size limit.')
 return json.loads(raw)

def write_private(path,value):
 path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 with tempfile.NamedTemporaryFile('w',dir=path.parent,delete=False) as f:
  os.chmod(f.name,0o600);json.dump(value,f);f.write('\n');f.flush();os.fsync(f.fileno());temporary=f.name
 try:os.replace(temporary,path)
 finally:
  if os.path.exists(temporary):os.unlink(temporary)
 fd=os.open(path.parent,os.O_RDONLY)
 try:os.fsync(fd)
 finally:os.close(fd)

def normalize(raw):
 if raw.get('version')!=1:raise ReminderError('Unsupported reminder report version.')
 owner=raw.get('owner');prefs=raw.get('preferences',{})
 if not isinstance(owner,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}',owner):raise ReminderError('Invalid reminder owner.')
 def integer(value):
  if type(value) is not int or value<0 or value>253402300799:raise ReminderError('Invalid reminder date/count.')
  return value
 interval=integer(prefs.get('interval_days'));warning=integer(prefs.get('warning_days'))
 if not 1<=interval<=365 or warning>=interval:raise ReminderError('Invalid reminder interval.')
 if type(prefs.get('enabled')) is not bool or type(prefs.get('credential_enabled')) is not bool:raise ReminderError('Invalid reminder preferences.')
 out={'version':1,'owner':owner,'generated_at':integer(raw.get('generated_at')),'preferences':{'enabled':prefs['enabled'],'credential_enabled':prefs['credential_enabled'],'interval_days':interval,'warning_days':warning,'started_at':integer(prefs.get('started_at'))},'items':[]}
 if not isinstance(raw.get('items'),list) or len(raw['items'])>1000:raise ReminderError('Invalid reminder collection.')
 bases={'tracking started; original credential rotation date unknown','credential activation recorded by the service','tracking started; previous user-PIN change date unknown','manually scheduled; previous user-PIN change date unknown','successful user-PIN change recorded through the management API','user-reported PIN change; not independently verified'}
 seen=set()
 for item in raw['items']:
  key=item.get('id');kind=item.get('kind');basis=item.get('basis')
  if not isinstance(key,str) or not re.fullmatch(r'[A-Za-z0-9_:-]{1,200}',key) or key in seen or kind not in ('credential','token_pin') or basis not in bases:raise ReminderError('Invalid reminder metadata.')
  seen.add(key)
  value={'id':key,'kind':kind,'due_at':integer(item.get('due_at')),'basis':basis,'last_changed_at':None if item.get('last_changed_at') is None else integer(item['last_changed_at'])}
  if kind=='token_pin':
   token=item.get('token')
   if not isinstance(token,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}',token):raise ReminderError('Invalid token selector.')
   value['token']=token
  if item.get('expires_at') is not None:value['expires_at']=integer(item['expires_at'])
  out['items'].append(value)
 return out

def collect(context,namespace,credential_path,state_dir,fetch,notify=False,now=None):
 directory=Path(state_dir);directory.mkdir(mode=0o700,parents=True,exist_ok=True)
 fd=os.open(directory/'reminder-check.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
 try:
  info=os.fstat(fd)
  if not stat.S_ISREG(info.st_mode) or info.st_mode&0o077:raise ReminderError('Reminder lock must be a private regular file.')
  fcntl.flock(fd,fcntl.LOCK_EX)
  return _collect(context,namespace,credential_path,state_dir,fetch,notify,now)
 finally:os.close(fd)

def _collect(context,namespace,credential_path,state_dir,fetch,notify=False,now=None):
 now=int(time.time()) if now is None else now
 binding={'context':context,'namespace':namespace,'credential_file':str(Path(credential_path).absolute())}
 scope=hashlib.sha256(json.dumps(binding,sort_keys=True).encode()).hexdigest()[:32]
 cache=Path(state_dir)/('reminders-'+scope+'.json');emissions=Path(state_dir)/('reminder-emissions-'+scope+'.json')
 source='live';refresh_error=None
 try:report=normalize(fetch())
 except Exception as error:
  refresh_error='local_connection_denied' if isinstance(error,PermissionError) else 'metadata_unavailable'
  source='cached'
  try:
   saved=load_private(cache)
   if saved.get('binding')!=binding:raise ReminderError('Reminder cache binding mismatch.')
   report=normalize(saved['report'])
  except Exception as e:raise ReminderError('Cannot refresh reminders and no valid private snapshot is available. Run the check while the lab is reachable.') from e
 else:write_private(cache,{'binding':binding,'report':report})
 alerts=[]
 for item in report['items']:
  item['state']='due' if now>=item['due_at'] else 'upcoming' if now>=item['due_at']-report['preferences']['warning_days']*86400 else 'scheduled'
  if report['preferences']['enabled'] and item['state']!='scheduled':alerts.append(dict(item))
 try:previous=load_private(emissions)
 except FileNotFoundError:previous={}
 except Exception as e:raise ReminderError('Notification-attempt state is invalid; inspect it before retrying.') from e
 if not isinstance(previous,dict) or not isinstance(previous.get('items',{}),dict):raise ReminderError('Invalid notification-attempt state.')
 if notify:
  alerts=[item for item in alerts if previous.get('items',{}).get(item['id'])!=item['state']]
  if source=='cached' and previous.get('source')!='cached':alerts.append({'id':'metadata_unavailable','kind':'health','state':'unavailable','message':'Live reminder dates could not be refreshed; cached dates may be stale. Check the lab and credential access.'})
  # This records returned alert metadata, not proof of an OS notification delivery.
  write_private(emissions,{'source':source,'emitted_at':now,'items':{i['id']:i['state'] for i in report['items'] if report['preferences']['enabled'] and i['state']!='scheduled'}})
 return {'checked_at':now,'context':context,'namespace':namespace,'owner':report['owner'],'source':source,'refresh_error':refresh_error,'snapshot_at':report['generated_at'],'stale':source=='cached','preferences':report['preferences'],'items':report['items'],'alerts':alerts,'emission_recorded':notify,'delivery_receipt':False}
