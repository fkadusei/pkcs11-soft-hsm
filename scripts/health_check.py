"""Sanitized read-only health observations and explicit notification attempts."""
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import operations

class HealthError(Exception):pass
MESSAGES={
 'source_unavailable':'The lab workload is unavailable.',
 'docker_unavailable':'Docker health metadata is unavailable.',
 'cluster_unavailable':'Kubernetes health metadata is unavailable.',
 'website_unavailable':'The local lab connection is unavailable.',
 'health_metadata_unavailable':'Lab health metadata could not be observed.',
 'management_access':'Lab health metadata could not be authenticated.',
 'source_not_ready':'The lab service is not ready.',
 'storage_unavailable':'Lab persistent storage is unavailable.',
 'backup_unavailable':'The encrypted platform backup is missing or older than its allowed interval.',
 'supervisor_unavailable':'The lab connection supervisor is unavailable.',
 'dependency_configuration':'The audit dependency configuration needs attention.',
 'witness_unavailable':'The audit witness cannot be verified.',
 'collector_unavailable':'The audit collector is unavailable.',
 'collector_not_ready':'Audit collection is not ready.',
 'stale_evidence':'Retained audit evidence is stale.',
 'journal_lag':'Audit collection is behind the witness.',
 'storage_pressure':'Audit custody storage is approaching its configured limit.',
 'storage_failure':'Audit custody storage could not be written.',
 'capacity_exceeded':'Audit custody storage reached its configured limit.',
 'source_authentication':'The audit collector credential needs attention.',
 'source_history_unavailable':'Required audit history is unavailable.',
 'integrity_error':'Audit evidence integrity needs investigation.',
 'catchup_budget_exceeded':'Audit catch-up exceeded its configured budget.',
 'transport_budget_exceeded':'An audit response exceeded its configured budget.',
 'configuration_error':'Audit collection configuration needs attention.',
 'clock_anomaly':'An audit health timestamp needs investigation.'}

def observe(lab,ctx,port,profile=None):
 """Never uses the legacy bootstrap fallback or mutates workload/fault state."""
 codes=set();app={};snapshot={};witness_sequence=None;collector_expected=False
 planned_at_start=bool(getattr(lab,'planned_backup',lambda _ctx:False)(ctx))
 try:
  snapshot=lab.snapshot(ctx,port,detail=False)
  if not snapshot.get('docker_ready'):codes.add('docker_unavailable')
  if not snapshot.get('cluster_ready'):codes.add('cluster_unavailable')
  else:
   if not snapshot.get('storage_bound'):codes.add('storage_unavailable')
   if not snapshot.get('deployment_ready'):codes.add('source_unavailable')
  if not snapshot.get('supervisor_owned'):codes.add('supervisor_unavailable')
  if not snapshot.get('website_reachable'):codes.add('website_unavailable')
  if isinstance(snapshot.get('backup'),dict) and not snapshot['backup'].get('recent'):codes.add('backup_unavailable')
 except Exception:codes.add('health_metadata_unavailable')
 try:
  app=lab.host_management(ctx,'status',port=port)
  if not app.get('gateway_ready') or app.get('maintenance') or any(app.get('faults',{}).get(k) for k in ('unavailable','audit_unavailable')):codes.add('source_not_ready')
 except Exception:codes.add('management_access')
 mode=app.get('audit_profile','unknown')
 if mode not in ('local','witnessed-audit-v1'):mode='unknown'
 if mode=='witnessed-audit-v1':
  collector_expected=True
  if not profile:codes.add('dependency_configuration')
 if profile:
  try:
   operations.collector_settings(profile,lab,port)
   cp=operations.witness_head(lab,profile);witness_sequence=cp['sequence']
  except Exception:codes.add('witness_unavailable')
  if collector_expected:
   try:
    if not operations.collector_owned(lab,ctx,profile):raise HealthError('collector ownership unavailable')
    if not operations.collector_http(profile).get('ready'):codes.add('collector_not_ready')
   except Exception:codes.add('collector_unavailable')
   try:
    # Saved evidence freshness is useful even if the monitoring process is dead/hung.
    health=saved_health(lab,profile)
    values=health.get('alerts')
    if not isinstance(values,list) or any(not isinstance(value,str) for value in values):raise HealthError('invalid health codes')
    codes.update(code for code in values if code in MESSAGES)
    if any(value not in MESSAGES for value in values) or not health.get('ready') and not values:codes.add('collector_not_ready')
    cfg=operations.collector_settings(profile,lab,port)
    success=dt.datetime.fromisoformat(health.get('last_success','').replace('Z','+00:00'))
    age=(dt.datetime.now(dt.timezone.utc)-success).total_seconds()
    if age>cfg.get('stale_seconds',30):codes.add('stale_evidence')
    if age < -5:codes.add('clock_anomaly')
    retained=health.get('retained_sequence')
    if type(retained)is not int or retained<0:raise HealthError('invalid retained sequence')
    if witness_sequence is not None and witness_sequence-retained>cfg.get('max_lag_records',128):codes.add('journal_lag')
   except Exception:codes.add('collector_not_ready')

 planned=planned_at_start or bool(getattr(lab,'planned_backup',lambda _ctx:False)(ctx))
 if planned:
  codes.difference_update(('source_unavailable','website_unavailable','source_not_ready','management_access','supervisor_unavailable'))
 return {'version':1,'checked_at':dt.datetime.now(dt.timezone.utc).isoformat(),'ready':not codes and not planned,'planned_backup':planned,'source_audit_profile':mode,'collector_expected':collector_expected,'witness_sequence':witness_sequence,'alerts':[{'code':code,'message':MESSAGES[code]} for code in sorted(codes)],'lab_mutation_performed':False,'human_delivery_confirmed':False}

def saved_health(lab,profile):
 binary=Path(getattr(lab,'BIN',lab.ROOT/'bin'))/'hsm-retain'
 rc,raw,_=lab.run([str(binary),'status','--config',profile['collector']['config'],'--data-dir',profile['collector']['data_dir']],15)
 if rc not in (0,1) or len(raw)>8192:raise HealthError('saved collector status unavailable')
 value=json.loads(raw)
 if not isinstance(value,dict) or value.get('version')!=1 or type(value.get('ready'))is not bool:raise HealthError('saved collector status invalid')
 return value

def notify_backend(code,phase,backend):
 """Only fixed messages reach the OS; no path, selector, actor or exception text."""
 if code=='test':message='This is an HSM Lab test notification. No lab state was changed.'
 elif code in MESSAGES:message=('Recovered: ' if phase=='recovered' else '')+MESSAGES[code]
 else:raise HealthError('unknown notification category')
 if backend=='stdout':return {'backend':'stdout','accepted':True,'human_delivery_confirmed':False}
 if backend!='desktop':raise HealthError('unknown notification backend')
 if sys.platform!='darwin':return {'backend':'desktop','accepted':False,'human_delivery_confirmed':False}
 # Constants only, encoded as a quoted AppleScript string, never shell code.
 script='display notification '+json.dumps(message+' See http://localhost:8084/docs/operational-acceptance.html')+' with title "HSM Lab health"'
 try:
  result=subprocess.run(['/usr/bin/osascript','-e',script],capture_output=True,timeout=10)
  accepted=result.returncode==0
 except (OSError,subprocess.TimeoutExpired):accepted=False
 return {'backend':'desktop','accepted':accepted,'human_delivery_confirmed':False}

def emit(report,state_dir,binding,backend='stdout',repeat_seconds=3600,now=None,delivery=None):
 """Retry failed submissions and deduplicate accepted active/recovery phases."""
 if backend not in ('stdout','desktop') or not 60<=repeat_seconds<=86400:raise HealthError('invalid notification options')
 now=int(time.time()) if now is None else now
 directory=Path(state_dir);directory.mkdir(mode=0o700,parents=True,exist_ok=True)
 info=directory.lstat()
 if directory.is_symlink() or not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:raise HealthError('private notification state directory required')
 lock_path=directory/'health-alerts.lock';fd=os.open(lock_path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
 try:
  lock_info=os.fstat(fd)
  if not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid!=os.getuid() or lock_info.st_mode&0o077:raise HealthError('private notification lock required')
  fcntl.flock(fd,fcntl.LOCK_EX)
  state_path=directory/'health-alerts.json'
  try:state=operations.private_json(state_path)
  except FileNotFoundError:state={'version':1,'bindings':{}}
  except Exception:raise HealthError('invalid notification state; preserve it for inspection') from None
  if state.get('version')!=1 or not isinstance(state.get('bindings'),dict):raise HealthError('invalid notification state')
  key=hashlib.sha256(json.dumps([binding,backend],sort_keys=True).encode()).hexdigest()
  previous=state['bindings'].get(key,{})
  if not isinstance(previous,dict):raise HealthError('invalid notification history')
  active={alert['code'] for alert in report['alerts'] if alert['code'] in MESSAGES}
  events=[];next_state=dict(previous);send=delivery or notify_backend
  for code in sorted(set(previous)|active):
   old=previous.get(code,{})
   if not isinstance(old,dict) or type(old.get('last_accepted',0))is not int or type(old.get('active',False))is not bool:raise HealthError('invalid notification history')
   phase='active' if code in active else 'recovered'
   due=(code in active and (not old.get('active') or now-old.get('last_accepted',0)>=repeat_seconds or now<old.get('last_accepted',0))) or (code not in active and old.get('active'))
   if not due:continue
   result=send(code,phase,backend)
   accepted=result.get('accepted') is True
   events.append({'code':code,'phase':phase,'backend':backend,'accepted':accepted,'human_delivery_confirmed':False})
   if accepted:next_state[code]={'active':code in active,'last_accepted':now}
  state['bindings'][key]=next_state
  with tempfile.NamedTemporaryFile('w',dir=directory,delete=False) as f:
   temp=Path(f.name);os.chmod(temp,0o600);json.dump(state,f);f.flush();os.fsync(f.fileno())
  os.replace(temp,state_path);parent=os.open(directory,os.O_RDONLY)
  try:os.fsync(parent)
  finally:os.close(parent)
  return events
 finally:os.close(fd)
