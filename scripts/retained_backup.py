#!/usr/bin/env python3
"""Take and check encrypted platform backups for a retained local HSM store."""
import argparse, datetime as dt, fcntl, hashlib, json, os, secrets, stat, subprocess, sys, time
from pathlib import Path
import host_recovery as host

ROOT=Path(__file__).resolve().parents[1]

def digest(path):
 h=hashlib.sha256()
 with path.open('rb') as source:
  for block in iter(lambda:source.read(1024*1024),b''):h.update(block)
 return h.hexdigest()

def custody(state):
 value=host.private(state/'offdevice-custody.json')
 selected=host.private(Path(value['platform_archive_selection']))
 return selected['public_recipient'],selected['recovery_identity']

def adopt(state,profile,archive,receipt):
 if not archive.is_file() or archive.is_symlink() or archive.stat().st_mode&0o077:
  raise host.RecoveryError('Private encrypted archive required')
 saved=host.private(receipt)
 if digest(archive)!=saved.get('archive_sha256') or saved.get('pvc_uid')!=profile['pvc_uid'] or saved.get('image')!=profile['server_image'] or saved.get('manifest',{}).get('format')!=1:
  raise host.RecoveryError('Backup digest, source volume, image or format differs')
 recipient,identity=custody(state)
 if not Path(identity).is_file() or Path(identity).stat().st_mode&0o077:
  raise host.RecoveryError('Private recovery identity is unavailable')
 selection={'version':1,'archive':str(archive),'backup_receipt':str(receipt),'recovery_identity':identity,
            'public_recipient':recipient,'source_context':profile['context'],'source_namespace':profile['namespace'],
            'source_pvc_uid':profile['pvc_uid'],'image':profile['server_image']}
 path=state/'retained-backup-selection.json'
 host.save(path,selection,replace=path.exists())
 return {'archive':str(archive),'receipt':str(receipt),'sha256':saved['archive_sha256'],'source_pvc_preserved':True}

def check(state,maximum_hours):
 profile=host.private(state/'retained-store.json');host.check_host(profile,restored=True)
 selected=host.private(state/'retained-backup-selection.json')
 archive=Path(selected['archive']);receipt=Path(selected['backup_receipt'])
 result=adopt_check(profile,selected,archive,receipt)
 age=(dt.datetime.now(dt.timezone.utc)-dt.datetime.fromisoformat(result['created_at'].replace('Z','+00:00'))).total_seconds()/3600
 result.update(age_hours=round(age,2),max_age_hours=maximum_hours,recent=0<=age<=maximum_hours)
 return result

def adopt_check(profile,selected,archive,receipt):
 saved=host.private(receipt)
 if (selected.get('source_context')!=profile['context'] or selected.get('source_namespace')!=profile['namespace'] or
     selected.get('source_pvc_uid')!=profile['pvc_uid'] or selected.get('image')!=profile['server_image'] or
     not archive.is_file() or archive.is_symlink() or archive.stat().st_mode&0o077 or
     digest(archive)!=saved.get('archive_sha256') or saved.get('pvc_uid')!=profile['pvc_uid']):
  raise host.RecoveryError('Current backup is unavailable or differs from the retained store')
 return {'ready':True,'created_at':saved['manifest']['created'],'archive_sha256':saved['archive_sha256'],'source_pvc_uid':profile['pvc_uid']}

def backup(state,root):
 profile=host.private(state/'retained-store.json');host.check_host(profile,restored=True)
 if root.is_relative_to(Path(profile['host_root'])) or root.is_relative_to(ROOT):raise host.RecoveryError('Backup location must be separate from store and checkout')
 observed=subprocess.run([str(ROOT/'scripts/labctl'),'status','--json'],capture_output=True,text=True,timeout=60)
 try:status=json.loads(observed.stdout)
 except ValueError:raise host.RecoveryError('Authenticated lab status is unavailable') from None
 app=status.get('application') or {}
 if (not status.get('deployment_ready') or not status.get('retained_store_guard') or
     app.get('audit_profile')!='local' or not app.get('gateway_ready') or app.get('maintenance') or
     app.get('sessions')!=0 or app.get('active_calls')!=0):
  raise host.RecoveryError('Backup deferred: lab is not healthy and idle')
 recipient,_=custody(state)
 root.mkdir(mode=0o700,parents=True,exist_ok=True)
 if root.is_symlink() or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077:
  raise host.RecoveryError('Backup directory must be private and owner-only (chmod 700)')
 run=root/('retained-'+secrets.token_hex(5));run.mkdir(mode=0o700)
 command=['python3',str(ROOT/'scripts/platform-recovery.py'),'backup','--context',profile['context'],
          '--namespace',profile['namespace'],'--confirm',profile['namespace'],'--image',profile['server_image'],
          '--recipient-file',recipient,'--output',str(run/'platform.age'),'--receipt',str(run/'backup.json')]
 marker=state/'retained-backup-running.json'
 host.save(marker,{'version':1,'pid':os.getpid(),'started_at':int(time.time()),'context':profile['context'],'pvc_uid':profile['pvc_uid']})
 try:process=subprocess.run(command,env={**os.environ,'KUBECONFIG':profile['kubeconfig']},capture_output=True,text=True,timeout=600)
 finally:marker.unlink(missing_ok=True)
 if process.returncode:raise host.RecoveryError('Backup failed; inspect the named source deployment before retrying: '+process.stderr[-400:])
 output=json.loads(process.stdout)
 if not output.get('source_resumed') or not output.get('source_pvc_preserved'):
  raise host.RecoveryError('Backup completed without source continuity confirmation')
 result=adopt(state,profile,run/'platform.age',run/'backup.json')
 return result

def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('command',choices=('adopt','backup','check'))
 parser.add_argument('--state-dir',type=Path,default=ROOT/'.lab');parser.add_argument('--archive',type=Path)
 parser.add_argument('--receipt',type=Path);parser.add_argument('--backup-root',type=Path,default=Path.home()/'.local/share/hsm-lab/backups')
 parser.add_argument('--max-age-hours',type=float,default=36)
 args=parser.parse_args();os.umask(0o077);state=args.state_dir.expanduser().absolute()
 try:
  if args.command=='adopt':
   if not args.archive or not args.receipt:parser.error('adopt needs --archive and --receipt')
   profile=host.private(state/'retained-store.json');host.check_host(profile,restored=True)
   result=adopt(state,profile,args.archive.expanduser().absolute(),args.receipt.expanduser().absolute())
  elif args.command=='backup':
   fd=os.open(state/'retained-backup.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
   try:
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    result=backup(state,args.backup_root.expanduser().absolute())
   finally:os.close(fd)
  else:result=check(state,args.max_age_hours)
  print(json.dumps(result,indent=2));return 0 if result.get('recent',True) else 1
 except (OSError,ValueError,KeyError,host.RecoveryError,subprocess.TimeoutExpired) as error:
  print('Retained backup check failed: '+str(error),file=sys.stderr);return 1

if __name__=='__main__':raise SystemExit(main())
