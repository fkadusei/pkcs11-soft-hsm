#!/usr/bin/env python3
"""Retarget the owned macOS lab jobs and install an idle-only encrypted backup job."""
import argparse, os, plistlib, secrets, shutil, stat, subprocess, sys
from pathlib import Path
import host_recovery as host

ROOT=Path(__file__).resolve().parents[1]
LABELS=('org.hsm-lab.start','org.hsm-lab.health')
BACKUP='org.hsm-lab.retained-backup'

def docker_environment():
 socket=Path.home()/'.docker/run/docker.sock'
 if not socket.exists() or not stat.S_ISSOCK(socket.stat().st_mode):
  raise host.RecoveryError('Docker Desktop user socket is unavailable')
 return {'HOME':str(Path.home()),'DOCKER_HOST':'unix://'+str(socket)}

def command(args,allow_missing=False):
 result=subprocess.run(args,capture_output=True,text=True,timeout=45)
 if result.returncode and not allow_missing:raise host.RecoveryError(f'{args[0]} {args[1]} failed: '+result.stderr[-250:])
 return result

def save(path,value):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'wb') as output:
  plistlib.dump(value,output);output.flush();os.fsync(output.fileno())

def install(state):
 profile=host.private(state/'retained-store.json');host.check_host(profile,restored=True)
 if profile['context']!='kind-hsm-lab-durable' or profile['namespace']!='hsm-recovery-working':
  raise host.RecoveryError('Job installation requires the reviewed recovered lab target')
 directory=Path.home()/'Library/LaunchAgents';paths={label:directory/(label+'.plist') for label in LABELS}
 originals={label:plistlib.loads(path.read_bytes()) for label,path in paths.items()}
 python=originals[LABELS[0]]['ProgramArguments'][0]
 for label,value in originals.items():
  if value.get('Label')!=label or value.get('ProgramArguments',[])[:2]!=[python,str(ROOT/'scripts/lab.py')]:
   raise host.RecoveryError('Existing launch job differs from the owned lab template')
 backup_path=directory/(BACKUP+'.plist')
 if backup_path.exists() or backup_path.is_symlink():raise host.RecoveryError('Backup launch job already exists; inspect it before changing schedules')
 backup_dir=state/'pre-recovery-ec8cf384/launch-jobs';backup_dir.mkdir(mode=0o700,parents=True,exist_ok=False)
 for label,path in paths.items():
  shutil.copy2(path,backup_dir/path.name);os.chmod(backup_dir/path.name,0o600)
 domain='gui/'+str(os.getuid())
 for label,path in paths.items():
  if command(['launchctl','list',label],allow_missing=True).returncode==0:
   command(['launchctl','bootout',domain,str(path)])
 for label,path in paths.items():
  value=originals[label];argv=value['ProgramArguments'];i=argv.index('--context');argv[i+1]=profile['context']
  value['EnvironmentVariables']['HSM_LAB_NAMESPACE']=profile['namespace']
  value['EnvironmentVariables'].update(docker_environment())
  value['ProcessType']='Standard'
  temporary=path.with_name('.'+path.name+'.retained')
  save(temporary,value);os.replace(temporary,path)
  command(['launchctl','bootstrap',domain,str(path)])
 logs=Path(profile['credential_file']).parent
 if not logs.is_dir() or logs.stat().st_mode&0o077:raise host.RecoveryError('Private backup log directory missing')
 job={'Label':BACKUP,'ProgramArguments':[python,str(ROOT/'scripts/retained_backup.py'),'backup','--state-dir',str(state)],
      'EnvironmentVariables':{'PATH':originals[LABELS[0]]['EnvironmentVariables']['PATH'],**docker_environment()},
      'StartCalendarInterval':{'Hour':3,'Minute':30},'RunAtLoad':False,'KeepAlive':False,'ProcessType':'Standard',
      'StandardOutPath':str(logs/'backup.stdout.log'),'StandardErrorPath':str(logs/'backup.stderr.log')}
 save(backup_path,job);command(['launchctl','bootstrap',domain,str(backup_path)])
 for label in (*LABELS,BACKUP):command(['launchctl','list',label])
 return {'jobs_loaded':list((*LABELS,BACKUP)),'target':profile['context']+'/'+profile['namespace'],
         'backup_schedule_local':'03:30 daily when the Mac is available and lab is idle','previous_job_files':str(backup_dir)}

def repair_environment(state):
 profile=host.private(state/'retained-store.json');host.check_host(profile,restored=True)
 directory=Path.home()/'Library/LaunchAgents';labels=(*LABELS,BACKUP)
 paths={label:directory/(label+'.plist') for label in labels}
 values={label:plistlib.loads(path.read_bytes()) for label,path in paths.items()}
 for label,value in values.items():
  if value.get('Label')!=label or 'EnvironmentVariables' not in value:raise host.RecoveryError('Owned launch job identity differs')
  if label in LABELS and (value.get('ProgramArguments',[])[1:3]!=[str(ROOT/'scripts/lab.py'),'boot' if label==LABELS[0] else 'health'] or value['EnvironmentVariables'].get('HSM_LAB_NAMESPACE')!=profile['namespace']):
   raise host.RecoveryError('Startup or health job targets another lab')
  if label==BACKUP and value.get('ProgramArguments',[])[1:3]!=[str(ROOT/'scripts/retained_backup.py'),'backup']:
   raise host.RecoveryError('Backup job differs from the owned template')
 backup_dir=state/('launch-env-repair-'+secrets.token_hex(5));backup_dir.mkdir(mode=0o700)
 for label,path in paths.items():shutil.copy2(path,backup_dir/path.name);os.chmod(backup_dir/path.name,0o600)
 domain='gui/'+str(os.getuid());environment=docker_environment()
 for label,path in paths.items():
  if command(['launchctl','list',label],allow_missing=True).returncode==0:command(['launchctl','bootout',domain,str(path)])
 for label,path in paths.items():
  value=values[label];value['EnvironmentVariables'].update(environment);value['ProcessType']='Standard'
  temporary=path.with_name('.'+path.name+'.retained-env');save(temporary,value);os.replace(temporary,path)
  command(['launchctl','bootstrap',domain,str(path)])
 for label in labels:command(['launchctl','list',label])
 return {'jobs_repaired':list(labels),'docker_socket_pinned':True,'previous_job_files':str(backup_dir)}

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--state-dir',type=Path,default=ROOT/'.lab');p.add_argument('--repair-env',action='store_true');a=p.parse_args();os.umask(0o077)
 try:
  import json
  action=repair_environment if a.repair_env else install
  print(json.dumps(action(a.state_dir.expanduser().absolute()),indent=2));return 0
 except (OSError,ValueError,KeyError,host.RecoveryError,subprocess.TimeoutExpired) as e:
  print('Retained job installation incomplete: '+str(e),file=sys.stderr);return 1

if __name__=='__main__':raise SystemExit(main())
