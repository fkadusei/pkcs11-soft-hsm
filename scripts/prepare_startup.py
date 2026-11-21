#!/usr/bin/env python3
"""Render private macOS startup/health drafts; never install or execute them."""
import argparse,json,os,plistlib,re,shutil,stat,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

def prepare(output,context,state_dir,namespace='hsm-lab',label='org.hsm-lab.start',kubeconfig=None,wait_seconds=300,bin_dir=None,action="boot",interval=60,port=8084):
 if type(port)is not int or not 1024<=port<=65535:raise ValueError('explicit unprivileged lab port required')
 if action not in ('boot','health') or not 30<=interval<=3600:raise ValueError('invalid draft action/health interval')
 if not context or '\n' in context or not re.fullmatch('[a-z0-9][a-z0-9-]{0,62}',namespace) or not re.fullmatch(r'org\.hsm-lab\.[a-z0-9.-]+',label) or not 1<=wait_seconds<=1800:raise ValueError('invalid explicit startup selection')
 output=Path(output);state=Path(state_dir)
 if not output.is_absolute() or not state.is_absolute():raise ValueError('absolute output/state paths required')
 for path in (output.parent,state):
  info=path.lstat()
  if not stat.S_ISDIR(info.st_mode) or path.is_symlink() or info.st_uid!=os.getuid() or info.st_mode&(0o077 if path==output.parent else 0o022):raise ValueError('private output and owner-controlled lifecycle state directories required')
 if output.exists() or output.is_symlink():raise ValueError('choose a new draft output; never overwrite a login agent')
 if output.resolve().is_relative_to((Path.home()/'Library/LaunchAgents').resolve()):raise ValueError('prepare outside LaunchAgents; installation is a separate operator action')
 tools=[]
 for name in ('docker','kubectl','kind'):
  path=shutil.which(name)
  if not path:raise ValueError('required startup tools unavailable')
  tools.append(str(Path(path).resolve().parent));tools.append(str(Path(path).parent))
 path_value=':'.join(dict.fromkeys([str(Path(sys.executable).parent),*tools,'/usr/bin','/bin','/usr/sbin','/sbin']))
 environment={'PATH':path_value,'HSM_LAB_STATE_DIR':str(state),'HSM_LAB_NAMESPACE':namespace}
 if bin_dir:
  if not Path(bin_dir).is_absolute():raise ValueError('absolute tool binary directory required')
  environment['HSM_LAB_BIN_DIR']=str(bin_dir)
 if kubeconfig:
  config=Path(kubeconfig);info=config.lstat()
  if not config.is_absolute() or config.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:raise ValueError('private explicit kubeconfig reference required')
  environment['KUBECONFIG']=str(config)
 arguments=[str(Path(sys.executable).resolve()),str(ROOT/'scripts/lab.py'),action,'--context',context,'--port',str(port)]
 arguments+=['--wait-seconds',str(wait_seconds)] if action=='boot' else ['--notify','--notification-backend','desktop','--json']
 value={'Label':label,'ProgramArguments':arguments,'WorkingDirectory':str(ROOT),'EnvironmentVariables':environment,'RunAtLoad':True,'KeepAlive':False,'ProcessType':'Background','StandardOutPath':str(output.parent/(action+'.stdout.log')),'StandardErrorPath':str(output.parent/(action+'.stderr.log'))}
 if action=='health':value['StartInterval']=interval
 created=[]
 try:
  for path,raw in ((output,plistlib.dumps(value)),(output.parent/(action+'.stdout.log'),b''),(output.parent/(action+'.stderr.log'),b'')):
   fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600);created.append(path)
   with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
  fd=os.open(output.parent,os.O_RDONLY)
  try:os.fsync(fd)
  finally:os.close(fd)
 except BaseException:
  for path in reversed(created):path.unlink(missing_ok=True)
  raise
 return {'version':1,'prepared':True,'action':action,'installed':False,'lab_started':False,'login_reboot_verified':False}

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);p.add_argument('--context',required=True);p.add_argument('--state-dir',type=Path,required=True);p.add_argument('--namespace',default='hsm-lab');p.add_argument('--label',default='org.hsm-lab.start');p.add_argument('--kubeconfig',type=Path);p.add_argument('--wait-seconds',type=int,default=300);p.add_argument('--bin-dir',type=Path);p.add_argument('--action',choices=['boot','health'],default='boot');p.add_argument('--interval',type=int,default=60);p.add_argument('--port',type=int,default=8084);a=p.parse_args()
 try:print(json.dumps(prepare(a.output,a.context,a.state_dir,a.namespace,a.label,a.kubeconfig,a.wait_seconds,a.bin_dir,a.action,a.interval,a.port),indent=2));return 0
 except (ValueError,OSError):print('Startup draft could not be prepared; check explicit targets, private permissions and new output paths.',file=sys.stderr);return 1
if __name__=='__main__':raise SystemExit(main())
