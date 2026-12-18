#!/usr/bin/env python3
"""Prepare and inspect a retained host store for a dedicated kind lab."""
import argparse, hashlib, http.client, json, os, re, secrets, socket, stat, subprocess, sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
VOLUME='hsm-lab-retained'
MOUNT='/hsm-host'

class RecoveryError(Exception):pass

def call(args, *, data=None, timeout=240):
 p=subprocess.run(args,input=data,capture_output=True,timeout=timeout)
 if p.returncode:raise RecoveryError(f'{args[0]} operation failed; preserve the selected store and inspect the dedicated cluster')
 return p.stdout

def private(path):
 info=path.lstat()
 if not stat.S_ISREG(info.st_mode) or info.st_mode&0o077 or info.st_uid!=os.getuid():raise RecoveryError('Private owner-only metadata required')
 return json.loads(path.read_text())

def save(path,value,replace=False):
 target=path.with_name('.'+path.name+'.'+secrets.token_hex(5)) if replace else path
 fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'w') as f:json.dump(value,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
 if replace:os.replace(target,path)

def selection(path):
 selected=private(path)
 if 'platform_archive_selection' in selected:selected=private(Path(selected['platform_archive_selection']))
 receipt=private(Path(selected['backup_receipt']))
 archive=Path(selected['archive']);info=archive.lstat()
 if not stat.S_ISREG(info.st_mode) or info.st_mode&0o077 or info.st_size>257*1024*1024:
  raise RecoveryError('Private bounded encrypted archive required')
 digest=hashlib.sha256()
 with archive.open('rb') as source:
  for block in iter(lambda:source.read(1024*1024),b''):digest.update(block)
 if digest.hexdigest()!=receipt.get('archive_sha256'):
  raise RecoveryError('Archive differs from saved receipt')
 if receipt.get('manifest',{}).get('format')!=1 or selected.get('image')!=receipt.get('image'):
  raise RecoveryError('Unsupported archive or image selection')
 return selected,receipt

def kubectl(profile,*args,data=None):
 return call(['kubectl','--kubeconfig',profile['kubeconfig'],'--context',profile['context'],'--request-timeout=10s',*args],data=data,timeout=20)

def node_mounts(node):
 endpoint=os.environ.get('DOCKER_HOST','')
 if endpoint.startswith('unix://'):
  path=endpoint[len('unix://'):]
  if not path.startswith('/') or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}',node):
   raise RecoveryError('Invalid pinned Docker socket or node identity')
  class UnixConnection(http.client.HTTPConnection):
   def connect(self):
    self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    self.sock.settimeout(5)
    self.sock.connect(path)
  connection=UnixConnection('docker',timeout=5)
  try:
   connection.request('GET','/containers/'+node+'/json')
   response=connection.getresponse()
   if response.status!=200:raise RecoveryError('Dedicated Docker node inspection failed')
   raw=response.read(1024*1024+1)
   if len(raw)>1024*1024:raise RecoveryError('Docker node metadata exceeds limit')
   return json.loads(raw)['Mounts']
  finally:connection.close()
 return json.loads(call(['docker','inspect',node,'--format','{{json .Mounts}}'],timeout=20))

def check_host(profile,restored=False):
 root=Path(profile['host_root'])
 if not root.is_absolute() or not root.is_relative_to(Path.home()) or root.is_symlink() or not (root/'store').is_dir() or (root/'store').is_symlink() or (root/'store').stat().st_mode&0o077:
  raise RecoveryError('Private host store missing or changed')
 if not re.fullmatch('[0-9a-f]{32}',profile['store_marker']):raise RecoveryError('Invalid store identity')
 mounts=node_mounts(profile['cluster']+'-control-plane')
 if not any(m.get('Type')=='bind' and m.get('Source') in (str(root),'/host_mnt'+str(root)) and m.get('Destination')==MOUNT and m.get('RW') for m in mounts):
  raise RecoveryError('Dedicated node lacks the exact host store mount')
 if restored:
  target=root/'store/recovered'
  if not (target/'.hsm-store-id').is_file() or (target/'.hsm-store-id').read_text().strip()!=profile['store_marker'] or not (target/'management.sqlite').is_file() or not (target/'live/tokens').is_dir():
   raise RecoveryError('Restored store identity or required files differ')
  claim=json.loads(kubectl(profile,'-n',profile['namespace'],'get','pvc','hsm-data','-o','json'))
  pv=json.loads(kubectl(profile,'get','pv',VOLUME,'-o','json'))
  if claim['metadata']['uid']!=profile['pvc_uid'] or claim['spec'].get('volumeName')!=VOLUME or claim['status'].get('phase')!='Bound' or pv['spec'].get('persistentVolumeReclaimPolicy')!='Retain' or pv['spec'].get('hostPath',{}).get('path')!=MOUNT+'/store':
   raise RecoveryError('PVC identity or retained host backing changed')
  deployment=json.loads(kubectl(profile,'-n',profile['namespace'],'get','deployment','hsm-lab','-o','json'))
  init=deployment['spec']['template']['spec'].get('initContainers',[])
  if not any(c.get('name')=='verify-restored-store' and profile['store_marker'] in c.get('command',[]) for c in init):
   raise RecoveryError('Startup store guard missing')

def prepare(args):
 selected,receipt=selection(args.selection);root=args.host_root.expanduser().absolute()
 if root.exists() or root.is_symlink() or not root.is_relative_to(Path.home()):raise RecoveryError('Choose a new host directory beneath the owner home')
 if not re.fullmatch(r'hsm-[a-z0-9-]{1,40}',args.cluster) or not re.fullmatch(r'hsm-recovery-[a-z0-9-]{1,40}',args.namespace):raise RecoveryError('Invalid dedicated cluster or recovery namespace')
 root.parent.mkdir(parents=True,exist_ok=True,mode=0o700);root.mkdir(mode=0o700);(root/'store').mkdir(mode=0o700)
 config={'kind':'Cluster','apiVersion':'kind.x-k8s.io/v1alpha4','nodes':[{'role':'control-plane','extraMounts':[{'hostPath':str(root),'containerPath':MOUNT}]}]}
 save(root/'kind-config.json',config)
 profile={'version':1,'phase':'preparing','cluster':args.cluster,'context':'kind-'+args.cluster,'namespace':args.namespace,
          'host_root':str(root),'kubeconfig':str(root/'kubeconfig'),'volume_name':VOLUME,'store_marker':secrets.token_hex(16),
          'source_pvc_uid':receipt['pvc_uid'],'archive_sha256':receipt['archive_sha256'],'server_image':receipt['image'],'client_image':args.client_image}
 save(root/'profile.json',profile)
 call(['kind','create','cluster','--name',args.cluster,'--config',str(root/'kind-config.json'),'--kubeconfig',profile['kubeconfig'],'--image',args.node_image,'--wait','120s'])
 call(['kind','load','docker-image',profile['server_image'],profile['client_image'],'--name',args.cluster])
 check_host(profile)
 return finish_profile(root,profile)

def finish_profile(root,profile):
 check_host(profile)
 if profile['phase']!='preparing':raise RecoveryError('Store preparation is not pending')
 pv={'apiVersion':'v1','kind':'PersistentVolume','metadata':{'name':VOLUME},'spec':{
  'capacity':{'storage':'1Gi'},'accessModes':['ReadWriteOnce'],'persistentVolumeReclaimPolicy':'Retain','storageClassName':'',
  'hostPath':{'path':MOUNT+'/store','type':'Directory'},'claimRef':{'namespace':profile['namespace'],'name':'hsm-data'},
  'nodeAffinity':{'required':{'nodeSelectorTerms':[{'matchExpressions':[{'key':'kubernetes.io/hostname','operator':'In','values':[profile['cluster']+'-control-plane']}]}]}}}}
 kubectl(profile,'create','-f','-',data=json.dumps(pv).encode())
 profile['phase']='prepared';save(root/'profile.json',profile,replace=True)
 return {'prepared':True,'cluster':profile['cluster'],'namespace':profile['namespace'],'host_root':str(root),'volume':VOLUME}

def finish(args):
 root=args.host_root.expanduser().absolute()
 return finish_profile(root,private(root/'profile.json'))

def recover(args):
 root=args.host_root.expanduser().absolute();profile=private(root/'profile.json');check_host(profile)
 if profile['phase']!='prepared':raise RecoveryError('Recovery profile is not prepared')
 selected,receipt=selection(args.selection)
 if receipt['archive_sha256']!=profile['archive_sha256'] or receipt['image']!=profile['server_image'] or receipt['pvc_uid']!=profile['source_pvc_uid']:
  raise RecoveryError('Archive selection changed after preparation')
 output=args.output_dir.expanduser().absolute()
 if output.exists() or output.is_symlink() or output.is_relative_to(root) or output.is_relative_to(ROOT):raise RecoveryError('Choose a new access directory outside store and checkout')
 output.mkdir(mode=0o700,parents=True)
 command=['python3',str(ROOT/'scripts/platform-recovery.py'),'restore','--context',profile['context'],'--namespace',profile['namespace'],'--confirm',profile['namespace'],
  '--archive',selected['archive'],'--backup-receipt',selected['backup_receipt'],'--identity-file',selected['recovery_identity'],
  '--administrator',args.administrator,'--credential-output',str(output/'recovered-admin.key'),'--receipt',str(output/'restored.json'),
  '--image',profile['server_image'],'--volume-name',VOLUME,'--store-marker',profile['store_marker']]
 result=subprocess.run(command,capture_output=True,text=True,env={**os.environ,'KUBECONFIG':profile['kubeconfig']},timeout=600)
 if result.returncode:raise RecoveryError('Cold restore failed; preserve the dedicated cluster and access directory: '+result.stderr[-450:])
 if not json.loads(result.stdout).get('restored'):raise RecoveryError('Unexpected restore response')
 claim=json.loads(kubectl(profile,'-n',profile['namespace'],'get','pvc','hsm-data','-o','json'))
 profile.update(phase='restored',pvc_uid=claim['metadata']['uid'],credential_file=str(output/'recovered-admin.key'),restore_receipt=str(output/'restored.json'))
 check_host(profile,restored=True);save(root/'profile.json',profile,replace=True)
 return {'restored':True,'context':profile['context'],'namespace':profile['namespace'],'host_store_confirmed':True,'retained_volume_confirmed':True,'credential_file':profile['credential_file']}

def check(args):
 profile=private(args.host_root.expanduser().absolute()/'profile.json')
 if profile['phase']!='restored':raise RecoveryError('Store has not been restored')
 check_host(profile,restored=True)
 return {'ready':True,'context':profile['context'],'namespace':profile['namespace'],'pvc_uid':profile['pvc_uid'],'host_store_confirmed':True,'startup_store_guard':True}

def main():
 parser=argparse.ArgumentParser(description=__doc__);subs=parser.add_subparsers(dest='command',required=True)
 for name in ('prepare','finish','recover','check'):
  p=subs.add_parser(name);p.add_argument('--host-root',type=Path,required=True)
  if name in ('prepare','recover'):p.add_argument('--selection',type=Path,required=True)
  if name=='prepare':p.add_argument('--cluster',default='hsm-lab-durable');p.add_argument('--namespace',default='hsm-recovery-working');p.add_argument('--node-image',default='kindest/node:v1.36.1');p.add_argument('--client-image',default='hsm-lab/client:local')
  if name=='recover':p.add_argument('--administrator',required=True);p.add_argument('--output-dir',type=Path,required=True)
 args=parser.parse_args();os.umask(0o077)
 try:print(json.dumps({'prepare':prepare,'finish':finish,'recover':recover,'check':check}[args.command](args),indent=2))
 except (OSError,ValueError,KeyError,RecoveryError,subprocess.TimeoutExpired) as e:print('Host recovery incomplete: '+str(e),file=sys.stderr);return 1
 return 0

if __name__=='__main__':raise SystemExit(main())
