#!/usr/bin/env python3
"""Verify a prepared custody set against an independently trusted inventory digest."""
import argparse,hashlib,json,os,re,stat,subprocess,sys
from pathlib import Path,PurePosixPath
class CustodyError(Exception):pass

def safe_file(root,name):
 if not isinstance(name,str):raise CustodyError('unsafe inventory member')
 rel=PurePosixPath(name)
 if not name or rel.is_absolute() or any(x in ('','..','.') for x in name.split('/')) or '\\' in name or '\x00' in name:raise CustodyError('unsafe inventory member')
 path=root
 for component in rel.parts:
  path=path/component
  if path.is_symlink():raise CustodyError('symlink in custody set')
 if not path.resolve().is_relative_to(root.resolve()):raise CustodyError('member outside custody set')
 info=path.lstat()
 if not stat.S_ISREG(info.st_mode):raise CustodyError('regular custody file required')
 return path,info

def verify(payload,expected_sha256,identity=None,age=None):
 root=Path(payload)
 if not re.fullmatch('[0-9a-f]{64}',expected_sha256) or root.is_symlink() or not root.is_dir():raise CustodyError('explicit trusted digest and real payload directory required')
 inventory,info=safe_file(root,'inventory.json')
 if info.st_size>65536:raise CustodyError('inventory exceeds budget')
 raw=inventory.read_bytes()
 if hashlib.sha256(raw).hexdigest()!=expected_sha256:raise CustodyError('inventory differs from independently trusted digest')
 try:value=json.loads(raw)
 except ValueError:raise CustodyError('invalid inventory') from None
 if value.get('kind')!='hsm-lab-offdevice-custody' or value.get('version')!=1 or not isinstance(value.get('files'),list) or not 1<=len(value['files'])<=100:raise CustodyError('unsupported custody inventory')
 names=set();encrypted=[];total=0
 for entry in value['files']:
  if not isinstance(entry,dict) or set(entry)!={'path','size','sha256','encrypted'} or not isinstance(entry['path'],str) or entry['path'] in names or entry['path']=='inventory.json' or type(entry['size'])is not int or entry['size']<0 or type(entry['encrypted'])is not bool or not re.fullmatch('[0-9a-f]{64}',entry.get('sha256','')):raise CustodyError('invalid/duplicate inventory entry')
  names.add(entry['path']);path,info=safe_file(root,entry['path']);total+=entry['size']
  if total>4<<30 or info.st_size!=entry['size']:raise CustodyError('file size/budget differs')
  fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
  with os.fdopen(fd,'rb') as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
  if digest!=entry['sha256']:raise CustodyError('custody file digest differs')
  if entry['encrypted']:encrypted.append(path)
 actual=set()
 for path in root.rglob('*'):
  if path.is_symlink():raise CustodyError('unexpected symlink in custody directory')
  if path.is_file():actual.add(path.relative_to(root).as_posix())
 if actual!=names|{'inventory.json'}:raise CustodyError('unexpected/missing custody file; keep recovery identity outside payload set')
 result={'version':1,'verdict':'PASS','inventory_sha256':expected_sha256,'verified_files':len(names),'verified_bytes':total,'encrypted_payloads':len(encrypted),'decryption_authenticated':False,'off_device_custody_confirmed':False,'live_lab_mutation_performed':False}
 if identity:
  key=Path(identity)
  if key.is_symlink() or key.resolve().is_relative_to(root.resolve()):raise CustodyError('recovery identity must be a separate nonsymlink file outside payload custody')
  info=key.lstat()
  if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:raise CustodyError('private owner-only recovery identity file required')
  if not age:raise CustodyError('explicit trusted age executable required for decryption verification')
  executable=Path(age)
  if executable.is_symlink() or not executable.is_absolute() or not executable.is_file():raise CustodyError('trusted absolute age executable required')
  # Verify tool provenance separately; do not execute an unchecked payload script/binary.
  for path in encrypted:
   try:p=subprocess.run([str(executable),'--decrypt','--identity',str(key),str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=180)
   except (OSError,subprocess.TimeoutExpired):raise CustodyError('bounded decryption check failed; secret/error output suppressed') from None
   if p.returncode:raise CustodyError('decryption/authentication failed; private key and plaintext output suppressed')
  result['decryption_authenticated']=True;result['identity_outside_payload_directory']=True;result['different_volume_devices_observed']=key.stat().st_dev!=root.stat().st_dev
 return result

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--payload-dir',type=Path,required=True);p.add_argument('--expected-inventory-sha256',required=True,help='digest retained independently, not taken from an untrusted companion file');p.add_argument('--identity-file',type=Path);p.add_argument('--age',type=Path);a=p.parse_args()
 try:print(json.dumps(verify(a.payload_dir,a.expected_inventory_sha256,a.identity_file,a.age),indent=2));return 0
 except (CustodyError,OSError,ValueError,KeyError,TypeError):print('Custody verification failed. Check trusted inventory hash, exact files, separate private key and approved tool. No secrets or plaintext were printed.',file=sys.stderr);return 1
if __name__=='__main__':raise SystemExit(main())
