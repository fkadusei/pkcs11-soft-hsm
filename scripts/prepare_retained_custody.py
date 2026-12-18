#!/usr/bin/env python3
"""Prepare a current platform-only pack for later two-drive custody."""
import argparse, hashlib, json, os, shutil, sys
from pathlib import Path
import host_recovery as host
import retained_backup
import verify_custody

ROOT=Path(__file__).resolve().parents[1]
SOFTWARE=('images.tar.gz','source.tar','age','age-keygen','verify_custody.py')

def digest(path):
 h=hashlib.sha256()
 with path.open('rb') as source:
  for block in iter(lambda:source.read(1024*1024),b''):h.update(block)
 return h.hexdigest()

def copy(source,target,executable=False):
 source=Path(source)
 if not source.is_file() or source.is_symlink() or target.exists() or target.is_symlink():
  raise host.RecoveryError('Custody source or target is unsafe')
 fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o700 if executable else 0o600)
 with source.open('rb') as inp,os.fdopen(fd,'wb') as out:
  shutil.copyfileobj(inp,out,1024*1024);out.flush();os.fsync(out.fileno())

def prepare(state,base):
 current=retained_backup.check(state,36)
 if not current['recent']:raise host.RecoveryError('Refresh the encrypted platform backup before preparing custody')
 selected=host.private(state/'retained-backup-selection.json');receipt=host.private(Path(selected['backup_receipt']))
 old=host.private(state/'offdevice-custody.json');source=Path(old['payload_directory'])
 verified=verify_custody.verify(source,old['expected_inventory_sha256'])
 if verified['verdict']!='PASS':raise host.RecoveryError('Pinned software source failed inventory verification')
 versions=json.loads((source/'versions.json').read_text())
 if selected['image'] not in {x['reference'] for x in versions['software_images']}:
  raise host.RecoveryError('Pinned recovery image absent from verified software pack')
 base.mkdir(mode=0o700,parents=True,exist_ok=True)
 if base.is_symlink() or base.stat().st_uid!=os.getuid() or base.stat().st_mode&0o077:
  raise host.RecoveryError('Custody parent must be private and owner-only')
 pack=base/('current-'+receipt['archive_sha256'][:12])
 if pack.exists() or pack.is_symlink():raise host.RecoveryError('Current pack already exists; inspect it before retrying')
 pack.mkdir(mode=0o700);payload=pack/'payload';payload.mkdir(mode=0o700);software=payload/'software';software.mkdir(mode=0o700)
 copy(selected['archive'],payload/'platform.age');copy(selected['backup_receipt'],payload/'backup.json');copy(selected['public_recipient'],payload/'recipient.txt')
 for name in SOFTWARE:copy(source/'software'/name,software/name,name in ('age','age-keygen'))
 manifest={'kind':'hsm-lab-retained-platform-custody','version':1,'archive_created':receipt['manifest']['created'],
           'archive_sha256':receipt['archive_sha256'],'archive_id':receipt['archive_id'],'source_pvc_uid':receipt['pvc_uid'],
           'source_image':receipt['image'],'software_images':versions['software_images'],'audit_profile':'local',
           'off_device_custody_confirmed':False,'scope':'Current format-1 platform archive and pinned software; no identity or witness state in payload.'}
 host.save(payload/'versions.json',manifest)
 (payload/'README.md').write_text('Current local-audit HSM platform recovery pack. Authenticate inventory using the separately held expected-inventory.sha256. Keep the age recovery identity on another encrypted drive. No token PIN, management credential or witness state is included. Off-device custody is not confirmed.\n')
 (payload/'README.md').chmod(0o600)
 entries=[]
 for path in sorted(p for p in payload.rglob('*') if p.is_file()):
  name=path.relative_to(payload).as_posix()
  entries.append({'path':name,'size':path.stat().st_size,'sha256':digest(path),'encrypted':name=='platform.age'})
 host.save(payload/'inventory.json',{'kind':'hsm-lab-offdevice-custody','version':1,'files':entries})
 expected=digest(payload/'inventory.json');(pack/'expected-inventory.sha256').write_text(expected+'\n');(pack/'expected-inventory.sha256').chmod(0o600)
 report=verify_custody.verify(payload,expected,selected['recovery_identity'],source/'software/age')
 if report['verdict']!='PASS' or not report['decryption_authenticated'] or report['encrypted_payloads']!=1:
  raise host.RecoveryError('Current pack failed exact-file or age-authentication verification')
 selection={'version':1,'payload_directory':str(payload),'trusted_digest_file':str(pack/'expected-inventory.sha256'),
            'archive':selected['archive'],'archive_receipt':selected['backup_receipt'],
            'recovery_identity_source':selected['recovery_identity'],'verified_files':report['verified_files'],
            'age_decryption_authenticated':True,'off_device_custody_confirmed':False,'drives_copied':False}
 pointer=state/'current-custody-pack.json';host.save(pointer,selection,replace=pointer.exists())
 return {'prepared':True,'payload_directory':str(payload),'verified_files':report['verified_files'],
         'age_decryption_authenticated':True,'off_device_custody_confirmed':False,'current_archive_sha256':receipt['archive_sha256']}

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--state-dir',type=Path,default=ROOT/'.lab')
 p.add_argument('--pack-root',type=Path,default=Path.home()/'.local/share/hsm-lab/offdevice-custody');a=p.parse_args();os.umask(0o077)
 try:print(json.dumps(prepare(a.state_dir.expanduser().absolute(),a.pack_root.expanduser().absolute()),indent=2));return 0
 except (OSError,ValueError,KeyError,host.RecoveryError,verify_custody.CustodyError) as e:
  print('Current custody pack incomplete: '+str(e),file=sys.stderr);return 1

if __name__=='__main__':raise SystemExit(main())
