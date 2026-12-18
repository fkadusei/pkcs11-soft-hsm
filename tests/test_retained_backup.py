import hashlib,json,os,sys,tempfile,unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import retained_backup as backup

class RetainedBackupTests(unittest.TestCase):
 def test_tampered_archive_cannot_be_current_backup(self):
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory);root.chmod(0o700);archive=root/'platform.age';archive.write_bytes(b'encrypted fixture');archive.chmod(0o600)
   receipt=root/'receipt.json';receipt.write_text(json.dumps({'archive_sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'pvc_uid':'pvc-a','manifest':{'created':'2026-11-21T06:24:09Z'}}));receipt.chmod(0o600)
   profile={'context':'kind-hsm-test','namespace':'hsm-recovery-test','pvc_uid':'pvc-a','server_image':'image-a'}
   selected={'source_context':'kind-hsm-test','source_namespace':'hsm-recovery-test','source_pvc_uid':'pvc-a','image':'image-a'}
   self.assertTrue(backup.adopt_check(profile,selected,archive,receipt)['ready'])
   archive.write_bytes(b'changed fixture')
   with self.assertRaisesRegex(backup.host.RecoveryError,'differs'):backup.adopt_check(profile,selected,archive,receipt)
 def test_other_volume_receipt_is_refused(self):
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory);root.chmod(0o700);archive=root/'platform.age';archive.write_bytes(b'cipher');archive.chmod(0o600)
   receipt=root/'receipt.json';receipt.write_text(json.dumps({'archive_sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'pvc_uid':'other','manifest':{'created':'2026-11-21T06:24:09Z'}}));receipt.chmod(0o600)
   profile={'context':'kind-hsm-test','namespace':'hsm-recovery-test','pvc_uid':'pvc-a','server_image':'image-a'}
   selected={'source_context':'kind-hsm-test','source_namespace':'hsm-recovery-test','source_pvc_uid':'pvc-a','image':'image-a'}
   with self.assertRaisesRegex(backup.host.RecoveryError,'differs'):backup.adopt_check(profile,selected,archive,receipt)

if __name__=='__main__':unittest.main()
