"""Trusted inventory anchoring, safe paths and secret separation for offline verification."""
import hashlib,importlib.util,json,os,tempfile,types,unittest
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('custody',Path(__file__).resolve().parents[1]/'scripts/verify_custody.py');custody=importlib.util.module_from_spec(spec);spec.loader.exec_module(custody)
class CustodyTests(unittest.TestCase):
 def fixture(self,base):
  root=base/'payload';root.mkdir(mode=0o700);data=root/'platform.age';data.write_bytes(b'opaque ciphertext');data.chmod(0o600)
  inv={'kind':'hsm-lab-offdevice-custody','version':1,'files':[{'path':'platform.age','size':data.stat().st_size,'sha256':hashlib.sha256(data.read_bytes()).hexdigest(),'encrypted':True}]};return root,inv
 def save(self,root,inv):
  raw=(json.dumps(inv,sort_keys=True)+'\n').encode();(root/'inventory.json').write_bytes(raw);return hashlib.sha256(raw).hexdigest()
 def test_exact_ciphertext_and_inventory_are_verified_without_using_identity(self):
  with tempfile.TemporaryDirectory() as d:
   root,inv=self.fixture(Path(d));expected=self.save(root,inv)
   with patch.object(custody.subprocess,'run',side_effect=AssertionError('no identity supplied')):r=custody.verify(root,expected)
   self.assertEqual(r['verified_files'],1);self.assertFalse(r['off_device_custody_confirmed']);self.assertFalse(r['decryption_authenticated'])
 def test_replaced_companion_manifest_does_not_replace_trusted_digest(self):
  with tempfile.TemporaryDirectory() as d:
   root,inv=self.fixture(Path(d));expected=self.save(root,inv);(root/'platform.age').write_bytes(b'replacement');inv['files'][0].update(size=11,sha256=hashlib.sha256(b'replacement').hexdigest());self.save(root,inv)
   with self.assertRaises(custody.CustodyError):custody.verify(root,expected)
 def test_duplicate_and_traversal_members_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   root,inv=self.fixture(Path(d));inv['files'].append(dict(inv['files'][0]));expected=self.save(root,inv)
   with self.assertRaises(custody.CustodyError):custody.verify(root,expected)
   inv['files']=inv['files'][:1];inv['files'][0]['path']='../outside';expected=self.save(root,inv)
   with self.assertRaises(custody.CustodyError):custody.verify(root,expected)
 def test_symlink_and_accidentally_copied_secret_are_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   base=Path(d);root,inv=self.fixture(base);expected=self.save(root,inv);extra=root/'recovery.agekey';extra.write_text('private test marker')
   with self.assertRaises(custody.CustodyError):custody.verify(root,expected)
   extra.unlink();(base/'outside').write_bytes((root/'platform.age').read_bytes());(root/'platform.age').unlink();(root/'platform.age').symlink_to(base/'outside')
   with self.assertRaises(custody.CustodyError):custody.verify(root,expected)
 def test_identity_must_be_separate_and_decryption_plaintext_is_discarded(self):
  with tempfile.TemporaryDirectory() as d:
   base=Path(d);root,inv=self.fixture(base);expected=self.save(root,inv);key=base/'identity.key';key.write_text('opaque test key');key.chmod(0o600);tool=base/'age';tool.write_text('trusted test tool');tool.chmod(0o700)
   with patch.object(custody.subprocess,'run',return_value=types.SimpleNamespace(returncode=0)) as run:r=custody.verify(root,expected,key,tool)
   self.assertTrue(r['decryption_authenticated']);self.assertEqual(run.call_args.kwargs['stdout'],custody.subprocess.DEVNULL);self.assertNotIn('opaque test key',json.dumps(r));self.assertFalse(r['off_device_custody_confirmed'])
 def test_wrong_key_or_corrupt_ciphertext_never_claims_authenticated(self):
  with tempfile.TemporaryDirectory() as d:
   base=Path(d);root,inv=self.fixture(base);expected=self.save(root,inv);key=base/'identity.key';key.write_text('opaque test key');key.chmod(0o600);tool=base/'age';tool.write_text('trusted test tool')
   with patch.object(custody.subprocess,'run',return_value=types.SimpleNamespace(returncode=1)):
    with self.assertRaises(custody.CustodyError):custody.verify(root,expected,key,tool)
if __name__=='__main__':unittest.main()
