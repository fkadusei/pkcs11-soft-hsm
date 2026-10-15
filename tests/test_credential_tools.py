"""Individual credential observations never fall back to bootstrap authority."""
import importlib.util,json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch,MagicMock
spec=importlib.util.spec_from_file_location('lab',Path(__file__).resolve().parents[1]/'scripts/lab.py')
lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)
class IndividualCredentials(unittest.TestCase):
 def setUp(self):
  directory=tempfile.TemporaryDirectory();self.addCleanup(directory.cleanup)
  state=patch.object(lab,'STATE',Path(directory.name));state.start();self.addCleanup(state.stop)
 def test_bad_credential_never_falls_back_to_cluster_bootstrap(self):
  with patch.dict(os.environ,{'HSM_CREDENTIAL_FILE':'/missing/key'}),patch.object(lab,'run') as run:
   value,error=lab.application('kind-selected',8084)
   self.assertIsNone(value);self.assertIn('unavailable',error);run.assert_not_called()
 def test_private_file_required_before_api_call(self):
  with tempfile.TemporaryDirectory() as d:
   key=Path(d)/'key';key.write_text('a'*64);key.chmod(0o644)
   with patch.dict(os.environ,{'HSM_CREDENTIAL_FILE':str(key)}),patch.object(lab.urllib.request,'build_opener') as network:
    with self.assertRaisesRegex(lab.LabError,'chmod 600'):lab.host_management('kind-selected','status')
    network.assert_not_called()
 def test_private_request_no_credential_in_url_or_body(self):
  with tempfile.TemporaryDirectory() as d:
   key=Path(d)/'key';key.write_text('a'*64);key.chmod(0o600)
   response=MagicMock();response.__enter__.return_value.read.return_value=b'{"gateway_ready":true}'
   opener=MagicMock();opener.open.return_value=response
   with patch.dict(os.environ,{'HSM_CREDENTIAL_FILE':str(key)}),patch.object(lab,'read_json',return_value={'context':'kind-selected','port':8084}),patch.object(lab.urllib.request,'build_opener',return_value=opener):
    lab.host_management('kind-selected','status')
    req=opener.open.call_args.args[0]
    self.assertNotIn('a'*64,req.full_url);self.assertIsNone(req.data)
 def test_context_mismatch_refused(self):
  with tempfile.TemporaryDirectory() as d:
   key=Path(d)/'key';key.write_text('a'*64);key.chmod(0o600)
   with patch.dict(os.environ,{'HSM_CREDENTIAL_FILE':str(key)}),patch.object(lab,'read_json',return_value={'context':'other'}):
    with self.assertRaisesRegex(lab.LabError,'differs'):lab.host_management('kind-selected','status')

class PersistentProfile(unittest.TestCase):
 def setUp(self):
  directory=tempfile.TemporaryDirectory();self.addCleanup(directory.cleanup)
  self.state=Path(directory.name)
  state=patch.object(lab,'STATE',self.state);state.start();self.addCleanup(state.stop)
  env=patch.dict(os.environ,{},clear=True);env.start();self.addCleanup(env.stop)
 def profile(self,**updates):
  value={'version':1,'context':'kind-selected','namespace':'hsm-lab','credential_file':'/private/admin.key'};value.update(updates)
  p=self.state/'management-profile.json';p.write_text(json.dumps(value));p.chmod(0o600);return p
 def test_profile_survives_new_process_configuration(self):
  self.profile();self.assertEqual(lab.credential_file('kind-selected'),Path('/private/admin.key'))
 def test_bad_or_wrong_context_never_falls_back(self):
  p=self.profile(context='different')
  with self.assertRaisesRegex(lab.LabError,'different'):lab.credential_file('kind-selected')
  p.write_text('broken')
  with patch.object(lab,'run') as run:
   value,error=lab.application('kind-selected');self.assertIsNone(value);self.assertIn('fallback is disabled',error);run.assert_not_called()
 def test_exposed_profile_or_symlink_rejected(self):
  p=self.profile();p.chmod(0o644)
  with self.assertRaisesRegex(lab.LabError,'chmod 600'):lab.credential_file('kind-selected')
  p.unlink();target=self.state/'other';target.write_text('{}');p.symlink_to(target)
  with self.assertRaises(lab.LabError):lab.credential_file('kind-selected')
 def test_explicit_environment_takes_precedence(self):
  self.profile()
  with patch.dict(os.environ,{'HSM_CREDENTIAL_FILE':'/private/explicit.key'}):self.assertEqual(lab.credential_file('kind-selected'),Path('/private/explicit.key'))
 def test_configure_verifies_before_durable_profile_write(self):
  import argparse
  args=argparse.Namespace(credential_file='/private/admin.key',context='kind-selected',port=None)
  with patch.object(lab,'read_json',return_value={'context':'kind-selected'}),patch.object(lab,'owned',return_value=True),patch.object(lab,'host_management',return_value={'name':'owner','role':'administrator','expires_at':123}):
   self.assertEqual(lab.configure_management(args),0)
  self.assertEqual(lab.credential_file('kind-selected'),Path('/private/admin.key'))
  self.assertEqual((self.state/'management-profile.json').stat().st_mode&0o777,0o600)
