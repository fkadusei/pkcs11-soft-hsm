"""Individual credential observations never fall back to bootstrap authority."""
import importlib.util,json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch,MagicMock
spec=importlib.util.spec_from_file_location('lab',Path(__file__).resolve().parents[1]/'scripts/lab.py')
lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)
class IndividualCredentials(unittest.TestCase):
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
