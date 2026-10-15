"""Probe invocation safety and user-facing evidence boundaries."""
import argparse
from contextlib import redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('lab',Path(__file__).resolve().parents[1]/'scripts/lab.py')
lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)
REPORT={'generated_at':'2026-10-11','engine':'SoftHSM','tokens':[],'key_types':[],'usage':{'retained_records':999,'through_audit_id':999,'entries':[]},'notes':['Private objects not inspected without login.']}
class ProbeTests(unittest.TestCase):
 def setUp(self):
  directory=tempfile.TemporaryDirectory();self.addCleanup(directory.cleanup)
  state=patch.object(lab,'STATE',Path(directory.name));state.start();self.addCleanup(state.stop)
 def args(self,**updates):
  values=dict(context='kind-selected',token=None,pin_file=None,json=True);values.update(updates);return argparse.Namespace(**values)
 def test_pin_uses_stdin_and_saved_context_without_printing(self):
  with tempfile.TemporaryDirectory() as directory:
   p=Path(directory)/'user.pin';p.write_text('test-private-pin');p.chmod(0o600)
   result=argparse.Namespace(returncode=0,stdout=json.dumps(REPORT),stderr='')
   output=io.StringIO()
   with patch.object(lab.subprocess,'run',return_value=result) as run,redirect_stdout(output):
    self.assertEqual(lab.probe(self.args(token='serial',pin_file=str(p))),0)
   command=run.call_args.args[0]
   self.assertIn('kind-selected',command);self.assertNotIn('test-private-pin',str(command))
   self.assertEqual(json.loads(run.call_args.kwargs['input']),{'token':'serial','pin':'test-private-pin'})
   self.assertNotIn('test-private-pin',output.getvalue())
 def test_public_probe_never_prompts_for_pin(self):
  result=argparse.Namespace(returncode=0,stdout=json.dumps(REPORT),stderr='')
  with patch.object(lab.subprocess,'run',return_value=result) as run,patch.object(lab.getpass,'getpass') as prompt,redirect_stdout(io.StringIO()):
   lab.probe(self.args());prompt.assert_not_called();self.assertIsNone(run.call_args.kwargs['input']);self.assertEqual(run.call_args.args[0][-1],'probe')
 def test_exposed_pin_file_rejected_before_network(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'user.pin';p.write_text('secret');p.chmod(0o644)
   with patch.object(lab.subprocess,'run') as run:
    with self.assertRaisesRegex(lab.LabError,'chmod 600'):lab.probe(self.args(token='serial',pin_file=str(p)))
    run.assert_not_called()
 def test_unknown_inventory_is_not_reported_as_no_keys(self):
  result=argparse.Namespace(returncode=0,stdout=json.dumps(REPORT),stderr='');out=io.StringIO()
  with patch.object(lab.subprocess,'run',return_value=result),redirect_stdout(out):lab.probe(self.args(json=False))
  self.assertIn('visible within the reported inventory scopes',out.getvalue());self.assertIn('999 retained audit records',out.getvalue())
