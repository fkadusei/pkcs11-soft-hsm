import copy,importlib.util,json,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('key_load',ROOT/'tests/qualify_key_load.py');load=importlib.util.module_from_spec(spec);spec.loader.exec_module(load)
class KeyLoadEvidenceTests(unittest.TestCase):
 def result(self):return {'results':[{'completed':0,'latencies_ms':[],'error':{'class':'Error','rv':0x1b},'cleanup_error':None} for _ in range(32)],'exit_codes':[0]*32}
 def test_denial_requires_every_initialized_client_and_exact_error(self):
  self.assertEqual(load.denied(self.result(),32),[0x1b])
  for change in ('missing','success','non-pkcs-error','wrong-rv','cleanup','partial-sign','missing-exit'):
   value=self.result()
   if change=='missing':value['results'].pop()
   if change=='success':value['results'][0]['completed']=1
   if change=='non-pkcs-error':value['results'][0]['error']['rv']=None
   if change=='wrong-rv':value['results'][0]['error']['rv']=0x30
   if change=='cleanup':value['results'][0]['cleanup_error']={'class':'failure'}
   if change=='partial-sign':value['results'][0]['latencies_ms']=[1]
   if change=='missing-exit':value['exit_codes'].pop()
   with self.subTest(change=change),self.assertRaises(ValueError):load.denied(value,32)
 def test_global_outage_still_requires_numeric_failure_from_every_client(self):
  value=self.result();value['results'][0]['error']['rv']=0x30;value['results'][0]['cleanup_error']={'class':'Error','rv':0x30}
  self.assertEqual(load.denied(value,32,exact=None,clean=False),[0x1b,0x30]);value['results'][0]['error']['rv']=0
  with self.assertRaises(ValueError):load.denied(value,32,exact=None,clean=False)
 def test_continuity_does_not_accept_partial_or_failed_work(self):
  result={'results':[{'completed':11,'error':None,'cleanup_error':None}]*8,'exit_codes':[0]*8};load.successful(result,8,11)
  with self.assertRaises(ValueError):load.successful(result,8,10)
  result['results']=result['results'][:-1]
  with self.assertRaises(ValueError):load.successful(result,8,11)
 def test_required_profile_cannot_silently_drop_algorithms_or_barriers(self):
  profile=json.loads((ROOT/'tests/profiles/p2-lab.json').read_text());load.validate_profile(profile)
  for field,value in [('workflows',['RSA']),('concurrency',[1,8]),('continuity_clients',1),('expiry_seconds',1),('max_p99_native_ms',float('nan')),('iterations_per_client',True)]:
   changed=copy.deepcopy(profile);changed[field]=value
   with self.subTest(field=field),self.assertRaises(ValueError):load.validate_profile(changed)

 def test_failed_startup_reaps_the_host_exec_child(self):
  from unittest.mock import patch
  with patch('subprocess.Popen') as popen,patch.object(load.common.Cohort,'line',side_effect=RuntimeError('deadline')):
   popen.return_value.poll.return_value=None
   with self.assertRaises(RuntimeError):load.common.Cohort(['kubectl'],{},program='/opt/tests/key_load_client.py')
   popen.return_value.kill.assert_called_once();popen.return_value.wait.assert_called_once()
 def test_published_p2_report_preserves_profile_and_fault_evidence(self):
  spec=importlib.util.spec_from_file_location('render_p2_load',ROOT/'scripts/render_load_report.py');renderer=importlib.util.module_from_spec(spec);spec.loader.exec_module(renderer)
  receipt=json.loads((ROOT/'docs/assets/p2-load-report.json').read_text())
  self.assertEqual(receipt['verdict'],'PASS');self.assertEqual(len(receipt['measurements']),6);self.assertEqual(len(receipt['faults']),13)
  self.assertEqual({f['workflow'] for f in receipt['faults'] if f['case']=='per-key expiry'},{'RSA','ML-DSA'})
  html=renderer.render(receipt);self.assertEqual((ROOT/'docs/assets/p2-load-report.html').read_text(),html)
  self.assertIn('Permission and outage barriers',html);self.assertIn('P2 load qualification evidence',html)
  self.assertIn('p2-load-qualification.html',html);self.assertEqual(receipt['baseline']['memory_limit_bytes'],receipt['profile']['target_memory_bytes'])
