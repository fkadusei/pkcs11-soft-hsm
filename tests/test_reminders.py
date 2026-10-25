import importlib.util,json,stat,tempfile,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('reminder_check',Path(__file__).resolve().parents[1]/'scripts/reminder_check.py');helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
class ReminderCheckerTests(unittest.TestCase):
 def fixture(self,due=1000000):
  return {'version':1,'owner':'operator','generated_at':10,'preferences':{'enabled':True,'credential_enabled':True,'interval_days':30,'warning_days':7,'started_at':10},'items':[{'id':'pin:serial:'+str(due),'kind':'token_pin','token':'serial','due_at':due,'last_changed_at':None,'basis':'tracking started; previous user-PIN change date unknown'}]}
 def test_warning_due_dedup_and_private_metadata(self):
  with tempfile.TemporaryDirectory() as d:
   fetch=lambda:self.fixture();base=dict(context='ctx',namespace='hsm-lab',credential_path='/private/key',state_dir=d,fetch=fetch,notify=True)
   a=helper.collect(**base,now=500000);self.assertEqual(a['alerts'][0]['state'],'upcoming')
   self.assertEqual(helper.collect(**base,now=500001)['alerts'],[])
   self.assertEqual(helper.collect(**base,now=1000000)['alerts'][0]['state'],'due')
   for p in Path(d).iterdir():self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o600)
 def test_offline_snapshot_recomputes_due_and_warns_once(self):
  with tempfile.TemporaryDirectory() as d:
   base=dict(context='ctx',namespace='hsm-lab',credential_path='/private/key',state_dir=d,notify=True)
   helper.collect(**base,fetch=lambda:self.fixture(),now=1)
   def unavailable():raise OSError('unreachable')
   r=helper.collect(**base,fetch=unavailable,now=1000001);self.assertTrue(r['stale']);self.assertEqual(len(r['alerts']),2)
   self.assertEqual(helper.collect(**base,fetch=unavailable,now=1000002)['alerts'],[])
 def test_no_cross_context_cache_and_unknown_data_not_saved(self):
  with tempfile.TemporaryDirectory() as d:
   report=self.fixture();report['secret']='must-not-be-persisted'
   helper.collect('one','hsm-lab','/key',d,lambda:report,now=1)
   self.assertNotIn('must-not-be-persisted',''.join(p.read_text() for p in Path(d).iterdir()))
   def fail():raise OSError()
   with self.assertRaises(helper.ReminderError):helper.collect('two','hsm-lab','/key',d,fail,now=1)
 def test_corrupt_or_exposed_cache_never_becomes_empty_success(self):
  with tempfile.TemporaryDirectory() as d:
   helper.collect('one','hsm-lab','/key',d,lambda:self.fixture(),now=1)
   for p in Path(d).glob('reminders-*'):p.chmod(0o644)
   def fail():raise OSError()
   with self.assertRaises(helper.ReminderError):helper.collect('one','hsm-lab','/key',d,fail,now=1)
 def test_new_rotation_gets_new_alert(self):
  with tempfile.TemporaryDirectory() as d:
   base=dict(context='ctx',namespace='hsm-lab',credential_path='/key',state_dir=d,notify=True,now=2000000)
   self.assertEqual(len(helper.collect(**base,fetch=lambda:self.fixture())['alerts']),1)
   self.assertEqual(len(helper.collect(**base,fetch=lambda:self.fixture(1500000))['alerts']),1)

 def test_connection_denial_is_distinct_and_does_not_disclose_exception(self):
  with tempfile.TemporaryDirectory() as d:
   base=dict(context='ctx',namespace='lab',credential_path='/key',state_dir=d,now=1)
   self.assertIsNone(helper.collect(**base,fetch=lambda:self.fixture())['refresh_error'])
   def denied():raise PermissionError('private data must not appear')
   r=helper.collect(**base,fetch=denied)
   self.assertTrue(r['stale']);self.assertEqual(r['refresh_error'],'local_connection_denied')
   self.assertNotIn('private data',json.dumps(r))

 def test_concurrent_checks_emit_a_phase_only_once(self):
  from concurrent.futures import ThreadPoolExecutor
  with tempfile.TemporaryDirectory() as d:
   def check(_):return helper.collect('ctx','hsm-lab','/key',d,lambda:self.fixture(),notify=True,now=2000000)
   with ThreadPoolExecutor(max_workers=2) as pool:reports=list(pool.map(check,range(2)))
   self.assertEqual(sum(len(r['alerts']) for r in reports),1)
