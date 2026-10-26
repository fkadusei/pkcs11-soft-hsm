import importlib.util,json,math,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('load',Path(__file__).resolve().parents[1]/'tests/qualify_load.py');load=importlib.util.module_from_spec(spec);spec.loader.exec_module(load)
class LoadEvidenceTests(unittest.TestCase):
 def test_nearest_rank_percentiles_and_sample_counts(self):
  values=[1,2,3,4,5,6,7,8,9,10]
  self.assertEqual(load.percentile(values,.5),5);self.assertEqual(load.percentile(values,.95),10);self.assertEqual(load.percentile(values,.99),10)
  row={'completed':10,'latencies_ms':values,'error':None,'cleanup_error':None}
  result={'results':[row],'exit_codes':[0],'wall_seconds':2,'setup_seconds':1,'generator_child_cpu_seconds':.5,'generator_maxrss_kib':100}
  report=load.summarize(result,'RSA',1,10);self.assertEqual(report['samples'],10);self.assertEqual(report['verified_workflows_per_second'],5)
 def test_missing_or_failed_work_never_becomes_a_measurement(self):
  row={'completed':1,'latencies_ms':[math.nan],'error':None,'cleanup_error':None};result={'results':[row],'exit_codes':[0],'wall_seconds':2,'setup_seconds':1,'generator_child_cpu_seconds':0,'generator_maxrss_kib':1}
  with self.assertRaises(ValueError):load.summarize(result,'RSA',1,1)
  row['latencies_ms']=[1];row['error']={'class':'failure'}
  with self.assertRaises(ValueError):load.summarize(result,'RSA',1,1)
  result['results']=[]
  with self.assertRaises(ValueError):load.summarize(result,'RSA',1,1)
 def test_all_declared_cohorts_required(self):
  profile=json.loads((Path(__file__).parent/'profiles/p1-lab.json').read_text());load.validate_profile(profile)
  profile['concurrency']=[]
  with self.assertRaises(ValueError):load.validate_profile(profile)

 def test_unregistered_live_processes_fail_cleanup(self):
  report={'active_calls':0,'sessions':0,'zombies':0,'processes':2,'workers':[{'live_processes':1}]}
  self.assertTrue(load.resources_clean(report,1));report['processes']=3;self.assertFalse(load.resources_clean(report,1))
 def test_published_report_is_generated_from_its_receipt(self):
  root=Path(__file__).resolve().parents[1];spec=importlib.util.spec_from_file_location('render_load_report',root/'scripts/render_load_report.py');renderer=importlib.util.module_from_spec(spec);spec.loader.exec_module(renderer)
  receipt=json.loads((root/'docs/assets/p1-load-report.json').read_text())
  self.assertEqual((root/'docs/assets/p1-load-report.html').read_text(),renderer.render(receipt))
  self.assertEqual(receipt['verdict'],'PASS');self.assertEqual(len(receipt['measurements']),12)
