"""Notification semantics, secret-free failures and owned live dependency health."""
import concurrent.futures,datetime as dt,importlib.util,json,os,sys,tempfile,types,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import health_check as health

class HealthTests(unittest.TestCase):
 def lab(self,mode='local'):
  snapshot={'storage_bound':True,'supervisor_owned':True,'docker_ready':True,'cluster_ready':True,'deployment_ready':True,'website_reachable':True}
  app={'audit_profile':mode,'gateway_ready':True,'maintenance':False,'faults':{}}
  lab=types.SimpleNamespace(snapshot=lambda *a,**k:snapshot,host_management=lambda *a,**k:app)
  return lab,snapshot,app
 def test_local_draft_does_not_expect_or_start_collector(self):
  lab,_,_=self.lab()
  with patch.object(health.operations,'collector_settings',return_value={}),patch.object(health.operations,'witness_head',return_value={'sequence':0}),patch.object(health.operations,'collector_http',side_effect=AssertionError('touched collector')):
   report=health.observe(lab,'ctx',8084,{'private':'never-report'})
  self.assertTrue(report['ready']);self.assertFalse(report['collector_expected']);self.assertFalse(report['lab_mutation_performed']);self.assertNotIn('never-report',json.dumps(report))
 def test_exceptions_cannot_leak_private_inputs_or_actor_names(self):
  lab,_,_=self.lab();lab.host_management=lambda *a,**k:(_ for _ in ()).throw(RuntimeError('PIN=secret /private/person.key'))
  report=health.observe(lab,'ctx',8084)
  self.assertEqual(report['alerts'][0]['code'],'management_access');self.assertNotIn('secret',json.dumps(report));self.assertNotIn('/private',json.dumps(report))
 def test_control_metadata_failure_does_not_claim_authenticated_source_is_down(self):
  lab,snapshot,_=self.lab();snapshot['docker_ready']=False
  report=health.observe(lab,'ctx',8084)
  self.assertEqual([x['code'] for x in report['alerts']],['docker_unavailable'])
 def test_stale_retained_backup_has_fixed_alert(self):
  lab,snapshot,_=self.lab();snapshot['backup']={'recent':False,'error':'private-path-must-not-leak'}
  report=health.observe(lab,'ctx',8084)
  self.assertEqual([x['code'] for x in report['alerts']],['backup_unavailable'])
  self.assertNotIn('private-path-must-not-leak',json.dumps(report))
 def test_planned_backup_suppresses_only_expected_service_pause(self):
  lab,snapshot,_=self.lab();snapshot['deployment_ready']=False;snapshot['website_reachable']=False
  lab.host_management=lambda *a,**k:(_ for _ in ()).throw(ConnectionError('planned quiesce'))
  lab.planned_backup=lambda ctx:True
  report=health.observe(lab,'ctx',8084)
  self.assertTrue(report['planned_backup']);self.assertFalse(report['ready']);self.assertEqual(report['alerts'],[])
  snapshot['docker_ready']=False
  report=health.observe(lab,'ctx',8084)
  self.assertEqual([x['code'] for x in report['alerts']],['docker_unavailable'])
 def test_missing_witness_profile_is_not_healthy(self):
  lab,_,_=self.lab('witnessed-audit-v1');self.assertFalse(health.observe(lab,'ctx',8084)['ready'])
 def witnessed(self,last_success=None,alerts=None):
  lab,_,_=self.lab('witnessed-audit-v1')
  value={'version':1,'ready':True,'alerts':alerts or [],'last_success':last_success or dt.datetime.now(dt.timezone.utc).isoformat(),'retained_sequence':100}
  return lab,value
 def test_ready_http_cache_cannot_hide_stale_evidence_and_lag(self):
  lab,value=self.witnessed((dt.datetime.now(dt.timezone.utc)-dt.timedelta(seconds=60)).isoformat())
  with patch.object(health.operations,'collector_settings',return_value={'stale_seconds':30,'max_lag_records':2}),patch.object(health.operations,'witness_head',return_value={'sequence':110}),patch.object(health.operations,'collector_owned',return_value=True),patch.object(health.operations,'collector_http',return_value=value),patch.object(health,'saved_health',return_value=value):report=health.observe(lab,'ctx',8084,{'fixture':True})
  self.assertEqual({x['code'] for x in report['alerts']},{'stale_evidence','journal_lag'})
 def test_foreign_health_listener_does_not_establish_collector_liveness(self):
  lab,value=self.witnessed()
  with patch.object(health.operations,'collector_settings',return_value={}),patch.object(health.operations,'witness_head',return_value={'sequence':100}),patch.object(health.operations,'collector_owned',return_value=False),patch.object(health.operations,'collector_http',side_effect=AssertionError('foreign endpoint queried')),patch.object(health,'saved_health',return_value=value):report=health.observe(lab,'ctx',8084,{'fixture':True})
  self.assertIn('collector_unavailable',[x['code'] for x in report['alerts']])
 def test_untrusted_health_alert_text_is_not_forwarded(self):
  lab,value=self.witnessed(alerts=['PIN=secret /private/person.key'])
  with patch.object(health.operations,'collector_settings',return_value={}),patch.object(health.operations,'witness_head',return_value={'sequence':100}),patch.object(health.operations,'collector_owned',return_value=True),patch.object(health.operations,'collector_http',return_value=value),patch.object(health,'saved_health',return_value=value):report=health.observe(lab,'ctx',8084,{'fixture':True})
  self.assertEqual([x['code'] for x in report['alerts']],['collector_not_ready']);self.assertNotIn('secret',json.dumps(report))
 def test_failed_delivery_is_retried_and_accepted_delivery_deduplicated(self):
  with tempfile.TemporaryDirectory() as d:
   report={'alerts':[{'code':'witness_unavailable'}]};calls=[]
   def delivery(*args):calls.append(args);return {'accepted':len(calls)>1}
   self.assertFalse(health.emit(report,d,'ctx',now=100,delivery=delivery)[0]['accepted'])
   self.assertTrue(health.emit(report,d,'ctx',now=101,delivery=delivery)[0]['accepted'])
   self.assertEqual(health.emit(report,d,'ctx',now=102,delivery=delivery),[])
   recovered=health.emit({'alerts':[]},d,'ctx',now=103,delivery=delivery);self.assertEqual(recovered[0]['phase'],'recovered')
   self.assertEqual(health.emit({'alerts':[]},d,'ctx',now=104,delivery=delivery),[])
   self.assertFalse(recovered[0]['human_delivery_confirmed']);self.assertEqual(os.stat(Path(d)/'health-alerts.json').st_mode&0o777,0o600)
 def test_context_and_backend_are_separate_delivery_scopes(self):
  with tempfile.TemporaryDirectory() as d:
   report={'alerts':[{'code':'source_unavailable'}]};send=lambda *a:{'accepted':True}
   for binding,backend in [('a','stdout'),('b','stdout'),('a','desktop')]:self.assertEqual(len(health.emit(report,d,binding,backend,now=100,delivery=send)),1)
 def test_concurrent_emit_has_only_one_accepted_phase(self):
  with tempfile.TemporaryDirectory() as d:
   def emit(_):return health.emit({'alerts':[{'code':'stale_evidence'}]},d,'ctx',now=100,delivery=lambda *a:{'accepted':True})
   with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:self.assertEqual(sum(len(x) for x in pool.map(emit,range(8))),1)
 def test_desktop_uses_only_fixed_messages_and_never_claims_human_delivery(self):
  with patch.object(health.sys,'platform','darwin'),patch.object(health.subprocess,'run',return_value=types.SimpleNamespace(returncode=0)) as run:
   result=health.notify_backend('storage_failure','active','desktop');self.assertTrue(result['accepted']);self.assertFalse(result['human_delivery_confirmed']);self.assertEqual(run.call_args.args[0][0],'/usr/bin/osascript')
  with self.assertRaises(health.HealthError):health.notify_backend('PIN=secret','active','desktop')
 def test_symlinked_state_and_public_state_directory_are_refused(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);state=root/'state';state.mkdir(mode=0o700);(state/'health-alerts.json').symlink_to(root/'outside')
   with self.assertRaises(health.HealthError):health.emit({'alerts':[]},state,'ctx')
   state.chmod(0o755)
   with self.assertRaises(health.HealthError):health.emit({'alerts':[]},state,'ctx')

if __name__=='__main__':unittest.main()
