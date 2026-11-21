"""Read-only preflight and dependency startup safety, using owned fake metadata."""
import argparse,hashlib,importlib.util,json,os
from pathlib import Path
import tempfile,types,unittest
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('hsm_operations',Path(__file__).resolve().parents[1]/'scripts/operations.py');ops=importlib.util.module_from_spec(spec);spec.loader.exec_module(ops)
class PreflightTests(unittest.TestCase):
 def profile(self,root):
  return {'version':1,'context':'docker-desktop','namespace':'hsm-lab','source_pvc_uid':'source-original','witness':{'namespace':'hsm-witness','deployment':'witness','pvc':'witness-data','pvc_uid':'witness-original','observer_config':str(root/'observer.json'),'local_port':18443,'remote_port':8443,'stream':'a'*64,'public_key':'b'*64},'collector':{'config':str(root/'collector.json'),'data_dir':str(root/'custody'),'health_port':18091},'custody':{'reviewed':False,'off_device_confirmed':False,'selection_file':str(root/'selection.json')}}
 def save(self,path,value):path.write_text(json.dumps(value));path.chmod(0o600)
 def fake_lab(self,root,images=('docker.io/hsm-lab/server:local','docker.io/hsm-lab/client:local'),uid='source-original'):
  calls=[]
  def run(command,timeout=15):
   calls.append(command)
   if command[:2]==['docker','info']:return 0,'linux',''
   if '--raw=/readyz' in command:return 0,'ok',''
   if 'nodes' in command:return 0,json.dumps({'items':[{'metadata':{'name':'node'},'status':{'conditions':[{'type':'Ready','status':'True'}],'images':[{'names':list(images)}]}}]}),''
   if 'deployment' in command:return 0,json.dumps({'spec':{'replicas':1,'template':{'spec':{'containers':[{'name':'hsm','image':'hsm-lab/server:local'},{'name':'client','image':'hsm-lab/client:local'}]}}},'status':{'availableReplicas':1}}),''
   if 'pvc' in command:return 0,json.dumps({'metadata':{'uid':uid},'status':{'phase':'Bound'}}),''
   raise AssertionError(command)
  def metadata(ctx,path,port=None):
   if path=='status':return {'gateway_ready':True,'maintenance':False,'faults':{},'sessions':0,'active_calls':0,'audit_profile':'local'}
   if path=='credentials':return {'name':'never-print-this-person','role':'administrator','status':'active'}
   raise AssertionError(path)
  lab=types.SimpleNamespace(ROOT=root,STATE=root,NAMESPACE='hsm-lab',DEPLOYMENT='hsm-lab',run=run,kube=lambda ctx,*a:['kubectl','--context',ctx,*a],host_management=metadata)
  return lab,calls
 def test_default_local_report_never_mutates_or_claims_enrollment_ready(self):
  with tempfile.TemporaryDirectory() as d:
   lab,calls=self.fake_lab(Path(d))
   with patch.object(ops.subprocess,'Popen',side_effect=AssertionError('spawned during preflight')):r=ops.preflight(lab,'docker-desktop',8084)
   self.assertTrue(r['ready_for_startup']);self.assertTrue(r['ready_for_operations']);self.assertFalse(r['ready_for_enrollment']);self.assertFalse(r['activation_performed'])
   self.assertNotIn('never-print-this-person',json.dumps(r));self.assertTrue(all('scale' not in c and 'create' not in c and 'delete' not in c and 'start' not in c for c in calls))
 def test_missing_helper_image_blocks_before_maintenance(self):
  with tempfile.TemporaryDirectory() as d:
   lab,calls=self.fake_lab(Path(d));r=ops.preflight(lab,'docker-desktop',8084,helper_images=['hsm-lab/server:unloaded'])
   self.assertFalse(r['ready_for_startup']);self.assertEqual(r['missing_images'][0]['image'],'hsm-lab/server:unloaded');self.assertFalse(any('scale' in c for c in calls))
 def test_changed_source_pvc_is_not_ready(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);lab,_=self.fake_lab(root,uid='replacement');p=self.profile(root);r=ops.preflight(lab,'docker-desktop',8084,p,startup_only=True)
   self.assertFalse(r['ready_for_startup']);self.assertIn('source_storage',r['blockers'])
 def test_profile_permissions_context_and_shared_store_are_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);lab,_=self.fake_lab(root);p=self.profile(root);path=root/'profile.json';self.save(path,p)
   self.assertEqual(ops.load_profile(path,lab,'docker-desktop')[0],p)
   with self.assertRaises(ops.OperationsError):ops.load_profile(path,lab,'kind-foreign')
   path.chmod(0o644)
   with self.assertRaises(ops.OperationsError):ops.load_profile(path,lab,'docker-desktop')
   p['witness']['pvc_uid']=p['source_pvc_uid'];self.save(path,p)
   with self.assertRaises(ops.OperationsError):ops.load_profile(path,lab,'docker-desktop')
 def test_saved_profile_change_has_no_fallback(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);lab,_=self.fake_lab(root);path=root/'profile.json';self.save(path,self.profile(root));self.save(root/'supervision-profile.json',{'version':1,'context':'docker-desktop','profile_file':str(path),'profile_sha256':'outdated'})
   with self.assertRaises(ops.OperationsError):ops.selected_profile(argparse.Namespace(profile=None),lab,'docker-desktop')
 def test_recovery_check_hashes_ciphertext_without_opening_identity(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);p=self.profile(root);archive=root/'platform.age';archive.write_bytes(b'encrypted-test-ciphertext');archive.chmod(0o600);key=root/'identity.agekey';key.write_text('private opaque test identity');key.chmod(0o600)
   receipt=root/'backup.json';self.save(receipt,{'archive_sha256':hashlib.sha256(archive.read_bytes()).hexdigest()});self.save(root/'selection.json',{'archive':str(archive),'recovery_identity':str(key),'backup_receipt':str(receipt),'source_context':p['context'],'source_namespace':p['namespace'],'source_pvc_uid':p['source_pvc_uid']})
   original=ops.private_file
   def read(path,limit=65536):
    self.assertNotEqual(Path(path),key,'preflight opened an age identity');return original(path,limit)
   with patch.object(ops,'private_file',side_effect=read):self.assertTrue(ops.recovery_material(p))
   archive.write_bytes(b'changed');self.assertFalse(ops.recovery_material(p))
 def test_unknown_node_cache_fails_closed(self):
  with tempfile.TemporaryDirectory() as d:
   lab,_=self.fake_lab(Path(d),images=());r=ops.preflight(lab,'docker-desktop',8084)
   self.assertFalse(r['ready_for_startup'])
 def test_owned_children_stop_uses_live_objects_only(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);lab,_=self.fake_lab(root);stopped=[];lab.terminate_child=stopped.append
   children=ops.Children(lab,'docker-desktop',self.profile(root),'digest','profile','owner',8084)
   collector,forward=object(),object();children.children={'collector':collector,'witness-forward':forward};children.stop();self.assertEqual(stopped,[collector,forward]);self.assertFalse(children.children)
if __name__=='__main__':unittest.main()

class ServiceTemplateTests(unittest.TestCase):
 def test_launch_agent_is_explicit_oneshot_not_keepalive_restart_loop(self):
  import plistlib
  root=Path(__file__).resolve().parents[1]
  value=plistlib.loads((root/'deploy/supervision/org.hsm-lab.start.plist.example').read_bytes())
  self.assertTrue(value['RunAtLoad']);self.assertFalse(value['KeepAlive']);self.assertIn('boot',value['ProgramArguments'])
  self.assertIn('__REPO__',value['WorkingDirectory'])

class ReadinessOwnershipTests(unittest.TestCase):
 def test_recent_cache_is_not_liveness_without_owned_supervisor(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);fixture=PreflightTests();lab,_=fixture.fake_lab(root);lab.CONTROL=root/'controller.json';lab.read_json=lambda p:{};lab.owned=lambda p:False
   self.assertFalse(ops.collector_owned(lab,'docker-desktop',fixture.profile(root)))
 def test_changed_profile_stops_before_any_child_action(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);fixture=PreflightTests();lab,calls=fixture.fake_lab(root);p=fixture.profile(root);path=root/'profile.json';fixture.save(path,p)
   children=ops.Children(lab,'docker-desktop',p,'old-digest',str(path),'owner',8084)
   with self.assertRaisesRegex(ops.OperationsError,'profile changed'):children.tick()
   self.assertFalse(calls)

class WitnessDesiredStateTests(unittest.TestCase):
 def test_fresh_head_does_not_override_stopped_witness_deployment(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);fixture=PreflightTests();lab,_=fixture.fake_lab(root);p=fixture.profile(root)
   def metadata(lab,ctx,ns,kind,name):
    if kind=='pvc':return {'metadata':{'uid':p['source_pvc_uid'] if ns=='hsm-lab' else p['witness']['pvc_uid']},'status':{'phase':'Bound'}}
    return {'spec':{'replicas':1 if ns=='hsm-lab' else 0,'template':{'spec':{'containers':[{'name':'hsm','image':'hsm-lab/server:local','env':[{'name':'HSM_AUDIT_WITNESS_CONFIG','value':'/private/config'}]}]}}},'status':{'availableReplicas':1}}
   with patch.object(ops,'object_json',side_effect=metadata),patch.object(ops,'collector_settings',return_value={}),patch.object(ops,'witness_head',return_value={'sequence':0,'head':'0'*64}):
    report=ops.preflight(lab,'docker-desktop',8084,p,startup_only=True)
   self.assertFalse(report['ready_for_startup'])
