import copy,importlib.util,os,tempfile,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('platform_recovery',Path(__file__).resolve().parents[1]/'scripts/platform-recovery.py');helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
class PlatformRecoveryTests(unittest.TestCase):
 def test_secure_output_never_overwrites_or_follows_symlink(self):
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory);root.chmod(0o700);path=root/'credential'
   helper.save_private(path,b'private fixture');self.assertEqual(path.stat().st_mode&0o777,0o600)
   self.assertEqual(helper.private_read(path),b'private fixture')
   with self.assertRaises(helper.RecoveryError):helper.save_private(path,b'replacement')
   link=root/'link';link.symlink_to(path)
   with self.assertRaises(OSError):helper.private_read(link)
   path.chmod(0o644)
   with self.assertRaises(helper.RecoveryError):helper.private_read(path)
 def test_helper_is_restricted_and_has_no_service_account(self):
  pod=helper.helper_pod('hsm-recovery-test','helper','target-data','image')['spec'];self.assertFalse(pod['automountServiceAccountToken'])
  container=pod['containers'][0];self.assertTrue(container['securityContext']['readOnlyRootFilesystem']);self.assertEqual(container['securityContext']['capabilities']['drop'],['ALL'])
  self.assertEqual(pod['volumes'][0]['persistentVolumeClaim']['claimName'],'target-data');self.assertEqual(container['command'],['sleep','86400'])
 def test_recovered_partition_keeps_application_mounts_separate(self):
  base={'items':[{'kind':'Deployment','metadata':{'name':'hsm-lab','namespace':'source'},'spec':{'template':{'spec':{'containers':[{'name':'hsm','volumeMounts':[{'name':'data','mountPath':'/data'},{'name':'gateway','mountPath':'/run/gateway'}]},{'name':'client','volumeMounts':[{'name':'gateway','mountPath':'/run/gateway'}]}],'volumes':[{'name':'data','persistentVolumeClaim':{'claimName':'hsm-data'}},{'name':'gateway','emptyDir':{}},{'name':'client-tmp','emptyDir':{}}]}}}}]}
  before=copy.deepcopy(base);result=helper.recovered_resources(base,'hsm-recovery-test',{'partition':'alpha','applications':['signer','encryptor'],'key_policy':'sign-only-v1'})
  self.assertEqual(base,before);deployment=result['items'][0];self.assertEqual(deployment['metadata']['namespace'],'hsm-recovery-test')
  pod=deployment['spec']['template']['spec'];hsm,one,two=pod['containers']
  self.assertIn({'name':'HSM_KEY_POLICY','value':'sign-only-v1'},hsm['env']);self.assertIn({'name':'HSM_DATA','value':'/data/recovered'},hsm['env']);self.assertIn({'name':'HSM_PARTITION','value':'alpha'},hsm['env'])
  self.assertNotEqual(one['volumeMounts'][0]['name'],two['volumeMounts'][0]['name'])
  self.assertTrue(one['volumeMounts'][0]['readOnly']);self.assertNotIn('gateway',[v['name'] for v in pod['volumes']])
 def test_retained_recovery_checks_store_before_server_start(self):
  base={'items':[{'kind':'Deployment','metadata':{'name':'hsm-lab','namespace':'source'},'spec':{'template':{'spec':{'containers':[{'name':'hsm','image':'server','volumeMounts':[{'name':'data','mountPath':'/data'}]},{'name':'client'}],'volumes':[{'name':'data','persistentVolumeClaim':{'claimName':'hsm-data'}}]}}}}]}
  marker='a'*32
  result=helper.recovered_resources(base,'hsm-recovery-test',{},marker)
  init=result['items'][0]['spec']['template']['spec']['initContainers'][0]
  self.assertEqual(init['name'],'verify-restored-store')
  self.assertIn(marker,init['command'])
  self.assertTrue(init['volumeMounts'][0]['readOnly'])
  self.assertIn('management.sqlite',init['command'][2])
  self.assertNotIn('initContainers',base['items'][0]['spec']['template']['spec'])
 def test_kubectl_concatenated_json_is_decoded_without_dependencies(self):
  values=helper.decode_resources(b'{"kind":"Namespace","metadata":{"name":"one"}}\n{"kind":"Service","metadata":{"name":"two"}}')
  self.assertEqual([v['kind'] for v in values['items']],['Namespace','Service'])
 def test_receipt_mismatch_does_not_contact_cluster(self):
  from types import SimpleNamespace
  from unittest.mock import patch
  import json
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory);root.chmod(0o700)
   for name,raw in [('identity',b'private fixture'),('archive',b'ciphertext fixture'),('backup.json',json.dumps({'archive_sha256':'0'*64}).encode())]:helper.save_private(root/name,raw)
   args=SimpleNamespace(namespace='hsm-recovery-test',credential_output=root/'new.key',receipt=root/'new.json',identity_file=root/'identity',backup_receipt=root/'backup.json',archive=root/'archive',context='test')
   with patch('subprocess.run',side_effect=AssertionError('cluster must not be contacted')):
    with self.assertRaisesRegex(helper.RecoveryError,'digest differs'):helper.restore(args)

class BackupImagePreflightTests(unittest.TestCase):
 def test_unloaded_backup_image_fails_before_source_scale_down(self):
  import json
  from types import SimpleNamespace
  from unittest.mock import patch,Mock
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);root.chmod(0o700);recipient=root/'recipient';recipient.write_text('age1'+'q'*58)
   args=SimpleNamespace(context='kind-test',namespace='hsm-lab',deployment='hsm-lab',image='hsm-lab/server:unloaded',recipient_file=recipient,output=root/'platform.age',receipt=root/'receipt.json')
   deployment={'spec':{'replicas':1,'template':{'spec':{'containers':[{'name':'hsm','image':'hsm-lab/server:local','volumeMounts':[{'name':'data','mountPath':'/data'}]}],'volumes':[{'name':'data','persistentVolumeClaim':{'claimName':'hsm-data'}}]}}}}
   cluster=Mock();cluster.run.side_effect=[json.dumps(deployment).encode(),b'{"metadata":{"uid":"original-pvc"}}']
   with patch.object(helper,'Cluster',return_value=cluster),patch.object(helper,'require_images',side_effect=helper.RecoveryError('preload before maintenance')):
    with self.assertRaisesRegex(helper.RecoveryError,'preload'):helper.backup(args)
   self.assertTrue(all(call.args[0]=='get' for call in cluster.run.call_args_list))
   cluster.helper.assert_not_called();self.assertFalse(args.output.exists())
