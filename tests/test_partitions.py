import importlib.util,json,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('partition_lab',Path(__file__).resolve().parents[1]/'scripts/partition_lab.py');renderer=importlib.util.module_from_spec(spec);spec.loader.exec_module(renderer)
class PartitionDeploymentTests(unittest.TestCase):
 def test_no_working_storage_or_ambient_administration(self):
  objects=renderer.manifest('hsm-p1-test')['items'];deployments=[v for v in objects if v['kind']=='Deployment']
  self.assertEqual(len(deployments),2)
  claims=[]
  for d in deployments:
   pod=d['spec']['template']['spec'];self.assertFalse(pod['automountServiceAccountToken'])
   claims.extend(v['persistentVolumeClaim']['claimName'] for v in pod['volumes'] if 'persistentVolumeClaim' in v)
   hsm,client=pod['containers'];self.assertEqual([v['name'] for v in client['volumeMounts']],['application','client-tmp'])
   for c in (hsm,client):
    self.assertTrue(c['securityContext']['readOnlyRootFilesystem']);self.assertEqual(c['securityContext']['capabilities']['drop'],['ALL'])
   self.assertIn({'name':'HSM_APPLICATIONS','value':'signer'},hsm['env'])
  self.assertEqual(len(set(claims)),2);self.assertNotIn('hsm-data',claims)
 def test_renderer_rejects_existing_lab_namespace(self):
  for namespace in ('hsm-lab','default','../hsm-p1-demo','hsm-p1-'):
   with self.assertRaises(ValueError):renderer.manifest(namespace)

 def test_p2_requires_explicit_renderer_flag(self):
  for flag in (False,True):
   objects=renderer.manifest('hsm-p1-keys',key_policy=flag)['items']
   for d in (v for v in objects if v['kind']=='Deployment'):
    env=d['spec']['template']['spec']['containers'][0]['env']
    self.assertEqual({'name':'HSM_KEY_POLICY','value':'sign-only-v1'} in env,flag)
