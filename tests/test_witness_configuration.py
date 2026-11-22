"""Recovery relocation is limited to isolated endpoint/file references."""
import importlib.util,json,tempfile,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('configuration',Path(__file__).with_name('witness_configuration.py'));c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
class ConfigurationRelocationTests(unittest.TestCase):
 def test_authority_credentials_and_budgets_are_preserved_with_only_explicit_local_references(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);authority={'stream':'s'*64,'public_key':'p'*64,'timeout_ms':1234,'allow_loopback_http':False};original={}
   for role,credential in (('writer','writer.key'),('observer','reader.key')):
    (root/role).mkdir();cfg={**authority,'url':'https://archived.invalid:8443','credential_file':'/archived/'+credential,'ca_file':'/archived/ca.pem'}
    for n,b in (('config.json',json.dumps(cfg).encode()),('ca.pem',b'unchanged public CA'),(credential,b'unchanged test credential')):(root/role/n).write_bytes(b);original[f'{role}/{n}']=b
   (root/'collector').mkdir();collector={'source_url':'http://127.0.0.1:8084','credential_file':'/archived/auditor','witness_config':'/archived/observer.json','ca_file':'','allow_loopback_http':True,'interval_seconds':7,'stale_seconds':35,'max_lag_records':17,'max_bytes':1048576}
   (root/'collector/config.json').write_text(json.dumps(collector));(root/'collector/source-auditor.key').write_bytes(b'unchanged auditor fixture')
   relocated=c.relocated(root)
   for role,credential in (('writer','writer.key'),('observer','reader.key')):
    cfg=json.loads(relocated[f'config/{role}/config.json']);self.assertEqual(cfg['url'],'https://127.0.0.1:8443')
    for k,v in authority.items():self.assertEqual(cfg[k],v)
    self.assertEqual(relocated[f'config/{role}/{credential}'],b'unchanged test credential');self.assertEqual(relocated[f'config/{role}/ca.pem'],b'unchanged public CA')
   updated=json.loads(relocated['config/collector/config.json']);self.assertEqual(updated['source_url'],'http://127.0.0.1:18084')
   for k in ('interval_seconds','stale_seconds','max_lag_records','max_bytes','ca_file','allow_loopback_http'):self.assertEqual(updated[k],collector[k])
   for n,b in original.items():self.assertEqual((root/n).read_bytes(),b)
 def test_loader_never_includes_issuer_key_or_activation_profile(self):
  self.assertNotIn('issuer/ca.key',c.POD_NAMES);self.assertNotIn('activation-profile.json',c.POD_NAMES)
  script=c.loader_script(('signing.seed','public.key','stream.id','reader.key','writer.key','witness.sqlite'))
  self.assertNotIn('issuer/ca.key',script);self.assertNotIn('activation-profile.json',script);self.assertNotIn('extractall',script)
 def test_recovery_command_has_explicit_independent_trust_and_source_binding(self):
  state={'key':Path('/private/key'),'pin':'1'*64,'checkpoint':Path('/private/checkpoint')};inputs={'archive':Path('/private/archive'),'sha256':'2'*64,'ca':'3'*64,'leaf':'4'*64,'context':'reviewed-context','namespace':'hsm-lab','pvc':'reviewed-pvc','source_url':'http://127.0.0.1:8084'}
  args=c.recovery_args(Path('/trusted/witness'),inputs,state,Path('/private/run/new-config'))
  for flag in ('--archive-sha256','--ca-sha256','--leaf-sha256','--source-context','--source-namespace','--source-pvc-uid','--source-url','--state-dir'):self.assertIn(flag,args)

class ConfigurationRedirectTests(unittest.TestCase):
 def test_original_auditor_probe_never_forwards_credential_on_redirect(self):
  import http.server,threading,time
  captured=[]
  class Receiver(http.server.BaseHTTPRequestHandler):
   def log_message(self,*args):pass
   def do_GET(self):
    captured.append(self.headers.get('Authorization'));raw=json.dumps({'role':'auditor','status':'active','expires_at':int(time.time())+300}).encode();self.send_response(200);self.end_headers();self.wfile.write(raw)
  destination=http.server.ThreadingHTTPServer(('127.0.0.1',0),Receiver)
  class Redirect(http.server.BaseHTTPRequestHandler):
   def log_message(self,*args):pass
   def do_GET(self):self.send_response(302);self.send_header('Location',f'http://127.0.0.1:{destination.server_port}/capture');self.end_headers()
  origin=http.server.ThreadingHTTPServer(('127.0.0.1',0),Redirect)
  threads=[threading.Thread(target=s.serve_forever,daemon=True) for s in (destination,origin)]
  for t in threads:t.start()
  try:
   with tempfile.TemporaryDirectory() as d:
    root=Path(d);(root/'collector').mkdir();(root/'collector/source-auditor.key').write_text('f'*64);(root/'collector/source-auditor.key').chmod(0o600)
    with self.assertRaises(c.ConfigurationError):c.original_auditor_state(root,f'http://127.0.0.1:{origin.server_port}')
    self.assertEqual(len(captured),0,'redirect reached destination with credential')
  finally:
   for s in (origin,destination):s.shutdown();s.server_close()
   for t in threads:t.join(timeout=2)

if __name__=='__main__':unittest.main()
