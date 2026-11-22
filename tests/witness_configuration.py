"""Private TLS/configuration recovery helpers; never execute archived endpoints."""
import hashlib,io,json,re,socket,ssl,tarfile,time,urllib.request,urllib.error,urllib.parse
from pathlib import Path

class ConfigurationError(Exception):pass

class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,req,fp,code,msg,headers,newurl):return None

CONFIG_NAMES=('issuer/ca.pem','issuer/ca.key','issuer/server.crt','issuer/server.key','writer/config.json','writer/writer.key','writer/ca.pem','observer/config.json','observer/reader.key','observer/ca.pem','collector/config.json','collector/source-auditor.key','activation-profile.json')
POD_NAMES=('config/writer/config.json','config/writer/writer.key','config/writer/ca.pem','config/observer/config.json','config/observer/reader.key','config/observer/ca.pem','config/collector/config.json','config/collector/source-auditor.key','hsm-retain-check')

def cert_hash(raw):return hashlib.sha256(ssl.PEM_cert_to_DER_cert(raw.decode())).hexdigest()

def certificate_source(profile,ops):
 observer=ops.private_json(profile['witness']['observer_config']);ca=Path(observer['ca_file']).read_bytes();u=urllib.parse.urlparse(observer['url'])
 if u.scheme!='https' or u.hostname!='127.0.0.1' or u.port!=profile['witness']['local_port']:raise ConfigurationError('reviewed loopback TLS observer required')
 ctx=ssl.create_default_context(cafile=observer['ca_file'])
 with socket.create_connection(('127.0.0.1',u.port),timeout=5) as raw:
  with ctx.wrap_socket(raw,server_hostname='127.0.0.1') as peer:leaf_hash=hashlib.sha256(peer.getpeercert(binary_form=True)).hexdigest()
 base=Path(profile['witness']['observer_config']).parent.parent
 if cert_hash((base/'issuer/server.crt').read_bytes())!=leaf_hash:raise ConfigurationError('original served TLS identity differs from retained public certificate')
 return cert_hash(ca),leaf_hash

def synthetic_archive(d,state,args,run,save):
 base=d/'archived-layout';issuer=d/'synthetic-issuer';issuer.mkdir(mode=0o700)
 run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',issuer/'ca.key','-out',issuer/'ca.pem','-days','2','-subj','/CN=synthetic-original-ca','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign'])
 run(['openssl','req','-new','-newkey','rsa:2048','-nodes','-keyout',issuer/'server.key','-out',issuer/'server.csr','-subj','/CN=witness.fixture.svc'])
 save(issuer/'server.ext',b'basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:witness.fixture.svc,IP:127.0.0.1\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
 run(['openssl','x509','-req','-in',issuer/'server.csr','-CA',issuer/'ca.pem','-CAkey',issuer/'ca.key','-CAcreateserial','-out',issuer/'server.crt','-days','1','-extfile',issuer/'server.ext'])
 writer={'url':'https://witness.fixture.svc:8443','stream':state['stream'],'public_key':state['pin'],'credential_file':'/run/witness/writer.key','ca_file':'/run/witness/ca.pem','timeout_ms':1000}
 observer={**writer,'url':'https://127.0.0.1:18444','credential_file':str(base/'observer/reader.key'),'ca_file':str(base/'observer/ca.pem')}
 collector={'source_url':'http://127.0.0.1:8084','credential_file':str(base/'collector/source-auditor.key'),'ca_file':'','witness_config':str(base/'observer/config.json'),'allow_loopback_http':True,'interval_seconds':5,'stale_seconds':30,'max_lag_records':128,'max_bytes':1048576}
 profile={'version':1,'context':'kind-synthetic-source','namespace':'hsm-lab','source_pvc_uid':'synthetic-source-pvc','witness':{'namespace':'fixture','deployment':'witness','pvc':'witness-data','pvc_uid':'synthetic-witness-pvc','observer_config':str(base/'observer/config.json'),'local_port':18444,'remote_port':8443,'stream':state['stream'],'public_key':state['pin']},'collector':{'config':str(base/'collector/config.json'),'data_dir':str(d/'never-open-archived-custody'),'health_port':18089},'custody':{'reviewed':False,'off_device_confirmed':False,'selection_file':str(d/'never-open-archived-selection.json')}}
 ca=(issuer/'ca.pem').read_bytes();source=d/'synthetic-source';files={
  'issuer/ca.pem':ca,'issuer/ca.key':(issuer/'ca.key').read_bytes(),'issuer/server.crt':(issuer/'server.crt').read_bytes(),'issuer/server.key':(issuer/'server.key').read_bytes(),
  'writer/config.json':json.dumps(writer).encode(),'writer/writer.key':(source/'writer.key').read_bytes(),'writer/ca.pem':ca,
  'observer/config.json':json.dumps(observer).encode(),'observer/reader.key':(source/'reader.key').read_bytes(),'observer/ca.pem':ca,
  'collector/config.json':json.dumps(collector).encode(),'collector/source-auditor.key':hashlib.sha256(b'synthetic original finite auditor').hexdigest().encode(),'activation-profile.json':json.dumps(profile).encode()}
 manifest={'kind':'hsm-lab-staging-config-custody','version':1,'contains_private_service_and_tls_material':True,'contains_age_recovery_identity':False,'files':[{'path':n,'size':len(b),'sha256':hashlib.sha256(b).hexdigest()} for n,b in sorted(files.items())]}
 archive=io.BytesIO()
 with tarfile.open(fileobj=archive,mode='w') as tar:
  for n,b in [('manifest.json',json.dumps(manifest).encode()),*sorted(files.items())]:
   h=tarfile.TarInfo(n);h.size=len(b);h.mode=0o600;tar.addfile(h,io.BytesIO(b))
 cipher=run([args.age,'--encrypt','--recipients-file',d/'recipient.txt'],body=archive.getvalue()).stdout;save(d/'configuration.age',cipher)
 return {'archive':d/'configuration.age','sha256':hashlib.sha256(cipher).hexdigest(),'ca':cert_hash(ca),'leaf':cert_hash(files['issuer/server.crt']),'context':profile['context'],'namespace':profile['namespace'],'pvc':profile['source_pvc_uid'],'source_url':collector['source_url']}

def working_inputs(payload,inventory,profile,ops):
 ca,leaf=certificate_source(profile,ops);collector=ops.private_json(profile['collector']['config'])
 return {'archive':payload/'witness-config.age','sha256':next(x['sha256'] for x in inventory['files'] if x['path']=='witness-config.age'),'ca':ca,'leaf':leaf,'context':profile['context'],'namespace':profile['namespace'],'pvc':profile['source_pvc_uid'],'source_url':collector['source_url']}

def recovery_args(binary,inputs,state,target):
 return [binary,'recover-config','--archive',inputs['archive'],'--identity-file',state['key'],'--archive-sha256',inputs['sha256'],'--public-key',state['pin'],'--checkpoint',state['checkpoint'],'--state-dir',target.parent/'restored','--target-dir',target,'--ca-sha256',inputs['ca'],'--leaf-sha256',inputs['leaf'],'--source-context',inputs['context'],'--source-namespace',inputs['namespace'],'--source-pvc-uid',inputs['pvc'],'--source-url',inputs['source_url']]

def prepare(d,inputs,state,run,receipt,passed):
 target=d/'restored-config';cmd=recovery_args(d/'hsm-witness',inputs,state,target);r=run(cmd,check=False)
 if r.returncode:
  phase=re.search(rb'configuration recovery rejected at ([a-z-]+);',r.stderr);raise ConfigurationError('original TLS/configuration recovery rejected at '+(phase.group(1).decode() if phase else 'unknown phase'))
 result=json.loads(r.stdout)
 if not result['original_tls_and_configuration_validated'] or result['activation_profile_selected'] or result['off_device_custody_confirmed']:raise ConfigurationError('configuration activation guard differs')
 hashes={n:hashlib.sha256((target/n).read_bytes()).hexdigest() for n in CONFIG_NAMES}
 if not run(cmd,check=False).returncode or hashes!={n:hashlib.sha256((target/n).read_bytes()).hexdigest() for n in CONFIG_NAMES}:raise ConfigurationError('configuration overwrite accepted')
 receipt.update(configuration_ciphertext_sha256=inputs['sha256'],original_ca_der_sha256=inputs['ca'],original_leaf_der_sha256=inputs['leaf'],server_certificate_expires_at=result['server_certificate_expires_at'])
 passed('original CA/leaf keys, exact trusted certificates, writer/observer credentials, collector budgets/references and unselected activation profile authenticated without overwrite')
 return target,hashes

def relocated(target):
 out={}
 for role in ('writer','observer'):
  old=json.loads((target/role/'config.json').read_bytes());new={**old,'url':'https://127.0.0.1:8443','credential_file':f'/state/config/{role}/'+('writer.key' if role=='writer' else 'reader.key'),'ca_file':f'/state/config/{role}/ca.pem'}
  if {k:v for k,v in old.items() if k not in ('url','credential_file','ca_file')}!={k:v for k,v in new.items() if k not in ('url','credential_file','ca_file')}:raise ConfigurationError('unapproved service relocation')
  out[f'config/{role}/config.json']=json.dumps(new).encode()
  for n in ('ca.pem','writer.key' if role=='writer' else 'reader.key'):out[f'config/{role}/{n}']=(target/role/n).read_bytes()
 old=json.loads((target/'collector/config.json').read_bytes());new={**old,'source_url':'http://127.0.0.1:18084','credential_file':'/state/config/collector/source-auditor.key','witness_config':'/state/config/observer/config.json'}
 if {k:v for k,v in old.items() if k not in ('source_url','credential_file','witness_config')}!={k:v for k,v in new.items() if k not in ('source_url','credential_file','witness_config')}:raise ConfigurationError('unapproved collector relocation')
 out['config/collector/config.json']=json.dumps(new).encode();out['config/collector/source-auditor.key']=(target/'collector/source-auditor.key').read_bytes()
 return out

SOURCE_FIXTURE="""import hmac,http.server,json,time
from pathlib import Path
secret=Path('/state/config/collector/source-auditor.key').read_text().strip()
class Handler(http.server.BaseHTTPRequestHandler):
 def log_message(self,*a):pass
 def do_GET(self):
  mode=Path('/state/source-fixture-mode').read_text().strip()
  authorized=hmac.compare_digest(self.headers.get('Authorization',''),'Bearer '+secret)
  code=200 if authorized and self.path=='/api/v1/credentials' and mode!='denied' else 401
  body={'role':'operator' if mode=='bad-role' else 'auditor','status':'active','expires_at':int(time.time())+(-1 if mode=='expired' else 3600)}
  raw=json.dumps(body).encode();self.send_response(code);self.send_header('Content-Type','application/json');self.end_headers();self.wfile.write(raw)
http.server.ThreadingHTTPServer(('127.0.0.1',18084),Handler).serve_forever()
"""

def start_source_fixture(k):
 code="import subprocess,sys;from pathlib import Path;Path('/state/source-fixture-mode').write_text('active');subprocess.Popen([sys.executable,'-c',sys.stdin.read()],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)"
 k('exec','-i','recovered','-c','inspector','--','python3','-c',code,body=SOURCE_FIXTURE.encode())

def check_collector(k,config='/state/config/collector/config.json',expected=True):
 p=k('exec','recovered','-c','inspector','--','/state/hsm-retain-check','check','--unbound-source','--config',config,check=False)
 if expected:
  r=json.loads(p.stdout) if not p.returncode else {}
  return r.get('verdict')=='PASS' and r.get('credentials_valid') and r.get('enrollment_pending') and not r.get('source_prefix_verified')
 return bool(p.returncode)

def configuration_checks(k,target,receipt,passed,after_restart=False):
 start_source_fixture(k)
 for _ in range(30):
  if check_collector(k):break
  time.sleep(.2)
 else:raise ConfigurationError('relocated recovered collector readiness failed')
 if after_restart:
  receipt['configuration_restart_verified']=True;passed('original restored TLS and relocated service configuration remain valid after pod replacement; collector check stays read-only')
  return
 for role in ('writer','observer'):
  p=k('exec','recovered','-c','inspector','--','/state/hsm-audit','--head','--witness-config',f'/state/config/{role}/config.json','--previous-checkpoint','/state/retained.json',check=False)
  if p.returncode:raise ConfigurationError('recovered service credential did not authenticate')
 passed('both restored writer and observer configurations authenticate read-only heads using the original CA, leaf identity and signing pin')
 for mode in ('expired','bad-role','denied'):
  k('exec','recovered','-c','inspector','--','python3','-c',"from pathlib import Path;import sys;Path('/state/source-fixture-mode').write_text(sys.argv[1])",mode)
  if not check_collector(k,expected=False):raise ConfigurationError('collector readiness accepted unavailable authority')
 k('exec','recovered','-c','inspector','--','python3','-c',"from pathlib import Path;Path('/state/source-fixture-mode').write_text('active')")
 # Name validation is tested without sending an HTTP credential on the failed TLS connection.
 probe="import socket,ssl;ctx=ssl.create_default_context(cafile='/state/trust.pem')\ntry:\n s=ctx.wrap_socket(socket.create_connection(('127.0.0.1',8443),timeout=3),server_hostname='unapproved.invalid');s.close();raise SystemExit(1)\nexcept ssl.SSLCertVerificationError as e:raise SystemExit(0 if e.verify_code==62 else 2)"
 if k('exec','recovered','-c','inspector','--','python3','-c',probe,check=False).returncode:raise ConfigurationError('TLS hostname mismatch accepted')
 k('exec','recovered','-c','inspector','--','python3','-c',"from pathlib import Path;assert not Path('/state/collector-custody').exists()")
 receipt['collector_check_scope']='synthetic loopback metadata source with recovered credential; no collector serve/custody'
 passed('recovered collector check rejects expired, wrong-role and denied fixture authority; TLS name mismatch rejects without leaking credentials')

def original_auditor_state(target,source_url):
 # Only the separately reviewed host loopback source is contacted, never an
 # archived or relocated endpoint from inside the recovered pod.
 u=urllib.parse.urlparse(source_url)
 if u.scheme!='http' or u.hostname!='127.0.0.1':raise ConfigurationError('reviewed host loopback source required')
 secret=(target/'collector/source-auditor.key').read_text().strip();request=urllib.request.Request(source_url+'/api/v1/credentials',headers={'Authorization':'Bearer '+secret})
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
 try:
  with opener.open(request,timeout=5) as r:metadata=json.loads(r.read(8192))
 except urllib.error.HTTPError as e:
  code=e.code;e.close()
  if code==401:return {'status':'rejected_by_current_source','ready_for_collection':False}
  raise ConfigurationError('source credential metadata unavailable') from None
 finite=metadata.get('role')=='auditor' and metadata.get('status')=='active' and type(metadata.get('expires_at'))is int and metadata['expires_at']>time.time()
 return {'status':'active_finite_auditor' if finite else 'not_active_finite_auditor','ready_for_collection':False,'expires_at':metadata.get('expires_at')}

def loader_script(names):
 allowed=tuple(names)+('tls.crt','tls.key','hsm-audit','trust.pem')+POD_NAMES
 return """import os,sys,tarfile
from pathlib import Path
os.umask(0o077);root=Path('/state');(root/'identity').mkdir(mode=0o700)
allowed=set(ALLOWED);identity=set(IDENTITY);seen=set()
with tarfile.open(fileobj=sys.stdin.buffer,mode='r|') as tar:
 for h in tar:
  assert h.name in allowed and h.name not in seen and h.isfile() and not h.issym() and not h.islnk() and 0<=h.size<=16777216
  seen.add(h.name);path=(root/'identity'/h.name) if h.name in identity else root/h.name
  path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
  with path.open('xb') as f:f.write(tar.extractfile(h).read())
  path.chmod(0o700 if h.name in ('hsm-audit','hsm-retain-check') else 0o600)
assert seen==allowed
(root/'start').touch(mode=0o600)
print('loaded private original TLS and service copies')
""".replace('ALLOWED',repr(allowed)).replace('IDENTITY',repr(tuple(names)))
