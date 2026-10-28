#!/usr/bin/env python3
"""Bounded P2 sign-only load/failure qualification; fresh private Kubernetes state only."""
import argparse,collections,copy,datetime,hashlib,importlib.util,json,math,secrets,socket,subprocess,time,urllib.request,urllib.error
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('load_common',ROOT/'tests/qualify_load.py');common=importlib.util.module_from_spec(spec);spec.loader.exec_module(common)
FORBIDDEN={'SetAttributeValue','CopyObject','DestroyObject','CreateObject','WrapKey','UnwrapKey','DeriveKey','GenerateKeyPair'}
def validate_profile(p):
 if p.get('version')!=1 or p.get('concurrency')!=[1,8,32] or p.get('workflows')!=['RSA','ML-DSA']:raise ValueError('all six P2 cohorts required')
 for key in ('iterations_per_client','continuity_iterations'):
  if type(p.get(key)) is not int or not 1<=p[key]<=100:raise ValueError('bounded iteration count required')
 if p.get('continuity_clients')!=8:raise ValueError('eight continuity clients required')
 for key in ('target_cpu_cores','target_memory_bytes','generator_cpu_cores','generator_memory_bytes','max_p99_native_ms','max_cohort_seconds','cleanup_seconds','max_cleanup_memory_growth_bytes','max_cleanup_goroutine_growth','max_mutation_ack_seconds','expiry_seconds','max_pod_recovery_seconds'):
  if isinstance(p.get(key),bool) or not isinstance(p.get(key),(float,int)) or not math.isfinite(p[key]) or p[key]<=0:raise ValueError('finite positive profile gate required')
 if type(p.get('inflight_latency_ms')) is not int or not 500<=p['inflight_latency_ms']<=5000:raise ValueError('bounded in-flight hold required')
 if p['expiry_seconds']<20:raise ValueError('expiry must permit a full initialization barrier')
def successful(result,clients,operations):
 if len(result['results'])!=clients or len(result['exit_codes'])!=clients or any(result['exit_codes']) or any(r['error'] or r['cleanup_error'] or r['completed']!=operations for r in result['results']):raise ValueError('incomplete verified workload')
def denied(result,clients,exact=0x1b,clean=True):
 if len(result['results'])!=clients or len(result['exit_codes'])!=clients or any(result['exit_codes']):raise ValueError('incomplete denial barrier')
 for r in result['results']:
  error=r['error']
  if r['completed'] or r['latencies_ms'] or not error or type(error.get('rv')) is not int or error['rv']==0 or exact is not None and error['rv']!=exact or clean and r['cleanup_error']:raise ValueError('unexpected success, error or incomplete denial evidence')
 return sorted({r['error']['rv'] for r in result['results']})

def barrier_summary(result):
 rows=result['results']
 return {'rows':len(rows),'completed':sum(r['completed'] for r in rows),'latency_samples':sum(len(r['latencies_ms']) for r in rows),'errors':dict(collections.Counter(str(r['error'].get('rv'))+':'+r['error']['class'] if r['error'] else 'none' for r in rows)),'cleanup_errors':dict(collections.Counter(str(r['cleanup_error'].get('rv'))+':'+r['cleanup_error']['class'] for r in rows if r['cleanup_error'])),'exit_codes':dict(collections.Counter(map(str,result['exit_codes'])))}
def audited_inflight(held,events,key_id):
 if len(held)<8:raise ValueError('at least eight pending native signing intents required')
 by_id={e['id']:e for e in events}
 for id in held:
  e=by_id.get(id)
  if not e or e.get('logical_key_id')!=key_id or e['function']!='C_Sign' or e['status']!='denied' or e['rv']!=0x1b or e.get('executed') is True:raise ValueError('in-flight intent did not resolve to a pre-execution denial')
 return len(held)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--context',required=True);p.add_argument('--profile',type=Path,default=ROOT/'tests/profiles/p2-lab.json');p.add_argument('--output',type=Path,default=ROOT/'outputs/p2-load-qualification.json');a=p.parse_args();profile=json.loads(a.profile.read_text());validate_profile(profile)
 namespace='hsm-p1-key-load-'+secrets.token_hex(4);base=['kubectl','--context',a.context,'-n',namespace];created=False;forward=None;cohorts=[];sensitive=[];checks=[];measurements=[];failures=[];cleanup_records=[];faults=[]
 report={'version':1,'kind':'p2','profile':profile,'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'context':a.context,'namespace':namespace,'source_base':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),'working_tree_dirty':bool(subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True).strip()),'measurements':measurements,'checks':checks,'failures':failures,'cleanup':cleanup_records,'faults':faults,'barrier_evidence':[],'working_lab_mutated':False,'verdict':'INCOMPLETE','profile_sha256':hashlib.sha256(a.profile.read_bytes()).hexdigest()}
 sources=sorted((ROOT/'internal/control').glob('*.go'))+[ROOT/n for n in ('cmd/hsm-server/main.go','internal/p11/worker.go','gateway/gateway.c','gateway/wrappers.inc','scripts/generate_gateway.py','scripts/patch_softhsm_object_ref.py','scripts/partition_lab.py','Dockerfile','go.mod','go.sum','deploy/versions.env','tests/key_load_client.py','tests/load_client.py','tests/qualify_key_load.py','tests/qualify_load.py','examples/pqc/p11.py','examples/pqc/demo.py')]+[a.profile]
 report['source_file_sha256']={str(path.relative_to(ROOT)):'sha256:'+hashlib.sha256(path.read_bytes()).hexdigest() for path in sources}
 class NoRedirect(urllib.request.HTTPRedirectHandler):
  def redirect_request(self,*args,**kwargs):return None
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect());url='';admin=''
 def kube(*args,stdin=None):
  r=subprocess.run(base+list(args),input=stdin,capture_output=True,timeout=180)
  if r.returncode:raise RuntimeError('Kubernetes '+args[0]+' failed; private diagnostics suppressed')
  return r.stdout
 def connect():
  nonlocal forward,url
  if forward and forward.poll() is None:forward.terminate();forward.wait(timeout=10)
  with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
  url=f'http://127.0.0.1:{port}';forward=subprocess.Popen(base+['port-forward','--address','127.0.0.1','service/hsm-p1-alpha',f'{port}:8080'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  for _ in range(100):
   try:
    with opener.open(url+'/healthz',timeout=1) as r:
     if r.status==200:return
   except OSError:pass
   time.sleep(.2)
  raise RuntimeError('P2 connection unavailable')
 def api(method,path,body=None,secret=None,expected=200):
  req=urllib.request.Request(url+'/api/v1/'+path,data=None if body is None else json.dumps(body).encode(),method=method,headers={'Authorization':'Bearer '+(secret or admin),'Content-Type':'application/json'})
  try:
   with opener.open(req,timeout=90) as response:status=response.status;raw=response.read()
  except urllib.error.HTTPError as error:status=error.code;raw=error.read()
  if status!=expected:raise RuntimeError(f'{method} {path}: HTTP {status}, expected {expected}; response suppressed')
  return json.loads(raw)
 def metrics():return api('GET','runtime')
 def passed(label):checks.append(label);print('PASS '+label,flush=True)
 def admit(app):return api('POST','applications',{'name':app,'ttl_seconds':3600},expected=201)
 def grant(key,ttl=3600,app='loader'):return api('PUT',f'key-policy/keys/{key["id"]}/grants/{app}',{'ttl_seconds':ttl})
 def revoke(key):return api('DELETE',f'key-policy/keys/{key["id"]}/grants/loader')
 def new_key(workflow,owner='key-owner'):
  return api('POST','key-policy/keys',{'token':token,'pin':pin,'owner':owner,'algorithm':workflow,'label':'same-p2-readable-label'},expected=201)
 def config(key,clients=1,mode='benchmark',iterations=None,visible=None):return {'token':token,'pin':pin,'selector':key['object_id'],'workflow':key['algorithm'],'clients':clients,'mode':mode,'iterations':iterations or profile['iterations_per_client'],'visible':visible or []}
 def start(key,clients=1,mode='benchmark',iterations=None,container='client',visible=None):
  cohort=common.Cohort(base,config(key,clients,mode,iterations,visible),container,program='/opt/tests/key_load_client.py');cohorts.append(cohort)
  if cohort.ready['ready']!=clients or cohort.ready['setup_errors']:raise RuntimeError('incomplete native setup barrier')
  return cohort
 def advance(cohort,command):cohort.child.stdin.write(command+'\n');cohort.child.stdin.flush()
 def cleanup(label):
  begin=time.monotonic();last=None
  while time.monotonic()-begin<profile['cleanup_seconds']:
   last=metrics()
   if common.resources_clean(last,2):cleanup_records.append({'label':label,'seconds':time.monotonic()-begin,'metrics':last});return last
   time.sleep(.25)
  cleanup_records.append({'label':label,'deadline_exceeded':True,'metrics':last});raise RuntimeError('P2 cleanup deadline exceeded: '+label)
 def discovery():
  for container,visible in [('client',[k['object_id'] for k in [*targets.values(),same]]),('client-other',[peer['object_id']])]:
   cohort=start(same,mode='discovery',container=container,visible=visible);cohort.go();successful(cohort.finish(),1,1)
 def continuities():
  rows=[]
  for key,container in [(same,'client'),(peer,'client-other')]:
   c=start(key,profile['continuity_clients'],'continuity',profile['continuity_iterations'],container);c.go();checkpoint=c.line(90)
   if checkpoint.get('event')!='checkpoint' or checkpoint.get('verified')!=profile['continuity_clients']:raise RuntimeError('missing pre-ack independent verification barrier')
   rows.append(c)
  return rows
 def finish_continuities(rows):
  for c in rows:advance(c,'CONTINUE')
  for c in rows:
   result=c.finish(profile['max_cohort_seconds']);common.summarize(result,'continuity',profile['continuity_clients'],profile['continuity_iterations']+1)
  return profile['continuity_clients']*profile['continuity_iterations']
 def key_case(workflow,label,action,reset=None,delayed=False,mode='hold-sign'):
  key=targets[workflow];victims=start(key,32,mode,1);survivors=continuities();held=[]
  if delayed:
   api('PUT','exercises',{'latency_ms':profile['inflight_latency_ms']});victims.go();deadline=time.monotonic()+10
   while True:
    held=[e['id'] for e in api('GET','audit') if e.get('logical_key_id')==key['id'] and e['function']=='C_Sign' and e['status']=='intent']
    if len(held)>=8 and metrics()['active_calls']>=8:break
    if time.monotonic()>deadline:raise RuntimeError('missing audited in-flight signing barrier')
    time.sleep(.02)
  begin=time.monotonic();action(key);ack=time.monotonic()-begin
  if ack>profile['max_mutation_ack_seconds']:raise RuntimeError('mutation acknowledgement exceeded declared gate')
  if not delayed:victims.go()
  result=victims.finish(profile['max_cohort_seconds']);report['barrier_evidence'].append({'workflow':workflow,'case':label,'observed_pending_signing_intents':len(held),**barrier_summary(result)});codes=denied(result,32)
  if delayed:api('PUT','exercises',{})
  audit=api('GET','audit')
  if delayed:audited_inflight(held,audit,key['id'])
  assert any(e.get('logical_key_id')==key['id'] and e['rv']==0x1b and e['status']=='denied' for e in audit),'key denial attribution missing'
  post=finish_continuities(survivors)
  faults.append({'workflow':workflow,'case':label,'clients':32,'post_ack_successes':0,'return_values':codes,'acknowledgement_seconds':ack,'same_endpoint_post_ack_verified':post,'peer_endpoint_post_ack_verified':post,'pre_ack_verified_per_endpoint':profile['continuity_clients'],'inflight_policy_barrier':delayed,'observed_pending_signing_intents':len(held),'confirmed_pre_execution_denials':len(held) if delayed else 0})
  if reset:reset(key)
  cleanup(workflow+' '+label);passed(workflow+' '+label+': all 32 denied; unaffected same/peer endpoint keys each verify '+str(post)+' post-ack signatures')
 try:
  manifest=common.renderer.manifest(namespace,key_policy=True);manifest['items']=[item for item in manifest['items'] if item['kind']=='Namespace' or item['metadata']['name']=='hsm-p1-alpha'];pod=next(item for item in manifest['items'] if item['kind']=='Deployment')['spec']['template']['spec'];hsm,client=pod['containers']
  next(v for v in hsm['env'] if v['name']=='HSM_APPLICATIONS')['value']='loader,peer';next(v for v in hsm['volumeMounts'] if v['name']=='application')['mountPath']='/run/gateway/loader';hsm['resources']['limits']={'cpu':str(profile['target_cpu_cores']),'memory':str(profile['target_memory_bytes'])};client['resources']=copy.deepcopy(client['resources']);client['resources']['limits']={'cpu':str(profile['generator_cpu_cores']),'memory':str(profile['generator_memory_bytes'])}
  pod['volumes'] += [{'name':'peer','emptyDir':{}},{'name':'peer-tmp','emptyDir':{'medium':'Memory'}}];hsm['volumeMounts'].append({'name':'peer','mountPath':'/run/gateway/peer'});other=copy.deepcopy(client);other['name']='client-other';other['volumeMounts']=[{'name':'peer','mountPath':'/run/gateway','readOnly':True},{'name':'peer-tmp','mountPath':'/tmp'}];pod['containers'].append(other)
  # Establish namespace ownership before creating dependents; partial failures
  # must clean only the namespace whose creation we acknowledged.
  ns=next(item for item in manifest['items'] if item['kind']=='Namespace')
  kube('create','-f','-',stdin=json.dumps(ns).encode());created=True
  manifest['items']=[item for item in manifest['items'] if item['kind']!='Namespace']
  kube('create','-f','-',stdin=json.dumps(manifest).encode());kube('rollout','status','deployment/hsm-p1-alpha','--timeout=120s');connect()
  bootstrap=kube('exec','deployment/hsm-p1-alpha','-c','hsm','--','cat','/data/bootstrap-admin.key').decode().strip();sensitive.append(bootstrap);admin=api('POST','identities',{'name':'key-load-admin','role':'administrator'},secret=bootstrap,expected=201)['credential'];sensitive.append(admin);api('PUT','partition/members/key-load-admin',{'ttl_seconds':86400})
  for app,name in [('loader','key-owner'),('peer','peer-owner')]:
   secret=api('POST','identities',{'name':name,'role':'operator'},expected=201)['credential'];sensitive.append(secret);api('PUT','partition/members/'+name,{'ttl_seconds':86400});api('PUT','partition/assignments/'+app,{'owner':name,'ttl_seconds':86400})
  pin=secrets.token_hex(12);sensitive.append(pin);token=api('POST','tokens',{'label':'p2-load-proof','pin':pin,'so_pin':secrets.token_hex(12)})['serial']
  targets={w:new_key(w) for w in profile['workflows']};same=new_key('RSA');peer=new_key('ML-DSA','peer-owner')
  admit('loader');admit('peer')
  for key in [*targets.values(),same]:grant(key)
  grant(peer,app='peer');discovery();cleanup('initial scopes');passed('identical token PIN and labels do not reveal keys outside either application grant set')
  report['container_images']={c['name']:c['imageID'] for c in json.loads(kube('get','pods','-l','app=hsm-p1-alpha','-o','json'))['items'][0]['status']['containerStatuses']};baseline=metrics();report['baseline']=baseline;report['openssl']=kube('exec','deployment/hsm-p1-alpha','-c','client','--','openssl','version').decode().strip()
  if baseline['metric_coverage']!='container-cgroup-v2' or baseline['memory_limit_bytes']!=profile['target_memory_bytes'] or baseline['cpu_limit_cores']!=profile['target_cpu_cores']:raise RuntimeError('declared target envelope or metric coverage mismatch')
  for workflow in profile['workflows']:
   for clients in profile['concurrency']:
    cohort=start(targets[workflow],clients);first=metrics()
    with common.Sampler(metrics) as samples:cohort.go();result=cohort.finish(profile['max_cohort_seconds'])
    last=metrics();measurement=common.summarize(result,workflow,clients,profile['iterations_per_client']);measurement.update(target_cpu_seconds=last['cpu_seconds']-first['cpu_seconds'],sampled_memory_peak_bytes=max([first['memory_current_bytes'],last['memory_current_bytes']]+[r['memory_current_bytes'] for r in samples.samples]),sampler_samples=len(samples.samples),sampler_errors=samples.errors);measurements.append(measurement)
    if samples.errors or not samples.samples or measurement['p99_native_ms']>profile['max_p99_native_ms'] or measurement['wall_seconds']>profile['max_cohort_seconds'] or measurement['sampled_memory_peak_bytes']>profile['target_memory_bytes']:raise RuntimeError('P2 measurement or metric coverage gate failed')
    cleanup(workflow+'-'+str(clients));print(f'MEASURE P2 {workflow} clients={clients} p99_ms={measurement["p99_native_ms"]:.2f} verified_per_s={measurement["verified_workflows_per_second"]:.2f}',flush=True)
  passed('all six declared P2 signing cohorts independently verify and meet provisional lab gates')
  policy=api('GET','status')['policy'];api('PUT','policy',{**policy,'allow_import':True,'allow_extractable':True})
  for workflow in profile['workflows']:
   cohort=start(targets[workflow],32,'forbidden',1);cohort.go();result=cohort.finish();successful(result,32,1)
   if any(set(r['denials'])!=FORBIDDEN or set(r['denials'].values())!={0x1b} for r in result['results']):raise RuntimeError('incomplete lifecycle denial evidence')
   cleanup('forbidden '+workflow)
  api('PUT','policy',policy);passed('both algorithms reject eight lifecycle bypasses in 32 clients each, even with global import/extractability lab toggles enabled; private attributes remain unavailable')
  for workflow in profile['workflows']:
   key_case(workflow,'per-key revocation',revoke,grant)
   def reissue(key):revoke(key);grant(key)
   key_case(workflow,'revoke/reissue epoch',reissue)
   expiring=grant(targets[workflow],profile['expiry_seconds'])
   def expire(key):
    time.sleep(max(0,expiring['expires_at']-time.time()+.2))
    # Confirm the service's state before renewal: a new epoch must not mask
    # missing expiry enforcement or host/server wall-clock differences.
    deadline=time.monotonic()+5
    while next(g for g in api('GET',f'key-policy/keys/{key["id"]}/grants') if g['application']=='loader')['state']!='expired':
     if time.monotonic()>deadline:raise RuntimeError('service did not confirm key-grant expiry')
     time.sleep(.1)
   key_case(workflow,'per-key expiry',expire,grant)
   key_case(workflow,'in-flight delayed revocation',revoke,grant,delayed=True)
   def retire(key):api('DELETE','key-policy/keys/'+key['id'])
   def replace(key):targets[workflow]=new_key(workflow);grant(targets[workflow])
   key_case(workflow,'logical retirement',retire,replace)
  key_case('RSA','stale attribute handle',revoke,grant,mode='hold-attributes')
  before=api('GET','key-policy/keys');assert sum(k['state']=='retired' for k in before)==2;discovery();final=cleanup('per-key-failures')
  if final['memory_current_bytes']-baseline['memory_current_bytes']>profile['max_cleanup_memory_growth_bytes'] or final['goroutines']-baseline['goroutines']>profile['max_cleanup_goroutine_growth']:raise RuntimeError('post-cohort memory/goroutine growth exceeded gate')
  passed('per-key churn returns sessions, providers, zombies, memory and goroutines to bounded baseline')
  # Global outages deliberately deny every key. They do not claim per-key isolation.
  for label,action,reset in [('simulated audit outage',lambda:api('PUT','exercises',{'audit_unavailable':True}),lambda:api('PUT','exercises',{})),('actual policy socket outage',lambda:kube('exec','deployment/hsm-p1-alpha','-c','hsm','--','rm','/run/private/policy.sock'),lambda:None)]:
   cohort=start(targets['RSA'],32,'hold-sign',1);begin=time.monotonic();action();ack=time.monotonic()-begin;cohort.go();codes=denied(cohort.finish(),32,exact=None,clean=False);reset();faults.append({'workflow':'RSA','case':label,'clients':32,'post_ack_successes':0,'return_values':codes,'acknowledgement_seconds':ack,'global_outage':True});passed(label+' denies all 32 initialized P2 operations')
   if label=='simulated audit outage':cleanup(label)
  assert not metrics()['policy_ready'];begin=time.monotonic();kube('rollout','restart','deployment/hsm-p1-alpha');kube('rollout','status','deployment/hsm-p1-alpha','--timeout=120s');connect();recovery=time.monotonic()-begin
  if recovery>profile['max_pod_recovery_seconds']:raise RuntimeError('P2 pod recovery exceeded declared gate')
  assert all(g['state']=='revoked' for g in api('GET','applications')['applications']);admit('loader');admit('peer');assert api('GET','key-policy/keys')==before
  discovery()
  for workflow in profile['workflows']:
   cohort=start(targets[workflow],iterations=1);cohort.go();common.summarize(cohort.finish(),workflow,1,1)
  cleanup('post-recovery');report['pod_recovery_seconds']=recovery;report['logical_keys_preserved']=len(before);report['retired_keys_preserved']=2;passed('pod recovery preserves logical IDs, references, fingerprints and retirement; fresh admission restores verified P2 signing')
  audit=api('GET','audit');assert any(e.get('logical_key_id')==targets['RSA']['id'] and e['function']=='C_Sign' and e['executed'] is True for e in audit);passed('native signing audit is attributed to logical keys; receipt excludes private inputs')
  if len(measurements)!=6 or len(faults)!=13:raise RuntimeError('required P2 load/failure coverage incomplete')
  report['verdict']='PASS'
 except Exception as error:
  failures.append({'class':type(error).__name__,'message':str(error) if isinstance(error,(RuntimeError,ValueError)) else 'assertion or infrastructure failure; private diagnostics suppressed'});report['verdict']='FAIL';print('FAIL '+failures[-1]['message'],flush=True)
 finally:
  for cohort in cohorts:cohort.close()
  if forward and forward.poll() is None:forward.terminate();forward.wait(timeout=10)
  if created:
   try:kube('delete','namespace',namespace,'--wait=false')
   except Exception:failures.append({'class':'CleanupError','message':'owned P2 namespace cleanup failed'});report['verdict']='FAIL'
  serialized=json.dumps(report,indent=2)+'\n'
  if any(secret in serialized for secret in sensitive):raise RuntimeError('private input appeared in receipt')
  a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(serialized)
 return 0 if report['verdict']=='PASS' else 1
if __name__=='__main__':raise SystemExit(main())
