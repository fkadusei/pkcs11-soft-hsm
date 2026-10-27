#!/usr/bin/env python3
"""P1 load/failure qualification against private disposable Kubernetes state."""
import argparse,copy,datetime,hashlib,importlib.util,json,math,os,select,secrets,socket,subprocess,threading,time,urllib.request,urllib.error
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('partition_lab',ROOT/'scripts/partition_lab.py');renderer=importlib.util.module_from_spec(spec);spec.loader.exec_module(renderer)

def percentile(values,q):
 if not values:raise ValueError('missing latency samples')
 return sorted(values)[max(0,math.ceil(q*len(values))-1)]
def summarize(result,workflow,clients,iterations):
 rows=result['results'];values=[v for row in rows for v in row['latencies_ms']]
 if len(rows)!=clients or len(values)!=clients*iterations or any(row['error'] or row['cleanup_error'] or row['completed']!=iterations for row in rows) or any(result['exit_codes']):raise ValueError('incomplete or failed workload')
 if not result['wall_seconds']>0 or any(not math.isfinite(v) or v<0 for v in values):raise ValueError('invalid measurement')
 return {'workflow':workflow,'clients':clients,'samples':len(values),'p50_native_ms':percentile(values,.5),'p95_native_ms':percentile(values,.95),'p99_native_ms':percentile(values,.99),'max_native_ms':max(values),'wall_seconds':result['wall_seconds'],'setup_seconds':result['setup_seconds'],'verified_workflows_per_second':len(values)/result['wall_seconds'],'generator_child_cpu_seconds':result['generator_child_cpu_seconds'],'generator_maxrss_kib':result['generator_maxrss_kib']}

def validate_profile(profile):
 if profile.get('version')!=1 or profile.get('concurrency')!=[1,8,32] or profile.get('workflows')!=['RSA','AES','ML-DSA','ML-KEM']:raise ValueError('all declared cohorts are required')
 if type(profile.get('iterations_per_client')) is not int or not 1<=profile['iterations_per_client']<=100:raise ValueError('invalid bounded iteration count')
 for key in ('target_cpu_cores','target_memory_bytes','generator_cpu_cores','generator_memory_bytes','max_p99_native_ms','max_cohort_seconds','cleanup_seconds','max_cleanup_memory_growth_bytes','max_cleanup_goroutine_growth','churn_cycles','max_gateway_recovery_seconds','max_pod_recovery_seconds'):
  if not isinstance(profile.get(key),(int,float)) or isinstance(profile[key],bool) or not math.isfinite(profile[key]) or profile[key]<=0:raise ValueError('invalid positive profile gate')

def resources_clean(report,expected_workers):
 return report['active_calls']==0 and report['sessions']==0 and report['zombies']==0 and report['processes']==1+expected_workers and len(report['workers'])==expected_workers and sum(w['live_processes'] for w in report['workers'])==expected_workers

class Cohort:
 def __init__(self,base,config,container='client',program='/opt/tests/load_client.py'):
  self.child=subprocess.Popen(base+['exec','-i','deployment/hsm-p1-alpha','-c',container,'--','python3',program],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
  try:
   self.child.stdin.write(json.dumps(config)+'\n');self.child.stdin.flush();self.ready=self.line(90)
   if self.ready.get('event')!='ready':raise RuntimeError('load generator setup failed')
  except BaseException:
   self.close();raise
 def line(self,timeout):
  if not select.select([self.child.stdout],[],[],timeout)[0]:raise RuntimeError('load generator deadline exceeded')
  raw=self.child.stdout.readline()
  if not raw:raise RuntimeError('load generator exited without evidence')
  value=json.loads(raw)
  if value.get('event')=='controller-error':raise RuntimeError('load generator error: '+value['error']['class'])
  return value
 def go(self):self.child.stdin.write('GO\n');self.child.stdin.flush()
 def finish(self,timeout=180):
  value=self.line(timeout);code=self.child.wait(timeout=10)
  if code or value.get('event')!='result':raise RuntimeError('load generator failed')
  return value
 def close(self):
  if self.child.poll() is None:self.child.kill()
  self.child.wait()

class Sampler:
 def __init__(self,fetch):self.fetch=fetch;self.samples=[];self.errors=0;self.stop=threading.Event();self.thread=threading.Thread(target=self.run,daemon=True)
 def run(self):
  while not self.stop.is_set():
   try:self.samples.append(self.fetch())
   except Exception:self.errors+=1
   self.stop.wait(.5)
 def __enter__(self):self.thread.start();return self
 def __exit__(self,*args):self.stop.set();self.thread.join(timeout=20)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--context',required=True);p.add_argument('--profile',type=Path,default=ROOT/'tests/profiles/p1-lab.json');p.add_argument('--output',type=Path,default=ROOT/'outputs/p1-load-qualification.json');p.add_argument('--measure-only',action='store_true');p.add_argument('--failure-only',action='store_true');a=p.parse_args();profile=json.loads(a.profile.read_text());validate_profile(profile)
 if a.measure_only and a.failure_only:p.error('select at most one partial diagnostic mode')
 namespace='hsm-p1-load-'+secrets.token_hex(4);base=['kubectl','--context',a.context,'-n',namespace];created=False;forward=None;cohorts=[];sensitive=[];checks=[];measurements=[];failures=[];cleanup_records=[]
 report={'version':1,'profile':profile,'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'context':a.context,'namespace':namespace,'source_base':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),'working_tree_dirty':bool(subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True).strip()),'measurements':measurements,'checks':checks,'failures':failures,'cleanup':cleanup_records,'working_lab_mutated':False,'verdict':'INCOMPLETE','faults':[],'profile_sha256':hashlib.sha256(a.profile.read_bytes()).hexdigest()}
 source_files=sorted((ROOT/'internal/control').glob('*.go'))+[ROOT/'cmd/hsm-server/main.go',ROOT/'Dockerfile',ROOT/'go.mod',ROOT/'go.sum',ROOT/'deploy/versions.env',ROOT/'tests/load_client.py',ROOT/'tests/qualify_load.py',a.profile]
 report['source_file_sha256']={str(path.relative_to(ROOT)):'sha256:'+hashlib.sha256(path.read_bytes()).hexdigest() for path in source_files}
 class NoRedirect(urllib.request.HTTPRedirectHandler):
  def redirect_request(self,*args,**kwargs):return None
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect());url='';admin='';owner=''
 def kube(*args,stdin=None):
  r=subprocess.run(base+list(args),input=stdin,capture_output=True,timeout=180)
  if r.returncode:raise RuntimeError('Kubernetes '+args[0]+' failed; private diagnostics suppressed')
  return r.stdout
 def connect():
  nonlocal forward,url
  if forward:forward.terminate();forward.wait(timeout=10)
  with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
  url=f'http://127.0.0.1:{port}';forward=subprocess.Popen(base+['port-forward','--address','127.0.0.1','service/hsm-p1-alpha',f'{port}:8080'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  for _ in range(100):
   try:
    with opener.open(url+'/healthz',timeout=1) as r:
     if r.status==200:return
   except OSError:pass
   time.sleep(.2)
  raise RuntimeError('lab connection unavailable')
 def api(method,path,body=None,secret=None,expected=200):
  req=urllib.request.Request(url+'/api/v1/'+path,data=None if body is None else json.dumps(body).encode(),method=method,headers={'Authorization':'Bearer '+(secret or admin),'Content-Type':'application/json'})
  try:
   with opener.open(req,timeout=90) as response:status=response.status;raw=response.read()
  except urllib.error.HTTPError as e:status=e.code;raw=e.read()
  if status!=expected:raise RuntimeError(f'{method} {path}: HTTP {status} expected {expected}; response suppressed')
  return json.loads(raw)
 def metrics():return api('GET','runtime')
 def passed(label):checks.append(label);print('PASS '+label,flush=True)
 def admit(ttl=3600):return api('POST','applications',{'name':'loader','ttl_seconds':ttl},expected=201)
 def config(clients=1,workflow='RSA',mode='benchmark',iterations=None):return {'clients':clients,'workflow':workflow,'mode':mode,'iterations':iterations or profile['iterations_per_client'],'manual_start':True,'token':token,'pin':pin,'keys':keys}
 def start(config,container='client'):
  cohort=Cohort(base,config,container);cohorts.append(cohort);return cohort
 def cleanup(label,expected_workers):
  deadline=time.monotonic()+profile['cleanup_seconds'];last=None
  while time.monotonic()<deadline:
   last=metrics()
   if resources_clean(last,expected_workers):
    cleanup_records.append({'label':label,'seconds':profile['cleanup_seconds']-(deadline-time.monotonic()),'metrics':last});return last
   time.sleep(.25)
  cleanup_records.append({'label':label,'deadline_exceeded':True,'metrics':last});raise RuntimeError('cleanup deadline exceeded: '+label)
 def failure_case(label,action,reset,expected_workers=1):
  cohort=start(config(32,mode='hold-final',iterations=1))
  if cohort.ready['ready']!=32:raise RuntimeError('incomplete failure barrier: '+label)
  begin=time.monotonic();action();ack=time.monotonic()-begin;cohort.go();result=cohort.finish()
  if any(v['completed']!=0 or v['error'] is None for v in result['results']):raise RuntimeError('stale operation succeeded after '+label)
  if label=='gateway restart' and ack>profile['max_gateway_recovery_seconds']:raise RuntimeError('gateway restart exceeds declared lab gate')
  reset();cleanup(label,expected_workers);report['faults'].append({'case':label,'clients':32,'post_ack_successes':0,'acknowledgement_seconds':ack});passed(label+' rejects all 32 pre-initialized finalizations after acknowledgement')
 try:
  manifest=renderer.manifest(namespace);manifest['items']=[item for item in manifest['items'] if item['kind']=='Namespace' or item['metadata']['name']=='hsm-p1-alpha']
  pod=next(item for item in manifest['items'] if item['kind']=='Deployment')['spec']['template']['spec'];hsm,client=pod['containers'];next(v for v in hsm['env'] if v['name']=='HSM_APPLICATIONS')['value']='loader,survivor';next(v for v in hsm['volumeMounts'] if v['name']=='application')['mountPath']='/run/gateway/loader';client['resources']=copy.deepcopy(client['resources']);client['resources']['limits']={'cpu':'2','memory':'2Gi'}
  pod['volumes'] += [{'name':'survivor','emptyDir':{}},{'name':'survivor-tmp','emptyDir':{'medium':'Memory'}}];hsm['volumeMounts'].append({'name':'survivor','mountPath':'/run/gateway/survivor'});other=copy.deepcopy(client);other['name']='client-other';other['volumeMounts']=[{'name':'survivor','mountPath':'/run/gateway','readOnly':True},{'name':'survivor-tmp','mountPath':'/tmp'}];pod['containers'].append(other)
  kube('create','-f','-',stdin=json.dumps(manifest).encode());created=True;kube('rollout','status','deployment/hsm-p1-alpha','--timeout=120s');connect()
  bootstrap=kube('exec','deployment/hsm-p1-alpha','-c','hsm','--','cat','/data/bootstrap-admin.key').decode().strip();sensitive.append(bootstrap)
  admin=api('POST','identities',{'name':'load-admin','role':'administrator'},secret=bootstrap,expected=201)['credential'];sensitive.append(admin);api('PUT','partition/members/load-admin',{'ttl_seconds':86400})
  owner=api('POST','identities',{'name':'load-owner','role':'operator'},expected=201)['credential'];sensitive.append(owner);api('PUT','partition/members/load-owner',{'ttl_seconds':86400});api('PUT','partition/assignments/loader',{'owner':'load-owner','ttl_seconds':86400})
  pin=secrets.token_hex(12);sensitive.append(pin);token=api('POST','tokens',{'label':'p1-load-proof','pin':pin,'so_pin':secrets.token_hex(12)})['serial'];keys={}
  for workflow,parameters in [('RSA',{'bits':2048}),('AES',{'bits':256}),('ML-DSA',{'parameter_set':'65'}),('ML-KEM',{'parameter_set':'768'})]:keys[workflow]=api('POST',f'tokens/{token}/keys',{'algorithm':workflow,'label':'load-'+workflow,'pin':pin,**parameters})['id']
  pod_status=json.loads(kube('get','pods','-l','app=hsm-p1-alpha','-o','json'))['items'][0]
  report['container_images']={c['name']:c['imageID'] for c in pod_status['status']['containerStatuses']}
  before_keys=api('POST',f'tokens/{token}/keys/inventory',{'pin':pin});admit();baseline=metrics();report['baseline']=baseline;report['openssl']=kube('exec','deployment/hsm-p1-alpha','-c','client','--','openssl','version').decode().strip()
  if baseline['metric_coverage']!='container-cgroup-v2' or baseline['memory_limit_bytes']!=profile['target_memory_bytes'] or baseline['cpu_limit_cores']!=profile['target_cpu_cores']:raise RuntimeError('target metric coverage or declared resource envelope mismatch')
  for workflow in ([] if a.failure_only else profile['workflows']):
   for clients in profile['concurrency']:
    cohort=start(config(clients,workflow));assert cohort.ready['ready']==clients
    first=metrics()
    with Sampler(metrics) as samples:cohort.go();result=cohort.finish(profile['max_cohort_seconds'])
    last=metrics();measurement=summarize(result,workflow,clients,profile['iterations_per_client']);measurement.update(target_cpu_seconds=last['cpu_seconds']-first['cpu_seconds'],sampled_memory_peak_bytes=max([first['memory_current_bytes'],last['memory_current_bytes']]+[r['memory_current_bytes'] for r in samples.samples]),sampler_samples=len(samples.samples),sampler_errors=samples.errors)
    measurements.append(measurement)
    if samples.errors or not samples.samples or measurement['p99_native_ms']>profile['max_p99_native_ms'] or measurement['wall_seconds']>profile['max_cohort_seconds'] or measurement['sampled_memory_peak_bytes']>profile['target_memory_bytes']:raise RuntimeError('performance/coverage gate failed')
    cleanup(workflow+'-'+str(clients),1);print(f'MEASURE {workflow} clients={clients} p99_ms={measurement["p99_native_ms"]:.2f} verified_per_s={measurement["verified_workflows_per_second"]:.2f}',flush=True)
  if not a.failure_only:passed('all 12 declared cohorts complete without unexpected errors and within provisional lab gates')
  if not a.measure_only:
   for cycle in range(profile['churn_cycles']):
    cohort=start(config(1,mode='sessions',iterations=1));assert cohort.ready['ready']==1
    # Abrupt transport loss, then revoke the server-owned process group.
    cohort.close();api('DELETE','applications/loader');cleanup('churn-'+str(cycle),0);admit()
   final=cleanup('churn-complete',1)
   if final['memory_current_bytes']-baseline['memory_current_bytes']>profile['max_cleanup_memory_growth_bytes'] or final['goroutines']-baseline['goroutines']>profile['max_cleanup_goroutine_growth']:raise RuntimeError('post-churn memory/goroutine growth exceeds declared lab gate')
   passed('20 abrupt disconnect/revoke/readmit cycles return providers, zombies and sessions to baseline')
   failure_case('grant revocation',lambda:api('DELETE','applications/loader'),lambda:admit())
   def membership_reset():api('PUT','partition/members/load-owner',{'ttl_seconds':86400});api('PUT','partition/assignments/loader',{'owner':'load-owner','ttl_seconds':86400});admit()
   def crash_worker():
    pid=next(w['pid'] for w in metrics()['workers'] if w['application']=='loader')
    if pid<=1:raise RuntimeError('invalid owned worker PID')
    kube('exec','deployment/hsm-p1-alpha','-c','hsm','--','sh','-c','kill -KILL "$1"','owned-worker-fault',str(pid))
   def readmit_after_crash():
    cleanup('worker-crash-retirement',0);admit()
   failure_case('worker crash',crash_worker,readmit_after_crash)
   survivor=api('POST','identities',{'name':'survivor-owner','role':'operator'},expected=201)['credential'];sensitive.append(survivor)
   api('PUT','partition/members/survivor-owner',{'ttl_seconds':86400});api('PUT','partition/assignments/survivor',{'owner':'survivor-owner','ttl_seconds':86400});api('POST','applications',{'name':'survivor','ttl_seconds':3600},expected=201)
   survivor_load=start(config(8,iterations=50),container='client-other');assert survivor_load.ready['ready']==8
   def revoke_under_load():survivor_load.go();api('DELETE','partition/members/load-owner')
   failure_case('membership revocation',revoke_under_load,membership_reset,expected_workers=2)
   summarize(survivor_load.finish(),'RSA',8,50);api('DELETE','applications/survivor');cleanup('unrelated-owner-under-load',1);passed('another owner completes 400 verified signatures while membership is revoked under load')
   def credential_reset():
    issue=api('POST','identities/load-owner/credentials/recover',{},expected=201);sensitive.append(issue['credential']);api('POST','credentials/activate',{'issue_id':issue['issue_id']},secret=issue['credential']);api('DELETE','applications/loader');admit()
   failure_case('credential revocation',lambda:api('POST','identities/load-owner/credentials/revoke',{'confirm':'load-owner'}),credential_reset)
   failure_case('simulated audit outage',lambda:api('PUT','exercises',{'audit_unavailable':True}),lambda:api('PUT','exercises',{}))
   failure_case('gateway restart',lambda:api('POST','gateway/restart',{}),lambda:admit())
   api('DELETE','applications/loader');grant=admit(20);cohort=start(config(32,mode='hold-final',iterations=1));assert cohort.ready['ready']==32
   while time.time()<=grant['expires_at']+1:time.sleep(.25)
   cohort.go();result=cohort.finish();assert all(v['completed']==0 and v['error'] is not None for v in result['results']);cleanup('idle-expiry',0);admit();passed('idle expiry retires its process group and denies all 32 stale finalizations')
   api('PUT','exercises',{'session_limit':8});cohort=start(config(32,mode='sessions',iterations=1));assert cohort.ready['ready']==8 and all(v['rv']==0xb1 for v in cohort.ready['setup_errors']);assert metrics()['sessions']==8;cohort.go();cohort.finish();api('PUT','exercises',{});cleanup('session-cap',1);passed('32 simultaneous open attempts respect the cap of eight live sessions')
   api('PUT','exercises',{'latency_ms':100});cohort=start(config(1,iterations=3));assert cohort.ready['ready']==1;cohort.go();result=cohort.finish();assert percentile(result['results'][0]['latencies_ms'],.5)>=100;api('PUT','exercises',{});cleanup('latency-reset',1);passed('configured latency is observable and resets deterministically')
   failure_case('policy socket outage',lambda:kube('exec','deployment/hsm-p1-alpha','-c','hsm','--','rm','/run/private/policy.sock'),lambda:None)
   assert not metrics()['policy_ready']
   begin=time.monotonic();kube('rollout','restart','deployment/hsm-p1-alpha');kube('rollout','status','deployment/hsm-p1-alpha','--timeout=120s');connect();elapsed=time.monotonic()-begin
   if elapsed>profile['max_pod_recovery_seconds']:raise RuntimeError('pod recovery exceeds declared lab gate')
   assert all(g['state']=='revoked' for g in api('GET','applications')['applications']);admit();cleanup('pod-restart',1)
   after_keys=api('POST',f'tokens/{token}/keys/inventory',{'pin':pin});assert sorted(after_keys,key=lambda k:(k['id'],k['class']))==sorted(before_keys,key=lambda k:(k['id'],k['class']))
   for workflow in profile['workflows']:
    proof=start(config(1,workflow,iterations=1));assert proof.ready['ready']==1;proof.go();summarize(proof.finish(),workflow,1,1)
   cleanup('post-recovery-crypto',1)
   report['pod_recovery_seconds']=elapsed;passed('real policy socket outage recovers by pod restart; authority is not renewed and protected key attributes persist')
  if not a.failure_only and len(measurements)!=12:raise RuntimeError('required cohort coverage incomplete')
  report['verdict']='DIAGNOSTIC_ONLY' if a.failure_only else 'PASS' if not a.measure_only else 'MEASUREMENT_ONLY'
 except Exception as error:
  failures.append({'class':type(error).__name__,'message':str(error) if isinstance(error,(RuntimeError,ValueError)) else 'assertion or infrastructure failure; private diagnostics suppressed'});report['verdict']='FAIL';print('FAIL '+failures[-1]['message'],flush=True)
 finally:
  for cohort in cohorts:cohort.close()
  if forward and forward.poll() is None:forward.terminate();forward.wait(timeout=10)
  if created:
   try:kube('delete','namespace',namespace,'--wait=false')
   except Exception:failures.append({'class':'CleanupError','message':'owned disposable namespace cleanup failed'});report['verdict']='FAIL'
  serialized=json.dumps(report,indent=2)+'\n'
  if any(secret in serialized for secret in sensitive):raise RuntimeError('secret exclusion check failed')
  a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(serialized)
 return 0 if report['verdict'] in ('PASS','MEASUREMENT_ONLY','DIAGNOSTIC_ONLY') else 1
if __name__=='__main__':raise SystemExit(main())
