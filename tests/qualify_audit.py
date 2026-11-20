#!/usr/bin/env python3
"""Qualify witnessed audit in owned disposable storage, never the working lab."""
import argparse,base64,datetime,hashlib,json,os,secrets,select,socket,subprocess,tempfile,time,urllib.request,urllib.error
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--context',required=True);p.add_argument('--hsm-image',default='hsm-lab/server:local');p.add_argument('--client-image',default='hsm-lab/client:local');p.add_argument('--witness-image',default='hsm-lab/witness:local');p.add_argument('--adoption-recovery',action='store_true');p.add_argument('--output',type=Path,default=ROOT/'outputs/audit-qualification.json');a=p.parse_args()
 namespace='hsm-audit-'+secrets.token_hex(4);base=['kubectl','--context',a.context,'-n',namespace];owned=False;forwards=[];native_clients=[];checks=[]
 receipt={'profile':'witnessed-audit-v1','verdict':'FAIL','trust_boundary':'local rehearsal, shared host/cluster administrator','namespace':namespace,'context':a.context,'collected_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'checks':checks,'working_lab_modified':False,'slice':'enrollment-and-platform-recovery' if a.adoption_recovery else 'fresh-store'}
 def kube(*arguments,body=None,check=True,timeout=180):
  result=subprocess.run(base+list(arguments),input=body,capture_output=True,timeout=timeout)
  if check and result.returncode:raise RuntimeError('Kubernetes '+arguments[0]+' failed; sensitive output suppressed')
  return result
 def create(resource):kube('create','-f','-',body=json.dumps(resource).encode())
 def passed(name):checks.append(name);print('PASS '+name,flush=True)
 with tempfile.TemporaryDirectory(prefix='hsm-audit-private-') as private:
  directory=Path(private);directory.chmod(0o700)
  try:
   for binary in ('hsm-witness','hsm-audit','hsmctl'):
    subprocess.run(['go','build','-trimpath','-o',str(directory/binary),'./cmd/'+binary],cwd=ROOT,check=True,capture_output=True)
   subprocess.run([str(directory/'hsm-witness'),'init','--directory',str(directory/'identity')],check=True,capture_output=True)
   identity=directory/'identity';stream=(identity/'stream.id').read_text().strip();pin=(identity/'public.key').read_text().strip()
   tlskey=directory/'tls.key';cert=directory/'tls.crt'
   subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(tlskey),'-out',str(cert),'-days','2','-subj','/CN=witness','-addext','subjectAltName=DNS:witness,IP:127.0.0.1'],check=True,capture_output=True);tlskey.chmod(0o600)
   create({'apiVersion':'v1','kind':'Namespace','metadata':{'name':namespace,'labels':{'pod-security.kubernetes.io/enforce':'restricted'}}});owned=True
   def secret(name,files):create({'apiVersion':'v1','kind':'Secret','metadata':{'name':name},'type':'Opaque','data':{name:base64.b64encode(data).decode() for name,data in files.items()}})
   secret('witness-identity',{**{name:(identity/name).read_bytes() for name in ('signing.seed','writer.key','reader.key','stream.id','public.key')},'tls.crt':cert.read_bytes(),'tls.key':tlskey.read_bytes()})
   config={'url':'https://witness:8443','stream':stream,'public_key':pin,'credential_file':'/run/witness/writer.key','ca_file':'/run/witness/ca.pem','timeout_ms':1000}
   secret('hsm-witness-client',{'config.json':json.dumps(config).encode(),'writer.key':(identity/'writer.key').read_bytes(),'ca.pem':cert.read_bytes()})
   sc={'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'capabilities':{'drop':['ALL']}}
   podsc={'runAsNonRoot':True,'runAsUser':10001,'runAsGroup':10001,'fsGroup':10001,'seccompProfile':{'type':'RuntimeDefault'}}
   def container(name,image,mounts,command=None,args=None):
    c={'name':name,'image':image,'imagePullPolicy':'Never','securityContext':sc,'resources':{'requests':{'cpu':'50m','memory':'64Mi'},'limits':{'cpu':'2','memory':'512Mi'}},'volumeMounts':[{'name':volume,'mountPath':path,**({'readOnly':True} if readonly else {})} for volume,path,readonly in mounts]}
    if command:c['command']=command
    if args:c['args']=args
    return c
   def deploy(name,containers,volumes,init=None):
    spec={'automountServiceAccountToken':False,'enableServiceLinks':False,'terminationGracePeriodSeconds':10,'securityContext':podsc,'containers':containers,'volumes':volumes}
    if init:spec['initContainers']=init
    create({'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':name},'spec':{'replicas':1,'strategy':{'type':'Recreate'},'selector':{'matchLabels':{'app':name}},'template':{'metadata':{'labels':{'app':name}},'spec':spec}}})
   def service(name,port):create({'apiVersion':'v1','kind':'Service','metadata':{'name':name},'spec':{'selector':{'app':name},'ports':[{'port':port,'targetPort':port}]}})
   for name in ('hsm-data','witness-data','recovery-custody','restored-data'):create({'apiVersion':'v1','kind':'PersistentVolumeClaim','metadata':{'name':name},'spec':{'accessModes':['ReadWriteOnce'],'resources':{'requests':{'storage':'128Mi'}}}})
   init=container('initialize',a.witness_image,[('data','/state',False),('bootstrap','/bootstrap',True)],['sh','-c'],['umask 077; mkdir -p /state/identity; for f in signing.seed writer.key reader.key stream.id public.key; do test -e /state/identity/$f || cp /bootstrap/$f /state/identity/$f; done; chmod 600 /state/identity/*'])
   witness=container('witness',a.witness_image,[('data','/state',False),('bootstrap','/tls',True),('tmp','/tmp',False)],args=['serve','--directory','/state/identity','--listen',':8443','--tls-cert','/tls/tls.crt','--tls-key','/tls/tls.key']);witness['readinessProbe']={'tcpSocket':{'port':8443},'periodSeconds':2}
   deploy('witness',[witness],[{'name':'data','persistentVolumeClaim':{'claimName':'witness-data'}},{'name':'bootstrap','secret':{'secretName':'witness-identity','defaultMode':0o440}},{'name':'tmp','emptyDir':{}}],[init]);service('witness',8443);kube('rollout','status','deployment/witness','--timeout=120s')
   init=container('initialize-witness-client',a.hsm_image,[('witness-client','/target',False),('witness-bootstrap','/bootstrap',True)],['sh','-c'],['umask 077; cp /bootstrap/* /target/; chmod 600 /target/*'])
   hsm=container('hsm',a.hsm_image,[('data','/data',False),('gateway','/run/gateway',False),('private','/run/private',False),('tmp','/tmp',False),('witness-client','/run/witness',True),('recovery','/recovery',False),('restored','/restored-store',False)],['sh','-c'],['while [ -e "${HSM_DATA:-/data}/pause" ]; do sleep 1; done; exec hsm-server']);hsm['env']=[] if a.adoption_recovery else [{'name':'HSM_AUDIT_WITNESS_CONFIG','value':'/run/witness/config.json'}];hsm['readinessProbe']={'httpGet':{'path':'/healthz','port':8080},'periodSeconds':2}
   client=container('client',a.client_image,[('gateway','/run/gateway',True),('client-tmp','/tmp',False)])
   # This inspector is a qualification-only trusted database-owner actor.
   inspector=container('inspector',a.client_image,[('data','/state',False),('inspector-tmp','/tmp',False),('recovery','/recovery',False),('restored','/restored-store',False)])
   volumes=[{'name':'data','persistentVolumeClaim':{'claimName':'hsm-data'}},{'name':'recovery','persistentVolumeClaim':{'claimName':'recovery-custody'}},{'name':'restored','persistentVolumeClaim':{'claimName':'restored-data'}}]+[{'name':name,'emptyDir':{}} for name in ('gateway','private','tmp','client-tmp','inspector-tmp','witness-client')]+[{'name':'witness-bootstrap','secret':{'secretName':'hsm-witness-client','defaultMode':0o440}}]
   deploy('hsm-lab',[hsm,client,inspector],volumes,[init]);service('hsm-lab',8080);kube('rollout','status','deployment/hsm-lab','--timeout=120s')
   def forward(service,remote):
    with socket.socket() as listener:listener.bind(('127.0.0.1',0));port=listener.getsockname()[1]
    process=subprocess.Popen(base+['port-forward','--address','127.0.0.1','service/'+service,f'{port}:{remote}'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);forwards.append(process);return port
   port=forward('hsm-lab',8080);witness_port=forward('witness',8443);url=f'http://127.0.0.1:{port}'
   opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
   def ready():
    for _ in range(100):
     try:
      with opener.open(url+'/healthz',timeout=1) as response:
       if response.code==200:return
     except OSError:pass
     time.sleep(.2)
    raise RuntimeError('HSM loopback readiness deadline')
   def api(secret,method,path,body=None,expected=200):
    request=urllib.request.Request(url+'/api/v1/'+path,data=json.dumps(body).encode() if body is not None else None,method=method,headers={'Authorization':'Bearer '+secret,'Content-Type':'application/json'})
    try:response=opener.open(request,timeout=60)
    except urllib.error.HTTPError as error:response=error
    with response:raw=response.read();assert response.code==expected,'API status mismatch for '+path
    if expected>=400:return None
    return json.loads(raw)
   ready();admin=kube('exec','deployment/hsm-lab','-c','inspector','--','cat','/state/bootstrap-admin.key').stdout.decode().strip()
   bootstrap=admin;admin=api(admin,'POST','identities',{'name':'audit-admin','role':'administrator','ttl_seconds':3600},201)['credential']
   auditor=api(admin,'POST','identities',{'name':'audit-observer','role':'auditor','ttl_seconds':3600},201)['credential'];operator=api(admin,'POST','identities',{'name':'audit-operator','role':'operator','ttl_seconds':3600},201)['credential']
   token_pin=secrets.token_hex(12);so_pin=secrets.token_hex(12);token=api(admin,'POST','tokens',{'label':'audit-fixture','pin':token_pin,'so_pin':so_pin})['serial'];passed('legacy management history is retained before reviewed enrollment' if a.adoption_recovery else 'authenticated management workflows require witnessed intent and completion')
   native=(ROOT/'tests/audit_native.py').read_text()
   def native_run(action):
    result=kube('exec','-i','deployment/hsm-lab','-c','client','--','python3','-c',native,body=json.dumps({'token':token,'pin':token_pin,'action':action}).encode(),check=False,timeout=90)
    if result.returncode:
     try:failure=json.loads(result.stdout)
     except (ValueError,UnicodeError):failure={}
     receipt['native_failure']={key:failure.get(key) for key in ('failure','phase','line','rv')}
     raise RuntimeError('native audit workflow failed; bounded diagnostics retained, sensitive output suppressed')
    return json.loads(result.stdout)
   assert native_run('create')['verified'];passed('protected RSA signing through the native gateway verifies independently')
   admin_path=directory/'admin.key';admin_path.write_text(admin);admin_path.chmod(0o600)
   observer_config={**config,'url':f'https://127.0.0.1:{witness_port}','credential_file':str(identity/'reader.key'),'ca_file':str(cert)};observer_path=directory/'observer.json';observer_path.write_text(json.dumps(observer_config));observer_path.chmod(0o600)
   def reconnect():
    nonlocal port,witness_port,url
    for process in forwards:
     if process.poll() is None:process.terminate();process.wait(timeout=5)
    forwards.clear();port=forward('hsm-lab',8080);witness_port=forward('witness',8443);url=f'http://127.0.0.1:{port}';observer_config['url']=f'https://127.0.0.1:{witness_port}';observer_path.write_text(json.dumps(observer_config));ready();time.sleep(.2)
   def pause_source():
    pod=json.loads(kube('get','pods','-l','app=hsm-lab','-o','json').stdout)['items'][0]
    before=next(c['restartCount'] for c in pod['status']['containerStatuses'] if c['name']=='hsm')
    kube('exec','deployment/hsm-lab','-c','inspector','--','python3','-c',"from pathlib import Path;Path('/state/pause').touch()")
    kube('exec','deployment/hsm-lab','-c','hsm','--','sh','-c','kill -TERM 1',check=False)
    for _ in range(90):
     pod=json.loads(kube('get','pods','-l','app=hsm-lab','-o','json').stdout)['items'][0]
     state=next(c for c in pod['status']['containerStatuses'] if c['name']=='hsm')
     if state['restartCount']>before and 'running' in state['state']:return
     time.sleep(1)
    raise RuntimeError('source pause deadline')
   def new_pod_after_env(name,value):
    before=json.loads(kube('get','pods','-l','app=hsm-lab','-o','json').stdout)['items'][0]['metadata']['uid']
    kube('set','env','deployment/hsm-lab',name+'='+value)
    for _ in range(120):
     pods=json.loads(kube('get','pods','-l','app=hsm-lab','-o','json').stdout)['items']
     if any(pod['metadata']['uid']!=before and not pod['metadata'].get('deletionTimestamp') and any(c['name']=='inspector' and 'running' in c['state'] for c in pod.get('status',{}).get('containerStatuses',[])) for pod in pods):return
     time.sleep(1)
    raise RuntimeError('isolated deployment environment transition deadline')
   if a.adoption_recovery:
    before_tokens=api(admin,'GET','tokens');before_ids=api(admin,'GET','identities');before_policy=api(admin,'GET','policy')
    pause_source()
    kube('exec','deployment/hsm-lab','-c','hsm','--','hsm-server','audit-inspect','--data-dir','/data','--witness-config','/run/witness/config.json','--output','/data/enrollment-plan.json')
    kube('exec','deployment/hsm-lab','-c','hsm','--','hsm-server','audit-enroll','--data-dir','/data','--witness-config','/run/witness/config.json','--plan-file','/data/enrollment-plan.json','--output','/data/enrollment-receipt.json','--confirm','ENROLL_WITNESSED_AUDIT')
    new_pod_after_env('HSM_AUDIT_WITNESS_CONFIG','/run/witness/config.json')
    kube('exec','deployment/hsm-lab','-c','inspector','--','python3','-c',"from pathlib import Path;Path('/state/pause').unlink()")
    kube('rollout','status','deployment/hsm-lab','--timeout=120s');reconnect()
    assert api(admin,'GET','tokens')==before_tokens and api(admin,'GET','identities')==before_ids and api(admin,'GET','policy')==before_policy
    assert native_run('use')['verified'];passed('offline enrollment preserves existing keys, token PINs, identities and policy')
   last_checkpoint=None
   def export_verify(label):
    nonlocal last_checkpoint
    export=directory/(label+'.jsonl');result=subprocess.run([str(directory/'hsmctl'),'--url',url,'--token-file',str(admin_path),'audit-export',str(export)],capture_output=True)
    if result.returncode:raise RuntimeError('private audit export failed')
    checkpoint=directory/(label+'.checkpoint.json');command=[str(directory/'hsm-audit'),'--witness-config',str(observer_path),'--input',str(export),'--checkpoint-output',str(checkpoint)]
    if last_checkpoint:command+=['--previous-checkpoint',str(last_checkpoint)]
    result=subprocess.run(command,capture_output=True)
    last_checkpoint=checkpoint
    if result.returncode:raise RuntimeError('independent witness verification failed')
    evidence=json.loads(result.stdout);receipt['last_verification']=evidence;assert evidence['verdict']=='PASS' and evidence['fresh_witness_head'];return export
   exported=export_verify('initial')
   if a.adoption_recovery:
    assert receipt['last_verification']['legacy_baseline_records']>0;passed('independent verification labels imported historical baseline without retrospective execution assurance')
   passed('independent observer verifies JSONL against a fresh pinned TLS witness checkpoint')
   api(operator,'GET','audit/export',expected=403);assert api(auditor,'GET','audit/integrity')['integrity']=='verified';passed('auditor diagnostics allowed and unrestricted export denied to operator')
   content=exported.read_text();assert not any(value in content for value in (bootstrap,admin,auditor,operator,token_pin,so_pin));passed('export contains no fixture PINs or management credentials')
   changed=directory/'changed.jsonl';changed.write_text(content.replace('management:','changed:',1));truncated=directory/'truncated.jsonl';truncated.write_text('\n'.join(content.splitlines()[:-1])+'\n')
   for file in (changed,truncated):
    result=subprocess.run([str(directory/'hsm-audit'),'--witness-config',str(observer_path),'--input',str(file)],capture_output=True);assert result.returncode!=0
   passed('modified and truncated exports fail independent verification')
   kube('rollout','restart','deployment/hsm-lab');kube('rollout','status','deployment/hsm-lab','--timeout=120s');reconnect();assert native_run('use')['verified'];export_verify('restart');passed('restart retains keys, audit chain and witness identity')
   held=subprocess.Popen(base+['exec','-i','deployment/hsm-lab','-c','client','--','python3','-c',native],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True);native_clients.append(held)
   held.stdin.write(json.dumps({'token':token,'pin':token_pin,'action':'hold'})+'\n');held.stdin.flush()
   assert select.select([held.stdout],[],[],30)[0] and json.loads(held.stdout.readline())['ready']
   kube('scale','deployment/witness','--replicas=0');kube('wait','--for=delete','pod','-l','app=witness','--timeout=90s')
   held.stdin.write('outage\n');held.stdin.flush()
   assert select.select([held.stdout],[],[],30)[0]
   cleanup=json.loads(held.stdout.readline());held.wait(timeout=15);assert held.returncode==0 and cleanup['denied'] and cleanup['cleanup_completed'];receipt['native_cleanup_outage']=cleanup
   assert api(auditor,'GET','audit/integrity')['integrity']=='unverified';api(admin,'PUT','policy',{'pin_limit':1,'allow_import':True,'allow_extractable':False,'mechanisms':[1]},expected=503);denial=native_run('denied');assert denial['denied'] and isinstance(denial['rv'],int) and denial['rv']!=0;receipt['native_outage']=denial;passed('witness outage blocks management mutation and native cryptography while diagnostics remain available')
   kube('scale','deployment/witness','--replicas=1');kube('rollout','status','deployment/witness','--timeout=120s');reconnect()
   for _ in range(60):
    integrity=api(auditor,'GET','audit/integrity')
    if integrity['integrity']=='verified':break
    time.sleep(.5)
   else:
    receipt['recovery_integrity']=integrity
    raise RuntimeError('witness fresh-checkpoint recovery deadline')
   assert native_run('use')['verified'];assert api(admin,'GET','policy')['pin_limit']==5;export_verify('recovered');passed('witness restart preserves checkpoints and signing recovers without policy weakening')
   pod=json.loads(kube('get','pods','-l','app=hsm-lab','-o','json').stdout)['items'][0]
   before=next(c['restartCount'] for c in pod['status']['containerStatuses'] if c['name']=='hsm')
   kube('exec','deployment/hsm-lab','-c','inspector','--','python3','-c',"from pathlib import Path;Path('/state/pause').touch()")
   stopped=kube('exec','deployment/hsm-lab','-c','hsm','--','sh','-c','kill -TERM 1',check=False);receipt['fixture_stop_return_code']=stopped.returncode
   for _ in range(90):
    pod=json.loads(kube('get','pods','-l','app=hsm-lab','-o','json').stdout)['items'][0]
    state=next(c for c in pod['status']['containerStatuses'] if c['name']=='hsm')
    if state['restartCount']>before and 'running' in state['state']:break
    time.sleep(1)
   else:raise RuntimeError('offline recovery pause deadline')
   kube('exec','deployment/hsm-lab','-c','hsm','--','hsm-server','recover-management','--data-dir','/data','--name','audit-admin','--output','/data/audit-recovered.key','--witness-config','/run/witness/config.json')
   old_admin=admin;admin=kube('exec','deployment/hsm-lab','-c','inspector','--','cat','/state/audit-recovered.key').stdout.decode().strip();admin_path.write_text(admin)
   kube('exec','deployment/hsm-lab','-c','inspector','--','python3','-c',"from pathlib import Path;Path('/state/pause').unlink()")
   kube('rollout','status','deployment/hsm-lab','--timeout=120s');reconnect();api(old_admin,'GET','status',expected=401);assert native_run('use')['verified'];recovery_export=export_verify('offline-recovery')
   assert admin not in recovery_export.read_text();passed('offline administrator recovery keeps witness continuity and protected keys while invalidating old access')
   if a.adoption_recovery:
    pause_source()
    recipient=kube('exec','deployment/hsm-lab','-c','inspector','--','hsmctl','recovery-key','/recovery/age.key').stdout.decode().strip()
    kube('exec','deployment/hsm-lab','-c','hsm','--','hsm-server','platform-backup','--data-dir','/data','--recipient',recipient,'--output','/recovery/platform.age','--witness-config','/run/witness/config.json','--journal-output','/recovery/latest.jsonl')
    restored=kube('exec','deployment/hsm-lab','-c','hsm','--','hsm-server','platform-restore','--archive','/recovery/platform.age','--identity-file','/recovery/age.key','--target-dir','/restored-store/instance','--administrator','audit-admin','--credential-output','/recovery/restored-admin.key','--witness-config','/run/witness/config.json','--audit-journal','/recovery/latest.jsonl','--confirm','RESTORE_PLATFORM')
    recovered=json.loads(restored.stdout);assert recovered['audit_stream']==stream and recovered['credentials_invalidated'] and recovered['sessions_invalidated']
    fenced=kube('exec','deployment/hsm-lab','-c','hsm','--','hsm-server','audit-export','--data-dir','/data','--witness-config','/run/witness/config.json','--output','/recovery/fenced-prefix.jsonl',check=False)
    assert fenced.returncode!=0;passed('witnessed recovery fences an older store without resetting the witness stream')
    old_admin=admin;admin=kube('exec','deployment/hsm-lab','-c','inspector','--','cat','/recovery/restored-admin.key').stdout.decode().strip();admin_path.write_text(admin)
    new_pod_after_env('HSM_DATA','/restored-store/instance');kube('rollout','status','deployment/hsm-lab','--timeout=120s');reconnect()
    api(old_admin,'GET','status',expected=401);assert native_run('use')['verified'];assert api(admin,'GET','audit/integrity')['integrity']=='verified';export_verify('platform-restored')
    passed('encrypted full-platform recovery preserves protected-key operation and complete journal while archived access is invalidated')
   receipt['images']={}
   for name in ('hsm-lab','witness'):
    pod=json.loads(kube('get','pods','-l','app='+name,'-o','json').stdout)['items'][0];receipt['images'][name]=[{'name':c['name'],'image_id':c.get('imageID')} for c in pod['status']['containerStatuses']]
   receipt['source_inventory']={str(path.relative_to(ROOT)):hashlib.sha256(path.read_bytes()).hexdigest() for path in [ROOT/'Dockerfile',ROOT/'cmd/hsm-server/main.go',ROOT/'cmd/hsm-witness/main.go',ROOT/'cmd/hsm-audit/main.go',ROOT/'cmd/hsmctl/audit.go',ROOT/'internal/control/store.go',ROOT/'internal/control/recovery.go',ROOT/'internal/control/audit_adoption.go',ROOT/'internal/control/audit_platform.go',ROOT/'cmd/hsm-server/audit_commands.go',ROOT/'internal/control/platform.go',ROOT/'internal/control/platform_restore.go',ROOT/'internal/control/audit_adoption_test.go',ROOT/'cmd/hsmctl/main.go',ROOT/'go.mod',ROOT/'go.sum',ROOT/'internal/control/policy.go',ROOT/'internal/control/audit_trail.go',ROOT/'internal/control/audit_http.go',*sorted((ROOT/'internal/auditlog').glob('*.go')),*sorted((ROOT/'internal/auditwitness').glob('*.go')),ROOT/'tests/qualify_audit.py',ROOT/'tests/audit_native.py']};receipt['source_base']=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip();receipt['working_tree_dirty']=bool(subprocess.check_output(['git','status','--porcelain'],cwd=ROOT));receipt['verdict']='PASS'
  except Exception as error:receipt['failure']=str(error) if type(error) is RuntimeError else type(error).__name__
  finally:
   for process in native_clients:
    if process.poll() is None:process.terminate();process.wait(timeout=5)
   for process in forwards:
    if process.poll() is None:process.terminate();process.wait(timeout=5)
   if owned:
    result=kube('delete','namespace',namespace,'--wait=true','--timeout=90s',check=False);receipt['namespace_cleaned']=result.returncode==0
    if result.returncode:receipt['verdict']='FAIL';receipt['failure']='owned namespace cleanup failed'
   a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
 print(receipt['verdict']+' witnessed-audit qualification. Local trust separation is simulated. Receipt '+str(a.output));return 0 if receipt['verdict']=='PASS' else 1
if __name__=='__main__':raise SystemExit(main())
