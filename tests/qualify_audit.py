#!/usr/bin/env python3
"""Qualify witnessed audit in owned disposable storage, never the working lab."""
import sys,signal,ssl,argparse,base64,datetime,hashlib,json,os,re,secrets,select,socket,subprocess,tempfile,time,urllib.request,urllib.error
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--context',required=True);p.add_argument('--hsm-image',default='hsm-lab/server:local');p.add_argument('--client-image',default='hsm-lab/client:local');p.add_argument('--witness-image',default='hsm-lab/witness:local');p.add_argument('--adoption-recovery',action='store_true');p.add_argument('--retention',action='store_true');p.add_argument('--tls-rotation',action='store_true');p.add_argument('--stateful',action='store_true');p.add_argument('--scanner',action='store_true');p.add_argument('--supervision',action='store_true');p.add_argument('--operations',action='store_true');p.add_argument('--launch-agent',action='store_true');p.add_argument('--output',type=Path,default=ROOT/'outputs/audit-qualification.json');a=p.parse_args()
 if a.stateful and any((a.adoption_recovery,a.retention,a.tls_rotation,a.scanner,a.supervision,a.operations,a.launch_agent)):p.error('--stateful is a separate qualification profile')
 if a.stateful:a.retention=True
 if a.operations:a.supervision=True
 if a.launch_agent and (not a.operations or sys.platform!='darwin'):p.error('--launch-agent requires --operations on macOS')
 if a.tls_rotation:a.retention=True
 if a.retention:a.adoption_recovery=True
 def interrupted(*_):raise RuntimeError('owned qualification interrupted; cleanup requested')
 signal.signal(signal.SIGTERM,interrupted)
 namespace='hsm-audit-'+secrets.token_hex(4);base=['kubectl','--context',a.context,'-n',namespace];owned=False;forwards=[];native_clients=[];checks=[];retainers=[];retention_state={};supervision_env=None;supervision_cleanup=False
 receipt={'profile':'witnessed-audit-v1','verdict':'FAIL','trust_boundary':'local rehearsal, shared host/cluster administrator','namespace':namespace,'context':a.context,'collected_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'checks':checks,'working_lab_modified':False,'slice':'stateful-hbs-signing-and-recovery' if a.stateful else 'tls-renewal-and-collector-rotation' if a.tls_rotation else 'operational-acceptance' if a.operations else 'startup-supervision' if a.supervision else 'secure-scanner' if a.scanner else 'continuous-retention' if a.retention else 'enrollment-and-platform-recovery' if a.adoption_recovery else 'fresh-store'}
 def kube(*arguments,body=None,check=True,timeout=180):
  result=subprocess.run(base+list(arguments),input=body,capture_output=True,timeout=timeout)
  if check and result.returncode:raise RuntimeError('Kubernetes '+arguments[0]+' failed; sensitive output suppressed')
  return result
 def create(resource):kube('create','-f','-',body=json.dumps(resource).encode())
 def passed(name):checks.append(name);print('PASS '+name,flush=True)
 with tempfile.TemporaryDirectory(prefix='hsm-audit-private-') as private:
  directory=Path(private);directory.chmod(0o700)
  try:
   for binary in ('hsm-witness','hsm-audit','hsmctl','hsm-retain'):
    subprocess.run(['go','build','-trimpath','-o',str(directory/binary),'./cmd/'+binary],cwd=ROOT,check=True,capture_output=True)
   subprocess.run([str(directory/'hsm-witness'),'init','--directory',str(directory/'identity')],check=True,capture_output=True)
   identity=directory/'identity';stream=(identity/'stream.id').read_text().strip();pin=(identity/'public.key').read_text().strip()
   tlskey=directory/'tls.key';cert=directory/'tls.crt'
   subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(tlskey),'-out',str(cert),'-days','2','-subj','/CN=witness','-addext','subjectAltName=DNS:witness,IP:127.0.0.1'],check=True,capture_output=True);tlskey.chmod(0o600)
   renewal_material=None
   serving_cert=cert
   if a.tls_rotation:
    import tls_rotation
    renewal_material=tls_rotation.certificates(directory);serving_cert,tlskey=renewal_material['old']
   if a.scanner:
    subprocess.run(['go','build','-trimpath','-o',str(directory/'hsm-probe'),'.'],cwd=ROOT/'clients/hsm-probe',check=True,capture_output=True)
    def openssl(*args):subprocess.run(['openssl',*args],check=True,capture_output=True)
    openssl('req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(directory/'scanner-ca.key'),'-out',str(directory/'scanner-ca.pem'),'-days','2','-subj','/CN=scanner-fixture-ca','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-addext','subjectKeyIdentifier=hash')
    def leaf(name,server=False):
     openssl('req','-new','-newkey','rsa:2048','-nodes','-keyout',str(directory/(name+'.key')),'-out',str(directory/(name+'.csr')),'-subj','/CN='+name)
     extension=directory/(name+'.ext');extension.write_text('basicConstraints=critical,CA:FALSE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nkeyUsage=digitalSignature\nextendedKeyUsage='+('serverAuth' if server else 'clientAuth')+'\n'+('subjectAltName=DNS:scanner,IP:127.0.0.1\n' if server else ''))
     openssl('x509','-req','-in',str(directory/(name+'.csr')),'-CA',str(directory/'scanner-ca.pem'),'-CAkey',str(directory/'scanner-ca.key'),'-CAcreateserial','-out',str(directory/(name+'.crt')),'-days','1','-extfile',str(extension));(directory/(name+'.key')).chmod(0o600)
    leaf('scanner-server',True);leaf('scanner-client');leaf('scanner-next')
   create({'apiVersion':'v1','kind':'Namespace','metadata':{'name':namespace,'labels':{'pod-security.kubernetes.io/enforce':'restricted'}}});owned=True
   create({'apiVersion':'v1','kind':'ServiceAccount','metadata':{'name':'qualification'},'automountServiceAccountToken':False})
   def secret(name,files):create({'apiVersion':'v1','kind':'Secret','metadata':{'name':name},'type':'Opaque','data':{name:base64.b64encode(data).decode() for name,data in files.items()}})
   secret('witness-identity',{**{name:(identity/name).read_bytes() for name in ('signing.seed','writer.key','reader.key','stream.id','public.key')},'tls.crt':serving_cert.read_bytes(),'tls.key':tlskey.read_bytes()})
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
    spec={'serviceAccountName':'qualification','automountServiceAccountToken':False,'enableServiceLinks':False,'terminationGracePeriodSeconds':10,'securityContext':podsc,'containers':containers,'volumes':volumes}
    if init:spec['initContainers']=init
    create({'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':name},'spec':{'replicas':1,'strategy':{'type':'Recreate'},'selector':{'matchLabels':{'app':name}},'template':{'metadata':{'labels':{'app':name}},'spec':spec}}})
   def service(name,port):create({'apiVersion':'v1','kind':'Service','metadata':{'name':name},'spec':{'selector':{'app':name},'ports':[{'port':port,'targetPort':port}]}})
   for name in ('hsm-data','witness-data','recovery-custody','restored-data'):create({'apiVersion':'v1','kind':'PersistentVolumeClaim','metadata':{'name':name},'spec':{'accessModes':['ReadWriteOnce'],'resources':{'requests':{'storage':'128Mi'}}}})
   init=container('initialize',a.witness_image,[('data','/state',False),('bootstrap','/bootstrap',True)],['sh','-c'],['umask 077; mkdir -p /state/identity; for f in signing.seed writer.key reader.key stream.id public.key; do test -e /state/identity/$f || cp /bootstrap/$f /state/identity/$f; done; chmod 600 /state/identity/*'])
   witness=container('witness',a.witness_image,[('data','/state',False),('bootstrap','/tls',True),('tmp','/tmp',False)],args=['serve','--directory','/state/identity','--listen',':8443','--tls-cert','/tls/tls.crt','--tls-key','/tls/tls.key']);witness['readinessProbe']={'tcpSocket':{'port':8443},'periodSeconds':2}
   deploy('witness',[witness],[{'name':'data','persistentVolumeClaim':{'claimName':'witness-data'}},{'name':'bootstrap','secret':{'secretName':'witness-identity','defaultMode':0o440}},{'name':'tmp','emptyDir':{}}],[init]);service('witness',8443);kube('rollout','status','deployment/witness','--timeout=120s')
   init=container('initialize-witness-client',a.hsm_image,[('witness-client','/target',False),('witness-bootstrap','/bootstrap',True)],['sh','-c'],['umask 077; cp /bootstrap/* /target/; chmod 600 /target/*'])
   hsm=container('hsm',a.hsm_image,[('data','/data',False),('gateway','/run/gateway',False),('private','/run/private',False),('tmp','/tmp',False),('witness-client','/run/witness',True),('recovery','/recovery',False),('restored','/restored-store',False)],['sh','-c'],['while [ -e "${HSM_DATA:-/data}/pause" ]; do sleep 1; done; exec hsm-server']);hsm['env']=[] if a.adoption_recovery else [{'name':'HSM_AUDIT_WITNESS_CONFIG','value':'/run/witness/config.json'}];hsm['readinessProbe']={'httpGet':{'path':'/healthz','port':8080},'periodSeconds':2}
   if a.scanner:
    scanner_config={'listen':'0.0.0.0:8444','allow_remote':True,'certificate_file':'/run/scanner/server.crt','private_key_file':'/run/scanner/server.key','client_ca_file':'/run/scanner/ca.pem','requests_per_minute':10,'connections_per_minute':600,'max_concurrent':2}
    secret('scanner-tls',{'config.json':json.dumps(scanner_config).encode(),'server.crt':(directory/'scanner-server.crt').read_bytes(),'server.key':(directory/'scanner-server.key').read_bytes(),'ca.pem':(directory/'scanner-ca.pem').read_bytes()})
    scanner_init=container('initialize-scanner',a.hsm_image,[('scanner-config','/target',False),('scanner-bootstrap','/bootstrap',True)],['sh','-c'],['umask 077; cp /bootstrap/* /target/; chmod 600 /target/*'])
    hsm['env'].append({'name':'HSM_SCANNER_CONFIG','value':'/run/scanner/config.json'});hsm['volumeMounts'].append({'name':'scanner-config','mountPath':'/run/scanner','readOnly':True})
   client=container('client',a.client_image,[('gateway','/run/gateway',True),('client-tmp','/tmp',False)])
   # This inspector is a qualification-only trusted database-owner actor.
   inspector=container('inspector',a.client_image,[('data','/state',False),('inspector-tmp','/tmp',False),('recovery','/recovery',False),('restored','/restored-store',False)])
   volumes=[{'name':'data','persistentVolumeClaim':{'claimName':'hsm-data'}},{'name':'recovery','persistentVolumeClaim':{'claimName':'recovery-custody'}},{'name':'restored','persistentVolumeClaim':{'claimName':'restored-data'}}]+[{'name':name,'emptyDir':{}} for name in ('gateway','private','tmp','client-tmp','inspector-tmp','witness-client')]+[{'name':'witness-bootstrap','secret':{'secretName':'hsm-witness-client','defaultMode':0o440}}]
   if a.scanner:volumes.extend([{'name':'scanner-config','emptyDir':{}},{'name':'scanner-bootstrap','secret':{'secretName':'scanner-tls','defaultMode':0o440}}])
   deploy('hsm-lab',[hsm,client,inspector],volumes,[init,scanner_init] if a.scanner else [init]);service('hsm-lab',8080);
   if a.scanner:
    create({'apiVersion':'v1','kind':'Service','metadata':{'name':'scanner'},'spec':{'selector':{'app':'hsm-lab'},'ports':[{'port':8444,'targetPort':8444}]}})
    network_client=container('scanner-client',a.client_image,[('tmp','/tmp',False)])
    deploy('scanner-client',[network_client],[{'name':'tmp','emptyDir':{}}]);kube('rollout','status','deployment/scanner-client','--timeout=120s')
   kube('rollout','status','deployment/hsm-lab','--timeout=120s')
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
    with response:raw=response.read();code=response.code
    if code!=expected:
     match=re.search(rb'CKR_[A-Z0-9_]+',raw)
     receipt['api_failure']={'method':method,'route':path.split('/')[0],'code':code,'expected':expected,'pkcs11_error':match.group().decode() if match else None}
     raise RuntimeError('fixture API status mismatch; sensitive response suppressed')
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
    nonlocal port,witness_port,url,scanner_port,scanner_url
    for process in forwards:
     if process.poll() is None:process.terminate();process.wait(timeout=5)
    forwards.clear();port=forward('hsm-lab',8080);witness_port=forward('witness',8443);url=f'http://127.0.0.1:{port}';observer_config['url']=f'https://127.0.0.1:{witness_port}';observer_path.write_text(json.dumps(observer_config));ready();time.sleep(.2)
    if a.scanner:scanner_port=forward('scanner',8444);scanner_url=f'https://127.0.0.1:{scanner_port}'
    if retention_state:retention_state['config']['source_url']=url;retention_state['config_path'].write_text(json.dumps(retention_state['config']))
   def pause_source(hard=False):
    pod=json.loads(kube('get','pods','-l','app=hsm-lab','-o','json').stdout)['items'][0]
    before=next(c['restartCount'] for c in pod['status']['containerStatuses'] if c['name']=='hsm')
    kube('exec','deployment/hsm-lab','-c','inspector','--','python3','-c',"from pathlib import Path;Path('/state/pause').touch()")
    if hard:
     # SIGKILL must originate outside the container's PID namespace. Scope the
     # runtime operation to the exact container in this owned kind fixture.
     assert a.context.startswith('kind-')
     node=pod['spec']['nodeName'];metadata=json.loads(subprocess.check_output(['docker','inspect',node],text=True))[0]
     assert metadata['Config']['Labels']['io.x-k8s.kind.cluster']==a.context.removeprefix('kind-')
     container=next(c for c in pod['status']['containerStatuses'] if c['name']=='hsm')['containerID'].removeprefix('containerd://')
     assert re.fullmatch('[0-9a-f]{64}',container)
     subprocess.run(['docker','exec',node,'ctr','--namespace','k8s.io','tasks','kill','--signal','SIGKILL',container],check=True,capture_output=True,timeout=15)
    else:kube('exec','deployment/hsm-lab','-c','hsm','--','sh','-c','kill -TERM 1',check=False)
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
   stateful=None
   if a.stateful:
    from stateful_qualification import Qualification
    stateful=Qualification(kube,base,api,token,token_pin,receipt,passed)
    stateful.prepare(admin,auditor,operator,reconnect,native_run,pause_source)
   def retention_health(expected=True,failure=None):
    target=api(admin,'GET','audit/integrity')['through_sequence'] if expected else 0
    for _ in range(100):
     try:
      with opener.open(retention_state['health_url']+'/status',timeout=2) as response:h=json.load(response)
      if h['ready']==expected and (not expected or h['retained_sequence']>=target) and (failure is None or failure in h['alerts']):return h
     except OSError:pass
     time.sleep(.2)
    raise RuntimeError('retention health deadline')
   def start_retainer():
    process=subprocess.Popen([str(directory/'hsm-retain'),'serve','--config',str(retention_state['config_path']),'--data-dir',str(retention_state['data']),'--listen','127.0.0.1:'+str(retention_state['port'])],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);retainers.append(process);return process
   if a.retention:
    credential=directory/'retention-auditor.key';credential.write_text(auditor);credential.chmod(0o600)
    with socket.socket() as listener:listener.bind(('127.0.0.1',0));health_port=listener.getsockname()[1]
    cfg={'source_url':url,'credential_file':str(credential),'witness_config':str(observer_path),'allow_loopback_http':True,'interval_seconds':1,'stale_seconds':3,'max_lag_records':1,'max_bytes':32<<20}
    config_path=directory/'retention.json';config_path.write_text(json.dumps(cfg));config_path.chmod(0o600)
    retention_state.update(config=cfg,config_path=config_path,data=directory/'custody',port=health_port,health_url='http://127.0.0.1:'+str(health_port))
    retainer=start_retainer();initial=retention_health();assert initial['retained_sequence']>0
    for _ in range(3):assert native_run('use')['verified']
    retention_health();passed('continuous external collector verifies bounded prefixes during native signing without application credentials or engine mounts')
    credential.write_text('invalid-retention-credential');retention_health(False,'source_authentication');assert native_run('use')['verified'];credential.write_text(auditor);retention_health();passed('collector credential rejection is visible and recovery reloads private access without weakening HSM witness enforcement')
    retention_state['data'].chmod(0o500)
    try:retention_health(False,'storage_failure')
    finally:retention_state['data'].chmod(0o700)
    retention_health();passed('unwritable custody storage raises an alert and collection resumes without discarding the verified prefix')
    retainer.terminate();retainer.wait(timeout=15);assert native_run('use')['verified'];time.sleep(4)
    stale=subprocess.run([str(directory/'hsm-retain'),'status','--config',str(config_path),'--data-dir',str(retention_state['data'])],capture_output=True);assert stale.returncode!=0 and 'stale_evidence' in json.loads(stale.stdout)['alerts']
    retainer=start_retainer();retention_health();passed('collector restart catches up and a stopped collector reports stale saved evidence instead of healthy custody')
   if a.scanner:
    scanner_port=forward('scanner',8444);scanner_url=f'https://127.0.0.1:{scanner_port}'
    for _ in range(100):
     try:
      with socket.create_connection(('127.0.0.1',scanner_port),timeout=.2):break
     except OSError:time.sleep(.1)
    else:raise RuntimeError('scanner forwarding readiness deadline')
    scanner_key=directory/'scanner-api.key'
    def scanner_cli(command,*args):
     result=subprocess.run([str(directory/'hsmctl'),'--url',url,'--token-file',str(admin_path),'scanner',command,*args],capture_output=True)
     if result.returncode:raise RuntimeError('scanner credential CLI failed; private inputs suppressed')
     return result
    scanner_cli('onboard','--name','external-tool','--certificate-file',str(directory/'scanner-client.crt'),'--scopes','probe.read,status.read,audit.integrity.read','--ttl','1h','--output',str(scanner_key))
    scanner_secret=scanner_key.read_text().strip();assert scanner_key.stat().st_mode&0o077==0
    def scanner_opener(name='scanner-client'):
     context=ssl.create_default_context(cafile=str(directory/'scanner-ca.pem'));context.load_cert_chain(str(directory/(name+'.crt')),str(directory/(name+'.key')))
     return urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
    scanner_http=scanner_opener()
    scanner_network_ready=False
    def scan(path='probe',credential=None,method='GET',body=None,expected=200,client=None):
     if expected!=503:
      for _ in range(60):
       statistics=api(admin,'GET','scanners/runtime')
       if statistics['active_connections']==0:break
       time.sleep(.1)
      else:raise RuntimeError('scanner connections did not drain between contract checks')
     if scanner_network_ready:
      name='scanner-next' if client=='next' or client is None and scanner_key.name=='scanner-next-api.key' else 'scanner-client'
      payload={'credential':credential or scanner_secret,'method':method,'path':path,'body':body,'certificate':name}
      code="import sys,json,requests;from pathlib import Path;d=json.load(sys.stdin);p=Path('/tmp/scanner');s=requests.Session();s.trust_env=False;r=s.request(d['method'],'https://scanner:8444/api/v1/'+d['path'],headers={'Authorization':'Bearer '+d['credential'],'Content-Type':'application/json'},json=d['body'],verify=str(p/'ca'),cert=(str(p/(d['certificate']+'.crt')),str(p/(d['certificate']+'.key'))),timeout=50,allow_redirects=False);print(json.dumps({'status':r.status_code,'result':r.json()}))"
      response=json.loads(kube('exec','-i','deployment/scanner-client','-c','scanner-client','--','python3','-c',code,body=json.dumps(payload).encode(),timeout=70).stdout)
      assert response['status']==expected,'direct scanner HTTP mismatch '+path+' '+str(response['status'])
      return response['result'] if expected<400 else None
     request=urllib.request.Request(scanner_url+'/api/v1/'+path,headers={'Authorization':'Bearer '+(credential or scanner_secret),'Content-Type':'application/json'},method=method,data=json.dumps(body).encode() if body is not None else None)
     try:response=(client or scanner_http).open(request,timeout=60)
     except urllib.error.HTTPError as error:response=error
     with response:raw=response.read();assert response.code==expected,'scanner HTTP mismatch '+path+' '+str(response.code)
     if expected>=400:return None
     return json.loads(raw)
    report=scan();assert report['version']==1 and b'ML-KEM' in json.dumps(report).encode() and b'ML-DSA' in json.dumps(report).encode()
    result=subprocess.run([str(directory/'hsm-probe'),'--url',scanner_url,'--credential-file',str(scanner_key),'--ca-file',str(directory/'scanner-ca.pem'),'--client-cert',str(directory/'scanner-client.crt'),'--client-key',str(directory/'scanner-client.key'),'--json'],capture_output=True)
    assert result.returncode==0;passed('mTLS scanner credentials produce readable classical and PQC discovery through the independent external probe client')
    network={'credential':scanner_secret,'ca':(directory/'scanner-ca.pem').read_text(),'certificate':(directory/'scanner-client.crt').read_text(),'key':(directory/'scanner-client.key').read_text(),'next_certificate':(directory/'scanner-next.crt').read_text(),'next_key':(directory/'scanner-next.key').read_text()}
    program="import json,sys,os,requests;from pathlib import Path;os.umask(0o077);d=json.load(sys.stdin);p=Path('/tmp/scanner');p.mkdir(mode=0o700);[(p/name).write_text(d[name]) for name in ('ca','certificate','key')];(p/'scanner-client.crt').write_text(d['certificate']);(p/'scanner-client.key').write_text(d['key']);(p/'scanner-next.crt').write_text(d['next_certificate']);(p/'scanner-next.key').write_text(d['next_key']);s=requests.Session();s.trust_env=False;r=s.get('https://scanner:8444/api/v1/probe',headers={'Authorization':'Bearer '+d['credential']},verify=str(p/'ca'),cert=(str(p/'certificate'),str(p/'key')),timeout=50);assert r.status_code==200 and r.json()['version']==1;print('PASS separate network client without HSM volumes')"
    kube('exec','-i','deployment/scanner-client','-c','scanner-client','--','python3','-c',program,body=json.dumps(network).encode());passed('separate Kubernetes client reaches only the mTLS scanner service without engine, token-store or gateway mounts');scanner_network_ready=True
    scan(credential=admin,expected=401);api(scanner_secret,'GET','status',expected=401);scan(client='next',expected=401)
    missing="import requests;from pathlib import Path;s=requests.Session();s.trust_env=False\ntry:s.get('https://scanner:8444/api/v1/probe',verify='/tmp/scanner/ca',timeout=5);raise RuntimeError('client certificate not required')\nexcept requests.exceptions.SSLError:print('PASS missing certificate rejected')"
    kube('exec','deployment/scanner-client','-c','scanner-client','--','python3','-c',missing)
    passed('management credentials, wrong certificate bindings and missing mTLS cannot cross the scanner authentication boundary')
    for path,method in [('identities','GET'),('audit/export','GET'),('probe','POST'),('session','POST')]:scan(path,method=method,body={'pin':token_pin} if method=='POST' else None,expected=403)
    passed('scanner access rejects administration, console sessions, full-journal export and PIN-bearing private inventory')
    limited_key=directory/'limited-scanner.key';scanner_cli('onboard','--name','limited-tool','--certificate-file',str(directory/'scanner-client.crt'),'--scopes','status.read','--ttl','1h','--output',str(limited_key));limited=limited_key.read_text().strip();scan('probe',credential=limited,expected=403)
    for _ in range(9):scan('status',credential=limited)
    scan('status',credential=limited,expected=429);passed('scanner scopes and per-identity request limits are enforced with attributable audit denials')
    next_key=directory/'scanner-next-api.key';scanner_cli('rotate','--name','external-tool','--certificate-file',str(directory/'scanner-next.crt'),'--scopes','probe.read,status.read,audit.integrity.read','--ttl','1h','--output',str(next_key));scan(expected=401);scanner_secret=next_key.read_text().strip();scanner_key=next_key;scanner_http=scanner_opener('scanner-next');scan('status');passed('staged private credential and certificate rotation replaces old scanner access')
    expiring=directory/'expiring-scanner.key';scanner_cli('onboard','--name','expiring-tool','--certificate-file',str(directory/'scanner-client.crt'),'--scopes','status.read','--ttl','2s','--output',str(expiring));short=expiring.read_text().strip();time.sleep(2.2);scan('status',credential=short,client='original',expected=401);scanner_cli('revoke','--name','limited-tool');scan('status',credential=limited,client='original',expected=401);passed('scanner expiry and revocation deny later requests without changing token PINs or human access')
    scanner_audit=api(admin,'GET','audit');raw=json.dumps(scanner_audit);assert all(value not in raw for value in (scanner_secret,short,limited,token_pin,so_pin));assert any(event['actor'].startswith('scanner:') for event in scanner_audit)
    passed('scanner audit records contain immutable machine attribution and outcomes without credentials or PIN request bodies')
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
   if a.tls_rotation:
    retention_state.update(process=retainer,start=start_retainer)
    auditor,retainer=tls_rotation.qualify(directory=directory,material=renewal_material,kube=kube,reconnect=reconnect,observer_path=observer_path,identity=identity,pin=pin,stream=stream,api=api,admin=admin,auditor=auditor,native_run=native_run,retention_state=retention_state,retention_health=retention_health,export_verify=export_verify,receipt=receipt,passed=passed)
    exported=export_verify('renewal-final')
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
   assert api(auditor,'GET','audit/integrity')['integrity']=='unverified';
   if stateful:stateful.witness_outage(auditor)
   if a.retention:
    retention_health(False,'witness_unavailable')
    try:opener.open(retention_state['health_url']+'/readyz',timeout=2);raise RuntimeError('unverified custody was ready')
    except urllib.error.HTTPError as error:assert error.code==503
    with opener.open(retention_state['health_url']+'/metrics',timeout=2) as response:assert b'hsm_retention_ready 0' in response.read()
    passed('witness outage produces failed retention readiness and metadata-only monitoring alerts')
   api(admin,'PUT','policy',{'pin_limit':1,'allow_import':True,'allow_extractable':False,'mechanisms':[1]},expected=503);denial=native_run('denied');assert denial['denied'] and isinstance(denial['rv'],int) and denial['rv']!=0;receipt['native_outage']=denial;passed('witness outage blocks management mutation and native cryptography while diagnostics remain available')
   if a.scanner:
    scan('status',expected=503);passed('scanner results fail closed while the independent witness is unavailable')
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
    if stateful:stateful.before_backup()
    pause_source()
    recipient=kube('exec','deployment/hsm-lab','-c','inspector','--','hsmctl','recovery-key','/recovery/age.key').stdout.decode().strip()
    kube('exec','deployment/hsm-lab','-c','hsm','--','hsm-server','platform-backup','--data-dir','/data','--recipient',recipient,'--output','/recovery/platform.age','--witness-config','/run/witness/config.json','--journal-output','/recovery/latest.jsonl')
    recovery_journal='/recovery/latest.jsonl'
    if a.retention:
     kube('exec','deployment/hsm-lab','-c','inspector','--','python3','-c',"from pathlib import Path;Path('/state/pause').unlink()")
     kube('rollout','status','deployment/hsm-lab','--timeout=120s');reconnect();assert native_run('use')['verified']
     if stateful:stateful.after_backup(admin)
     retention_health();pause_source(hard=True);retainer.terminate();retainer.wait(timeout=15)
     retained=directory/'retained-recovery.jsonl'
     result=subprocess.run([str(directory/'hsm-retain'),'export','--config',str(retention_state['config_path']),'--data-dir',str(retention_state['data']),'--output',str(retained)],capture_output=True)
     if result.returncode:raise RuntimeError('retained recovery journal does not reach the fresh witness head')
     result=subprocess.run([str(directory/'hsm-audit'),'--witness-config',str(observer_path),'--input',str(retained)],capture_output=True)
     assert result.returncode==0;receipt['retention_export_verification']=json.loads(result.stdout)
     kube('exec','-i','deployment/hsm-lab','-c','inspector','--','python3','-c',"import os,sys;from pathlib import Path;os.umask(0o077);Path('/recovery/retained.jsonl').write_bytes(sys.stdin.buffer.read())",body=retained.read_bytes())
     kube('exec','deployment/hsm-lab','-c','inspector','--','python3','-c',"from pathlib import Path;Path('/recovery/latest.jsonl').unlink();[(p.rename(p.with_name('lost-'+p.name))) for p in Path('/state').glob('management.sqlite*')]")
     recovery_journal='/recovery/retained.jsonl'
     passed('fresh-witness verified recovery export survives source journal loss and includes operations after the encrypted backup')
    if stateful:stateful.reject_unsafe_restores(recovery_journal,config)
    restored=kube('exec','deployment/hsm-lab','-c','hsm','--','hsm-server','platform-restore','--archive','/recovery/platform.age','--identity-file','/recovery/age.key','--target-dir','/restored-store/instance','--administrator','audit-admin','--credential-output','/recovery/restored-admin.key','--witness-config','/run/witness/config.json','--audit-journal',recovery_journal,'--confirm','RESTORE_PLATFORM')
    recovered=json.loads(restored.stdout);assert recovered['audit_stream']==stream and recovered['credentials_invalidated'] and recovered['sessions_invalidated']
    if a.retention:kube('exec','deployment/hsm-lab','-c','inspector','--','python3','-c',"from pathlib import Path;[(p.rename(p.with_name(p.name.removeprefix('lost-')))) for p in Path('/state').glob('lost-management.sqlite*')]")
    fenced=kube('exec','deployment/hsm-lab','-c','hsm','--','hsm-server','audit-export','--data-dir','/data','--witness-config','/run/witness/config.json','--output','/recovery/fenced-prefix.jsonl',check=False)
    assert fenced.returncode!=0;passed('witnessed recovery fences an older store without resetting the witness stream')
    old_admin=admin;admin=kube('exec','deployment/hsm-lab','-c','inspector','--','cat','/recovery/restored-admin.key').stdout.decode().strip();admin_path.write_text(admin)
    new_pod_after_env('HSM_DATA','/restored-store/instance');kube('rollout','status','deployment/hsm-lab','--timeout=120s');reconnect()
    api(old_admin,'GET','status',expected=401);assert native_run('use')['verified'];assert api(admin,'GET','audit/integrity')['integrity']=='verified';export_verify('platform-restored')
    passed('encrypted full-platform recovery preserves protected-key operation and complete journal while archived access is invalidated')
    if stateful:
     assert recovered.get('stateful_profile')=='stateful-hbs-v1'
     stateful.after_restore(admin)
   if a.retention:receipt['collector_binary_sha256']=hashlib.sha256((directory/'hsm-retain').read_bytes()).hexdigest()
   if a.supervision:
    def free_port():
     with socket.socket() as listener:listener.bind(('127.0.0.1',0));return listener.getsockname()[1]
    management_port,observer_port,collector_port=free_port(),free_port(),free_port()
    state_dir=directory/'lifecycle-state';state_dir.mkdir(mode=0o700)
    custody=directory/'supervised-custody';custody.mkdir(mode=0o700)
    collector_key=directory/'supervised-auditor.key';collector_key.write_text(auditor);collector_key.chmod(0o600)
    observer_config['url']=f'https://127.0.0.1:{observer_port}';observer_path.write_text(json.dumps(observer_config))
    cfg={'source_url':f'http://127.0.0.1:{management_port}','credential_file':str(collector_key),'witness_config':str(observer_path),'allow_loopback_http':True,'interval_seconds':1,'stale_seconds':6,'max_lag_records':128,'max_bytes':32<<20}
    collector_config=directory/'supervised-collector.json';collector_config.write_text(json.dumps(cfg));collector_config.chmod(0o600)
    source_uid=json.loads(kube('get','pvc','hsm-data','-o','json').stdout)['metadata']['uid'];witness_uid=json.loads(kube('get','pvc','witness-data','-o','json').stdout)['metadata']['uid']
    profile={'version':1,'context':a.context,'namespace':namespace,'source_pvc_uid':source_uid,'witness':{'namespace':namespace,'deployment':'witness','pvc':'witness-data','pvc_uid':witness_uid,'observer_config':str(observer_path),'local_port':observer_port,'remote_port':8443,'stream':stream,'public_key':pin},'collector':{'config':str(collector_config),'data_dir':str(custody),'health_port':collector_port},'custody':{'reviewed':False,'off_device_confirmed':False,'selection_file':str(directory/'not-reviewed-selection.json')}}
    profile_path=directory/'supervision.json';profile_path.write_text(json.dumps(profile));profile_path.chmod(0o600)
    supervision_env=dict(os.environ,HSM_LAB_STATE_DIR=str(state_dir),HSM_LAB_BIN_DIR=str(directory),HSM_LAB_NAMESPACE=namespace)
    def lifecycle(command,*extra,expected=0,timeout=300):
     result=subprocess.run([str(ROOT/'scripts/labctl'),command,'--context',a.context,'--port',str(management_port),*map(str,extra)],env=supervision_env,capture_output=True,timeout=timeout)
     if expected is not None and result.returncode!=expected:receipt['lifecycle_exit_code']=result.returncode;raise RuntimeError('lifecycle '+command+' failed; private diagnostic output suppressed')
     return result
    for child in forwards:
     if child.poll() is None:child.terminate();child.wait(timeout=5)
    forwards.clear()
    kube('scale','deployment/hsm-lab','--replicas=0');kube('wait','--for=delete','pod','-l','app=hsm-lab','--timeout=90s')
    kube('scale','deployment/witness','--replicas=0');kube('wait','--for=delete','pod','-l','app=witness','--timeout=90s')
    report=json.loads(lifecycle('preflight','--profile',profile_path,'--json',expected=1).stdout)
    assert not report['ready_for_startup'] and not report['activation_performed']
    assert json.loads(kube('get','deployment','hsm-lab','-o','json').stdout)['spec']['replicas']==0
    assert json.loads(kube('get','deployment','witness','-o','json').stdout)['spec']['replicas']==0
    passed('read-only preflight reports stopped dependencies without scaling workloads or changing source storage')
    supervision_cleanup=True
    lifecycle('start','--profile',profile_path,timeout=360);url=f'http://127.0.0.1:{management_port}'
    lifecycle('configure','--credential-file',admin_path)
    lifecycle('configure-supervision','--profile',profile_path)
    active=json.loads(lifecycle('status','--json').stdout);assert active['state']=='ready' and active['dependencies']['ready']
    passed('witness-first startup resumes only existing pinned resources and owns one website, witness tunnel and collector')
    controller=json.loads((state_dir/'controller.json').read_text());first_pid=controller['pid'];lifecycle('start');assert json.loads((state_dir/'controller.json').read_text())['pid']==first_pid
    report=json.loads(lifecycle('preflight','--stage','operations','--json').stdout);assert report['ready_for_operations'] and not report['ready_for_enrollment']
    failed=json.loads(lifecycle('preflight','--stage','startup','--helper-image','hsm-lab/server:intentionally-unloaded','--json',expected=1).stdout);assert not failed['ready_for_startup']
    assert json.loads(kube('get','deployment','hsm-lab','-o','json').stdout)['spec']['replicas']==1
    passed('idempotent startup retains one owner and missing helper images fail before maintenance')
    if a.operations:
     healthy=json.loads(lifecycle('health','--notify','--notification-backend','stdout','--json').stdout)
     assert healthy['ready'] and not healthy['events'] and healthy['collector_expected']
     passed('live read-only health verifies source, pinned witness and owned fresh collector without emitting healthy noise')
    def dependency_ready(old_pid=None,which=None):
     for _ in range(120):
      state=json.loads((state_dir/'dependency-state.json').read_text())
      if state.get('ready') and (old_pid is None or state.get('children',{}).get(which)!=old_pid):return state
      time.sleep(.5)
     raise RuntimeError('owned dependency recovery deadline')
    dependency=dependency_ready()
    for child_name in ('collector','witness-forward'):
     child=dependency['children'][child_name];args=subprocess.check_output(['ps','-p',str(child),'-o','args='],text=True)
     assert (str(directory/'hsm-retain') in args and str(custody) in args) if child_name=='collector' else ('kubectl' in args and a.context in args and namespace in args)
     os.kill(child,9);dependency=dependency_ready(child,child_name)
    passed('unexpected collector and witness-tunnel exits restart only verified owned children and retain custody continuity')
    if a.operations:
     collector_pid=dependency_ready()['children']['collector']
     args=subprocess.check_output(['ps','-p',str(collector_pid),'-o','args='],text=True)
     assert str(directory/'hsm-retain') in args and str(custody) in args
     os.kill(collector_pid,signal.SIGSTOP)
     try:
      time.sleep(7)
      stale=json.loads(lifecycle('health','--notify','--notification-backend','stdout','--json',expected=1).stdout)
      assert 'stale_evidence' in {x['code'] for x in stale['alerts']} and any(x['code']=='stale_evidence' and x['phase']=='active' for x in stale['events'])
      duplicate=json.loads(lifecycle('health','--notify','--notification-backend','stdout','--json',expected=1).stdout)
      assert not any(x['code']=='stale_evidence' and x['phase']=='active' for x in duplicate['events'])
     finally:os.kill(collector_pid,signal.SIGCONT)
     dependency_ready()
     for _ in range(60):
      recovered=lifecycle('health','--notify','--notification-backend','stdout','--json',expected=None)
      if recovered.returncode==0:break
      time.sleep(.3)
     else:raise RuntimeError('health recovery after paused collector deadline')
     assert any(x['code']=='stale_evidence' and x['phase']=='recovered' for x in json.loads(recovered.stdout)['events'])
     passed('hung owned collector emits stale/unavailable alerts once and recovery notifications follow resumed verified custody')
     original_collector_key=collector_key.read_bytes()
     collector_key.write_text('invalid-synthetic-collector-credential')
     try:
      for _ in range(60):
       denied=lifecycle('health','--notify','--notification-backend','stdout','--json',expected=None)
       if 'source_authentication' in {x['code'] for x in json.loads(denied.stdout)['alerts']}:break
       time.sleep(.3)
      else:raise RuntimeError('collector authentication health alert deadline')
      assert native_run('use')['verified']
     finally:collector_key.write_bytes(original_collector_key)
     dependency_ready()
     for _ in range(60):
      healthy=lifecycle('health','--notify','--notification-backend','stdout','--json',expected=None)
      if healthy.returncode==0:break
      time.sleep(.3)
     else:raise RuntimeError('collector credential recovery health deadline')
     passed('collector credential rejection is reported without granting cryptographic privileges or changing source policy; private access restoration recovers')
    kube('scale','deployment/witness','--replicas=0');kube('wait','--for=delete','pod','-l','app=witness','--timeout=90s')
    for _ in range(80):
     state=json.loads((state_dir/'dependency-state.json').read_text())
     if not state.get('ready'):break
     time.sleep(.3)
    else:raise RuntimeError('dependency outage was reported healthy')
    degraded=json.loads(lifecycle('status','--json',expected=1).stdout);assert degraded['state']=='degraded'
    assert json.loads(kube('get','deployment','witness','-o','json').stdout)['spec']['replicas']==0
    if a.operations:
     outage=json.loads(lifecycle('health','--notify','--notification-backend','stdout','--json',expected=1).stdout)
     assert 'witness_unavailable' in {x['code'] for x in outage['alerts']}
    kube('scale','deployment/witness','--replicas=1');kube('rollout','status','deployment/witness','--timeout=120s');dependency_ready()
    if a.operations:
     for _ in range(60):
      healthy=lifecycle('health','--notify','--notification-backend','stdout','--json',expected=None)
      if healthy.returncode==0:break
      time.sleep(.3)
     else:raise RuntimeError('witness recovery health deadline')
     assert any(x['code']=='witness_unavailable' and x['phase']=='recovered' for x in json.loads(healthy.stdout)['events'])
     passed('actual witness outage and recovery produce fixed-category notification events without raw private metadata')
    passed('witness outage makes readiness degrade without stream reset or automatic policy changes and recovery is observed')
    lifecycle('stop');assert json.loads(kube('get','deployment','hsm-lab','-o','json').stdout)['spec']['replicas']==0
    assert json.loads(kube('get','deployment','witness','-o','json').stdout)['spec']['replicas']==1
    assert json.loads(kube('get','pvc','hsm-data','-o','json').stdout)['metadata']['uid']==source_uid
    if a.launch_agent:
     agent_directory=directory/'launch-agent';agent_directory.mkdir(mode=0o700)
     agent=agent_directory/'qualification.plist';label='org.hsm-lab.qualification.'+secrets.token_hex(4)
     assert os.environ.get('KUBECONFIG'),'launch-agent qualification requires an isolated explicit kubeconfig'
     config=Path(os.environ['KUBECONFIG']);assert config.is_absolute();config.chmod(0o600)
     subprocess.run([sys.executable,str(ROOT/'scripts/prepare_startup.py'),'--output',str(agent),'--context',a.context,'--state-dir',str(state_dir),'--namespace',namespace,'--label',label,'--kubeconfig',str(config),'--bin-dir',str(directory),'--wait-seconds','10','--port',str(management_port)],check=True,capture_output=True)
     domain='gui/'+str(os.getuid());registered=False;attempted=False
     receipt['launch_agent_label']=label
     assert subprocess.run(['/bin/launchctl','print',domain+'/'+label],capture_output=True).returncode!=0,'Refuse an existing test label'
     try:
      attempted=True
      subprocess.run(['/bin/launchctl','bootstrap',domain,str(agent)],check=True,capture_output=True);registered=True
      deadline=time.monotonic()+360
      while time.monotonic()<deadline:
       job=subprocess.run(['/bin/launchctl','print',domain+'/'+label],capture_output=True,text=True,check=True)
       state=re.search(r'^\s*state = (.+)$',job.stdout,re.M);exit_code=re.search(r'^\s*last exit code = (\d+)$',job.stdout,re.M)
       if state and state.group(1)=='not running' and exit_code and int(exit_code.group(1))!=0:
        receipt['launch_agent_exit_code']=int(exit_code.group(1))
        log=(agent_directory/'boot.stderr.log').read_text()[-4096:]
        receipt['launch_agent_error_category']='unmanaged_listener' if 'Port is occupied by an unmanaged listener' in log else 'startup_failed'
        line=next((line for line in log.splitlines() if line.startswith('HSM Lab: ')),'No bounded startup message; inspect launch diagnostics')
        line=re.sub(r'https?://\S+','<endpoint>',line);line=re.sub(r'/\S+','<path>',line);line=re.sub(r'\b[0-9a-fA-F]{32,}\b','<identifier>',line)
        receipt['launch_agent_error_message']=line[:512]
        raise RuntimeError('Temporary startup job exited before fixture readiness; bounded diagnostics recorded')
       status=lifecycle('status','--json',expected=None,timeout=90)
       if status.returncode==0 and json.loads(status.stdout).get('dependencies',{}).get('ready'):break
       time.sleep(.5)
      else:raise RuntimeError('temporary login-agent execution deadline')
      dependency_ready();assert native_run('use')['verified']
      for _ in range(40):
       completed=subprocess.run(['/bin/launchctl','print',domain+'/'+label],capture_output=True,text=True,check=True)
       state=re.search(r'^\s*state = (.+)$',completed.stdout,re.M);exit_code=re.search(r'^\s*last exit code = (\d+)$',completed.stdout,re.M)
       if state and state.group(1)=='not running':
        assert exit_code and int(exit_code.group(1))==0,'One-shot job did not complete successfully'
        break
       time.sleep(.25)
      else:raise RuntimeError('One-shot startup job did not finish within completion budget')
      time.sleep(1)
      post_job=json.loads(lifecycle('status','--json').stdout);assert post_job['supervisor_owned'] and post_job['dependencies']['ready']
      assert json.loads(lifecycle('health','--json').stdout)['ready'] and native_run('use')['verified']
      receipt['launch_agent_exit_code']=0;receipt['launch_agent_normal_exit_verified']=True;receipt['post_job_supervision_ready']=True
      receipt['launch_agent_submission_verified']=True;receipt['actual_logout_reboot_verified']=False
      passed('temporary per-user macOS launch-agent starts only synthetic dependencies; actual logout/reboot remains unverified')
     finally:
      if attempted:
       if subprocess.run(['/bin/launchctl','print',domain+'/'+label],capture_output=True).returncode==0:subprocess.run(['/bin/launchctl','bootout',domain+'/'+label],check=True,capture_output=True)
       assert subprocess.run(['/bin/launchctl','print',domain+'/'+label],capture_output=True).returncode!=0,'Temporary job remains registered'
       receipt['launch_agent_unloaded']=True
     # An explicit stop still remains stopped after the one-shot job is unloaded.
     lifecycle('stop');time.sleep(1)
     assert json.loads(kube('get','deployment','hsm-lab','-o','json').stdout)['spec']['replicas']==0
    lifecycle('boot','--wait-seconds','10',timeout=360);dependency_ready();assert native_run('use')['verified']
    assert json.loads(kube('get','pvc','witness-data','-o','json').stdout)['metadata']['uid']==witness_uid
    passed('stop preserves witness and both PVCs; boot resumes existing keys and PINs with dependency supervision')
    if a.operations:
     notification=json.loads(lifecycle('health','--test-notification','--notify','--notification-backend','stdout','--json').stdout)
     assert notification['notification_attempt']['accepted'] and notification['human_delivery_confirmed'] is False
     receipt['desktop_delivery_confirmed']=False;receipt.setdefault('actual_logout_reboot_verified',False)
     passed('notification test explicitly reports backend submission rather than human delivery; working-lab enrollment remains untouched')
    lifecycle('stop','--website-only');supervision_cleanup=False
   receipt['images']={}
   for name in ('hsm-lab','witness'):
    pod=json.loads(kube('get','pods','-l','app='+name,'-o','json').stdout)['items'][0];receipt['images'][name]=[{'name':c['name'],'image_id':c.get('imageID')} for c in pod['status']['containerStatuses']]
   receipt['source_inventory']={str(path.relative_to(ROOT)):hashlib.sha256(path.read_bytes()).hexdigest() for path in [ROOT/'Dockerfile',ROOT/'cmd/hsm-server/main.go',ROOT/'cmd/hsm-witness/main.go',ROOT/'cmd/hsm-audit/main.go',ROOT/'cmd/hsmctl/audit.go',ROOT/'internal/control/store.go',ROOT/'internal/control/recovery.go',ROOT/'internal/control/audit_adoption.go',ROOT/'internal/control/audit_platform.go',ROOT/'cmd/hsm-server/audit_commands.go',ROOT/'internal/control/platform.go',ROOT/'internal/control/platform_restore.go',ROOT/'internal/control/audit_adoption_test.go',ROOT/'scripts/lab.py',ROOT/'scripts/operations.py',ROOT/'scripts/health_check.py',ROOT/'scripts/prepare_startup.py',ROOT/'cmd/hsmctl/main.go',ROOT/'cmd/hsmctl/scanner.go',*sorted((ROOT/'internal/control').glob('scanner*.go')),ROOT/'clients/hsm-probe/client.go',ROOT/'clients/hsm-probe/main.go',ROOT/'cmd/hsm-retain/main.go',*sorted((ROOT/'internal/auditretention').glob('*.go')),ROOT/'internal/auditlog/page.go',ROOT/'go.mod',ROOT/'go.sum',ROOT/'internal/control/policy.go',ROOT/'internal/control/audit_trail.go',ROOT/'internal/control/audit_http.go',*sorted((ROOT/'internal/auditlog').glob('*.go')),*sorted((ROOT/'internal/auditwitness').glob('*.go')),ROOT/'tests/qualify_audit.py',ROOT/'tests/audit_native.py',ROOT/'tests/tls_rotation.py',ROOT/'tests/stateful_qualification.py',ROOT/'tests/stateful_native.py',ROOT/'internal/control/stateful.go',ROOT/'gateway/HSMStateful.h',ROOT/'gateway/HSMStatefulGenerate.inc',ROOT/'gateway/hbs_crypto.cpp',ROOT/'scripts/patch_softhsm_stateful.py']};receipt['source_base']=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip();receipt['working_tree_dirty']=bool(subprocess.check_output(['git','status','--porcelain'],cwd=ROOT));receipt['verdict']='PASS'
  except Exception as error:
   receipt['failure']=str(error) if type(error) is RuntimeError else type(error).__name__
   if a.stateful and owned:
    diagnostic=kube('logs','deployment/hsm-lab','-c','hsm','--tail=80',check=False).stdout.decode(errors='replace')
    receipt['stateful_backend_errors']=[line[:160] for line in diagnostic.splitlines() if line.startswith('HSM HBS ')]
   if a.scanner and owned:
    receipt['forward_process_exit_codes']=[process.poll() for process in forwards]
    try:
     pod=json.loads(kube('get','pods','-l','app=hsm-lab','-o','json').stdout)['items'][0]
     receipt['pod_state']=[{'container':c['name'],'restarts':c.get('restartCount'),'last_exit_code':c.get('lastState',{}).get('terminated',{}).get('exitCode')} for c in pod.get('status',{}).get('containerStatuses',[])]
     receipt['scanner_runtime']=api(admin,'GET','scanners/runtime')
    except Exception:pass
   if isinstance(error,urllib.error.URLError):
    reason=error.reason;receipt['transport_failure']={'type':type(reason).__name__,'errno':getattr(reason,'errno',None),'verify_code':getattr(reason,'verify_code',None),'verify_message':getattr(reason,'verify_message',None)}
  finally:
   if supervision_cleanup:
    subprocess.run([str(ROOT/'scripts/labctl'),'stop','--context',a.context,'--port',str(management_port),'--website-only'],env=supervision_env,capture_output=True,timeout=90)
   for process in retainers:
    if process.poll() is None:process.terminate();process.wait(timeout=15)
   if retention_state and retention_state['data'].exists():retention_state['data'].chmod(0o700)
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
