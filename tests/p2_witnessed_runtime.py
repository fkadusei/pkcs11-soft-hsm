"""Owned-namespace P2 witnessed recovery over real PKCS#11 objects."""
import base64
import copy
import json
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def qualify(kube,base,namespace,images,admin,users,token,pin,keys,body,before,native_program,passed,sensitive):
    """Never accepts a working namespace, archive, PIN file or witness identity."""
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    forwards=[]
    def create(value):kube('create','-f','-',stdin=json.dumps(value).encode())
    def command(*args,body=None,check=True):
        p=subprocess.run(base+list(args),input=body,capture_output=True,timeout=180)
        if check and p.returncode:raise RuntimeError('owned Kubernetes '+args[0]+' failed; private output suppressed')
        return p
    def api(url,secret,method,path,body=None,expected=200):
        request=urllib.request.Request(url+'/api/v1/'+path,data=json.dumps(body).encode() if body is not None else None,method=method,headers={'Authorization':'Bearer '+secret,'Content-Type':'application/json'})
        try:response=opener.open(request,timeout=90)
        except urllib.error.HTTPError as error:response=error
        with response:code=response.code;raw=response.read()
        if code!=expected:raise RuntimeError('owned P2 API '+method+' '+path.split('/')[0]+' status mismatch; body suppressed')
        return json.loads(raw) if expected<400 and raw else None
    def connect(deployment):
        with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        p=subprocess.Popen(base+['port-forward','--address','127.0.0.1','service/'+deployment,f'{port}:8080'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);forwards.append(p)
        url=f'http://127.0.0.1:{port}'
        for _ in range(100):
            try:
                with opener.open(url+'/healthz',timeout=1) as result:
                    if result.status==200:return url
            except OSError:pass
            time.sleep(.2)
        raise RuntimeError('owned recovered P2 endpoint not ready')
    def native(deployment,value,expect=True):
        p=command('exec','-i','deployment/'+deployment,'-c','client','--','python3','-c',native_program,body=(json.dumps(value)+'\n').encode(),check=False)
        if (p.returncode==0)!=expect:raise RuntimeError('owned native P2 authority result differs; private output suppressed')
        return p
    def offline(*args,expect=True):
        p=command('exec','offline-p2','-c','hsm','--','hsm-server',*args,check=False)
        if (p.returncode==0)!=expect:raise RuntimeError('owned offline P2 '+args[0]+' result differs; private output suppressed')
        return p
    def negative(label,arguments):
        target='/restored/rejected-'+label;credential='/recovery/rejected-'+label+'.key'
        result=offline('platform-restore','--archive',arguments.get('archive','/recovery/platform.age'),'--identity-file','/recovery/identity.key','--audit-journal',arguments.get('journal','/recovery/current.jsonl'),'--target-dir',target,'--administrator','key-admin','--credential-output',credential,'--witness-config',arguments.get('config','/run/witness/config.json'),'--partition','alpha','--partition-uid',arguments.get('uid',partition_uid),'--confirm','RESTORE_PLATFORM',expect=False)
        if result.returncode==0:raise RuntimeError('unsafe P2 recovery accepted: '+label)
        command('exec','offline-p2','-c','inspector','--','python3','-c','import sys;from pathlib import Path;assert not Path(sys.argv[1]).exists() and not Path(sys.argv[2]).exists()',target,credential)
    def trust_patch(name):
        return {'spec':{'template':{'spec':{'initContainers':[{'name':'prepare-witness','image':images['hsm'],'imagePullPolicy':'Never','command':['sh','-c'],'args':['umask 077; cp /bootstrap/config.json /bootstrap/writer.key /bootstrap/ca.pem /run/witness/; chmod 600 /run/witness/*'],'securityContext':secure,'volumeMounts':[{'name':'witness-secret','mountPath':'/bootstrap','readOnly':True},{'name':'witness-config','mountPath':'/run/witness'}]}],'containers':[{'name':'hsm','env':[{'name':'HSM_AUDIT_WITNESS_CONFIG','value':'/run/witness/config.json'}],'volumeMounts':[{'name':'witness-config','mountPath':'/run/witness'}]}],'volumes':[{'name':'witness-secret','secret':{'secretName':'p2-writer','defaultMode':0o440}},{'name':'witness-config','emptyDir':{'medium':'Memory'}}]}}}}
    def egress(name):
        return {'apiVersion':'networking.k8s.io/v1','kind':'NetworkPolicy','metadata':{'name':name},'spec':{'podSelector':{'matchLabels':{'app':name}},'policyTypes':['Ingress','Egress'],'ingress':[],'egress':[{'to':[{'podSelector':{'matchLabels':{'app':'p2-witness'}}}],'ports':[{'protocol':'TCP','port':8443}]},{'to':[{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'kube-system'}},'podSelector':{'matchLabels':{'k8s-app':'kube-dns'}}}],'ports':[{'protocol':'UDP','port':53},{'protocol':'TCP','port':53}]}]}}
    secure={'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'capabilities':{'drop':['ALL']}}
    podsec={'runAsNonRoot':True,'runAsUser':10001,'runAsGroup':10001,'fsGroup':10001,'seccompProfile':{'type':'RuntimeDefault'}}
    try:
        with tempfile.TemporaryDirectory(prefix='p2-witnessed-') as temp:
            d=Path(temp);d.chmod(0o700)
            witness_bin=d/'hsm-witness'
            subprocess.run(['go','build','-trimpath','-o',str(witness_bin),'./cmd/hsm-witness'],cwd=ROOT,capture_output=True,check=True,timeout=180)
            identity=d/'identity';subprocess.run([str(witness_bin),'init','--directory',str(identity)],capture_output=True,check=True,timeout=20)
            stream=(identity/'stream.id').read_text().strip();public=(identity/'public.key').read_text().strip()
            cert,keyfile=d/'witness.crt',d/'witness.key'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(keyfile),'-out',str(cert),'-days','2','-subj','/CN=p2-witness','-addext',f'subjectAltName=DNS:p2-witness,DNS:p2-witness.{namespace}.svc,IP:127.0.0.1'],capture_output=True,check=True,timeout=30)
            cfg={'url':'https://p2-witness:8443','stream':stream,'public_key':public,'credential_file':'/run/witness/writer.key','ca_file':'/run/witness/ca.pem','timeout_ms':1500}
            def secret(name,files):create({'apiVersion':'v1','kind':'Secret','metadata':{'name':name},'type':'Opaque','data':{n:base64.b64encode(value).decode() for n,value in files.items()}})
            secret('p2-witness-identity',{**{n:(identity/n).read_bytes() for n in ('signing.seed','reader.key','writer.key','public.key','stream.id')},'tls.crt':cert.read_bytes(),'tls.key':keyfile.read_bytes()})
            secret('p2-writer',{'config.json':json.dumps(cfg).encode(),'writer.key':(identity/'writer.key').read_bytes(),'ca.pem':cert.read_bytes()})
            for name in ('p2-witness','p2-custody','p2-recovered'):
                create({'apiVersion':'v1','kind':'PersistentVolumeClaim','metadata':{'name':name},'spec':{'accessModes':['ReadWriteOnce'],'resources':{'requests':{'storage':'256Mi'}}}})
            init={'name':'init','image':images['witness'],'imagePullPolicy':'Never','command':['sh','-c'],'args':['umask 077; mkdir -p /state/identity; for n in signing.seed reader.key writer.key public.key stream.id; do test -e /state/identity/$n || cp /bootstrap/$n /state/identity/$n; done; chmod 600 /state/identity/*'],'securityContext':secure,'volumeMounts':[{'name':'data','mountPath':'/state'},{'name':'bootstrap','mountPath':'/bootstrap','readOnly':True}]}
            witness={'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':'p2-witness'},'spec':{'replicas':1,'strategy':{'type':'Recreate'},'selector':{'matchLabels':{'app':'p2-witness'}},'template':{'metadata':{'labels':{'app':'p2-witness'}},'spec':{'automountServiceAccountToken':False,'securityContext':podsec,'initContainers':[init],'containers':[{'name':'witness','image':images['witness'],'imagePullPolicy':'Never','args':['serve','--directory','/state/identity','--listen',':8443','--tls-cert','/bootstrap/tls.crt','--tls-key','/bootstrap/tls.key'],'securityContext':secure,'volumeMounts':[{'name':'data','mountPath':'/state'},{'name':'bootstrap','mountPath':'/bootstrap','readOnly':True}],'readinessProbe':{'tcpSocket':{'port':8443},'periodSeconds':1}}],'volumes':[{'name':'data','persistentVolumeClaim':{'claimName':'p2-witness'}},{'name':'bootstrap','secret':{'secretName':'p2-witness-identity','defaultMode':0o440}}]}}}}
            create(witness);create({'apiVersion':'v1','kind':'Service','metadata':{'name':'p2-witness'},'spec':{'selector':{'app':'p2-witness'},'ports':[{'port':8443,'targetPort':8443}]}})
            kube('rollout','status','deployment/p2-witness','--timeout=120s')
            kube('scale','deployment/hsm-p1-alpha','--replicas=0');kube('wait','--for=delete','pod','-l','app=hsm-p1-alpha','--timeout=120s')
            mounts=[{'name':'data','mountPath':'/data'},{'name':'custody','mountPath':'/recovery'},{'name':'target','mountPath':'/restored'},{'name':'trust','mountPath':'/bootstrap','readOnly':True},{'name':'config','mountPath':'/run/witness'},{'name':'tmp','mountPath':'/tmp'}]
            prep={'name':'prepare-trust','image':images['hsm'],'imagePullPolicy':'Never','command':['sh','-c'],'args':['umask 077; cp /bootstrap/config.json /bootstrap/writer.key /bootstrap/ca.pem /run/witness/; chmod 600 /run/witness/*'],'securityContext':secure,'volumeMounts':mounts}
            helper={'apiVersion':'v1','kind':'Pod','metadata':{'name':'offline-p2'},'spec':{'automountServiceAccountToken':False,'securityContext':podsec,'initContainers':[prep],'containers':[{'name':'hsm','image':images['hsm'],'imagePullPolicy':'Never','command':['sleep','infinity'],'securityContext':secure,'volumeMounts':mounts},{'name':'inspector','image':images['client'],'imagePullPolicy':'Never','command':['sleep','infinity'],'securityContext':secure,'volumeMounts':mounts}],'volumes':[{'name':'data','persistentVolumeClaim':{'claimName':'hsm-p1-alpha'}},{'name':'custody','persistentVolumeClaim':{'claimName':'p2-custody'}},{'name':'target','persistentVolumeClaim':{'claimName':'p2-recovered'}},{'name':'trust','secret':{'secretName':'p2-writer','defaultMode':0o440}},{'name':'config','emptyDir':{'medium':'Memory'}},{'name':'tmp','emptyDir':{'medium':'Memory'}}]}}
            create(helper);kube('wait','--for=condition=Ready','pod/offline-p2','--timeout=120s')
            offline('audit-inspect','--data-dir','/data','--witness-config','/run/witness/config.json','--output','/recovery/enrollment.json')
            plan=json.loads(kube('exec','offline-p2','-c','inspector','--','cat','/recovery/enrollment.json'))
            if plan['version']!=3 or plan['key_policy']!='sign-only-v1' or plan['partition']!='alpha' or plan['applications']!=['signer','other']:
                raise RuntimeError('reviewed P2 enrollment plan lacks immutable mode, realm or application set')
            partition_uid=plan['partition_uid']
            offline('audit-enroll','--data-dir','/data','--witness-config','/run/witness/config.json','--plan-file','/recovery/enrollment.json','--output','/recovery/enrolled.json','--confirm','ENROLL_WITNESSED_AUDIT')
            kube('patch','deployment','hsm-p1-alpha','--type=strategic','-p',json.dumps(trust_patch('hsm-p1-alpha')))
            kube('patch','networkpolicy','hsm-p1-alpha','--type=merge','-p',json.dumps({'spec':{'egress':egress('hsm-p1-alpha')['spec']['egress']}}))
            kube('scale','deployment/hsm-p1-alpha','--replicas=1');kube('rollout','status','deployment/hsm-p1-alpha','--timeout=120s')
            source_url=connect('hsm-p1-alpha')
            api(source_url,admin,'POST','applications',{'name':'signer','ttl_seconds':3600},201)
            native('hsm-p1-alpha',body)
            if api(source_url,admin,'GET','audit/integrity')['integrity']!='verified':raise RuntimeError('P2 witness binding not verified')
            passed('reviewed P2 enrollment binds mode, immutable realm and application set; existing RSA/ML-DSA keys sign after fresh native admission')
            kube('scale','deployment/hsm-p1-alpha','--replicas=0');kube('wait','--for=delete','pod','-l','app=hsm-p1-alpha','--timeout=120s')
            recipient=kube('exec','offline-p2','-c','inspector','--','hsmctl','recovery-key','/recovery/identity.key').decode().strip()
            manifest=json.loads(offline('platform-backup','--data-dir','/data','--recipient',recipient,'--output','/recovery/platform.age','--witness-config','/run/witness/config.json','--journal-output','/recovery/backup.jsonl').stdout)
            if manifest['format']!=2 or manifest['key_policy']!='sign-only-v1' or manifest['partition_uid']!=partition_uid:raise RuntimeError('P2 snapshot scope not retained')
            kube('scale','deployment/hsm-p1-alpha','--replicas=1');kube('rollout','status','deployment/hsm-p1-alpha','--timeout=120s')
            source_url=connect('hsm-p1-alpha');api(source_url,admin,'POST','applications',{'name':'signer','ttl_seconds':3600},201)
            native('hsm-p1-alpha',body)
            api(source_url,users['alice'],'DELETE',f'key-policy/keys/{keys["rsa"]}/grants/signer')
            api(source_url,users['alice'],'PUT',f'key-policy/keys/{keys["rsa"]}/grants/signer',{'ttl_seconds':3600})
            native('hsm-p1-alpha',body)
            passed('post-snapshot P2 signing and grant changes advance the original witnessed journal without changing the encrypted key snapshot')
            kube('scale','deployment/hsm-p1-alpha','--replicas=0');kube('wait','--for=delete','pod','-l','app=hsm-p1-alpha','--timeout=120s')
            offline('audit-export','--data-dir','/data','--output','/recovery/current.jsonl','--witness-config','/run/witness/config.json')
            kube('exec','offline-p2','-c','inspector','--','hsm-audit','--witness-config','/run/witness/config.json','--input','/recovery/current.jsonl')
            negative('wrong-uid',{'uid':'0'*64})
            negative('stale-journal',{'journal':'/recovery/backup.jsonl'})
            bad="from pathlib import Path;c=bytearray(Path('/recovery/platform.age').read_bytes());c[-1]^=1;Path('/recovery/corrupt.age').write_bytes(c)"
            kube('exec','offline-p2','-c','inspector','--','python3','-c',bad)
            negative('corrupt-archive',{'archive':'/recovery/corrupt.age'})
            passed('wrong realm UID, stale journal and corrupt ciphertext reject without publishing recovered storage or access')
            restored=json.loads(offline('platform-restore','--archive','/recovery/platform.age','--identity-file','/recovery/identity.key','--audit-journal','/recovery/current.jsonl','--target-dir','/restored/instance','--administrator','key-admin','--credential-output','/recovery/restored-admin.key','--witness-config','/run/witness/config.json','--partition','alpha','--partition-uid',partition_uid,'--confirm','RESTORE_PLATFORM').stdout)
            if restored['key_policy']!='sign-only-v1' or restored['partition_uid']!=partition_uid or not restored['grants_revoked']:raise RuntimeError('P2 recovery receipt lacks original authority binding')
            old=offline('audit-export','--data-dir','/data','--output','/recovery/old-source.jsonl','--witness-config','/run/witness/config.json',expect=False)
            if old.returncode==0:raise RuntimeError('older P2 source writer was not fenced')
            new_admin=kube('exec','offline-p2','-c','inspector','--','cat','/recovery/restored-admin.key').decode().strip();sensitive.append(new_admin)
            passed('complete original journal restores snapshot registry and per-key attribution while fencing the older writer')
            original=json.loads(kube('get','deployment','hsm-p1-alpha','-o','json'))
            recovered=copy.deepcopy(original);recovered['metadata']={'name':'recovered-p2'};recovered.pop('status',None)
            recovered['spec']['replicas']=1;recovered['spec']['selector']['matchLabels']={'app':'recovered-p2'};recovered['spec']['template']['metadata']['labels']={'app':'recovered-p2'}
            pod=recovered['spec']['template']['spec'];next(v for v in pod['volumes'] if v['name']=='data')['persistentVolumeClaim']['claimName']='p2-recovered'
            pod['containers'][0]['env'].append({'name':'HSM_DATA','value':'/data/instance'})
            create(recovered);create({'apiVersion':'v1','kind':'Service','metadata':{'name':'recovered-p2'},'spec':{'selector':{'app':'recovered-p2'},'ports':[{'port':8080,'targetPort':8080}]}});create(egress('recovered-p2'))
            kube('rollout','status','deployment/recovered-p2','--timeout=120s');url=connect('recovered-p2')
            api(url,admin,'GET','me',expected=401)
            api(url,users['alice'],'GET','me',expected=401)
            api(url,new_admin,'PUT','partition/members/key-admin',{'ttl_seconds':86400})
            after={k['id']:(k['object_id'],k['public_fingerprint'],k['state']) for k in api(url,new_admin,'GET','key-policy/keys')}
            if after!=before:raise RuntimeError('recovered logical key identity, binding or retirement changed')
            grants=api(url,new_admin,'GET',f'key-policy/keys/{keys["rsa"]}/grants')
            if not grants or any(g['state']=='active' for g in grants):raise RuntimeError('archived signing grant revived')
            issue=api(url,new_admin,'POST','identities/alice/credentials/recover',{'ttl_seconds':3600},201)
            new_alice=issue['credential'];sensitive.append(new_alice)
            api(url,new_alice,'POST','credentials/activate',{'issue_id':issue['issue_id']})
            api(url,new_admin,'PUT','partition/members/alice',{'ttl_seconds':86400})
            api(url,new_admin,'PUT','partition/assignments/signer',{'owner':'alice','ttl_seconds':86400})
            api(url,new_admin,'POST','applications',{'name':'signer','ttl_seconds':3600},201)
            native('recovered-p2',{'token':token,'pin':pin,'visible':[]})
            native('recovered-p2',body,expect=False)
            passed('archived credentials, membership and grants deny access until the original owner is recovered and freshly admitted')
            api(url,new_admin,'PUT',f'key-policy/keys/{keys["rsa"]}/grants/signer',{'ttl_seconds':3600})
            api(url,new_admin,'PUT',f'key-policy/keys/{keys["mldsa"]}/grants/signer',{'ttl_seconds':3600})
            native('recovered-p2',body)
            events=api(url,new_admin,'GET','audit')
            if not any(e.get('logical_key_id')==keys['rsa'] for e in events):raise RuntimeError('recovered per-key audit attribution missing')
            if any(value in json.dumps(events) for value in sensitive):raise RuntimeError('secret reached recovered P2 audit')
            export=urllib.request.Request(url+'/api/v1/audit/export',headers={'Authorization':'Bearer '+new_admin})
            with opener.open(export,timeout=90) as response:records=[json.loads(line) for line in response.read().splitlines()]
            if not any(r.get('event',{}).get('logical_key_id')==keys['rsa'] and len(r['event'].get('logical_key_epoch',''))==64 for r in records):
                raise RuntimeError('signed P2 grant epoch missing from recovered journal')
            if api(url,new_admin,'GET','audit/integrity')['integrity']!='verified':raise RuntimeError('recovered P2 witness history unavailable')
            passed('fresh explicit key grants restore independently verified RSA/ML-DSA signing, per-key attribution and signed grant epochs')
    finally:
        for p in forwards:
            if p.poll() is None:
                p.terminate();p.wait(timeout=10)
