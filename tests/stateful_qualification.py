"""Real native/management proofs scoped to the caller's owned fixture namespace."""
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import secrets
import select
import subprocess
import time

ROOT=Path(__file__).resolve().parents[1]
PARAMETERS={'LMS':'SHA256-M32-H5-W8','XMSS':'XMSS-SHA2_10_256'}

class Qualification:
    def __init__(self,kube,base,api,token,pin,receipt,passed):
        self.kube,self.base,self.api,self.token,self.pin,self.receipt,self.passed=kube,base,api,token,pin,receipt,passed
        self.program=(ROOT/'tests/stateful_native.py').read_text()
        self.keys={};self.indices={};self.public={};self.last={}

    def native(self,action,algorithm,key=None,parallel=False):
        body={'action':action,'algorithm':algorithm,'token':self.token,'pin':self.pin,'parallel':parallel}
        if key:body['id']=key
        p=self.kube('exec','-i','deployment/hsm-lab','-c','client','--','python3','-c',self.program,body=(json.dumps(body)+'\n').encode(),check=False,timeout=180)
        try:result=json.loads(p.stdout.splitlines()[-1])
        except (ValueError,IndexError):raise RuntimeError('stateful native result missing; sensitive output suppressed') from None
        if p.returncode:raise RuntimeError('stateful native '+str(result.get('phase'))+' failed: '+str(result.get('failure'))+' RV '+str(result.get('rv'))+' line '+str(result.get('line')))
        return result

    def track(self,result):
        key=result['id'];pub=result['public_key'];indices=self.indices.setdefault(key,set())
        if key in self.public and self.public[key]!=pub:raise RuntimeError('protected stateful public identity changed')
        self.public[key]=pub
        for index in result.get('indices',[]):
            if index in indices:raise RuntimeError('stateful signature index was reused')
            indices.add(index)
        self.last[key]=result
        if result.get('signature'):self.reference(result)
        return result

    def reference(self,result):
        # Only public material enters the independent verifier, over stdin.
        program="""import base64,json,subprocess,sys,tempfile
from pathlib import Path
r=json.load(sys.stdin)
with tempfile.TemporaryDirectory() as d:
 p=Path(d);pub=base64.b64decode(r['public_key']);sig=base64.b64decode(r['signature']);msg=base64.b64decode(r['message'])
 binary='/opt/tests/reference/'+('lms' if r['algorithm']=='LMS' else 'xmss')+'-reference-verify'
 for name,b in [('public',pub),('signature',sig),('message',msg)]: (p/name).write_bytes(b)
 args=[binary,str(p/'public'),str(p/'signature'),str(p/'message')]
 assert subprocess.run(args,capture_output=True,timeout=20).returncode==0
 (p/'message').write_bytes(bytes([msg[0]^1])+msg[1:]);assert subprocess.run(args,capture_output=True,timeout=20).returncode!=0
 (p/'message').write_bytes(msg);(p/'signature').write_bytes(bytes([sig[0]^1])+sig[1:]);assert subprocess.run(args,capture_output=True,timeout=20).returncode!=0
print('independent reference verification PASS')
"""
        p=self.kube('exec','-i','deployment/hsm-lab','-c','client','--','python3','-c',program,body=json.dumps(result).encode(),check=False)
        if p.returncode:raise RuntimeError('independent RFC reference verification failed; public diagnostics suppressed')

    def prepare(self,admin,auditor,operator,reconnect,native_classical,pause_source):
        self.receipt['stateful_phase']='profile-policy'
        policy=self.api(admin,'GET','policy');policy['mechanisms']=sorted(set(policy['mechanisms']+[0x4032,0x4033,0x4034,0x4036]))
        self.api(admin,'PUT','policy',policy)
        self.kube('set','env','deployment/hsm-lab','HSM_STATEFUL=stateful-hbs-v1')
        self.kube('rollout','status','deployment/hsm-lab','--timeout=120s');reconnect()
        assert 'stateful-hbs-v1' in self.api(admin,'GET','status')['crypto_extensions']
        assert native_classical('use')['verified']
        self.passed('opt-in witnessed HBS profile preserves the existing protected RSA key and PIN; stateful index authority has no local-mode fallback')
        for algorithm in ('LMS','XMSS'):
            self.receipt['stateful_phase']='generation-'+algorithm
            result=self.api(admin,'POST',f'tokens/{self.token}/keys',{'pin':self.pin,'label':'managed-'+algorithm,'algorithm':algorithm,'parameter_set':PARAMETERS[algorithm]})
            self.keys[algorithm]=result['id']
            inspected=self.track(self.native('inspect',algorithm,result['id']))
            assert inspected['before']==(32 if algorithm=='LMS' else 1024)
            native=self.track(self.native('generate',algorithm));self.keys['native-'+algorithm]=native['id']
            self.track(self.native('use',algorithm,result['id']))
            self.track(self.native('use',algorithm,native['id']))
        self.passed('management and socket-only PKCS#11 generate LMS/HSS level-1 and XMSS keys; native and independent RFC reference verifiers accept signatures and reject changed messages/signatures')
        self.passed('repeated size queries and too-small buffers consume no indices; private values and seeds are never disclosed')
        self.receipt['stateful_phase']='concurrency'
        for algorithm in ('LMS','XMSS'):
            key=self.keys[algorithm];before=self.native('inspect',algorithm,key)['before']
            for _ in range(3):
                with ThreadPoolExecutor(max_workers=3) as executor:
                    futures=[executor.submit(self.native,'use',algorithm,key,True) for _ in range(3)]
                    results=[f.result() for f in futures]
                for result in results:self.track(result)
            assert self.native('inspect',algorithm,key)['before']==before-9
        self.receipt['stateful_concurrency']={'rounds_per_algorithm':3,'clients_per_round':3,'signatures_per_algorithm':9}
        self.passed('three rounds of three independent native client processes obtain unique indices under concurrent signing and consume exactly one permitted index per returned signature')
        self.receipt['stateful_phase']='negative-cases'
        for algorithm in ('LMS','XMSS'):
            self.native('mutations',algorithm,self.keys[algorithm])
            for extra in [{'extractable':True},{'bits':256},{'parameter_set':'unsupported'}]:
                self.api(admin,'POST',f'tokens/{self.token}/keys',{'pin':self.pin,'label':'denied-'+algorithm,'algorithm':algorithm,**extra},expected=422)
        self.passed('invalid management stateful parameters, extractable generation, private copying and weakening attributes reject without changing signing budgets')
        permissive={**policy,'allow_import':True,'allow_extractable':True}
        self.api(admin,'PUT','policy',permissive)
        try:
            for algorithm in ('LMS','XMSS'):assert self.native('protocol',algorithm,self.keys[algorithm])['protocol_denials']
        finally:self.api(admin,'PUT','policy',policy)
        self.passed('native invalid handles and mechanism parameters reject through the RPC transport; explicit lab import/extract policy cannot enable stateful private import or weaken key protection')
        self.receipt['stateful_phase']='inventory'
        self.inventory(admin)
        self.passed('authenticated key inventory reports readable LMS/XMSS names, exact parameter sets, immutable protected attributes and current remaining-signature budgets')
        self.budget_rotation(admin,auditor,operator)
        self.receipt['stateful_phase']='exhaustion'
        exhausted=self.track(self.native('exhaust','LMS',self.keys['native-LMS']));assert exhausted['exhaustion_rejected'] and exhausted['after']==0
        rotated=self.track(self.native('generate','LMS'));assert rotated['public_key']!=exhausted['public_key']
        self.track(self.native('use','LMS',rotated['id']))
        self.passed('all LMS leaf indices exhaust once; exhausted keys cannot sign and rotation creates a different protected key with an independent fresh budget')
        self.crash(reconnect,pause_source)
        self.receipt['stateful_scope']={'profiles':PARAMETERS,'native_single_part_only':True,'source_recovery_requires_surviving_original_authority':True,'authority_loss_requires_key_replacement':True,'independent_verifiers':['Cisco hash-sigs 77688282cbfc0070f5355efeae8d2ea2f57b9168','RFC 8391 xmss-reference 171ccbd26f098542a67eb5d2b128281c80bd71a6']}

    def budget_rotation(self,admin,auditor,operator):
        self.receipt['stateful_phase']='budget-and-planned-rotation'
        path='stateful/budgets'
        initial=self.api(auditor,'GET',path)
        assert initial['enabled'] and initial['policy']=={'lms_warning':8,'lms_critical':4,'xmss_warning':128,'xmss_critical':64}
        assert initial['attention']==0 and len(initial['keys'])>=4
        cli=self.kube('exec','-i','deployment/hsm-lab','-c','client','--','hsmctl','--url','http://127.0.0.1:8080','--token-stdin','request','GET','/api/v1/stateful/budgets',body=(admin+'\n').encode(),check=False)
        if cli.returncode or not json.loads(cli.stdout)['enabled']:raise RuntimeError('documented hsmctl budget request failed; private output suppressed')
        self.api(operator,'PUT',path+'/policy',initial['policy'],expected=403)
        policy={'lms_warning':31,'lms_critical':30,'xmss_warning':1023,'xmss_critical':1022}
        self.api(admin,'PUT',path+'/policy',policy)
        self.api(admin,'PUT',path+'/policy',{**policy,'lms_warning':32},expected=422)
        assert self.api(auditor,'GET',path)['policy']==policy
        self.passed('read roles and hsmctl see verified signing budgets without PINs; only administrators set bounded thresholds and invalid policy is rejected')
        for algorithm in ('LMS','XMSS'):
            old=self.track(self.native('generate',algorithm));key=old['id'];authority=old['authority_id']
            def row():
                report=self.api(auditor,'GET',path)
                return next(k for k in report['keys'] if k['id']==authority)
            assert row()['state']=='healthy' and row()['remaining_signatures']==old['capacity']
            first=self.track(self.native('use',algorithm,key));assert row()['state']=='warning'
            second=self.use_example(algorithm,key)
            assert second['remaining']==old['capacity']-2 and second['independently_verified'] and second['authority_id']==authority
            if second['signature_index'] in self.indices[key]:raise RuntimeError('existing-key example reused an index')
            self.indices[key].add(second['signature_index'])
            assert row()['state']=='critical'
            replacement=self.track(self.rotate_example(algorithm,key));assert replacement['public_key']!=old['public_key'] and replacement['cutover_pending'] and replacement['old_authority_id']==authority
            self.reject_cross_key(first,replacement)
            self.api(admin,'POST',f'tokens/{self.token}/keys/{key}/destroy',{'pin':self.pin,'confirm':key})
            assert row()['state']=='retired' and row()['remaining_signatures']==0
            try:self.native('inspect',algorithm,key)
            except RuntimeError:pass
            else:raise RuntimeError('old key still available after planned cutover')
            self.track(self.native('use',algorithm,replacement['id']))
            self.keys['rotation-new-'+algorithm]=replacement['id']
            self.keys['rotation-old-'+algorithm]=key
        self.receipt['stateful_rotation']={'algorithms':['LMS','XMSS'],'old_keys_retired':True,'replacement_public_identities_distinct':True,'old_signatures_rejected_by_replacement_trust':True}
        self.passed('both algorithms warn then become critical, generate independent replacements, reject old signatures under new trust, retire old identities and continue signing')

    def rotate_example(self,algorithm,old_id):
        result=self.kube('exec','-i','deployment/hsm-lab','-c','client','--','python3','/opt/examples/stateful/rotate.py','--token',self.token,'--algorithm',algorithm,'--old-id',old_id,'--pin-stdin',body=(self.pin+'\n').encode(),check=False,timeout=180)
        if result.returncode:raise RuntimeError('stateful rotation example failed; private output suppressed')
        try:return json.loads(result.stdout.splitlines()[-1])
        except (ValueError,IndexError):raise RuntimeError('rotation example returned no bounded result') from None

    def use_example(self,algorithm,key_id):
        result=self.kube('exec','-i','deployment/hsm-lab','-c','client','--','python3','/opt/examples/stateful/use.py','--token',self.token,'--algorithm',algorithm,'--id',key_id,'--pin-stdin',body=(self.pin+'\n').encode(),check=False,timeout=180)
        if result.returncode:raise RuntimeError('stateful existing-key example failed; private output suppressed')
        try:return json.loads(result.stdout.splitlines()[-1])
        except (ValueError,IndexError):raise RuntimeError('existing-key example returned no bounded result') from None

    def reject_cross_key(self,old,replacement):
        program="""import base64,json,subprocess,sys,tempfile
from pathlib import Path
r=json.load(sys.stdin)
with tempfile.TemporaryDirectory() as d:
 p=Path(d)
 for n,v in [('public',r['replacement_public']),('signature',r['old_signature']),('message',r['old_message'])]:
  (p/n).write_bytes(base64.b64decode(v))
 binary='/opt/tests/reference/'+('lms' if r['algorithm']=='LMS' else 'xmss')+'-reference-verify'
 assert subprocess.run([binary,str(p/'public'),str(p/'signature'),str(p/'message')],capture_output=True,timeout=20).returncode!=0
print('old signature rejected under replacement trust')
"""
        body={'algorithm':old['algorithm'],'replacement_public':replacement['public_key'],'old_signature':old['signature'],'old_message':old['message']}
        result=self.kube('exec','-i','deployment/hsm-lab','-c','client','--','python3','-c',program,body=json.dumps(body).encode(),check=False)
        if result.returncode:raise RuntimeError('independent verifier accepted old signature with replacement public identity')

    def witness_outage(self,auditor):
        self.api(auditor,'GET','stateful/budgets',expected=503)
        self.passed('budget reads fail closed while the independent signing authority is unavailable')

    def crash(self,reconnect,pause_source):
        self.receipt['stateful_phase']='crash'
        self.kube('set','env','deployment/hsm-lab','HSM_HBS_TEST_RESERVATION_DELAY_MS=5000')
        self.kube('rollout','status','deployment/hsm-lab','--timeout=120s');reconnect()
        key=self.keys['LMS'];before=self.native('inspect','LMS',key);index=32-before['before']
        process=subprocess.Popen(self.base+['exec','-i','deployment/hsm-lab','-c','client','--','python3','-c',self.program],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
        try:
            process.stdin.write(json.dumps({'action':'hold','algorithm':'LMS','id':key,'token':self.token,'pin':self.pin})+'\n');process.stdin.flush()
            if not select.select([process.stdout],[],[],30)[0]:raise RuntimeError('stateful crash fixture not ready')
            ready=json.loads(process.stdout.readline());assert ready['ready']
            function='stateful:v1:reserve:'+ready['authority_id']+':'+str(index)
            process.stdin.write('go\n');process.stdin.flush()
            query="import sqlite3,sys;d=sqlite3.connect('file:/state/management.sqlite?mode=ro',uri=True);r=d.execute(\"SELECT MAX(t.sequence) FROM audit a JOIN audit_trail t ON t.audit_id=a.id WHERE a.actor='stateful-v1' AND a.function=? AND a.status='completed'\",(sys.argv[1],)).fetchone()[0];ack=d.execute('SELECT acknowledged FROM audit_trail_identity WHERE id=1').fetchone()[0];print('ready' if r and ack>=r else 'waiting')"
            deadline=time.monotonic()+15
            while time.monotonic()<deadline:
                state=self.kube('exec','deployment/hsm-lab','-c','inspector','--','python3','-c',query,function).stdout.decode().strip()
                if state=='ready':break
                time.sleep(.05)
            else:raise RuntimeError('witnessed stateful reservation barrier not observed')
            pause_source(hard=True)
            output=process.communicate(timeout=30)[0]
            if process.returncode==0 or 'unexpected_signature_returned' in output:raise RuntimeError('stateful crash barrier missed')
        finally:
            if process.poll() is None:process.terminate();process.wait(timeout=10)
        self.kube('exec','deployment/hsm-lab','-c','inspector','--','python3','-c',"from pathlib import Path;Path('/state/pause').unlink()")
        self.kube('rollout','status','deployment/hsm-lab','--timeout=120s');reconnect()
        assert self.native('inspect','LMS',key)['before']==before['before']-1
        self.kube('set','env','deployment/hsm-lab','HSM_HBS_TEST_RESERVATION_DELAY_MS-')
        self.kube('rollout','status','deployment/hsm-lab','--timeout=120s');reconnect()
        result=self.track(self.native('use','LMS',key));assert result['indices'][0]==index+1
        self.passed('deterministic source crash after witnessed reservation and before cryptography burns the unreturned index; restart preserves keys/PIN and signs only at the following index')

    def before_backup(self):
        self.receipt['stateful_phase']='snapshot'
        self.snapshot={algorithm:self.native('inspect',algorithm,self.keys[algorithm]) for algorithm in ('LMS','XMSS')}

    def inventory(self,admin):
        rows=self.api(admin,'POST',f'tokens/{self.token}/keys/inventory',{'pin':self.pin})
        for algorithm in ('LMS','XMSS'):
            key=self.keys[algorithm];matches=[row for row in rows if row['id']==key and row['class']=='private'];assert len(matches)==1
            row=matches[0];assert row['algorithm']==algorithm and row['parameter_set']==PARAMETERS[algorithm] and row['sensitive'] and not row['extractable']
            assert row['remaining_signatures']==self.native('inspect',algorithm,key)['before']

    def after_backup(self,admin):
        self.receipt['stateful_phase']='post-snapshot'
        for algorithm in ('LMS','XMSS'):self.track(self.native('use',algorithm,self.keys[algorithm]))
        self.api(admin,'POST',f'tokens/{self.token}/keys/{self.keys["native-XMSS"]}/destroy',{'pin':self.pin,'confirm':self.keys['native-XMSS']})
        self.after_snapshot={algorithm:self.native('inspect',algorithm,self.keys[algorithm]) for algorithm in ('LMS','XMSS')}
        self.passed('stateful signing advances after the encrypted snapshot and key destruction records a witnessed retirement tombstone')

    def reject_unsafe_restores(self,journal,config):
        self.receipt['stateful_phase']='restore-rejection'
        prepare="""import json,sys
from pathlib import Path
r=json.load(sys.stdin)
raw=Path(r['journal']).read_bytes().splitlines(keepends=True);assert len(raw)>2
Path('/recovery/stateful-missing-tail.jsonl').write_bytes(b''.join(raw[:-1]))
c=bytearray(Path('/recovery/platform.age').read_bytes());c[-1]^=1;Path('/recovery/stateful-corrupt.age').write_bytes(c)
"""
        self.kube('exec','-i','deployment/hsm-lab','-c','inspector','--','python3','-c',prepare,body=json.dumps({'journal':journal}).encode())
        wrong={**config,'public_key':'0'*64}
        self.kube('exec','-i','deployment/hsm-lab','-c','hsm','--','sh','-c','umask 077; cat > /tmp/stateful-wrong-witness.json',body=json.dumps(wrong).encode())
        for case in ('missing-tail','wrong-witness','corrupt-archive'):
            target='/restored-store/rejected-'+case;credential='/recovery/rejected-'+case+'.key'
            args=['platform-restore','--archive','/recovery/stateful-corrupt.age' if case=='corrupt-archive' else '/recovery/platform.age','--identity-file','/recovery/age.key','--target-dir',target,'--administrator','rejected-admin','--credential-output',credential,'--witness-config','/tmp/stateful-wrong-witness.json' if case=='wrong-witness' else '/run/witness/config.json','--audit-journal','/recovery/stateful-missing-tail.jsonl' if case=='missing-tail' else journal,'--confirm','RESTORE_PLATFORM']
            result=self.kube('exec','deployment/hsm-lab','-c','hsm','--','hsm-server',*args,check=False)
            if not result.returncode:raise RuntimeError('unsafe stateful recovery admitted: '+case)
            self.kube('exec','deployment/hsm-lab','-c','inspector','--','python3','-c',"from pathlib import Path;import sys;assert not Path(sys.argv[1]).exists() and not Path(sys.argv[2]).exists()",target,credential)
        self.passed('stateful recovery rejects missing journal tail, wrong witness and corrupted ciphertext without publishing a target or credential')

    def after_restore(self,admin):
        self.receipt['stateful_phase']='restore-continuity'
        restored=self.api(admin,'GET','stateful/budgets')
        assert restored['policy']=={'lms_warning':31,'lms_critical':30,'xmss_warning':1023,'xmss_critical':1022}
        for algorithm in ('LMS','XMSS'):
            old=self.public[self.keys['rotation-old-'+algorithm]]
            old_id=hashlib.sha256(b'hsm-stateful-key-v1\n'+bytes([1 if algorithm=='LMS' else 2])+base64.b64decode(old)).hexdigest()
            assert next(k for k in restored['keys'] if k['id']==old_id)['state']=='retired'
            self.track(self.native('use',algorithm,self.keys['rotation-new-'+algorithm]))
        self.passed('complete recovery preserves warning thresholds, retirement tombstones and replacement signing identities')
        for algorithm in ('LMS','XMSS'):
            key=self.keys[algorithm];inspected=self.native('inspect',algorithm,key)
            assert inspected['before']==self.after_snapshot[algorithm]['before'] and inspected['public_key']==self.snapshot[algorithm]['public_key']
            self.track(self.native('use',algorithm,key))
        retired=self.native('denied','XMSS',self.keys['native-XMSS']);assert retired['before']==0 and retired['denied']
        assert self.native('denied','LMS',self.keys['native-LMS'])['denied']
        self.inventory(admin)
        self.passed('full-journal cold recovery preserves protected LMS/XMSS keys, PINs and post-snapshot high-water marks; native signatures never reuse an earlier or burned index and retired keys stay blocked')
        self.receipt['stateful_returned_indices']={name:sorted(self.indices[key]) for name,key in self.keys.items() if key in self.indices}
        self.receipt['stateful_phase']='qualified'
