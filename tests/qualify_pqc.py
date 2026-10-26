#!/usr/bin/env python3
"""Disposable-token PQC qualification. Management credential comes only from stdin."""
import base64
import ctypes as C
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import requests
sys.path.insert(0,os.environ.get('HSM_PQC_EXAMPLES','/opt/examples/pqc'))
from p11 import Client,Error,Mechanism,Attribute,U,B,P,Version,Interface,template
from demo import signing,kem,protected

BASE=os.environ.get('HSM_URL','http://127.0.0.1:8080')
credential=sys.stdin.read().strip()
headers={'Authorization':'Bearer '+credential}
pin=secrets.token_hex(12);so=secrets.token_hex(12)
label='pqc-qualification-'+secrets.token_hex(4)
passed=[]

def api(method,path,body=None,status=200):
    r=requests.request(method,BASE+'/api/v1/'+path,json=body,headers=headers,timeout=90)
    if r.status_code!=status:raise AssertionError(f'{method} {path}: HTTP {r.status_code}: {r.text[:180]}')
    from partition_support import readmit_after_maintenance,grant_test_membership
    grant_test_membership(BASE,headers,method,path,body,r.status_code)
    readmit_after_maintenance(BASE,headers,method,path)
    return r.json()

def expect(code,fn):
    try:fn()
    except Error as e:
        assert e.code in (code if isinstance(code,tuple) else (code,)),f'expected {code}, got {e.code:#x}'
    else:raise AssertionError(f'expected error {code}')

def check(name,fn):
    fn();passed.append(name);print('PASS',name,flush=True)

original=api('GET','policy')
assert not original['allow_extractable'] and not original['allow_import'],'qualification requires restrictive policy'
policy=dict(original,mechanisms=sorted(set(original['mechanisms']+[15,23,28,29])))
api('PUT','policy',policy)
serial=api('POST','tokens',{'label':label,'pin':pin,'so_pin':so})['serial']


def algorithms():
    with Client(label,pin) as c:
        assert set([15,23,28,29]).issubset(c.mechanisms())
        for parameter in [44,65,87]:
            pair=c.pair('ML-DSA',parameter);protected(c,pair[1]);expect(0x11,lambda:c.attribute(pair[1],0x637));signing(c,parameter,pair)
        for parameter in [512,768,1024]:kem(c,parameter)
    with tempfile.TemporaryDirectory() as tmp:
        pinfile=Path(tmp)/'user.pin';pinfile.write_text(pin);pinfile.chmod(0o600)
        env=dict(os.environ,HSM_PIN_FILE=str(pinfile),HSM_TOKEN_LABEL=label)
        for args in [['sign','--parameter-set','65'],['kem','--parameter-set','768'],['all']]:
            run=subprocess.run(['python3',os.environ.get('HSM_PQC_EXAMPLES','/opt/examples/pqc')+'/demo.py',*args],env=env,capture_output=True,text=True,timeout=90)
            assert run.returncode==0,run.stderr[:400]
            assert 'PASS PQC example' in run.stdout
    print('PASS documented PQC CLI commands: sign, kem and all',flush=True)


def rejection():
    with Client(label,pin) as c:
        pub,priv=c.pair('ML-KEM',768)
        expect(0x11,lambda:c.attribute(priv,0x637))
        attrs,keep=c.secret_template();m=Mechanism(23,None,0);n,key=U(1),U(0)
        ct=(B*1)()
        types=[U,P,U,P,U,P,C.POINTER(U),C.POINTER(U)]
        expect(0x150,lambda:c.call('EncapsulateKey',types,c.session,C.byref(m),pub,attrs,len(attrs),ct,C.byref(n),C.byref(key)))
        assert n.value==1088 and key.value==0,'small buffer must report length without creating key'
        expect(0x60,lambda:c.encapsulate(0xfffffffe))
        expect(0x1b,lambda:c.encapsulate(pub,[(0x162,True)]))
        expect(0x1b,lambda:c.decapsulate(priv,b'\0'*1088,[(0x103,False)]))
        # No ML-KEM mechanism parameters are defined.
        parameter=U(1);m=Mechanism(23,C.cast(C.byref(parameter),P),C.sizeof(parameter));n=U()
        # Transport may reject unsupported parameter encoding before delegation.
        try:c.call('EncapsulateKey',types,c.session,C.byref(m),pub,attrs,len(attrs),None,C.byref(n),C.byref(key))
        except Error as e:assert e.code in (0x70,0x71,0x7)
        else:raise AssertionError('accepted malformed KEM mechanism')
        m=Mechanism(23,None,0)
        malformed=(Attribute*1)(Attribute(0x161,None,8)) # VALUE_LEN
        expect((0x13,0xd1),lambda:c.call('DecapsulateKey',[U,P,U,P,U,P,U,C.POINTER(U)],c.session,C.byref(m),priv,malformed,1,b'\0'*1088,1088,C.byref(key)))
        try:c.decapsulate(priv,b'\0')
        except Error:pass
        else:raise AssertionError('accepted invalid ciphertext length')
        api('PUT','policy',dict(policy,mechanisms=[m for m in policy['mechanisms'] if m not in (15,23,28,29)]))
        try:
            assert not set([15,23,28,29]).intersection(c.mechanisms())
            expect(0x70,lambda:c.pair('ML-KEM',768))
            expect(0x70,lambda:c.pair('ML-DSA',65))
            expect(0x70,lambda:c.encapsulate(pub))
            expect(0x70,lambda:c.decapsulate(priv,b'\0'*1088))
        finally:api('PUT','policy',policy)
        expect(0x54,lambda:c.call('AsyncJoin',[U,P,U,P,U],c.session,None,0,None,0))
    api('POST',f'tokens/{serial}/keys',{'pin':pin,'label':'invalid','algorithm':'ML-DSA','parameter_set':'768'},422)


def outages():
    with Client(label,pin) as c:
        pub,priv=c.pair('ML-KEM',768)
        api('PUT','exercises',{'audit_unavailable':True})
        try:expect(0x30,lambda:c.encapsulate(pub))
        finally:api('PUT','exercises',{})
    events=api('GET','audit')
    assert any(e['function']=='C_EncapsulateKey' and e['status']=='denied' for e in events)
    assert any(e['function']=='C_DecapsulateKey' and e['status']=='completed' for e in events)
    assert pin not in json.dumps(events) and so not in json.dumps(events)


def persistence():
    keys=[]
    public_values={}
    confirmation={}
    for algorithm,sets in [('ML-DSA',['44','65','87']),('ML-KEM',['512','768','1024'])]:
        for parameter in sets:
            k=api('POST',f'tokens/{serial}/keys',{'pin':pin,'label':algorithm+'-'+parameter,'algorithm':algorithm,'parameter_set':parameter})
            keys.append((algorithm,int(parameter),k['id']))
    with Client(label,pin) as c:
        for algorithm,parameter,id in keys:
            public=c.find(bytes.fromhex(id),2);private=c.find(bytes.fromhex(id),3)
            public_values[id]=c.attribute(public,0x11)
            if algorithm=='ML-KEM':
                ct,secret=c.encapsulate(public);confirmation[id]=(ct,c.sign(secret,b'recovery confirmation',0x251))
    inventory=api('POST',f'tokens/{serial}/keys/inventory',{'pin':pin})
    assert len(inventory)==12
    assert all(k['parameter_set'] and k['sensitive'] and not k['extractable'] for k in inventory if k['class']=='private')
    with tempfile.TemporaryDirectory() as tmp:
        identity=Path(tmp)/'recovery.key'
        r=subprocess.run(['hsmctl','recovery-key',str(identity)],capture_output=True,text=True,check=True)
        archive=api('POST','backups',{'recipient':r.stdout.strip()})['archive']
        for _,_,id in keys:api('POST',f'tokens/{serial}/keys/{id}/destroy',{'pin':pin,'confirm':id})
        damaged=bytearray(base64.b64decode(archive));damaged[-1]^=1
        api('POST','restores',{'archive':base64.b64encode(damaged).decode(),'identity':identity.read_text().strip(),'confirm':'RESTORE'},422)
        assert not api('POST',f'tokens/{serial}/keys/inventory',{'pin':pin})
        api('POST','restores',{'archive':archive,'identity':identity.read_text().strip(),'confirm':'RESTORE'})
    inventory=api('POST',f'tokens/{serial}/keys/inventory',{'pin':pin})
    assert len(inventory)==12 and all(not k['extractable'] and k['sensitive'] for k in inventory if k['class']=='private')
    # Restart the gateway; persistent objects are found by CKA_ID, never old handles.
    api('POST','gateway/restart',{})
    with Client(label,pin) as c:
        for algorithm,parameter,id in keys:
            pair=(c.find(bytes.fromhex(id),2),c.find(bytes.fromhex(id),3))
            assert c.attribute(pair[0],0x11)==public_values[id], 'restored public key changed'
            if algorithm=='ML-KEM':
                ct,tag=confirmation[id]
                assert c.sign(c.decapsulate(pair[1],ct),b'recovery confirmation',0x251)==tag, 'restored KEM key changed'
            (signing if algorithm=='ML-DSA' else kem)(c,parameter,pair)
    # Clean up qualified persistent key pairs; token remains as labeled evidence.
    for _,_,id in keys:api('POST',f'tokens/{serial}/keys/{id}/destroy',{'pin':pin,'confirm':id})

try:
    check('six PQC parameter sets and independent OpenSSL verification',algorithms)
    check('KEM buffers, malformed input, protected secrets and mechanism policy',rejection)
    check('PQC audit evidence and fail-closed audit outage',outages)
    check('management generation, encrypted recovery and restart of all six parameter sets',persistence)
finally:
    api('PUT','policy',original)
report={'passed':passed,'engine':api('GET','status')['engine'],'transport_revision':'b4e0b5ac1c3f47932ce5c00bd7f55b6d5c3eb4e2','openssl':subprocess.check_output(['openssl','version'],text=True).strip(),'architecture':os.uname().machine,'time':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())}
Path('/tmp/pqc-qualification.json').write_text(json.dumps(report,indent=2)+'\n')
print(f'{len(passed)} PQC acceptance groups passed',flush=True)
