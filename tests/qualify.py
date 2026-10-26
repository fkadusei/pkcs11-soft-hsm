#!/usr/bin/env python3
"""Real gateway qualification. Reads management credential from stdin, never logs secrets."""
import base64
import ctypes
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import PyKCS11 as P
if not hasattr(P,'CKR_ACTION_PROHIBITED'):P.CKR_ACTION_PROHIBITED=0x1b
import requests
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap

BASE = os.environ.get('HSM_URL', 'http://127.0.0.1:8080')
TOKEN = sys.stdin.read().strip()
HEADERS = {'Authorization': 'Bearer '+TOKEN}
PIN = secrets.token_hex(12)
SO = secrets.token_hex(12)
passed = []

def api(method,path,body=None,status=200,headers=HEADERS):
    r=requests.request(method,BASE+'/api/v1/'+path,json=body,headers=headers,timeout=90)
    if r.status_code != status:
        raise RuntimeError(f'{method} {path}: HTTP {r.status_code}: {r.text[:200]}')
    from partition_support import readmit_after_maintenance,grant_test_membership
    grant_test_membership(BASE,HEADERS,method,path,body,r.status_code)
    readmit_after_maintenance(BASE,HEADERS,method,path)
    return r.json()

def check(name,fn):
    fn();passed.append(name);print('PASS',name,flush=True)

def expect(code,fn):
    try: fn()
    except P.PyKCS11Error as e:
        if e.value == code: return
        raise AssertionError(f'expected PKCS#11 {code:#x}, got {e.value:#x}') from e
    raise AssertionError(f'expected PKCS#11 error {code:#x}')

def library():
    p=P.PyKCS11Lib();p.load(os.environ.get('HSM_PKCS11_MODULE','/opt/p11-kit-client.so'));return p

def open_session(label,pin=PIN):
    p=library()
    slot=next(s for s in p.getSlotList(tokenPresent=True) if p.getTokenInfo(s).label.strip()==label)
    s=p.openSession(slot,P.CKF_SERIAL_SESSION|P.CKF_RW_SESSION)
    if pin is not None:s.login(pin)
    return p,slot,s

def pair(s,bits=2048,algorithm='RSA',persistent=False,label='qualification'):
    pub=[(P.CKA_TOKEN,persistent),(P.CKA_LABEL,label),(P.CKA_VERIFY,True)]
    priv=[(P.CKA_TOKEN,persistent),(P.CKA_LABEL,label),(P.CKA_SIGN,True)]
    if algorithm=='RSA':
        pub += [(P.CKA_MODULUS_BITS,bits),(P.CKA_PUBLIC_EXPONENT,(1,0,1)),(P.CKA_ENCRYPT,True),(P.CKA_WRAP,True)]
        priv += [(P.CKA_DECRYPT,True),(P.CKA_UNWRAP,True)]
        return s.generateKeyPair(pub,priv,P.Mechanism(P.CKM_RSA_PKCS_KEY_PAIR_GEN,None))
    curve=bytes.fromhex('06082a8648ce3d030107' if bits==256 else '06052b81040022')
    pub += [(P.CKA_EC_PARAMS,curve)];priv += [(P.CKA_DERIVE,True)]
    return s.generateKeyPair(pub,priv,P.Mechanism(P.CKM_EC_KEY_PAIR_GEN,None))

def public_rsa(s,key):
    n,e=s.getAttributeValue(key,[P.CKA_MODULUS,P.CKA_PUBLIC_EXPONENT])
    return rsa.RSAPublicNumbers(int.from_bytes(bytes(e),'big'),int.from_bytes(bytes(n),'big')).public_key()

def generate_secret(s,kind=P.CKK_AES,size=32,extractable=False):
    attrs=[(P.CKA_TOKEN,False),(P.CKA_KEY_TYPE,kind),(P.CKA_VALUE_LEN,size),(P.CKA_ENCRYPT,True),(P.CKA_DECRYPT,True),(P.CKA_WRAP,True),(P.CKA_UNWRAP,True),(P.CKA_SIGN,True),(P.CKA_VERIFY,True)]
    if extractable:attrs.append((P.CKA_EXTRACTABLE,True))
    mech=P.CKM_AES_KEY_GEN if kind==P.CKK_AES else P.CKM_GENERIC_SECRET_KEY_GEN
    return s.generateKey(attrs,P.Mechanism(mech,None))

def foundation():
    global SERIAL,LABEL
    LABEL='qualification-'+secrets.token_hex(4)
    t=api('POST','tokens',{'label':LABEL,'pin':PIN,'so_pin':SO});SERIAL=t['serial']
    p,slot,s=open_session(LABEL)
    pub,priv=pair(s);message=b'gateway foundation'
    sig=bytes(s.sign(priv,message,P.Mechanism(P.CKM_SHA256_RSA_PKCS,None)))
    public_rsa(s,pub).verify(sig,message,padding.PKCS1v15(),hashes.SHA256())
    sensitive,extractable,private=s.getAttributeValue(priv,[P.CKA_SENSITIVE,P.CKA_EXTRACTABLE,P.CKA_PRIVATE])
    assert sensitive and private and not extractable
    # PyKCS11 represents unavailable sensitive attribute values as None.
    assert s.getAttributeValue(priv,[P.CKA_PRIVATE_EXPONENT])==[None]
    expect(P.CKR_ACTION_PROHIBITED,lambda:s.setAttributeValue(priv,[(P.CKA_EXTRACTABLE,True)]))
    s.logout();s.closeSession();p.unload()
    assert not Path('/opt/softhsm').exists() and not Path('/opt/hsm/libhsm-gateway.so').exists()
    assert not Path('/data').exists() and not Path('/run/private/policy.sock').exists()
    result=subprocess.run(['pkcs11-tool','--module','/opt/p11-kit-client.so','--list-slots'],capture_output=True,text=True)
    assert result.returncode==0 and LABEL in result.stdout

def isolation():
    p,slot,s=open_session(LABEL);pub,priv=pair(s)
    code='''import PyKCS11 as P,sys
p=P.PyKCS11Lib();p.load('/opt/p11-kit-client.so');slot=next(x for x in p.getSlotList(True) if p.getTokenInfo(x).label.strip()==sys.argv[1]);s=p.openSession(slot,P.CKF_SERIAL_SESSION|P.CKF_RW_SESSION)
try:s.login('incorrect-pin')
except P.PyKCS11Error as e:
 if e.value!=P.CKR_PIN_INCORRECT:raise
else:raise RuntimeError('login state leaked across applications')
s.closeSession();p.unload()
'''
    run=subprocess.run(['python3','-c',code,LABEL],capture_output=True,text=True)
    assert run.returncode==0,run.stderr
    assert bytes(s.sign(priv,b'still usable',P.Mechanism(P.CKM_SHA256_RSA_PKCS,None)))
    s.logout();s.closeSession();p.unload()

def algorithms():
    p,slot,s=open_session(LABEL);message=b'qualified algorithms'
    for bits in (2048,3072,4096):
        pub,priv=pair(s,bits);key=public_rsa(s,pub)
        for digest,mech in ((hashes.SHA256(),P.CKM_SHA256_RSA_PKCS),(hashes.SHA384(),P.CKM_SHA384_RSA_PKCS)):
            sig=bytes(s.sign(priv,message,P.Mechanism(mech,None)));key.verify(sig,message,padding.PKCS1v15(),digest)
            try:key.verify(sig,b'modified',padding.PKCS1v15(),digest)
            except InvalidSignature:pass
            else:raise AssertionError('modified message accepted')
        for mech,hash_alg,mgf,size,digest in ((P.CKM_SHA256_RSA_PKCS_PSS,P.CKM_SHA256,P.CKG_MGF1_SHA256,32,hashes.SHA256()),(P.CKM_SHA384_RSA_PKCS_PSS,P.CKM_SHA384,P.CKG_MGF1_SHA384,48,hashes.SHA384())):
            sig=bytes(s.sign(priv,message,P.RSA_PSS_Mechanism(mech,hash_alg,mgf,size)))
            key.verify(sig,message,padding.PSS(mgf=padding.MGF1(digest),salt_length=size),digest)
        # Pinned upstream SoftHSM 2.7.0 only accepts SHA-1/MGF1-SHA1 OAEP padding.
        ciphertext=key.encrypt(message,padding.OAEP(mgf=padding.MGF1(hashes.SHA1()),algorithm=hashes.SHA1(),label=None))
        assert bytes(s.decrypt(priv,ciphertext,P.RSAOAEPMechanism(P.CKM_SHA_1,P.CKG_MGF1_SHA1,None)))==message
        s.destroyObject(pub);s.destroyObject(priv)
    for bits in (256,384):
        pub,priv=pair(s,bits,'EC');point=bytes(s.getAttributeValue(pub,[P.CKA_EC_POINT])[0]);point=point[2:]
        curve=ec.SECP256R1() if bits==256 else ec.SECP384R1();key=ec.EllipticCurvePublicKey.from_encoded_point(curve,point)
        digest=hashlib.sha256(message).digest();raw=bytes(s.sign(priv,digest,P.Mechanism(P.CKM_ECDSA,None)));n=len(raw)//2
        key.verify(utils.encode_dss_signature(int.from_bytes(raw[:n],'big'),int.from_bytes(raw[n:],'big')),digest,ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        for mechanism,hash_algorithm in ((P.CKM_ECDSA_SHA256,hashes.SHA256()),(P.CKM_ECDSA_SHA384,hashes.SHA384())):
            raw=bytes(s.sign(priv,message,P.Mechanism(mechanism,None)));n=len(raw)//2
            key.verify(utils.encode_dss_signature(int.from_bytes(raw[:n],'big'),int.from_bytes(raw[n:],'big')),message,ec.ECDSA(hash_algorithm))
        s.destroyObject(pub);s.destroyObject(priv)
    expect(P.CKR_KEY_SIZE_RANGE,lambda:pair(s,1024))
    expect(P.CKR_MECHANISM_INVALID,lambda:s.digest(message,P.Mechanism(P.CKM_SHA_1,None)))
    assert bytes(s.digest(message,P.Mechanism(P.CKM_SHA256,None)))==hashlib.sha256(message).digest()
    assert bytes(s.digest(message,P.Mechanism(P.CKM_SHA384,None)))==hashlib.sha384(message).digest()
    assert len(bytes(s.generateRandom(32)))==32
    s.logout();s.closeSession();p.unload()

def encryption():
    p,slot,s=open_session(LABEL);message=b'envelope encryption exercise'
    # Explicit lab policy permits an imported test key for independent AES/HMAC verification.
    policy=api('GET','policy');lab=dict(policy,allow_import=True,allow_extractable=True);api('PUT','policy',lab)
    try:
        for size in (16,32):
            secret=secrets.token_bytes(size)
            key=s.createObject([(P.CKA_CLASS,P.CKO_SECRET_KEY),(P.CKA_KEY_TYPE,P.CKK_AES),(P.CKA_VALUE,secret),(P.CKA_ENCRYPT,True),(P.CKA_DECRYPT,True),(P.CKA_TOKEN,False)])
            iv=secrets.token_bytes(12);aad=b'context';mech=P.AES_GCM_Mechanism(iv,aad,128)
            encrypted=bytes(s.encrypt(key,message,mech));assert AESGCM(secret).decrypt(iv,encrypted,aad)==message
            assert bytes(s.decrypt(key,encrypted,P.AES_GCM_Mechanism(iv,aad,128)))==message
            altered=encrypted[:-1]+bytes([encrypted[-1]^1])
            expect(P.CKR_ENCRYPTED_DATA_INVALID,lambda:s.decrypt(key,altered,P.AES_GCM_Mechanism(iv,aad,128)))
            s.destroyObject(key)
        wrap_secret=secrets.token_bytes(32);data_secret=secrets.token_bytes(32)
        wrapping=s.createObject([(P.CKA_CLASS,P.CKO_SECRET_KEY),(P.CKA_KEY_TYPE,P.CKK_AES),(P.CKA_VALUE,wrap_secret),(P.CKA_WRAP,True),(P.CKA_UNWRAP,True),(P.CKA_TOKEN,False)])
        exportable=s.createObject([(P.CKA_CLASS,P.CKO_SECRET_KEY),(P.CKA_KEY_TYPE,P.CKK_AES),(P.CKA_VALUE,data_secret),(P.CKA_EXTRACTABLE,True),(P.CKA_TOKEN,False)])
        protected=generate_secret(s)
        wrapped=bytes(s.wrapKey(wrapping,exportable,P.Mechanism(P.CKM_AES_KEY_WRAP,None)))
        assert aes_key_unwrap(wrap_secret,wrapped)==data_secret
        restored=s.unwrapKey(wrapping,wrapped,[(P.CKA_CLASS,P.CKO_SECRET_KEY),(P.CKA_KEY_TYPE,P.CKK_AES),(P.CKA_ENCRYPT,True),(P.CKA_DECRYPT,True),(P.CKA_TOKEN,False)],P.Mechanism(P.CKM_AES_KEY_WRAP,None))
        expect(P.CKR_KEY_UNEXTRACTABLE,lambda:s.wrapKey(wrapping,protected,P.Mechanism(P.CKM_AES_KEY_WRAP,None)))
        for mech,digest in ((P.CKM_SHA256_HMAC,hashlib.sha256),(P.CKM_SHA384_HMAC,hashlib.sha384)):
            secret=secrets.token_bytes(48);key=s.createObject([(P.CKA_CLASS,P.CKO_SECRET_KEY),(P.CKA_KEY_TYPE,P.CKK_GENERIC_SECRET),(P.CKA_VALUE,secret),(P.CKA_SIGN,True),(P.CKA_TOKEN,False)])
            assert bytes(s.sign(key,message,P.Mechanism(mech,None)))==hmac.new(secret,message,digest).digest();s.destroyObject(key)
    finally:api('PUT','policy',policy);s.logout();s.closeSession();p.unload()

def derivation_and_revocation():
    p,slot,s=open_session(LABEL)
    for bits,curve in ((256,ec.SECP256R1()),(384,ec.SECP384R1())):
        pub,priv=pair(s,bits,'EC');raw=bytes(s.getAttributeValue(pub,[P.CKA_EC_POINT])[0])[2:]
        public=ec.EllipticCurvePublicKey.from_encoded_point(curve,raw)
        peer=ec.generate_private_key(curve);expected=peer.exchange(ec.ECDH(),public)
        point=peer.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)
        derived=s.deriveKey(priv,[(P.CKA_CLASS,P.CKO_SECRET_KEY),(P.CKA_KEY_TYPE,P.CKK_GENERIC_SECRET),(P.CKA_VALUE_LEN,len(expected)),(P.CKA_SIGN,True),(P.CKA_TOKEN,False)],P.ECDH1_DERIVE_Mechanism(point))
        challenge=b'derivation verification'
        assert bytes(s.sign(derived,challenge,P.Mechanism(P.CKM_SHA256_HMAC,None)))==hmac.new(expected,challenge,hashlib.sha256).digest()
        assert s.getAttributeValue(derived,[P.CKA_SENSITIVE,P.CKA_EXTRACTABLE])==[True,False]
        s.destroyObject(derived);s.destroyObject(pub);s.destroyObject(priv)
    pub,priv=pair(s);policy=api('GET','policy')
    mech=P.Mechanism(P.CKM_SHA256_RSA_PKCS,None)
    assert s.lib.C_SignInit(s.session,mech.to_native(),priv)==0
    api('PUT','policy',dict(policy,mechanisms=[m for m in policy['mechanisms'] if m!=P.CKM_SHA256_RSA_PKCS]))
    try:
        assert s.lib.C_Sign(s.session,P.ckbytelist(b'pending operation'),P.ckbytelist())==P.CKR_MECHANISM_INVALID
    finally:api('PUT','policy',policy)
    s.logout();s.closeSession();p.unload()

def lockout():
    p,slot,s=open_session(LABEL,None)
    for _ in range(5):expect(P.CKR_PIN_INCORRECT,lambda:s.login('wrong-pin-forever'))
    expect(P.CKR_PIN_LOCKED,lambda:s.login(PIN));s.closeSession();p.unload()
    api('POST','gateway/restart',{})
    p,slot,s=open_session(LABEL,None);expect(P.CKR_PIN_LOCKED,lambda:s.login(PIN));s.closeSession();p.unload()
    api('POST',f'tokens/{SERIAL}/recover',{'so_pin':SO,'new_pin':PIN})
    p,slot,s=open_session(LABEL);s.logout();s.closeSession();p.unload()

def operator():
    dev=api('POST','identities',{'name':'dev-'+secrets.token_hex(4),'role':'operator'},201)
    audit=api('POST','identities',{'name':'audit-'+secrets.token_hex(4),'role':'auditor'},201)
    api('GET','audit',headers={'Authorization':'Bearer '+audit['credential']})
    api('POST',f'tokens/{SERIAL}/keys',{'pin':PIN,'label':'forbidden','algorithm':'RSA','bits':2048},403,{'Authorization':'Bearer '+audit['credential']})
    api('PUT','policy',api('GET','policy'),403,{'Authorization':'Bearer '+dev['credential']})
    api('POST','tokens',{'label':'other-'+secrets.token_hex(4),'pin':PIN,'so_pin':SO})
    assert len([t for t in api('GET','tokens') if t['initialized']])>=2
    api('DELETE','identities/'+dev['identity']['name']);api('DELETE','identities/'+audit['identity']['name'])

def failures():
    default={'latency_ms':0,'unavailable':False,'session_limit':0,'audit_unavailable':False}
    for fault,expected in (({'unavailable':True},P.CKR_DEVICE_REMOVED),({'audit_unavailable':True},P.CKR_DEVICE_ERROR)):
        p,slot,s=open_session(LABEL);api('PUT','exercises',dict(default,**fault))
        try:expect(expected,lambda:s.generateRandom(16))
        finally:api('PUT','exercises',default);s.logout();s.closeSession();p.unload()
    p,slot,s=open_session(LABEL);api('PUT','exercises',dict(default,session_limit=1))
    try:expect(P.CKR_SESSION_COUNT,lambda:p.openSession(slot,P.CKF_SERIAL_SESSION))
    finally:api('PUT','exercises',default);s.logout();s.closeSession();p.unload()
    api('PUT','exercises',dict(default,latency_ms=100));start=time.monotonic();p=library();p.getSlotList(True);assert time.monotonic()-start>=.1;p.unload();api('PUT','exercises',default)

def backup():
    k=api('POST',f'tokens/{SERIAL}/keys',{'pin':PIN,'label':'recovery-proof','algorithm':'RSA','bits':2048})
    with tempfile.TemporaryDirectory() as tmp:
        identity=Path(tmp)/'recovery.key'
        run=subprocess.run(['hsmctl','recovery-key',str(identity)],capture_output=True,text=True);assert run.returncode==0,run.stderr
        recipient=run.stdout.strip();archive=api('POST','backups',{'recipient':recipient})['archive']
        api('POST',f'tokens/{SERIAL}/keys/{k["id"]}/destroy',{'pin':PIN,'confirm':k['id']})
        corrupted=bytearray(base64.b64decode(archive));corrupted[-1]^=1
        api('POST','restores',{'archive':base64.b64encode(corrupted).decode(),'identity':identity.read_text().strip(),'confirm':'RESTORE'},422)
        assert not any(x['id']==k['id'] for x in api('POST',f'tokens/{SERIAL}/keys/inventory',{'pin':PIN}))
        api('POST','restores',{'archive':archive,'identity':identity.read_text().strip(),'confirm':'RESTORE'})
        keys=api('POST',f'tokens/{SERIAL}/keys/inventory',{'pin':PIN});assert len([x for x in keys if x['id']==k['id']])==2
        assert all(x['sensitive'] and not x['extractable'] for x in keys if x['id']==k['id'] and x['class']=='private')
        p,slot,s=open_session(LABEL)
        private=s.findObjects([(P.CKA_ID,bytes.fromhex(k['id'])),(P.CKA_CLASS,P.CKO_PRIVATE_KEY)])[0]
        public=s.findObjects([(P.CKA_ID,bytes.fromhex(k['id'])),(P.CKA_CLASS,P.CKO_PUBLIC_KEY)])[0]
        message=b'post-restore signing proof';signature=bytes(s.sign(private,message,P.Mechanism(P.CKM_SHA256_RSA_PKCS,None)))
        public_rsa(s,public).verify(signature,message,padding.PKCS1v15(),hashes.SHA256())
        s.logout();s.closeSession();p.unload()
    events=api('GET','audit');assert all(PIN not in json.dumps(e) and SO not in json.dumps(e) for e in events)

def languages():
    with tempfile.TemporaryDirectory() as tmp:
        pin=Path(tmp)/'pin';pin.write_text(PIN+'\n');pin.chmod(0o600)
        p=library();slots=p.getSlotList(True);index=next(i for i,slot in enumerate(slots) if p.getTokenInfo(slot).label.strip()==LABEL);p.unload()
        env=dict(os.environ,HSM_PIN_FILE=str(pin),HSM_TOKEN_LABEL=LABEL,HSM_SLOT_INDEX=str(index))
        examples=os.environ.get('HSM_EXAMPLES','/opt/examples')
        for cmd in (['/opt/examples/go-sign'],['python3',examples+'/python/sign.py'],['java',examples+'/java/Sign.java'],['python3',examples+'/python/csr.py',str(Path(tmp)/'request.pem')],['python3',examples+'/python/encrypt.py']):
            run=subprocess.run(cmd,env=env,capture_output=True,text=True,timeout=60)
            if run.returncode:raise AssertionError(run.stderr[:500])
            assert 'PASS' in run.stdout;print(run.stdout.strip(),flush=True)
        run=subprocess.run(['openssl','req','-in',str(Path(tmp)/'request.pem'),'-noout','-verify'],capture_output=True,text=True)
        assert run.returncode==0,run.stderr
        policy=api('GET','policy');api('PUT','policy',dict(policy,allow_import=True,allow_extractable=True))
        try:
            run=subprocess.run(['python3',examples+'/python/envelope.py'],env=env,capture_output=True,text=True,timeout=60)
            assert run.returncode==0,run.stderr;print(run.stdout.strip(),flush=True)
        finally:api('PUT','policy',policy)

def abi():
    run=subprocess.run(['/opt/tests/abi-check'],capture_output=True,text=True,timeout=30)
    assert run.returncode==0,run.stderr;print(run.stdout.strip(),flush=True)

if __name__=='__main__':
    check('gateway foundation, non-extractability, OpenSC, client isolation',foundation)
    check('independent process login/session isolation',isolation)
    if '--foundation' not in sys.argv:
        check('RSA/EC signing, PSS/OAEP, digest, RNG, mechanism restrictions',algorithms)
        check('AES-GCM, wrapping and independent HMAC',encryption)
        check('ECDH independent proof and active-operation policy revocation',derivation_and_revocation)
        check('persistent lockout, gateway restart and SO recovery',lockout)
        check('operator/auditor separation and multiple tokens',operator)
        check('fail-closed outage, session-limit and latency exercises',failures)
        check('encrypted restore, corruption rejection, stable key identifiers',backup)
        check('Go, Python, Java, CSR and envelope interoperability',languages)
        check('native PKCS#11 ABI buffers, handles and discovery',abi)
    report={'passed':passed,'engine':api('GET','status')['engine'],'transport':'p11-kit Unix socket','architecture':os.uname().machine,'time':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())}
    Path('/tmp/qualification.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'{len(passed)} acceptance groups passed',flush=True)
