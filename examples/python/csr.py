#!/usr/bin/env python3
"""Construct a PKCS#10 request; all private-key operations use PKCS#11."""
import os
from pathlib import Path
import sys
import PyKCS11 as P
from asn1crypto import csr, keys, x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

if len(sys.argv)!=2:raise SystemExit('usage: csr.py OUTPUT.pem')
p=P.PyKCS11Lib();p.load(os.environ.get('HSM_PKCS11_MODULE','/opt/p11-kit-client.so'))
slot=next(s for s in p.getSlotList(True) if p.getTokenInfo(s).label.strip()==os.environ['HSM_TOKEN_LABEL'])
s=p.openSession(slot,P.CKF_SERIAL_SESSION|P.CKF_RW_SESSION)
try:
    s.login(Path(os.environ['HSM_PIN_FILE']).read_text().removesuffix('\n').removesuffix('\r'))
    pub,priv=s.generateKeyPair([(P.CKA_MODULUS_BITS,2048),(P.CKA_PUBLIC_EXPONENT,(1,0,1)),(P.CKA_VERIFY,True),(P.CKA_TOKEN,False)],[(P.CKA_SIGN,True),(P.CKA_TOKEN,False)],P.Mechanism(P.CKM_RSA_PKCS_KEY_PAIR_GEN,None))
    n,e=s.getAttributeValue(pub,[P.CKA_MODULUS,P.CKA_PUBLIC_EXPONENT]);key=rsa.RSAPublicNumbers(int.from_bytes(bytes(e),'big'),int.from_bytes(bytes(n),'big')).public_key()
    public_der=key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    info=csr.CertificationRequestInfo({'version':'v1','subject':x509.Name.build({'common_name':'HSM Lab Development'}),'subject_pk_info':keys.PublicKeyInfo.load(public_der),'attributes':[]})
    signature=bytes(s.sign(priv,info.dump(),P.Mechanism(P.CKM_SHA256_RSA_PKCS,None)))
    key.verify(signature,info.dump(),padding.PKCS1v15(),hashes.SHA256())
    try:key.verify(signature,info.dump()+b'modified',padding.PKCS1v15(),hashes.SHA256())
    except InvalidSignature:pass
    else:raise RuntimeError('modified request body accepted')
    request=csr.CertificationRequest({'certification_request_info':info,'signature_algorithm':{'algorithm':'sha256_rsa'},'signature':signature})
    from asn1crypto import pem
    Path(sys.argv[1]).write_bytes(pem.armor('CERTIFICATE REQUEST',request.dump()))
    s.destroyObject(pub);s.destroyObject(priv);s.logout();print('PASS PKCS#10 CSR with token signature and independent verification')
finally:s.closeSession();p.unload()
