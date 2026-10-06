#!/usr/bin/env python3
"""PKCS#11 signing with independent verification. No private key export."""
import os
from pathlib import Path
import PyKCS11 as P
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

module=os.environ.get('HSM_PKCS11_MODULE','/opt/p11-kit-client.so')
pin=Path(os.environ['HSM_PIN_FILE']).read_text().removesuffix('\n').removesuffix('\r')
label=os.environ['HSM_TOKEN_LABEL']
p=P.PyKCS11Lib();p.load(module)
slot=next(s for s in p.getSlotList(True) if p.getTokenInfo(s).label.strip()==label)
s=p.openSession(slot,P.CKF_SERIAL_SESSION|P.CKF_RW_SESSION)
try:
    s.login(pin)
    pub,priv=s.generateKeyPair([(P.CKA_MODULUS_BITS,2048),(P.CKA_PUBLIC_EXPONENT,(1,0,1)),(P.CKA_VERIFY,True),(P.CKA_TOKEN,False)],[(P.CKA_SIGN,True),(P.CKA_TOKEN,False)],P.Mechanism(P.CKM_RSA_PKCS_KEY_PAIR_GEN,None))
    message=b'HSM Lab: Python signature'
    sig=bytes(s.sign(priv,message,P.Mechanism(P.CKM_SHA256_RSA_PKCS,None)))
    n,e=s.getAttributeValue(pub,[P.CKA_MODULUS,P.CKA_PUBLIC_EXPONENT])
    key=rsa.RSAPublicNumbers(int.from_bytes(bytes(e),'big'),int.from_bytes(bytes(n),'big')).public_key()
    key.verify(sig,message,padding.PKCS1v15(),hashes.SHA256())
    try:key.verify(sig,b'modified',padding.PKCS1v15(),hashes.SHA256())
    except InvalidSignature:pass
    else:raise RuntimeError('modified message accepted')
    s.destroyObject(pub);s.destroyObject(priv);s.logout()
    print('PASS Python PKCS#11 signing; independent verification and modified-message rejection')
finally:s.closeSession();p.unload()
