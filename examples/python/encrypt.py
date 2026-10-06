#!/usr/bin/env python3
"""AES-GCM with a non-extractable session key and altered-tag rejection."""
import os
from pathlib import Path
import secrets
import PyKCS11 as P

p=P.PyKCS11Lib();p.load(os.environ.get('HSM_PKCS11_MODULE','/opt/p11-kit-client.so'))
slot=next(s for s in p.getSlotList(True) if p.getTokenInfo(s).label.strip()==os.environ['HSM_TOKEN_LABEL'])
s=p.openSession(slot,P.CKF_SERIAL_SESSION|P.CKF_RW_SESSION)
try:
    s.login(Path(os.environ['HSM_PIN_FILE']).read_text().removesuffix('\n').removesuffix('\r'))
    key=s.generateKey([(P.CKA_KEY_TYPE,P.CKK_AES),(P.CKA_VALUE_LEN,32),(P.CKA_ENCRYPT,True),(P.CKA_DECRYPT,True),(P.CKA_TOKEN,False)],P.Mechanism(P.CKM_AES_KEY_GEN,None))
    nonce=secrets.token_bytes(12);aad=b'HSM Lab record-v1';plain=b'Authenticated payload'
    ciphertext=bytes(s.encrypt(key,plain,P.AES_GCM_Mechanism(nonce,aad,128)))
    assert bytes(s.decrypt(key,ciphertext,P.AES_GCM_Mechanism(nonce,aad,128)))==plain
    altered=ciphertext[:-1]+bytes([ciphertext[-1]^1])
    try:s.decrypt(key,altered,P.AES_GCM_Mechanism(nonce,aad,128))
    except P.PyKCS11Error as e:
        if e.value!=P.CKR_ENCRYPTED_DATA_INVALID:raise
    else:raise RuntimeError('altered authentication tag accepted')
    assert s.getAttributeValue(key,[P.CKA_SENSITIVE,P.CKA_EXTRACTABLE])==[True,False]
    s.destroyObject(key);s.logout();print('PASS AES-GCM round trip; altered-tag rejection; non-extractable session key')
finally:s.closeSession();p.unload()
