#!/usr/bin/env python3
"""Envelope encryption with explicit disposable-key export/import permission."""
import os
from pathlib import Path
import secrets
import PyKCS11 as P

p=P.PyKCS11Lib();p.load(os.environ.get('HSM_PKCS11_MODULE','/opt/p11-kit-client.so'))
slot=next(s for s in p.getSlotList(True) if p.getTokenInfo(s).label.strip()==os.environ['HSM_TOKEN_LABEL'])
s=p.openSession(slot,P.CKF_SERIAL_SESSION|P.CKF_RW_SESSION)
try:
    s.login(Path(os.environ['HSM_PIN_FILE']).read_text().removesuffix('\n').removesuffix('\r'))
    base=[(P.CKA_KEY_TYPE,P.CKK_AES),(P.CKA_VALUE_LEN,32),(P.CKA_TOKEN,False)]
    wrapping=s.generateKey(base+[(P.CKA_WRAP,True),(P.CKA_UNWRAP,True)],P.Mechanism(P.CKM_AES_KEY_GEN,None))
    data=s.generateKey(base+[(P.CKA_ENCRYPT,True),(P.CKA_DECRYPT,True),(P.CKA_EXTRACTABLE,True)],P.Mechanism(P.CKM_AES_KEY_GEN,None))
    nonce=secrets.token_bytes(12);aad=b'envelope-v1';plaintext=b'The payload and wrapped data key travel together.'
    ciphertext=bytes(s.encrypt(data,plaintext,P.AES_GCM_Mechanism(nonce,aad,128)))
    wrapped=bytes(s.wrapKey(wrapping,data,P.Mechanism(P.CKM_AES_KEY_WRAP,None)))
    s.destroyObject(data)
    recovered=s.unwrapKey(wrapping,wrapped,[(P.CKA_CLASS,P.CKO_SECRET_KEY),(P.CKA_KEY_TYPE,P.CKK_AES),(P.CKA_TOKEN,False),(P.CKA_DECRYPT,True)],P.Mechanism(P.CKM_AES_KEY_WRAP,None))
    assert bytes(s.decrypt(recovered,ciphertext,P.AES_GCM_Mechanism(nonce,aad,128)))==plaintext
    assert s.getAttributeValue(recovered,[P.CKA_SENSITIVE,P.CKA_EXTRACTABLE])==[True,False]
    s.destroyObject(recovered);s.destroyObject(wrapping);s.logout()
    print('PASS envelope encryption: wrapped data key, fresh GCM nonce, protected unwrapped object')
finally:s.closeSession();p.unload()
