#!/usr/bin/env python3
"""ML-DSA and ML-KEM through the PKCS#11 gateway; external OpenSSL proofs."""
import argparse
import hashlib
import hmac
import os
from pathlib import Path
import subprocess
import tempfile
from p11 import Client,Error


def der(tag,value):
    n=len(value)
    length=bytes([n]) if n<128 else bytes([0x80+(n.bit_length()+7)//8])+n.to_bytes((n.bit_length()+7)//8,'big')
    return bytes([tag])+length+value

def public_der(raw,algorithm,parameter_set):
    # NIST algorithm OIDs; AlgorithmIdentifier parameters are absent.
    tail=([1,2,3][[512,768,1024].index(parameter_set)] if algorithm=='ML-KEM'
          else [17,18,19][[44,65,87].index(parameter_set)])
    oid=bytes.fromhex('60864801650304')+bytes([4 if algorithm=='ML-KEM' else 3,tail])
    return der(0x30,der(0x30,der(6,oid))+der(3,b'\0'+raw))

def openssl(args,success=True):
    run=subprocess.run(['openssl',*args],capture_output=True,timeout=30)
    if (run.returncode==0)!=success:
        raise AssertionError('OpenSSL verification result differed from expected: '+run.stderr.decode()[:300])
    return run

def signing(client,set,pair=None):
    pub,priv=pair or client.pair('ML-DSA',set)
    message=b'HSM lab: independently verified ML-DSA'
    signature=client.sign(priv,message)
    assert len(signature)=={44:2420,65:3309,87:4627}[set]
    client.verify(pub,message,signature)
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp);(root/'public.der').write_bytes(public_der(client.attribute(pub,0x11),'ML-DSA',set))
        (root/'message').write_bytes(message);(root/'signature').write_bytes(signature)
        command=['pkeyutl','-verify','-rawin','-pubin','-keyform','DER','-inkey',str(root/'public.der'),'-in',str(root/'message'),'-sigfile',str(root/'signature')]
        openssl(command)
        (root/'message').write_bytes(message+b' changed');openssl(command,False)
        (root/'message').write_bytes(message)
        (root/'signature').write_bytes(bytes([signature[0]^1])+signature[1:]);openssl(command,False)
    try:client.verify(pub,message+b' changed',signature)
    except Error as error:assert error.code==0xc0
    else:raise AssertionError('modified message accepted')
    print(f'PASS ML-DSA-{set}: gateway signature, OpenSSL verification, message/signature rejection')

def protected(client,key):
    assert client.attribute(key,0x103)==b'\1' # sensitive
    assert client.attribute(key,0x162)==b'\0' # extractable
    try:client.attribute(key,0x11)
    except Error as error:assert error.code==0x11
    else:raise AssertionError('protected key value was exposed')

def kem(client,set,pair=None):
    pub,priv=pair or client.pair('ML-KEM',set)
    ct,key=client.encapsulate(pub)
    assert len(ct)=={512:768,768:1088,1024:1568}[set]
    recovered=client.decapsulate(priv,ct)
    challenge=b'key confirmation: distinct from encryption and signatures'
    expected=client.sign(key,challenge,0x251)
    assert hmac.compare_digest(expected,client.sign(recovered,challenge,0x251))
    protected(client,key);protected(client,recovered);protected(client,priv)
    changed=client.decapsulate(priv,bytes([ct[0]^1])+ct[1:])
    assert not hmac.compare_digest(expected,client.sign(changed,challenge,0x251))
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp);(root/'public.der').write_bytes(public_der(client.attribute(pub,0x11),'ML-KEM',set))
        openssl(['pkeyutl','-encap','-pubin','-keyform','DER','-inkey',str(root/'public.der'),'-out',str(root/'ciphertext'),'-secret',str(root/'secret')])
        external=root.joinpath('secret').read_bytes()
        recovered=client.decapsulate(priv,root.joinpath('ciphertext').read_bytes())
        assert hmac.compare_digest(hmac.digest(external,challenge,'sha256'),client.sign(recovered,challenge,0x251))
        protected(client,recovered)
    print(f'PASS ML-KEM-{set}: encapsulation, OpenSSL-to-gateway decapsulation, protected secret, tampered-ciphertext confirmation failure')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('workflow',choices=['sign','kem','all'],default='all',nargs='?')
    parser.add_argument('--parameter-set',type=int)
    args=parser.parse_args()
    pin=Path(os.environ['HSM_PIN_FILE']).read_text().strip()
    with Client(os.environ['HSM_TOKEN_LABEL'],pin) as client:
        if args.workflow in ('sign','all'):
            for set in ([args.parameter_set] if args.parameter_set else [44,65,87]):signing(client,set)
        if args.workflow in ('kem','all'):
            for set in ([args.parameter_set] if args.parameter_set else [512,768,1024]):kem(client,set)
    print('PASS PQC example: session objects released; no private keys or shared secrets printed')
