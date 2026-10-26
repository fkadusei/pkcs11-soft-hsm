#!/usr/bin/env python3
"""Sign with the existing upgrade-proof key without creating or restoring objects."""
import argparse,json,os,pathlib,subprocess
p=argparse.ArgumentParser();p.add_argument('--state-file',type=pathlib.Path,required=True);p.add_argument('--context');p.add_argument('--namespace',default='hsm-lab');a=p.parse_args()
if a.state_file.stat().st_mode&0o077:p.error('private state file required')
r=json.loads(a.state_file.read_text());state={k:r[k] for k in ('serial','pin','id')}
context=a.context or pathlib.Path('.lab/kube-context').read_text().strip()
proof='''import json,sys,PyKCS11 as P
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.hazmat.primitives import hashes
r=json.load(sys.stdin);p=P.PyKCS11Lib();p.load('/opt/p11-kit-client.so');slot=next(s for s in p.getSlotList(True) if p.getTokenInfo(s).serialNumber.strip()==r['serial']);s=p.openSession(slot,P.CKF_SERIAL_SESSION|P.CKF_RW_SESSION);s.login(r['pin']);id=bytes.fromhex(r['id']);pub=s.findObjects([(P.CKA_ID,id),(P.CKA_CLASS,P.CKO_PUBLIC_KEY)])[0];priv=s.findObjects([(P.CKA_ID,id),(P.CKA_CLASS,P.CKO_PRIVATE_KEY)])[0];n,e=s.getAttributeValue(pub,[P.CKA_MODULUS,P.CKA_PUBLIC_EXPONENT]);key=rsa.RSAPublicNumbers(int.from_bytes(bytes(e),'big'),int.from_bytes(bytes(n),'big')).public_key();message=b'Credential lifecycle key continuity';sig=bytes(s.sign(priv,message,P.Mechanism(P.CKM_SHA256_RSA_PKCS,None)));key.verify(sig,message,padding.PKCS1v15(),hashes.SHA256());assert s.getAttributeValue(priv,[P.CKA_SENSITIVE,P.CKA_EXTRACTABLE])==[True,False];s.logout();s.closeSession();p.unload();print('PASS existing protected RSA-2048 key signs through gateway and verifies independently')'''
result=subprocess.run(['kubectl','--context',context,'-n',a.namespace,'exec','-i','deployment/hsm-lab','-c','client','--','python3','-c',proof],input=json.dumps(state),capture_output=True,text=True,timeout=60)
if result.returncode:raise SystemExit('Existing-key continuity verification failed; secret-bearing worker output suppressed')
print(result.stdout.strip())
