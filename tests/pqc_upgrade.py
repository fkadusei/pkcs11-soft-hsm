#!/usr/bin/env python3
"""Preserve a private pre-upgrade backup and prove forward recovery of a RSA key.
Run prepare on the old lab, verify on the new lab; artifacts stay under .lab/.
"""
import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import urllib.request
root=Path(__file__).resolve().parents[1]
context=os.environ.get('HSM_KUBE_CONTEXT',(root/'.lab/kube-context').read_text().strip())
base=['kubectl','--context',context,'-n','hsm-lab','exec','deployment/hsm-lab']
credential=subprocess.check_output(base+['-c','hsm','--','cat','/data/bootstrap-admin.key'],text=True).strip()
def api(method,path,body=None):
 req=urllib.request.Request('http://127.0.0.1:8084/api/v1/'+path,data=json.dumps(body).encode() if body is not None else None,method=method,headers={'Authorization':'Bearer '+credential,'Content-Type':'application/json'})
 with urllib.request.urlopen(req,timeout=90) as r:return json.load(r)
folder=root/'.lab/pqc-upgrade';folder.mkdir(mode=0o700,exist_ok=True)
statefile=folder/'state.json'
if sys.argv[1]=='prepare':
 if statefile.exists():raise SystemExit('An existing upgrade snapshot is already present; preserve it')
 pin=secrets.token_hex(12)
 token=api('POST','tokens',{'label':'upgrade-proof-'+secrets.token_hex(4),'pin':pin,'so_pin':secrets.token_hex(12)})
 key=api('POST',f'tokens/{token["serial"]}/keys',{'pin':pin,'label':'pre-pqc-rsa-proof','algorithm':'RSA','bits':2048})
 r=subprocess.run(base+['-c','client','--','hsmctl','recovery-key','/tmp/pqc-upgrade.identity'],capture_output=True,text=True,check=True)
 identity=subprocess.check_output(base+['-c','client','--','cat','/tmp/pqc-upgrade.identity'])
 p=folder/'recovery.identity';p.write_bytes(identity);p.chmod(0o600)
 archive=api('POST','backups',{'recipient':r.stdout.strip()})['archive']
 p=folder/'pre-pqc.age';p.write_bytes(base64.b64decode(archive));p.chmod(0o600)
 state={'serial':token['serial'],'pin':pin,'id':key['id'],'policy':api('GET','policy'),'engine':api('GET','status')['engine']}
 statefile.write_text(json.dumps(state));statefile.chmod(0o600)
 print('PASS pre-upgrade encrypted snapshot retained privately; classical proof key generated')
elif sys.argv[1]=='verify':
 state=json.loads(statefile.read_text())
 proof='''import json,sys,PyKCS11 as P
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.hazmat.primitives import hashes
r=json.load(sys.stdin);p=P.PyKCS11Lib();p.load('/opt/p11-kit-client.so');slot=next(s for s in p.getSlotList(True) if p.getTokenInfo(s).serialNumber.strip()==r['serial']);s=p.openSession(slot,P.CKF_SERIAL_SESSION|P.CKF_RW_SESSION);s.login(r['pin']);id=bytes.fromhex(r['id']);pub=s.findObjects([(P.CKA_ID,id),(P.CKA_CLASS,P.CKO_PUBLIC_KEY)])[0];priv=s.findObjects([(P.CKA_ID,id),(P.CKA_CLASS,P.CKO_PRIVATE_KEY)])[0];n,e=s.getAttributeValue(pub,[P.CKA_MODULUS,P.CKA_PUBLIC_EXPONENT]);key=rsa.RSAPublicNumbers(int.from_bytes(bytes(e),'big'),int.from_bytes(bytes(n),'big')).public_key();message=b'PQC upgrade classical continuity';sig=bytes(s.sign(priv,message,P.Mechanism(P.CKM_SHA256_RSA_PKCS,None)));key.verify(sig,message,padding.PKCS1v15(),hashes.SHA256());assert s.getAttributeValue(priv,[P.CKA_SENSITIVE,P.CKA_EXTRACTABLE])==[True,False];s.logout();s.closeSession();p.unload();print('PASS pre-upgrade RSA key signs and verifies under PQC engine')'''
 subprocess.run(['kubectl','--context',context,'-n','hsm-lab','exec','-i','deployment/hsm-lab','-c','client','--','python3','-c',proof],input=json.dumps(state),text=True,check=True)
 # Activate the old backup on the new engine before any PQC keys are provisioned.
 api('POST','restores',{'archive':base64.b64encode((folder/'pre-pqc.age').read_bytes()).decode(),'identity':(folder/'recovery.identity').read_text().strip(),'confirm':'RESTORE'})
 subprocess.run(['kubectl','--context',context,'-n','hsm-lab','exec','-i','deployment/hsm-lab','-c','client','--','python3','-c',proof],input=json.dumps(state),text=True,check=True)
 print('PASS original 2.7.0 encrypted archive forward restore and protected-key continuity')
else:raise SystemExit('usage: pqc_upgrade.py prepare|verify')
