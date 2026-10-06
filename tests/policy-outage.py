#!/usr/bin/env python3
"""Real policy-socket outage in the explicitly selected local HSM lab."""
import json
import os
from pathlib import Path
import subprocess

context=os.environ.get('HSM_KUBE_CONTEXT',Path('.lab/kube-context').read_text().strip())
base=['kubectl','--context',context,'-n','hsm-lab','exec','deployment/hsm-lab']
code='''import json,sys,PyKCS11 as P
p=P.PyKCS11Lib();p.load('/opt/p11-kit-client.so');s=p.openSession(p.getSlotList(True)[0],P.CKF_SERIAL_SESSION)
print('READY',flush=True);sys.stdin.readline()
try:s.generateRandom(16)
except P.PyKCS11Error as e:print(json.dumps({'rv':e.value}),flush=True)
else:print(json.dumps({'rv':0}),flush=True)
sys.stdin.readline();s.closeSession();p.unload()
'''
client=subprocess.Popen(base+['-i','-c','client','--','python3','-c',code],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
assert client.stdout.readline().strip()=='READY'
hidden=False
try:
    subprocess.run(base+['-c','hsm','--','mv','/run/private/policy.sock','/run/private/policy.sock.offline'],check=True,capture_output=True);hidden=True
    client.stdin.write('\n');client.stdin.flush();result=json.loads(client.stdout.readline())
    assert result['rv']==0x30,result
finally:
    if hidden:subprocess.run(base+['-c','hsm','--','mv','/run/private/policy.sock.offline','/run/private/policy.sock'],check=True,capture_output=True)
    client.stdin.write('\n');client.stdin.flush();client.stdin.close()
    client.wait(timeout=20)
    assert client.returncode==0,client.stderr.read()
print('PASS real policy-socket outage: existing PKCS#11 client denied RNG; socket restored; normal cleanup succeeded')
