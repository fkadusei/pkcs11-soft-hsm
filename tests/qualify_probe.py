#!/usr/bin/env python3
"""Disposable real-gateway probe checks; credential is read privately from stdin."""
import ctypes as C
import json
import os
from pathlib import Path
import secrets
import sys
import time
import requests
sys.path.insert(0,'/opt/examples/pqc')
from p11 import Client,Mechanism,U,B,P

base=os.environ.get('HSM_URL','http://127.0.0.1:8080')
credential=sys.stdin.read().strip();headers={'Authorization':'Bearer '+credential}
def api(method,path,body=None,status=200,h=headers):
 r=requests.request(method,base+'/api/v1/'+path,json=body,headers=h,timeout=100)
 assert r.status_code==status,(path,r.status_code,r.text[:180])
 return r.json()
def check(condition,message):
 assert condition,message
 print('PASS',message,flush=True)
pin=secrets.token_hex(12);label='probe-'+secrets.token_hex(4)
policy=api('GET','policy');safe=dict(policy,allow_import=False,allow_extractable=False,mechanisms=sorted(set(policy['mechanisms']+[15,23,28,29])))
serial=None;keys=[];auditor_name='probe-review-'+secrets.token_hex(4);auditor=None
try:
 api('PUT','policy',safe)
 serial=api('POST','tokens',{'label':label,'pin':pin,'so_pin':secrets.token_hex(12)})['serial']
 for algorithm,extra in [('RSA',{'bits':2048}),('EC',{'bits':256}),('AES',{'bits':256}),('HMAC',{'bits':256}),('ML-KEM',{'parameter_set':'768'}),('ML-DSA',{'parameter_set':'65'})]:
  k=api('POST',f'tokens/{serial}/keys',{'pin':pin,'label':'probe-'+algorithm,'algorithm':algorithm,**extra});keys.append(k['id'])
 public=api('GET','probe')
 t=next(t for t in public['tokens'] if t['serial']==serial)
 check(len(t['keys'])==4 and all(k['class']=='public' for k in t['keys']),'public probe excludes private and secret objects')
 mechs={m['id']:m for m in t['mechanisms']}
 check(all(mechs[m]['pkcs11']==name for m,name in [(15,'CKM_ML_KEM_KEY_PAIR_GEN'),(23,'CKM_ML_KEM'),(28,'CKM_ML_DSA_KEY_PAIR_GEN'),(29,'CKM_ML_DSA')]),'live PQC discovery has readable canonical names')
 auth=api('POST','probe',{'token':serial,'pin':pin});t=next(t for t in auth['tokens'] if t['serial']==serial)
 check(len(t['keys'])==10,'authenticated inventory includes all ten key objects')
 bytype={k['algorithm'] for k in t['keys']}
 check(bytype=={'RSA','EC','AES','Generic secret','ML-KEM','ML-DSA'},'existing key types include classical and PQC names')
 check(any(k['algorithm']=='RSA' and k.get('bits')==2048 for k in t['keys']) and any(k.get('curve')=='P-256' for k in t['keys']) and any(k['algorithm']=='ML-KEM' and k.get('parameter_set')=='768' for k in t['keys']),'sizes, curve and PQC parameter sets are metadata')
 check(pin not in json.dumps(auth) and credential not in json.dumps(auth),'probe response contains no PIN or management credential')
 with Client(serial,pin,serial=True) as c:
  pub=c.find(bytes.fromhex(keys[5]),2);private=c.find(bytes.fromhex(keys[5]),3)
  message=b'probe execution evidence'
  m=Mechanism(29,None,0);n=U()
  c.call('SignInit',[U,P,U],c.session,C.byref(m),private)
  c.call('Sign',[U,P,U,P,C.POINTER(U)],c.session,message,len(message),None,C.byref(n))
  out=(B*n.value)();c.call('Sign',[U,P,U,P,C.POINTER(U)],c.session,message,len(message),out,C.byref(n))
  public_kem=c.find(bytes.fromhex(keys[4]),2);private_kem=c.find(bytes.fromhex(keys[4]),3)
  ct,key=c.encapsulate(public_kem);c.decapsulate(private_kem,ct)
 report=api('GET','probe');usage=[u for u in report['usage']['entries'] if u['token']==serial]
 sign=next(u for u in usage if u['id']==29 and u['function']=='C_Sign')
 encap=next(u for u in usage if u['id']==23 and u['function']=='C_EncapsulateKey')
 check(sign['confirmed_executions']==1 and sign['buffer_queries']==1 and sign['historical_unclassified_calls']==0,'ML-DSA length query is excluded from execution count')
 check(encap['confirmed_executions']==1 and encap['buffer_queries']==1,'ML-KEM length query is excluded from execution count')
 check(report['usage']['retained_records']>250,'probe aggregates retained history beyond audit endpoint window')
 api('PUT','policy',dict(safe,mechanisms=[m for m in safe['mechanisms'] if m!=29]))
 try:
  filtered=api('GET','probe');t=next(t for t in filtered['tokens'] if t['serial']==serial)
  check(29 not in [m['id'] for m in t['mechanisms']],'policy-denied mechanism disappears from live discovery')
 finally:api('PUT','policy',safe)
 auditor=api('POST','identities',{'name':auditor_name,'role':'auditor'},201)
 ah={'Authorization':'Bearer '+auditor['credential']}
 review=api('GET','probe',h=ah);check(bool(review['tokens']),'auditor can read named public discovery and use')
 api('POST','probe',{'token':serial,'pin':pin},403,ah)
 check(True,'auditor is denied authenticated inventory')
 api('PUT','exercises',{'audit_unavailable':True})
 try:api('GET','probe',status=422)
 finally:api('PUT','exercises',{})
 check(True,'gateway discovery outage is reported as an error, not an empty inventory')
 Path('/tmp/probe-qualification.json').write_text(json.dumps({'engine':report['engine'],'architecture':os.uname().machine,'time':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'checks':['classical/PQC live discovery names','public/authenticated inventory scopes','key metadata parameters','query/execution counters','all-retained-history aggregation','policy filtering','auditor read/denial','no PIN or credential in reports','fail-closed discovery outage']},indent=2)+'\n')
finally:
 api('PUT','exercises',{})
 if serial:
  for id in keys:api('POST',f'tokens/{serial}/keys/{id}/destroy',{'pin':pin,'confirm':id})
 if auditor:api('DELETE','identities/'+auditor_name)
 api('PUT','policy',policy)
