"""Explicit qualification-only readmission after maintenance, never a product fallback."""
import os,requests

def readmit_after_maintenance(base,headers,method,path):
 name=os.environ.get('HSM_TEST_APPLICATION')
 if not name or method!='POST' or path not in ('tokens','backups','restores','gateway/restart'):return
 r=requests.get(base+'/api/v1/applications',headers=headers,timeout=15);r.raise_for_status()
 if not any(g['name']==name and g['state']=='active' for g in r.json()['applications']):
  r=requests.post(base+'/api/v1/applications',headers=headers,json={'name':name,'ttl_seconds':3600},timeout=15)
  if r.status_code!=201:raise RuntimeError('qualification readmission rejected')

def grant_test_membership(base,headers,method,path,body,status):
 if not os.environ.get('HSM_TEST_APPLICATION') or method!='POST' or path!='identities' or status!=201:return
 name=body['name']
 r=requests.put(base+'/api/v1/partition/members/'+name,headers=headers,json={'ttl_seconds':3600},timeout=15)
 if r.status_code!=200:raise RuntimeError('explicit qualification membership rejected')
