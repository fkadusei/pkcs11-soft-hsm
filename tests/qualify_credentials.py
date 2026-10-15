#!/usr/bin/env python3
"""Exercise management credential workflows via the host CLI and real authenticated API."""
import argparse,datetime,json,os,pathlib,secrets,subprocess,tempfile,time,urllib.request,urllib.error
ROOT=pathlib.Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--url',default='http://127.0.0.1:8084');p.add_argument('--credential-file',type=pathlib.Path,required=True)
p.add_argument('--output',type=pathlib.Path,required=True);p.add_argument('--namespace',default='hsm-lab');p.add_argument('--context',default='')
p.add_argument('--isolated-onboarding',action='store_true',help='retire bootstrap ONLY in a disposable namespace')
a=p.parse_args()
from urllib.parse import urlparse
u=urlparse(a.url)
if u.scheme!='http' or u.hostname not in ('127.0.0.1','localhost','::1') or u.username or u.query or u.fragment or u.path:p.error('qualification requires a loopback HTTP origin')

if a.isolated_onboarding and (a.namespace=='hsm-lab' or not a.namespace.startswith('hsm-credentials-qualification')):p.error('isolated onboarding requires an explicit disposable qualification namespace')
if a.credential_file.stat().st_mode&0o077:p.error('private credential file required')
admin=a.credential_file.read_text().strip()
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*args,**kwargs):return None
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
def api(secret,method,path,body=None,cookie=None,expect=200):
 headers={'Content-Type':'application/json'}
 if cookie:headers.update({'Cookie':cookie,'Origin':a.url})
 else:headers['Authorization']='Bearer '+secret
 req=urllib.request.Request(a.url+'/api/v1/'+path,data=None if body is None else json.dumps(body).encode(),method=method,headers=headers)
 try:
  with opener.open(req,timeout=90) as res:status=res.status;raw=res.read();cookies=res.headers.get('Set-Cookie','')
 except urllib.error.HTTPError as e:status=e.code;raw=e.read();cookies=''
 if status!=expect:raise RuntimeError(f'{method} {path}: HTTP {status}, expected {expect}')
 return json.loads(raw),cookies

def cli(secret_file,*args,expect=0):
 cmd=[str(ROOT/'bin/hsmctl'),'--url',a.url]
 if secret_file:cmd+=['--token-file',str(secret_file)]
 result=subprocess.run(cmd+list(args),capture_output=True,text=True,timeout=100)
 if result.returncode!=expect:raise RuntimeError(f'CLI {args[0]} failed (exit {result.returncode}); credential output suppressed')
 for secret in issued:
  if secret and (secret in result.stdout or secret in result.stderr):raise RuntimeError('CLI exposed a credential')
 return result

def inventory(secret):
 r,_=api(secret,'GET','probe')
 return sorted((t['serial'],t['label'],sorted((k['id'],k['class'],k['type'],k.get('bits'),k.get('parameter_set'),k['sensitive'],k['extractable']) for k in t['keys'])) for t in r['tokens'])
issued=[admin];checks=[];names=[];before=inventory(admin)
with tempfile.TemporaryDirectory(prefix='hsm-credential-qualification-') as tmp:
 os.chmod(tmp,0o700);tmp=pathlib.Path(tmp)
 try:
  name='cred-drill-'+secrets.token_hex(5);names.append(name);initial=tmp/'initial.key';replacement=tmp/'replacement.key'
  cli(a.credential_file,'credential','onboard','--name',name,'--role','auditor','--ttl','1h','--output',str(initial))
  first=initial.read_text().strip();issued.append(first)
  if initial.stat().st_mode&0o077 or initial.with_name(initial.name+'.pending.json').stat().st_mode&0o077:raise RuntimeError('private files exposed')
  api(first,'GET','me');checks.append('CLI onboarding saves private files and verifies activation without printing secrets')
  api(first,'POST','credentials/issues',{'name':'forbidden','role':'operator'},expect=403)
  api(first,'POST',f'identities/{name}/credentials/recover',{},expect=403)
  checks.append('auditor cannot issue or recover other credentials')
  session_req=urllib.request.Request(a.url+'/api/v1/session',data=json.dumps({'token':first}).encode(),headers={'Content-Type':'application/json','Origin':a.url})
  with opener.open(session_req) as res:cookie=res.headers['Set-Cookie'].split(';')[0]
  api('', 'GET','me',cookie=cookie)
  cli(initial,'credential','rotate','--ttl','1h','--output',str(initial),expect=1)
  api(first,'GET','me');checks.append('save collision leaves old access valid')
  cli(initial,'credential','rotate','--ttl','1h','--output',str(replacement))
  next_secret=replacement.read_text().strip();issued.append(next_secret)
  api(first,'GET','me',expect=401);api('', 'GET','me',cookie=cookie,expect=401);api(next_secret,'GET','me')
  cli(None,'credential','activate','--output',str(replacement))
  checks.append('rotation invalidates old bearer and browser session; saved activation retry is idempotent')
  expired=tmp/'expiry.key';cli(replacement,'credential','rotate','--ttl','3s','--output',str(expired))
  short=expired.read_text().strip();issued.append(short);api(short,'GET','me')
  session_req=urllib.request.Request(a.url+'/api/v1/session',data=json.dumps({'token':short}).encode(),headers={'Content-Type':'application/json','Origin':a.url})
  with opener.open(session_req) as res:short_cookie=res.headers['Set-Cookie'].split(';')[0]
  time.sleep(4);api(short,'GET','me',expect=401);api('', 'GET','me',cookie=short_cookie,expect=401)
  checks.append('short-lifetime bearer and console session expire with HTTP 401')
  recovered=tmp/'recovered.key';cli(a.credential_file,'credential','recover','--name',name,'--ttl','1h','--output',str(recovered))
  restored=recovered.read_text().strip();issued.append(restored);meta,_=api(restored,'GET','credentials')
  if meta['role']!='auditor':raise RuntimeError('recovery changed role')
  api(short,'GET','me',expect=401);checks.append('administrator recovery preserves role and replaces expired access')
  cli(a.credential_file,'credential','revoke','--name',name,'--confirm',name);api(restored,'GET','me',expect=401)
  checks.append('explicit revocation denies replacement credential')
  # Read-only onboarding data supports the console for every role.
  api(admin,'GET','onboarding')
  if a.isolated_onboarding:
   owner='owner-drill-'+secrets.token_hex(4);names.append(owner);owner_file=tmp/'owner.key'
   cli(a.credential_file,'credential','onboard','--name',owner,'--role','administrator','--ttl','15s','--output',str(owner_file))
   owner_secret=owner_file.read_text().strip();issued.append(owner_secret)
   cli(owner_file,'credential','setup-complete','--retire-bootstrap');api(admin,'GET','me',expect=401)
   old_admin=admin;admin=owner_secret
   checks.append('isolated setup completion retires bootstrap while named administrator remains active')
  after=inventory(admin)
  if after!=before:raise RuntimeError('public token/key inventory changed')
  checks.append('all visible token/key IDs, types and attributes preserved')
  events,_=api(admin,'GET','audit');raw=json.dumps(events)
  if any(s in raw for s in issued):raise RuntimeError('credential leaked into audit')
  checks.append('lifecycle outcomes audited without credential values')
 finally:
  for name in reversed(names):
   if a.isolated_onboarding and name.startswith('owner-drill-'):continue # retained for offline recovery qualification
   api(admin,'DELETE','identities/'+name)
report={'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'context':a.context,'namespace':a.namespace,'url':a.url,'passed':checks,'public_inventory_unchanged':True,'boundary':'Only public key metadata counted; exact private/secret inventory requires each token PIN. Existing working-lab administrators and token PINs unchanged.'}
if a.isolated_onboarding:report['offline_recovery_identity']=owner
# These reports contain metadata and outcomes only.
a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(report,indent=2)+'\n')
print(f'{len(checks)} credential qualification checks passed; evidence: {a.output}')
