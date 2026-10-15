#!/usr/bin/env python3
"""Loopback-only read-only adapter for credential UI QA; creates no identity."""
import argparse,http.server,json,os,pathlib,urllib.request,urllib.error
p=argparse.ArgumentParser();p.add_argument('--url',required=True);p.add_argument('--credential-file',type=pathlib.Path,required=True);p.add_argument('--port',type=int,default=8085);a=p.parse_args()
if a.credential_file.stat().st_mode&0o077:p.error('private credential required')
secret=a.credential_file.read_text().strip()
allowed={'/api/v1/me','/api/v1/status','/api/v1/tokens','/api/v1/identities','/api/v1/credentials','/api/v1/onboarding'}
class Handler(http.server.BaseHTTPRequestHandler):
 def log_message(self,*args):pass
 def do_GET(self):
  if not(self.path in allowed or self.path=='/' or self.path.startswith('/assets/') or self.path.startswith('/docs/')):self.send_error(403);return
  req=urllib.request.Request(a.url+self.path,headers={'Authorization':'Bearer '+secret})
  try:res=urllib.request.urlopen(req,timeout=90)
  except urllib.error.HTTPError as e:res=e
  with res:
   data=res.read()
   if secret.encode() in data:self.send_error(502);return
   self.send_response(res.status)
   for k,v in res.headers.items():
    if k.lower() not in ('transfer-encoding','connection','content-length','set-cookie'):self.send_header(k,v)
   self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
 def do_POST(self):self.send_error(403,'Read-only credential UI QA')
 do_PUT=do_POST;do_DELETE=do_POST
print(f'Read-only UI verification: http://127.0.0.1:{a.port}; no identities created and mutations blocked.',flush=True)
http.server.HTTPServer(('127.0.0.1',a.port),Handler).serve_forever()
