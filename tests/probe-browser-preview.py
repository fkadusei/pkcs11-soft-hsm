#!/usr/bin/env python3
"""Temporary loopback QA adapter for a disposable probe token. Not a product service.
Reads management credential from stdin. Only probe metadata reads are forwarded;
authenticated POST is restricted to the test token and its synthetic user PIN.
"""
import atexit
from http.server import BaseHTTPRequestHandler,HTTPServer
import json
import os
import secrets
import signal
import sys
import urllib.error
import urllib.request

base=os.environ.get('HSM_URL','http://127.0.0.1:8084');credential=sys.stdin.read().strip()
pin='Disposable-Probe-PIN-01';ids=[]
def request(path,method='GET',data=None):
 body=json.dumps(data).encode() if data is not None else None
 return urllib.request.urlopen(urllib.request.Request(base+path,data=body,method=method,headers={'Authorization':'Bearer '+credential,'Content-Type':'application/json'}),timeout=100)
with request('/api/v1/tokens','POST',{'label':'probe-browser-'+secrets.token_hex(3),'pin':pin,'so_pin':'Disposable-Probe-SO-01'}) as r:serial=json.load(r)['serial']
for algorithm,extra in [('RSA',{'bits':2048}),('AES',{'bits':256}),('ML-KEM',{'parameter_set':'768'}),('ML-DSA',{'parameter_set':'65'})]:
 with request('/api/v1/tokens/'+serial+'/keys','POST',{'pin':pin,'label':'browser-'+algorithm,'algorithm':algorithm,**extra}) as r:ids.append(json.load(r)['id'])
def cleanup():
 for id in ids:
  try:
   with request('/api/v1/tokens/'+serial+'/keys/'+id+'/destroy','POST',{'pin':pin,'confirm':id}) as r:r.read()
  except Exception:pass
atexit.register(cleanup)
for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,lambda *_:sys.exit(0))
allowed={'/api/v1/me','/api/v1/status','/api/v1/tokens','/api/v1/probe','/api/v1/policy'}
class Handler(BaseHTTPRequestHandler):
 def log_message(self,*args):pass
 def forward(self,method='GET',data=None):
  try:r=request(self.path,method,data)
  except urllib.error.HTTPError as e:r=e
  with r:
   body=r.read();self.send_response(r.status)
   for key,value in r.headers.items():
    if key.lower() not in ('connection','content-length','transfer-encoding','set-cookie'):self.send_header(key,value)
   self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
 def do_GET(self):
  if self.path not in allowed and self.path!='/' and not self.path.startswith(('/assets/','/docs/')):self.send_error(403);return
  self.forward()
 def do_POST(self):
  if self.path!='/api/v1/probe':self.send_error(403);return
  length=int(self.headers.get('Content-Length','0'))
  if not 0<length<=4096:self.send_error(400);return
  try:data=json.loads(self.rfile.read(length))
  except ValueError:self.send_error(400);return
  if data!={'token':serial,'pin':pin}:self.send_error(403);return
  self.forward('POST',data)
 def do_PUT(self):self.send_error(403)
 def do_DELETE(self):self.send_error(403)
print('Scoped probe browser QA on http://127.0.0.1:8085; authenticated inventory is restricted to its disposable token',flush=True)
HTTPServer(('127.0.0.1',8085),Handler).serve_forever()
