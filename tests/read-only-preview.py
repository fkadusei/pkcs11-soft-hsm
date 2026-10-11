#!/usr/bin/env python3
"""Ephemeral loopback-only browser QA adapter. No mutation requests are forwarded.

Reads the test administrator credential from stdin, creates a temporary auditor,
and removes it on shutdown. Browser-visible responses never contain credentials.
This adapter is not shipped in or used by the application service.
"""
import atexit
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import secrets
import signal
import sys
import urllib.error
import urllib.request

base='http://127.0.0.1:8084';admin=sys.stdin.read().strip();name='browser-review-'+secrets.token_hex(4)
def request(path,method='GET',data=None,token=admin):
    body=None if data is None else json.dumps(data).encode()
    req=urllib.request.Request(base+path,data=body,method=method,headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
    return urllib.request.urlopen(req,timeout=30)
with request('/api/v1/identities','POST',{'name':name,'role':'auditor'}) as res:auditor=json.load(res)['credential']
def cleanup():
    try:request('/api/v1/identities/'+name,'DELETE').close()
    except Exception:pass
atexit.register(cleanup)
for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,lambda *_:sys.exit(0))
allowed={'/api/v1/me','/api/v1/status','/api/v1/tokens','/api/v1/audit','/api/v1/policy','/api/v1/identities','/api/v1/labs','/api/v1/probe'}
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        if not (self.path in allowed or self.path=='/' or self.path.startswith('/assets/') or self.path.startswith('/docs/')):self.send_error(403);return
        try:res=request(self.path,token=auditor)
        except urllib.error.HTTPError as error:res=error
        with res:
            data=res.read();self.send_response(res.status)
            for key,value in res.headers.items():
                if key.lower() not in ('transfer-encoding','connection','content-length','set-cookie'):self.send_header(key,value)
            self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
    def do_POST(self):self.send_error(403,'Read-only browser verification adapter')
    do_PUT=do_POST
    do_DELETE=do_POST
print('Read-only browser verification on http://127.0.0.1:8085; mutation forwarding disabled',flush=True)
HTTPServer(('127.0.0.1',8085),Handler).serve_forever()
