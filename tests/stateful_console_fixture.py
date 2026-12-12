#!/usr/bin/env python3
"""Loopback-only synthetic console fixture for visual checks; no HSM or secrets."""
import argparse
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from urllib.parse import urlparse

ROOT=Path(__file__).resolve().parents[1]
policy={'lms_warning':8,'lms_critical':4,'xmss_warning':128,'xmss_critical':64}

class Handler(SimpleHTTPRequestHandler):
    def __init__(self,*args,**kwargs):super().__init__(*args,directory=str(ROOT/'web/dist'),**kwargs)
    def log_message(self,format,*args):pass
    def reply(self,code,value,cookie=None):
        raw=json.dumps(value).encode();self.send_response(code)
        self.send_header('Content-Type','application/json');self.send_header('Cache-Control','no-store')
        if cookie:self.send_header('Set-Cookie',cookie)
        self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
    def authorized(self):return 'fixture_session=synthetic' in self.headers.get('Cookie','')
    def do_GET(self):
        path=urlparse(self.path).path
        if path=='/api/v1/me':
            return self.reply(200,{'name':'fixture-admin','role':'administrator'}) if self.authorized() else self.reply(401,{'error':'authentication required'})
        if path.startswith('/api/v1/') and not self.authorized():return self.reply(401,{'error':'authentication required'})
        if path=='/api/v1/partition':return self.reply(200,{'enabled':False,'access':True})
        if path=='/api/v1/status':return self.reply(200,{'engine':'synthetic fixture','pkcs11':'2.40 subset','crypto_extensions':['stateful-hbs-v1'],'gateway_ready':True,'sessions':0,'active_calls':0,'key_policy':False,'faults':{'latency_ms':0,'unavailable':False,'session_limit':0,'audit_unavailable':False},'policy':{'pin_limit':5,'allow_extractable':False,'allow_import':False,'mechanisms':[]}})
        if path=='/api/v1/tokens':return self.reply(200,[{'serial':'SYNTHETIC0001','label':'Disposable witnessed token','initialized':True,'flags':0}])
        if path=='/api/v1/reminders':return self.reply(200,{'version':1,'owner':'fixture-admin','generated_at':0,'preferences':{'enabled':False,'credential_enabled':False,'interval_days':30,'warning_days':7,'started_at':0},'items':[]})
        if path=='/api/v1/stateful/budgets':
            keys=[{'id':'a'*64,'token':'SYNTHETIC0001','algorithm':'LMS','capacity':32,'next_index':28,'remaining_signatures':4,'retired':False,'state':'critical'},
                  {'id':'b'*64,'token':'SYNTHETIC0001','algorithm':'XMSS','capacity':1024,'next_index':100,'remaining_signatures':924,'retired':False,'state':'healthy'},
                  {'id':'c'*64,'token':'SYNTHETIC0001','algorithm':'LMS','capacity':32,'next_index':2,'remaining_signatures':0,'retired':True,'state':'retired'}]
            return self.reply(200,{'version':1,'enabled':True,'generated_at':'2026-12-12T12:00:00Z','policy':policy,'keys':keys,'attention':1,'scope':'synthetic browser fixture'})
        if path.startswith('/api/v1/'):return self.reply(404,{'error':'fixture route unavailable'})
        if path.startswith('/docs/'):
            self.directory=str(ROOT/'docs/site');self.path=path.removeprefix('/docs/')
        return super().do_GET()
    def do_POST(self):
        path=urlparse(self.path).path;size=int(self.headers.get('Content-Length','0'))
        raw=self.rfile.read(min(size,4096))
        if path=='/api/v1/session':
            try:value=json.loads(raw)
            except ValueError:return self.reply(400,{'error':'invalid fixture request'})
            if value.get('token')!='fixture-admin':return self.reply(401,{'error':'invalid fixture credential'})
            return self.reply(200,{'name':'fixture-admin','role':'administrator'},'fixture_session=synthetic; HttpOnly; SameSite=Strict; Path=/')
        return self.reply(404,{'error':'fixture route unavailable'})
    def do_PUT(self):
        if not self.authorized():return self.reply(401,{'error':'authentication required'})
        if urlparse(self.path).path!='/api/v1/stateful/budgets/policy':return self.reply(404,{'error':'fixture route unavailable'})
        size=int(self.headers.get('Content-Length','0'))
        try:value=json.loads(self.rfile.read(min(size,4096)))
        except ValueError:return self.reply(400,{'error':'invalid fixture request'})
        if set(value)!=set(policy):return self.reply(422,{'error':'invalid fixture thresholds'})
        if not (1<=value['lms_critical']<value['lms_warning']<32 and 1<=value['xmss_critical']<value['xmss_warning']<1024):return self.reply(422,{'error':'invalid fixture thresholds'})
        policy.update(value);return self.reply(200,policy)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--port',type=int,default=18091);args=parser.parse_args()
    if not (1024<=args.port<=65535):parser.error('port out of range')
    ThreadingHTTPServer(('127.0.0.1',args.port),Handler).serve_forever()
