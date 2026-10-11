#!/usr/bin/env python3
"""Keep the public route inventory aligned with the Go management router."""
import json
from pathlib import Path
import re
root=Path(__file__).resolve().parents[1]
source=(root/'internal/control/http.go').read_text()
routes=re.findall(r's\.route\(mux,\s*"(GET|POST|PUT|DELETE) ([^"]+)",\s*"([^"]+)"',source)
shapes={
 '/api/v1/tokens':{'label':'string','pin':'string','so_pin':'string'},
 '/api/v1/tokens/{serial}/reset':{'label':'string','pin':'string','so_pin':'string','confirm':'string'},
 '/api/v1/tokens/{serial}/pin':{'pin':'string','new_pin':'string'},
 '/api/v1/tokens/{serial}/recover':{'so_pin':'string','new_pin':'string'},
 '/api/v1/tokens/{serial}/keys/inventory':{'pin':'string'},
 '/api/v1/tokens/{serial}/keys':{'pin':'string','label':'string','algorithm':'string','bits':'integer','parameter_set':'string','extractable':'boolean'},
 '/api/v1/tokens/{serial}/keys/{id}/destroy':{'pin':'string','confirm':'string'},
 '/api/v1/policy':{'pin_limit':'integer','allow_import':'boolean','allow_extractable':'boolean','mechanisms':'array'},
 '/api/v1/exercises':{'latency_ms':'integer','unavailable':'boolean','session_limit':'integer','audit_unavailable':'boolean'},
 '/api/v1/identities':{'name':'string','role':'string'},
 '/api/v1/backups':{'recipient':'string'},
 '/api/v1/restores':{'archive':'string','identity':'string','confirm':'string'},
}
spec={'openapi':'3.1.0','info':{'title':'HSM Lab management API','version':'0.1.0','description':'Management authority and PKCS#11 token authentication are separate. PINs are transient request inputs. This is not the application cryptographic interface.'},'servers':[{'url':'http://127.0.0.1:8084'}],'security':[{'managementBearer':[]}],'components':{'securitySchemes':{'managementBearer':{'type':'http','scheme':'bearer'},'consoleSession':{'type':'apiKey','in':'cookie','name':'hsm_session'}}},'paths':{}}
for method,path,permission in routes:
 op={'summary':method+' '+path.removeprefix('/api/v1/'),'description':'Required management permission: '+permission+'. Cookie-authenticated mutations require an Origin exactly matching http://HOST. A mutation error can indicate an unresolved outcome; inspect audit before retry.','responses':{'200':{'description':'Success; exact operation payload described in API guide'},'400':{'description':'Invalid request'},'401':{'description':'Authentication required'},'403':{'description':'Role or origin denied'},'409':{'description':'Conflict or in-flight calls'},'422':{'description':'Engine, backup or input rejection'},'503':{'description':'Gateway, persistence or audit unavailable'}}}
 params=re.findall(r'{(\w+)}',path)
 if params:op['parameters']=[{'name':p,'in':'path','required':True,'schema':{'type':'string'}} for p in params]
 if method in ('POST','PUT'):
  props={name:{'type':kind,**({'items':{'type':'integer','minimum':0}} if kind=='array' else {})} for name,kind in shapes.get(path,{}).items()}
  for name in ('pin','so_pin','new_pin','identity'):
   if name in props:props[name]['writeOnly']=True
  op['requestBody']={'required':True,'content':{'application/json':{'schema':{'type':'object','additionalProperties':False,'properties':props}}}}
 if method=='POST' and path=='/api/v1/identities':op['responses']['201']={'description':'Created identity and one-time management credential'};op['responses'].pop('200')
 spec['paths'].setdefault(path,{})[method.lower()]=op
spec['paths']['/api/v1/session']['post']={'summary':'Open a 30-minute browser session','security':[],'description':'Requires same-origin Origin header and management credential. Returns principal and sets HttpOnly SameSite=Strict cookie. Local HTTP port forwarding is the first-release deployment.','requestBody':{'required':True,'content':{'application/json':{'schema':{'type':'object','required':['token'],'properties':{'token':{'type':'string','writeOnly':True}},'additionalProperties':False}}}},'responses':{'200':{'description':'Principal and session cookie'},'401':{'description':'Invalid credential'},'403':{'description':'Origin rejected'}}}
text=json.dumps(spec,indent=2)+'\n';target=root/'docs/openapi.json'
if '--check' in __import__('sys').argv:
 if not target.exists() or target.read_text()!=text:raise SystemExit('OpenAPI route inventory is stale')
else:target.write_text(text)
print(f'{len(routes)+1} API operations inventoried')
