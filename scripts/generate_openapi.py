#!/usr/bin/env python3
"""Keep the public route inventory aligned with the Go management router."""
import json
from pathlib import Path
import re
root=Path(__file__).resolve().parents[1]
source=(root/'internal/control/http.go').read_text()+(root/'internal/control/scanner_identity.go').read_text()
routes=re.findall(r's\.route\(mux,\s*"(GET|POST|PUT|DELETE) ([^"]+)",\s*"([^"]+)"',source)
shapes={
 '/api/v1/key-policy/keys':{'token':'string','pin':'string','owner':'string','algorithm':'string','label':'string'},
 '/api/v1/key-policy/keys/{id}/grants/{application}':{'ttl_seconds':'integer'},
 '/api/v1/partition/members/{name}':{'ttl_seconds':'integer'},
 '/api/v1/partition/assignments/{name}':{'owner':'string','ttl_seconds':'integer'},
 '/api/v1/applications':{'name':'string','ttl_seconds':'integer'},
 '/api/v1/probe':{'token':'string','pin':'string'},
 '/api/v1/stateful/budgets/policy':{'lms_warning':'integer','lms_critical':'integer','xmss_warning':'integer','xmss_critical':'integer'},
 '/api/v1/tokens':{'label':'string','pin':'string','so_pin':'string'},
 '/api/v1/tokens/{serial}/reset':{'label':'string','pin':'string','so_pin':'string','confirm':'string'},
 '/api/v1/tokens/{serial}/pin':{'pin':'string','new_pin':'string'},
 '/api/v1/tokens/{serial}/recover':{'so_pin':'string','new_pin':'string'},
 '/api/v1/tokens/{serial}/keys/inventory':{'pin':'string'},
 '/api/v1/tokens/{serial}/keys':{'pin':'string','label':'string','algorithm':'string','bits':'integer','parameter_set':'string','extractable':'boolean'},
 '/api/v1/tokens/{serial}/keys/{id}/destroy':{'pin':'string','confirm':'string'},
 '/api/v1/policy':{'pin_limit':'integer','allow_import':'boolean','allow_extractable':'boolean','mechanisms':'array'},
 '/api/v1/exercises':{'latency_ms':'integer','unavailable':'boolean','session_limit':'integer','audit_unavailable':'boolean'},
 '/api/v1/identities':{'name':'string','role':'string','ttl_seconds':'integer'},
 '/api/v1/credentials/issues':{'name':'string','role':'string','ttl_seconds':'integer'},
 '/api/v1/credentials/rotate':{'ttl_seconds':'integer'},
 '/api/v1/identities/{name}/credentials/recover':{'ttl_seconds':'integer'},
 '/api/v1/identities/{name}/credentials/revoke':{'confirm':'string'},
 '/api/v1/onboarding/complete':{'retire_bootstrap':'boolean'},
 '/api/v1/backups':{'recipient':'string'},
 '/api/v1/reminders/preferences':{'enabled':'boolean','credential_enabled':'boolean','interval_days':'integer','warning_days':'integer'},
 '/api/v1/reminders/pins':{'token':'string','first_due_at':'integer'},
 '/api/v1/reminders/pins/{serial}/confirm':{'confirm':'string'},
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
 if method=='POST' and path in ('/api/v1/identities','/api/v1/applications','/api/v1/key-policy/keys'):op['responses']['201']={'description':'Created resource; identity credentials are returned only for identity creation'};op['responses'].pop('200')
 spec['paths'].setdefault(path,{})[method.lower()]=op
# Experimental admission is opt-in and partition-local; the default profile returns 404.
for method in ('get','post'):
 op=spec['paths']['/api/v1/applications'][method]
 op['description']+=' Experimental partition mode only; 404 when disabled. Socket mounts are deployment-issued bearer capabilities, not remote workload authentication.'
 op['responses']['404']={'description':'Partition mode disabled'}
post=spec['paths']['/api/v1/applications']['post']['requestBody']['content']['application/json']['schema']
post['required']=['name','ttl_seconds'];post['properties']['name']['pattern']='^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$'
post['properties']['ttl_seconds'].update(minimum=1,maximum=86400)
for path in ('/api/v1/partition/members/{name}','/api/v1/partition/assignments/{name}'):
 schema=spec['paths'][path]['put']['requestBody']['content']['application/json']['schema']
 schema['required']=list(schema['properties']);schema['properties']['ttl_seconds'].update(minimum=1,maximum=31536000)
# Explicit probe response schemas describe evidence boundaries, not just routes.
def obj(properties,required=()):
 return {'type':'object','properties':properties,'required':list(required),'additionalProperties':False}
def arr(items):return {'type':'array','items':items}
def ref(name):return {'$ref':'#/components/schemas/'+name}
string={'type':'string'};integer={'type':'integer','minimum':0};boolean={'type':'boolean'}
mechanism={name:(integer if name=='id' else string) for name in ('id','hex','name','pkcs11','family','profile')}
capability={**mechanism,'engine_min_key_size':integer,'engine_max_key_size':integer,'operations':arr(string)}
key={'remaining_signatures':integer,'id':string,'label':string,'class':string,'type':integer,'algorithm':string,'bits':integer,'curve':string,'parameter_set':string,'sensitive':boolean,'extractable':boolean,'token':boolean}
key_count={name:(integer if name in ('type','bits','objects') else string) for name in ('token','type','algorithm','class','bits','curve','parameter_set','objects')}
usage={**mechanism,**{name:(string if name in ('token','function','last_successful_call') else integer) for name in ('token','function','confirmed_executions','legacy_inferred_executions','historical_unclassified_calls','buffer_queries','denied_calls','failed_calls','unresolved_calls','last_successful_call')}}
spec['components']['schemas']={
 'ProbeMechanism':obj(mechanism,mechanism.keys()),
 'ProbeCapability':obj(capability,capability.keys()),
 'ProbeKey':obj(key,('id','label','class','type','sensitive','extractable','token')),
 'ProbeKeyCount':obj(key_count,('token','type','algorithm','class','objects')),
 'ProbeUsageEntry':obj(usage,usage.keys()),
 'ProbeToken':obj({'serial':string,'label':string,'initialized':boolean,'flags':integer,'mechanisms':arr(ref('ProbeCapability')),'keys':arr(ref('ProbeKey')),'inventory_scope':string},('serial','label','initialized','flags','mechanisms','keys','inventory_scope')),
 'ProbeUsage':obj({'through_audit_id':integer,'retained_records':integer,'first_record_at':string,'last_record_at':string,'entries':arr(ref('ProbeUsageEntry'))},('through_audit_id','retained_records','first_record_at','last_record_at','entries')),
 'ProbeReport':obj({'version':integer,'generated_at':string,'engine':string,'tokens':arr(ref('ProbeToken')),'policy_mechanisms':arr(ref('ProbeMechanism')),'key_types':arr(ref('ProbeKeyCount')),'usage':ref('ProbeUsage'),'notes':arr(string)},('version','generated_at','engine','tokens','policy_mechanisms','key_types','usage','notes')),
}
spec['components']['schemas'].update({
 'LogicalKey':obj({**{name:string for name in ('id','token','owner','algorithm','object_id','label','state','public_fingerprint')},'version':integer,'created_at':integer,'can_manage':boolean},('id','token','owner','algorithm','object_id','label','state','public_fingerprint','version','created_at','can_manage')),
 'KeySignGrant':obj({'key_id':string,'application':string,'subject':string,'generation':integer,'expires_at':integer,'revoked_at':{'type':['integer','null']},'state':string},('key_id','application','subject','generation','expires_at','revoked_at','state')),
})
budget_policy={name:integer for name in ('lms_warning','lms_critical','xmss_warning','xmss_critical')}
budget_key={**{name:string for name in ('id','token','algorithm','state')},**{name:integer for name in ('capacity','next_index','remaining_signatures')},'retired':boolean}
spec['components']['schemas'].update({
 'StatefulBudgetPolicy':obj(budget_policy,budget_policy.keys()),
 'StatefulBudgetKey':obj(budget_key,budget_key.keys()),
 'StatefulBudgetReport':obj({'version':integer,'enabled':boolean,'generated_at':string,'policy':ref('StatefulBudgetPolicy'),'keys':arr(ref('StatefulBudgetKey')),'attention':integer,'scope':string},('version','enabled','generated_at','policy','keys','attention','scope')),
})
spec['paths']['/api/v1/stateful/budgets']['get']['responses']['200']={'description':'Verified witnessed registration and reservation metadata; disabled on local profile. Does not prove token object presence.','content':{'application/json':{'schema':ref('StatefulBudgetReport')}}}
spec['paths']['/api/v1/stateful/budgets/policy']['put']['requestBody']['content']['application/json']['schema']=ref('StatefulBudgetPolicy')
spec['paths']['/api/v1/stateful/budgets/policy']['put']['responses']['200']={'description':'Administrator-only warning thresholds; cryptographic index authority unchanged.','content':{'application/json':{'schema':ref('StatefulBudgetPolicy')}}}
for path in ('/api/v1/stateful/budgets','/api/v1/stateful/budgets/policy'):
 for op in spec['paths'][path].values():op['description']+=' Opt-in unpartitioned witnessed LMS/XMSS profile. A failed or unavailable witness returns 503 instead of stale healthy capacity. No PIN or signing authority is returned.'
for path,method,code,schema in [
 ('/api/v1/key-policy/keys','get','200',arr(ref('LogicalKey'))),
 ('/api/v1/key-policy/keys','post','201',ref('LogicalKey')),
 ('/api/v1/key-policy/keys/{id}/grants','get','200',arr(ref('KeySignGrant'))),
 ('/api/v1/key-policy/keys/{id}/grants/{application}','put','200',ref('KeySignGrant'))]:
 spec['paths'][path][method]['responses'][code]={'description':'Experimental P2 sign-only profile; see per-key guide for authority and recovery boundaries.','content':{'application/json':{'schema':schema}}}
for path,methods in spec['paths'].items():
 if path.startswith('/api/v1/key-policy'):
  for op in methods.values():
   op['description']+=' Fresh-store opt-in sign-only-v1. Data membership and role required; owners/administrators manage grants. Signing grants do not permit lifecycle operations. No existing-key enrollment or legacy fallback.'
   op['responses']['404']={'description':'P2 disabled (mode endpoint instead returns enabled=false)'}
create=spec['paths']['/api/v1/key-policy/keys']['post']['requestBody']['content']['application/json']['schema']
create['required']=['token','pin','owner','algorithm','label'];create['properties']['algorithm']['enum']=['RSA','ML-DSA']
create['properties']['label'].update({'minLength':1,'maxLength':128})
grant=spec['paths']['/api/v1/key-policy/keys/{id}/grants/{application}']['put']['requestBody']['content']['application/json']['schema']
grant['required']=['ttl_seconds'];grant['properties']['ttl_seconds'].update({'minimum':1,'maximum':86400})
for method in ('get','post'):
 spec['paths']['/api/v1/probe'][method]['responses']['200']={'description':'Named live capabilities, scoped key metadata and all-retained-history use; execution/query/historical ambiguity counts are separate.','content':{'application/json':{'schema':ref('ProbeReport')}}}
spec['paths']['/api/v1/probe']['post']['requestBody']['content']['application/json']['schema']['required']=['token','pin']
spec['paths']['/api/v1/session']['post']={'summary':'Open a 30-minute browser session','security':[],'description':'Requires same-origin Origin header and management credential. Returns principal and sets HttpOnly SameSite=Strict cookie. Local HTTP port forwarding is the first-release deployment.','requestBody':{'required':True,'content':{'application/json':{'schema':{'type':'object','required':['token'],'properties':{'token':{'type':'string','writeOnly':True}},'additionalProperties':False}}}},'responses':{'200':{'description':'Principal and session cookie'},'401':{'description':'Invalid credential'},'403':{'description':'Origin rejected'}}}
spec['paths']['/api/v1/credentials/activate']={'post':{'summary':'Activate a saved pending credential','description':'Bearer must be the pending credential associated with issue_id. Pending credentials grant no other API authority. Save privately before calling. Idempotent retry is supported only while this generation remains current. Audit intent and completion are mandatory.','security':[{'managementBearer':[]}],'requestBody':{'required':True,'content':{'application/json':{'schema':obj({'issue_id':string},('issue_id',))}}},'responses':{'200':{'description':'Activated credential metadata'},'401':{'description':'Invalid proof'},'409':{'description':'Expired or superseded issue'},'503':{'description':'Audit unavailable or completion uncertain; retain saved credential and ticket'}}}}
spec['paths']['/api/v1/session']['post']['description']+=' Sessions end at the earlier of 30 minutes or credential expiry, and are invalidated by credential replacement or revocation.'
for path in ('/api/v1/credentials/issues','/api/v1/credentials/rotate','/api/v1/identities/{name}/credentials/recover'):
 spec['paths'][path]['post']['responses']['201']={'description':'One-time pending credential and activation ticket. Not active until saved and activated; activation window 15 minutes. Default lifetime 90 days, maximum 365 days.'}
 spec['paths'][path]['post']['responses'].pop('200',None)
 spec['paths'][path]['post']['description']+=' Issuance does not invalidate the current credential. Responses are Cache-Control: no-store. Credentials must not be logged.'
for path in ('/api/v1/reminders','/api/v1/reminders/preferences','/api/v1/reminders/pins','/api/v1/reminders/pins/{serial}','/api/v1/reminders/pins/{serial}/confirm'):
 for operation in spec['paths'][path].values():operation['description']+=' Personal date metadata only; never submit PINs here. Management credential expiry and user-PIN reminders are separate. Token selection is syntactically validated; check live token inventory independently.'
spec['paths']['/api/v1/reminders/pins']['post']['responses']['201']={'description':'Personal token user-PIN reminder created. Unknown prior change dates remain labelled unknown.'}
spec['paths']['/api/v1/reminders/pins']['post']['responses'].pop('200',None)
spec['paths']['/api/v1/status']['get']['responses']['200']['content'] = {
 'application/json': {'schema': {'type': 'object', 'additionalProperties': True,
  'properties': {'crypto_extensions': {'type': 'array', 'items': {'type': 'string'}, 'description': 'Engine integration extensions, including provider-ec-v1. Does not establish FIPS validation.'}, 'crypto_profile': {'type': 'string', 'enum': ['legacy']},
                 'fips_validation': {'type': 'string', 'enum': ['unvalidated']}},
  'required': ['crypto_profile', 'fips_validation']}}}
# Authenticated read-only audit observations intentionally bypass audit admission during outages.
for name in ('integrity','export'):
 spec['paths']['/api/v1/audit/'+name]={'get':{'summary':'Observe witnessed audit '+name,
  'description':'Administrator or auditor only, with active partition access when enabled. Diagnostic read exempt from audit admission so witness outages remain inspectable. Grants no cryptographic or mutation authority. Export is complete JSONL and requires independent verification against a fresh witness checkpoint. Local rehearsal shares host/cluster administrator trust.',
  'responses':{'200':{'description':'Integrity metadata' if name=='integrity' else 'Metadata-only journal export','content':{'application/json' if name=='integrity' else 'application/x-ndjson':{'schema':{'type':'object' if name=='integrity' else 'string'}}}},'401':{'description':'Authentication required'},'403':{'description':'Audit observer role or partition access denied'},'409':{'description':'Witnessed audit disabled or local verification failed'}}}}
spec['paths']['/api/v1/status']['get']['responses']['200']['content']['application/json']['schema']['properties']['audit_profile']={'type':'string','enum':['local','witnessed-audit-v1']}
spec['paths']['/api/v1/audit/records']={'get':{
 'summary':'Read a bounded witnessed journal prefix page',
 'description':'Administrator/auditor diagnostic read with current partition membership. No audit admission or cryptographic authority. Clients must independently validate every record and target checkpoint. At most 128 records; active writers may advance beyond the explicit through boundary.',
 'parameters':[{'name':name,'in':'query','required':True,'schema':{'type':'integer','minimum':0}} for name in ('after','through')],
 'responses':{'200':{'description':'Bounded untrusted transport envelope','content':{'application/json':{'schema':{'type':'object','required':['version','profile','stream','after','through','next','records'],'properties':{'version':{'const':1},'profile':{'const':'witnessed-audit-v1'},'stream':string,'after':integer,'through':integer,'next':integer,'records':{'type':'array','maxItems':128,'items':{'type':'object'}}},'additionalProperties':False}}}},'400':{'description':'Explicit bounds invalid or repeated/unknown query parameters'},'401':{'description':'Authentication required'},'403':{'description':'Current audit observer authority required'},'409':{'description':'Witnessed range unavailable'}}}}

scanner_meta=obj({'id':string,'name':string,'generation':integer,'certificate_sha256':string,'scopes':arr(string),'expires_at':integer,'revoked':boolean,'state':string},('id','name','generation','certificate_sha256','scopes','expires_at','revoked','state'))
spec['paths']['/api/v1/scanners']['get']['responses']['200']={'description':'Dedicated machine identities; no credential hashes or pending secrets.','content':{'application/json':{'schema':arr(scanner_meta)}}}
issue=spec['paths']['/api/v1/scanners/{name}/issues']['post']
issue['requestBody']['content']['application/json']['schema']=obj({'certificate_sha256':{'type':'string','pattern':'^[0-9a-f]{64}$'},'scopes':{'type':'array','minItems':1,'maxItems':3,'uniqueItems':True,'items':{'type':'string','enum':['probe.read','status.read','audit.integrity.read']}},'ttl_seconds':{'type':'integer','minimum':0,'maximum':2592000},'create':boolean},('certificate_sha256','scopes','create'))
issue['responses']['201']={'description':'One-time pending scanner credential. Save privately before administrator activation.'};issue['responses'].pop('200',None)
spec['paths']['/api/v1/scanners/{name}/activate']['post']['requestBody']['content']['application/json']['schema']=obj({'issue_id':string,'proof':{'type':'string','writeOnly':True}},('issue_id','proof'))
scanner_spec={'openapi':'3.1.0','info':{'title':'HSM Lab read-only scanner API','version':'1.0.0','description':'Opt-in TLS 1.3 and certificate-bound opaque machine credentials. Unpartitioned witnessed-audit profile only. No console, administration, PIN inventory or cryptographic service. HTTP/1.1 with one request per connection; proxy identity headers are ignored.'},'servers':[{'url':'https://127.0.0.1:8444'}],'security':[{'scannerCertificate':[],'scannerCredential':[]}],'components':{'securitySchemes':{'scannerCertificate':{'type':'mutualTLS'},'scannerCredential':{'type':'http','scheme':'bearer'}},'schemas':{k:v for k,v in spec['components']['schemas'].items() if k.startswith('Probe')}},'paths':{}}
for path,scope,schema in [('/api/v1/probe','probe.read',ref('ProbeReport')),('/api/v1/status','status.read',obj({'engine':string,'audit_profile':string,'crypto_profile':string,'fips_validation':string,'gateway_ready':boolean},('engine','audit_profile','crypto_profile','fips_validation','gateway_ready'))),('/api/v1/audit/integrity','audit.integrity.read',{'type':'object'})]:
 scanner_spec['paths'][path]={'get':{'summary':'Read '+scope,'description':'Required scope: '+scope+'. Current client certificate fingerprint and finite credential lifetime are checked before and after collection. Body/query/cookie/Origin input is rejected. Responses are buffered until audit completion; failures release no metadata. Transport failures are counted separately from authenticated request audit.','responses':{'200':{'description':'Bounded public metadata','content':{'application/json':{'schema':schema}}},'400':{'description':'Machine read input contract violated'},'401':{'description':'Dedicated scanner credential/certificate invalid, expired or revoked'},'403':{'description':'Route or scope denied'},'429':{'description':'Per-identity rate or global concurrency budget exceeded'},'503':{'description':'Witness, audit, metadata or response budget unavailable'}}}}
scanner_text=json.dumps(scanner_spec,indent=2)+'\n';scanner_target=root/'docs/scanner-openapi.json'
if '--check' in __import__('sys').argv:
 if not scanner_target.exists() or scanner_target.read_text()!=scanner_text:raise SystemExit('Scanner OpenAPI is stale')
else:scanner_target.write_text(scanner_text)
text=json.dumps(spec,indent=2)+'\n';target=root/'docs/openapi.json'
if '--check' in __import__('sys').argv:
 if not target.exists() or target.read_text()!=text:raise SystemExit('OpenAPI route inventory is stale')
else:target.write_text(text)
print(f"{sum(len(operations) for operations in spec['paths'].values())} API operations inventoried")
