#!/usr/bin/env python3
"""Observe Kubernetes policy enforcement using fresh synthetic namespaces only."""
import argparse,datetime,hashlib,json,secrets,subprocess,sys,time,types
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SERVER="""import socketserver,threading,time
class Handler(socketserver.BaseRequestHandler):
 def handle(self): self.request.sendall(b'HSM synthetic network fixture v1\\n')
class Server(socketserver.ThreadingTCPServer): allow_reuse_address=True
for port in PORTS:
 s=Server(('0.0.0.0',port),Handler);threading.Thread(target=s.serve_forever,daemon=True).start()
while True:time.sleep(3600)
"""
PROBE="""import json,socket,sys
r=json.load(sys.stdin);out={'connected':False,'marker':False}
try:
 s=socket.create_connection((r['host'],r['port']),timeout=1.5);out['connected']=True;s.settimeout(1.5);out['marker']=s.recv(64)==b'HSM synthetic network fixture v1\\n';s.close()
except OSError:pass
print(json.dumps(out))
"""

def policies(source,witness):
 dns={'to':[{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'kube-system'}},'podSelector':{'matchLabels':{'k8s-app':'kube-dns'}}}],'ports':[{'protocol':'UDP','port':53},{'protocol':'TCP','port':53}]}
 return [
 {'apiVersion':'networking.k8s.io/v1','kind':'NetworkPolicy','metadata':{'name':'source-default-deny','namespace':source},'spec':{'podSelector':{'matchLabels':{'role':'source'}},'policyTypes':['Ingress','Egress'],'ingress':[],'egress':[]}},
 {'apiVersion':'networking.k8s.io/v1','kind':'NetworkPolicy','metadata':{'name':'source-witness-egress','namespace':source},'spec':{'podSelector':{'matchLabels':{'role':'source'}},'policyTypes':['Egress'],'egress':[{'to':[{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':witness}},'podSelector':{'matchLabels':{'role':'witness'}}}],'ports':[{'protocol':'TCP','port':8443}]},dns]}},
 {'apiVersion':'networking.k8s.io/v1','kind':'NetworkPolicy','metadata':{'name':'witness-boundary','namespace':witness},'spec':{'podSelector':{'matchLabels':{'role':'witness'}},'policyTypes':['Ingress','Egress'],'ingress':[{'from':[{'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':source}},'podSelector':{'matchLabels':{'role':'source'}}}],'ports':[{'protocol':'TCP','port':8443}]}],'egress':[]}}]

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--context',required=True);p.add_argument('--confirm-context',required=True);p.add_argument('--image',default='hsm-lab/client:local');p.add_argument('--output',type=Path,default=ROOT/'outputs/network-qualification.json');a=p.parse_args()
 if a.context!=a.confirm_context:p.error('explicit matching --confirm-context required; only disposable fixtures are created')
 sys.path.insert(0,str(ROOT/'scripts'));import operations
 def run(args,stdin=None,timeout=120,check=True):
  result=subprocess.run(args,input=stdin,capture_output=True,timeout=timeout)
  if check and result.returncode:raise RuntimeError('controlled fixture command failed: '+Path(args[0]).name)
  return result
 def k(ns,*args,stdin=None,check=True):return run(['kubectl','--context',a.context,'--request-timeout=10s','-n',ns,*args],stdin,check=check)
 def create(item):return k(item['metadata'].get('namespace','default'),'create','-f','-',stdin=json.dumps(item).encode())
 marker='hsm-net-'+secrets.token_hex(4);source,witness,outside=marker+'-src',marker+'-wit',marker+'-ext';owned=[];checks=[];matrix=[]
 receipt={'version':1,'verdict':'FAIL','context':a.context,'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'scope':'synthetic TCP/DNS network policy fixture; no HSM store or credential','checks':checks,'denied_flows':matrix,'working_lab_modified':False,'enforcement_observed':False}
 original=run(['kubectl','config','current-context'],check=False).stdout.decode().strip()
 try:
  def execute(args,timeout=15):
   r=run(args,timeout=timeout,check=False);return r.returncode,r.stdout.decode().strip(),r.stderr.decode().strip()
  host=types.SimpleNamespace(run=execute,kube=lambda ctx,*args:['kubectl','--context',ctx,*args]);ready,missing,unknown=operations.image_cache(host,a.context,[a.image])
  if not ready:raise RuntimeError('Preload the reviewed fixture image on all Ready nodes first; no fixture was created')
  plugins=json.loads(k('kube-system','get','daemonsets','-o','json').stdout)
  receipt['network_daemonsets']=[{'name':x['metadata']['name'],'images':[c['image'] for c in x['spec']['template']['spec']['containers']]} for x in plugins['items'] if any(s in x['metadata']['name'] for s in ('kindnet','cilium','calico','antrea'))]
  nodes=json.loads(k('default','get','nodes','-o','json').stdout)['items']
  eligible=[n for n in nodes if not n.get('spec',{}).get('unschedulable') and not any(t.get('effect') in ('NoSchedule','NoExecute') for t in n.get('spec',{}).get('taints',[]))]
  receipt['eligible_nodes']=len(eligible)
  for ns in (source,witness,outside):
   create({'apiVersion':'v1','kind':'Namespace','metadata':{'name':ns,'labels':{'pod-security.kubernetes.io/enforce':'restricted','hsm-lab/qualification':marker}}});owned.append(ns)
  def fixture(ns,name,role,ports):
   spec={'automountServiceAccountToken':False,'enableServiceLinks':False,'securityContext':{'runAsNonRoot':True,'runAsUser':10001,'runAsGroup':10001,'seccompProfile':{'type':'RuntimeDefault'}},'containers':[{'name':'fixture','image':a.image,'imagePullPolicy':'Never','command':['python3','-u','-c',SERVER.replace('PORTS',repr(ports))],'securityContext':{'readOnlyRootFilesystem':True,'allowPrivilegeEscalation':False,'capabilities':{'drop':['ALL']}},'resources':{'requests':{'cpu':'25m','memory':'32Mi'},'limits':{'cpu':'250m','memory':'96Mi'}},'readinessProbe':{'tcpSocket':{'port':ports[0]},'periodSeconds':1}}]}
   if role=='witness' and len(eligible)>1:
    spec['affinity']={'podAntiAffinity':{'requiredDuringSchedulingIgnoredDuringExecution':[{'labelSelector':{'matchLabels':{'role':'source'}},'namespaceSelector':{'matchLabels':{'hsm-lab/qualification':marker}},'topologyKey':'kubernetes.io/hostname'}]}}
   create({'apiVersion':'v1','kind':'Pod','metadata':{'name':name,'namespace':ns,'labels':{'role':role},'annotations':{'linkerd.io/inject':'disabled'}},'spec':spec})
   create({'apiVersion':'v1','kind':'Service','metadata':{'name':name,'namespace':ns},'spec':{'selector':{'role':role},'ports':[{'name':'tcp-'+str(x),'port':x,'targetPort':x} for x in ports]}})
  fixture(source,'source','source',[8080]);fixture(source,'wrong-label','wrong-label',[8080]);fixture(witness,'witness','witness',[8443,9000]);fixture(outside,'outsider','outsider',[8443])
  for ns in owned:k(ns,'wait','--for=condition=Ready','pods','--all','--timeout=90s')
  placements={}
  def addresses(ns,name):
   pod=json.loads(k(ns,'get','pod',name,'-o','json').stdout);svc=json.loads(k(ns,'get','service',name,'-o','json').stdout)
   placements[name]=pod['spec']['nodeName']
   return {'pod':pod['status']['podIP'],'service':svc['spec']['clusterIP']}
  wa,sa,oa=addresses(witness,'witness'),addresses(source,'source'),addresses(outside,'outsider')
  receipt['placements']=placements;receipt['cross_node_source_witness']=placements['source']!=placements['witness']
  if len(eligible)>1:assert receipt['cross_node_source_witness'],'Cross-node placement required on multi-node fixture'
  def probe(ns,name,host,port):return json.loads(k(ns,'exec','-i',name,'--','python3','-c',PROBE,stdin=json.dumps({'host':host,'port':port}).encode()).stdout)
  flows=[]
  for via in ('pod','service'):
   flows += [('wrong_witness_port',source,'source',wa[via],9000,via),('unrelated_egress',source,'source',oa[via],8443,via),('unauthorized_namespace',outside,'outsider',wa[via],8443,via),('wrong_source_label',source,'wrong-label',wa[via],8443,via),('management_ingress',outside,'outsider',sa[via],8080,via)]
  target='witness.'+witness+'.svc.cluster.local'
  assert probe(source,'source',target,8443)=={'connected':True,'marker':True},'DNS/TCP baseline unavailable'
  for name,ns,pod,host,port,via in flows:
   assert probe(ns,pod,host,port)=={'connected':True,'marker':True},'Negative-control baseline unavailable'
  print('PASS pre-policy connectivity controls',flush=True)
  checks.append('all allowed and forbidden test paths reachable before policies, excluding dead-endpoint false positives')
  for policy in policies(source,witness):create(policy)
  time.sleep(3)
  assert probe(source,'source',target,8443)=={'connected':True,'marker':True},'Intended DNS/TCP route blocked after policies'
  checks.append('explicit source-to-witness DNS and TCP 8443 remains reachable after policies')
  for name,ns,pod,host,port,via in flows:
   attempts=[probe(ns,pod,host,port)['connected'] for _ in range(2)]
   matrix.append({'flow':name,'via':via,'connection_attempts':len(attempts),'blocked':not any(attempts)})
  print('Completed allowed/denied flow matrix',flush=True)
  receipt['enforcement_observed']=all(x['blocked'] for x in matrix)
  if not receipt['enforcement_observed']:raise RuntimeError('Forbidden fixture connections succeeded; network-policy acceptance is BLOCKED. Shared cluster configuration was not changed.')
  checks.append('wrong port, unrelated egress, unauthorized namespace/label and management ingress blocked through both service and direct pod addresses')
  receipt['source_inventory']={str(path.relative_to(ROOT)):hashlib.sha256(path.read_bytes()).hexdigest() for path in (Path(__file__),ROOT/'scripts/operations.py')}
  receipt['source_base']=run(['git','rev-parse','HEAD']).stdout.decode().strip();receipt['verdict']='PASS'
 except (RuntimeError,AssertionError,KeyError,ValueError) as error:receipt['failure']=str(error)
 finally:
  cleanup=True
  for ns in reversed(owned):
   # Only exact namespaces created by this invocation may be deleted.
   result=k(ns,'delete','namespace',ns,'--wait=true','--timeout=90s',check=False);cleanup=cleanup and result.returncode==0
  receipt['fixture_namespaces_cleaned']=cleanup
  receipt['original_context_preserved']=run(['kubectl','config','current-context'],check=False).stdout.decode().strip()==original
  if not cleanup or not receipt['original_context_preserved']:receipt['verdict']='FAIL'
  a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(receipt,indent=2)+'\n')
 print(receipt['verdict']+' network-policy qualification; no HSM storage/credentials used; disposable fixtures cleaned='+str(receipt['fixture_namespaces_cleaned']))
 return 0 if receipt['verdict']=='PASS' else 1
if __name__=='__main__':raise SystemExit(main())
