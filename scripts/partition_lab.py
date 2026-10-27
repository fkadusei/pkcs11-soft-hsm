#!/usr/bin/env python3
"""Render the opt-in two-partition P1 prototype; never changes a cluster itself."""
import argparse,json,re

def manifest(namespace,key_policy=False):
 if not re.fullmatch(r'hsm-p1-[a-z0-9][a-z0-9-]{0,40}',namespace):raise ValueError('use a dedicated hsm-p1-* namespace')
 ns={'apiVersion':'v1','kind':'Namespace','metadata':{'name':namespace,'labels':{'pod-security.kubernetes.io/enforce':'restricted','hsm-lab/profile':'p1-prototype'}}}
 objects=[ns]
 secure={'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'capabilities':{'drop':['ALL']}}
 for partition in ('alpha','beta'):
  name='hsm-p1-'+partition
  meta={'name':name,'namespace':namespace}
  objects.append({'apiVersion':'v1','kind':'PersistentVolumeClaim','metadata':dict(meta),'spec':{'accessModes':['ReadWriteOnce'],'resources':{'requests':{'storage':'1Gi'}}}})
  common={'imagePullPolicy':'Never','securityContext':secure,'resources':{'requests':{'cpu':'50m','memory':'128Mi'},'limits':{'cpu':'2','memory':'512Mi'}}}
  hsm=dict(common,name='hsm',image='hsm-lab/server:local',ports=[{'containerPort':8080,'name':'http'}],env=[{'name':'HSM_PARTITION','value':partition},{'name':'HSM_APPLICATIONS','value':'signer'}],volumeMounts=[{'name':'data','mountPath':'/data'},{'name':'application','mountPath':'/run/gateway/signer'},{'name':'private','mountPath':'/run/private'},{'name':'hsm-tmp','mountPath':'/tmp'}],readinessProbe={'httpGet':{'path':'/healthz','port':'http'},'periodSeconds':2},startupProbe={'httpGet':{'path':'/healthz','port':'http'},'periodSeconds':2,'failureThreshold':30})
  if key_policy:hsm['env'].append({'name':'HSM_KEY_POLICY','value':'sign-only-v1'})
  client=dict(common,name='client',image='hsm-lab/client:local',volumeMounts=[{'name':'application','mountPath':'/run/gateway','readOnly':True},{'name':'client-tmp','mountPath':'/tmp'}])
  spec={'automountServiceAccountToken':False,'securityContext':{'runAsNonRoot':True,'runAsUser':10001,'runAsGroup':10001,'fsGroup':10001,'seccompProfile':{'type':'RuntimeDefault'}},'containers':[hsm,client],'volumes':[{'name':'data','persistentVolumeClaim':{'claimName':name}},{'name':'application','emptyDir':{}},{'name':'private','emptyDir':{'medium':'Memory'}},{'name':'hsm-tmp','emptyDir':{'medium':'Memory'}},{'name':'client-tmp','emptyDir':{'medium':'Memory'}}]}
  objects.append({'apiVersion':'apps/v1','kind':'Deployment','metadata':dict(meta),'spec':{'replicas':1,'strategy':{'type':'Recreate'},'selector':{'matchLabels':{'app':name}},'template':{'metadata':{'labels':{'app':name},'annotations':{'linkerd.io/inject':'disabled'}},'spec':spec}}})
  objects.append({'apiVersion':'v1','kind':'Service','metadata':dict(meta),'spec':{'type':'ClusterIP','selector':{'app':name},'ports':[{'name':'http','port':8080,'targetPort':'http'}]}})
  objects.append({'apiVersion':'networking.k8s.io/v1','kind':'NetworkPolicy','metadata':dict(meta),'spec':{'podSelector':{'matchLabels':{'app':name}},'policyTypes':['Ingress','Egress'],'ingress':[],'egress':[]}})
 return {'apiVersion':'v1','kind':'List','items':objects}
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--namespace',required=True);p.add_argument('--key-policy',action='store_true',help='fresh P2 sign-only stores only; no existing-key enrollment');a=p.parse_args()
 try:print(json.dumps(manifest(a.namespace,a.key_policy),indent=2))
 except ValueError as e:p.error(str(e))
