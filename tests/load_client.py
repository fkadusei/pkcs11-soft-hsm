#!/usr/bin/env python3
"""Bounded in-container native load generator. Credentials/PINs arrive only on stdin."""
import argparse,base64,concurrent.futures,hashlib,json,os,resource,subprocess,sys,tempfile,time
from pathlib import Path

def error_info(error):
 value=getattr(error,'value',getattr(error,'code',None))
 return {'class':type(error).__name__,'rv':value if isinstance(value,int) else None}

def worker():
 import PyKCS11 as P
 from cryptography.hazmat.primitives import hashes
 from cryptography.hazmat.primitives.asymmetric import padding,rsa
 config=json.loads(sys.stdin.readline());mode=config.get('mode','benchmark');workflow=config.get('workflow','RSA');library=None;session=None;client=None;cleanup=None;failure=None;latencies=[];completed=0;ready=False
 try:
  if workflow in ('RSA','AES') or mode in ('hold-final','sessions'):
   library=P.PyKCS11Lib();library.load('/opt/p11-kit-client.so');slot=next(x for x in library.getSlotList(True) if library.getTokenInfo(x).serialNumber.strip()==config['token']);session=library.openSession(slot,P.CKF_SERIAL_SESSION|P.CKF_RW_SESSION);session.login(config['pin'])
   if mode!='sessions':
    klass=P.CKO_PRIVATE_KEY if workflow=='RSA' or mode=='hold-final' else P.CKO_SECRET_KEY
    key=session.findObjects([(P.CKA_ID,bytes.fromhex(config['keys']['RSA' if mode=='hold-final' else workflow])),(P.CKA_CLASS,klass)])[0]
    assert session.getAttributeValue(key,[P.CKA_SENSITIVE,P.CKA_EXTRACTABLE])==[True,False]
    if workflow=='RSA' or mode=='hold-final':
     public=session.findObjects([(P.CKA_ID,bytes.fromhex(config['keys']['RSA'])),(P.CKA_CLASS,P.CKO_PUBLIC_KEY)])[0];n,e=session.getAttributeValue(public,[P.CKA_MODULUS,P.CKA_PUBLIC_EXPONENT]);rsa_public=rsa.RSAPublicNumbers(int.from_bytes(bytes(e),'big'),int.from_bytes(bytes(n),'big')).public_key()
  else:
   sys.path.insert(0,'/opt/examples/pqc');from p11 import Client,U
   from demo import public_der,openssl
   client=Client(config['token'],config['pin'],serial=True);client.__enter__();public=client.find(bytes.fromhex(config['keys'][workflow]),2);key=client.find(bytes.fromhex(config['keys'][workflow]),3)
   if workflow=='ML-DSA':
    directory=tempfile.TemporaryDirectory(prefix='p1-load-verify-');root=Path(directory.name);(root/'public.der').write_bytes(public_der(client.attribute(public,0x11),'ML-DSA',65));(root/'message').write_bytes(b'P1 qualification workload')
  message=b'P1 qualification workload'
  if mode=='hold-final':
   assert session.lib.C_SignInit(session.session,P.Mechanism(P.CKM_SHA256_RSA_PKCS,None).to_native(),key)==0
   assert session.lib.C_SignUpdate(session.session,P.ckbytelist(message))==0
  print(json.dumps({'event':'ready','ok':True}),flush=True);ready=True
  if sys.stdin.readline().strip()!='GO':raise RuntimeError('barrier not released')
  if mode=='hold-final':
   value=session.lib.C_SignFinal(session.session,P.ckbytelist());completed=int(value==0)
   if value:failure={'class':'PKCS11Return','rv':value}
  elif mode=='sessions':completed=1
  else:
   for _ in range(config['iterations']):
    begin=time.perf_counter_ns()
    if workflow=='RSA':
     signature=bytes(session.sign(key,message,P.Mechanism(P.CKM_SHA256_RSA_PKCS,None)));latencies.append((time.perf_counter_ns()-begin)/1e6);rsa_public.verify(signature,message,padding.PKCS1v15(),hashes.SHA256())
    elif workflow=='AES':
     nonce=os.urandom(12);cipher=bytes(session.encrypt(key,message,P.AES_GCM_Mechanism(nonce,b'p1-profile',128)));plain=bytes(session.decrypt(key,cipher,P.AES_GCM_Mechanism(nonce,b'p1-profile',128)));latencies.append((time.perf_counter_ns()-begin)/1e6);assert plain==message
    elif workflow=='ML-DSA':
     signature=client.sign(key,message);latencies.append((time.perf_counter_ns()-begin)/1e6);(root/'signature').write_bytes(signature);openssl(['pkeyutl','-verify','-rawin','-pubin','-keyform','DER','-inkey',str(root/'public.der'),'-in',str(root/'message'),'-sigfile',str(root/'signature')])
    elif workflow=='ML-KEM':
     ciphertext,first=client.encapsulate(public);second=client.decapsulate(key,ciphertext);one=client.sign(first,message,0x251);two=client.sign(second,message,0x251);latencies.append((time.perf_counter_ns()-begin)/1e6);assert one==two
     client.call('DestroyObject',[U,U],client.session,first);client.call('DestroyObject',[U,U],client.session,second)
    completed+=1
 except Exception as error:
  failure=error_info(error)
  if not ready:print(json.dumps({'event':'ready','ok':False,'error':failure}),flush=True)
 finally:
  try:
   if session:session.logout();session.closeSession()
   if library:library.unload()
   if client:client.close()
  except Exception as error:cleanup=error_info(error)
  print(json.dumps({'event':'result','completed':completed,'latencies_ms':latencies,'error':failure,'cleanup_error':cleanup}),flush=True)

def controller():
 config=json.loads(sys.stdin.readline());clients=config['clients'];iterations=config.get('iterations',1)
 if clients not in (1,8,32) or type(iterations) is not int or not 1<=iterations<=100:raise ValueError('bounded profile required')
 processes=[];before=resource.getrusage(resource.RUSAGE_CHILDREN);start=time.perf_counter()
 try:
  for _ in range(clients):
   child=subprocess.Popen([sys.executable,__file__,'worker'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True);processes.append(child);child.stdin.write(json.dumps(config)+'\n');child.stdin.flush()
  with concurrent.futures.ThreadPoolExecutor(max_workers=clients) as pool:
   ready=list(pool.map(lambda child:json.loads(child.stdout.readline()),processes,timeout=90))
  setup=time.perf_counter()-start
  print(json.dumps({'event':'ready','clients':clients,'ready':sum(v['ok'] for v in ready),'setup_errors':[v['error'] for v in ready if not v['ok']],'setup_seconds':setup}),flush=True)
  if config.get('manual_start') and sys.stdin.readline().strip()!='GO':raise RuntimeError('host barrier not released')
  start=time.perf_counter()
  for child in processes:
   try:child.stdin.write('GO\n');child.stdin.flush();child.stdin.close()
   except BrokenPipeError:pass
  with concurrent.futures.ThreadPoolExecutor(max_workers=clients) as pool:
   results=list(pool.map(lambda child:json.loads(child.stdout.readline()),processes,timeout=120))
  codes=[child.wait(timeout=10) for child in processes];usage=resource.getrusage(resource.RUSAGE_CHILDREN)
  print(json.dumps({'event':'result','clients':clients,'results':results,'wall_seconds':time.perf_counter()-start,'setup_seconds':setup,'exit_codes':codes,'generator_child_cpu_seconds':usage.ru_utime+usage.ru_stime-before.ru_utime-before.ru_stime,'generator_maxrss_kib':usage.ru_maxrss}),flush=True)
 finally:
  for child in processes:
   if child.poll() is None:child.kill()
  for child in processes:child.wait()
if __name__=='__main__':
 try:worker() if len(sys.argv)>1 and sys.argv[1]=='worker' else controller()
 except Exception as error:print(json.dumps({'event':'controller-error','error':error_info(error)}),flush=True);raise SystemExit(1)
