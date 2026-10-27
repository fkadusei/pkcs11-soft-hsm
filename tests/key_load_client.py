#!/usr/bin/env python3
"""P2-only native generator; private connection inputs arrive exclusively on stdin."""
import concurrent.futures,ctypes as C,json,resource,subprocess,sys,tempfile,time
from pathlib import Path
from load_client import error_info

FORBIDDEN=('SetAttributeValue','CopyObject','DestroyObject','CreateObject','WrapKey','UnwrapKey','DeriveKey','GenerateKeyPair')
def worker():
 sys.path.insert(0,'/opt/examples/pqc')
 from p11 import Client,U,B,P,Mechanism,template,Error
 from demo import public_der,openssl
 from cryptography.hazmat.primitives import hashes
 from cryptography.hazmat.primitives.asymmetric import padding,rsa
 from cryptography.exceptions import InvalidSignature
 config=json.loads(sys.stdin.readline());mode=config['mode'];workflow=config['workflow'];client=None;directory=None;ready=False;failure=None;cleanup_error=None;latencies=[];completed=0;denials={}
 message=b'P2 key access qualification workload'
 def denied(name,types,*args):
  try:client.call(name,types,*args)
  except Error as e:
   if e.code!=0x1b:raise
   denials[name]=e.code
  else:raise AssertionError('forbidden operation succeeded')
 try:
  client=Client(config['token'],config['pin'],serial=True)
  assert set(client.mechanisms())=={0x40,0x1d}
  if mode=='discovery':
   attrs,keep=template([]);client.call('FindObjectsInit',[U,P,U],client.session,attrs,0);found=[]
   try:
    while True:
     objects=(U*16)();count=U();client.call('FindObjects',[U,P,U,C.POINTER(U)],client.session,objects,16,C.byref(count))
     if not count.value:break
     found.extend(client.attribute(obj,0x102).hex() for obj in objects[:count.value])
   finally:client.call('FindObjectsFinal',[U],client.session)
   assert set(found)==set(config['visible']) and len(found)==2*len(config['visible'])
  else:
   selector=bytes.fromhex(config['selector']);public=client.find(selector,2);private=client.find(selector,3)
   for kind,value in ((0x103,b'\1'),(0x162,b'\0'),(0x170,b'\0'),(0x171,b'\0'),(0x172,b'\0')):assert client.attribute(private,kind)==value
   if workflow=='RSA':
    verifier=rsa.RSAPublicNumbers(int.from_bytes(client.attribute(public,0x122),'big'),int.from_bytes(client.attribute(public,0x120),'big')).public_key()
   else:
    directory=tempfile.TemporaryDirectory(prefix='p2-verify-');root=Path(directory.name);(root/'public.der').write_bytes(public_der(client.attribute(public,0x11),'ML-DSA',65));(root/'message').write_bytes(message)
   def verify(signature,negative=False):
    if workflow=='RSA':
     verifier.verify(signature,message,padding.PKCS1v15(),hashes.SHA256())
     if negative:
      try:verifier.verify(signature,message+b'changed',padding.PKCS1v15(),hashes.SHA256())
      except InvalidSignature:pass
      else:raise AssertionError('modified message accepted')
    else:
     (root/'signature').write_bytes(signature);args=['pkeyutl','-verify','-rawin','-pubin','-keyform','DER','-inkey',str(root/'public.der'),'-in',str(root/'message'),'-sigfile',str(root/'signature')];openssl(args)
     if negative:
      (root/'message').write_bytes(message+b'changed');openssl(args,success=False);(root/'message').write_bytes(message)
   def sign():
    nonlocal completed
    begin=time.perf_counter_ns();signature=client.sign(private,message,0x40 if workflow=='RSA' else 0x1d);latencies.append((time.perf_counter_ns()-begin)/1e6);verify(signature,completed==0);completed+=1
   if mode=='hold-sign':
    mechanism=Mechanism(0x40 if workflow=='RSA' else 0x1d,None,0);client.call('SignInit',[U,P,U],client.session,C.byref(mechanism),private)
    size=U();client.call('Sign',[U,P,U,P,C.POINTER(U)],client.session,message,len(message),None,C.byref(size));assert 0<size.value<=8192
  print(json.dumps({'event':'ready','ok':True}),flush=True);ready=True
  if sys.stdin.readline().strip()!='GO':raise RuntimeError('barrier not released')
  if mode=='discovery':completed=1
  elif mode=='hold-sign':
   out=(B*size.value)();client.call('Sign',[U,P,U,P,C.POINTER(U)],client.session,message,len(message),out,C.byref(size));verify(bytes(out)[:size.value]);completed=1
  elif mode=='hold-attributes':client.attribute(private,0x102);completed=1
  elif mode=='forbidden':
   attrs,keep=template([(0x102,selector)]);out=U();mechanism=Mechanism(1,None,0);length=U()
   denied('SetAttributeValue',[U,U,P,U],client.session,private,attrs,len(attrs))
   denied('CopyObject',[U,U,P,U,C.POINTER(U)],client.session,private,attrs,len(attrs),C.byref(out))
   denied('DestroyObject',[U,U],client.session,private)
   imported,keep2=template([(0,4),(0x100,0x1f),(0x11,b'x'*32),(0x102,selector)])
   denied('CreateObject',[U,P,U,C.POINTER(U)],client.session,imported,len(imported),C.byref(out))
   denied('WrapKey',[U,P,U,U,P,C.POINTER(U)],client.session,C.byref(mechanism),public,private,None,C.byref(length))
   denied('UnwrapKey',[U,P,U,P,U,P,U,C.POINTER(U)],client.session,C.byref(mechanism),private,b'x'*256,256,imported,len(imported),C.byref(out))
   denied('DeriveKey',[U,P,U,P,U,C.POINTER(U)],client.session,C.byref(mechanism),private,imported,len(imported),C.byref(out))
   mechanism=Mechanism(0,None,0);second=U();denied('GenerateKeyPair',[U,P,P,U,P,U,C.POINTER(U),C.POINTER(U)],client.session,C.byref(mechanism),attrs,len(attrs),attrs,len(attrs),C.byref(out),C.byref(second))
   try:client.attribute(private,0x123 if workflow=='RSA' else 0x11)
   except Error as e:assert e.code in (0x11,0x12)
   else:raise AssertionError('private material was readable')
   completed=1
  else:
   if mode=='continuity':
    sign();print(json.dumps({'event':'checkpoint','completed':completed}),flush=True)
    if sys.stdin.readline().strip()!='CONTINUE':raise RuntimeError('post-ack barrier not released')
   for _ in range(config['iterations']):sign()
 except Exception as error:
  failure=error_info(error)
  if not ready:print(json.dumps({'event':'ready','ok':False,'error':failure}),flush=True)
 finally:
  if client:
   try:client.close()
   except Exception as error:cleanup_error=error_info(error)
  if directory:directory.cleanup()
  print(json.dumps({'event':'result','completed':completed,'latencies_ms':latencies,'error':failure,'cleanup_error':cleanup_error,'denials':denials}),flush=True)

def controller():
 config=json.loads(sys.stdin.readline());clients=config['clients'];iterations=config['iterations'];mode=config['mode']
 if clients not in (1,8,32) or type(iterations) is not int or not 1<=iterations<=100 or mode not in ('benchmark','continuity','hold-sign','hold-attributes','forbidden','discovery'):raise ValueError('bounded P2 profile required')
 processes=[];before=resource.getrusage(resource.RUSAGE_CHILDREN);begin=time.perf_counter()
 def collect(event,timeout):
  with concurrent.futures.ThreadPoolExecutor(max_workers=clients) as pool:values=list(pool.map(lambda child:json.loads(child.stdout.readline()),processes,timeout=timeout))
  if any(v.get('event')!=event for v in values):raise ValueError('incomplete worker protocol')
  return values
 def release(command):
  for child in processes:
   try:child.stdin.write(command+'\n');child.stdin.flush()
   except BrokenPipeError:pass
 try:
  for _ in range(clients):
   child=subprocess.Popen([sys.executable,__file__,'worker'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True);processes.append(child);child.stdin.write(json.dumps(config)+'\n');child.stdin.flush()
  ready=collect('ready',90);setup=time.perf_counter()-begin;print(json.dumps({'event':'ready','clients':clients,'ready':sum(r['ok'] for r in ready),'setup_errors':[r['error'] for r in ready if not r['ok']],'setup_seconds':setup}),flush=True)
  if sys.stdin.readline().strip()!='GO':raise ValueError('host barrier not released')
  begin=time.perf_counter();release('GO')
  if mode=='continuity':
   check=collect('checkpoint',90);print(json.dumps({'event':'checkpoint','clients':clients,'verified':sum(r['completed'] for r in check)}),flush=True)
   if sys.stdin.readline().strip()!='CONTINUE':raise ValueError('host post-ack barrier not released')
   release('CONTINUE')
  results=collect('result',180);codes=[child.wait(timeout=10) for child in processes];usage=resource.getrusage(resource.RUSAGE_CHILDREN)
  print(json.dumps({'event':'result','clients':clients,'results':results,'exit_codes':codes,'wall_seconds':time.perf_counter()-begin,'setup_seconds':setup,'generator_child_cpu_seconds':usage.ru_utime+usage.ru_stime-before.ru_utime-before.ru_stime,'generator_maxrss_kib':usage.ru_maxrss}),flush=True)
 finally:
  for child in processes:
   if child.poll() is None:child.kill()
  for child in processes:child.wait()
if __name__=='__main__':
 try:worker() if len(sys.argv)>1 and sys.argv[1]=='worker' else controller()
 except Exception as error:print(json.dumps({'event':'controller-error','error':error_info(error)}),flush=True);raise SystemExit(1)
