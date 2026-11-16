"""Disposable native audit fixture. PIN arrives only through stdin."""
import json,sys
import PyKCS11 as P
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa,padding
phase="startup"
def main():
 global phase
 r=json.loads(sys.stdin.readline());library=P.PyKCS11Lib()
 if r['action']=='denied':
  initialized=False
  try:
   phase='initialize';library.load('/opt/p11-kit-client.so');initialized=True
   library.getSlotList(True)
  except P.PyKCS11Error as error:
   assert error.value==P.CKR_DEVICE_ERROR
   if initialized:library.unload()
   print(json.dumps({'denied':True,'rv':error.value,'initialized':initialized}));raise SystemExit(0)
  raise RuntimeError('native discovery bypassed witness outage')
 phase='initialize';library.load('/opt/p11-kit-client.so')
 phase='discovery';slot=next(s for s in library.getSlotList(True) if library.getTokenInfo(s).serialNumber.strip()==r['token']);session=library.openSession(slot,P.CKF_SERIAL_SESSION|P.CKF_RW_SESSION);session.login(r['pin']);phase='key-lookup'
 selector=b'audit-fixture'
 if r['action']=='create':
  public,private=session.generateKeyPair([(P.CKA_TOKEN,True),(P.CKA_ID,selector),(P.CKA_MODULUS_BITS,2048),(P.CKA_PUBLIC_EXPONENT,b'\x01\x00\x01'),(P.CKA_VERIFY,True)],[(P.CKA_TOKEN,True),(P.CKA_ID,selector),(P.CKA_SIGN,True)],P.Mechanism(P.CKM_RSA_PKCS_KEY_PAIR_GEN,None))
 else:
  public=session.findObjects([(P.CKA_ID,selector),(P.CKA_CLASS,P.CKO_PUBLIC_KEY)])[0];private=session.findObjects([(P.CKA_ID,selector),(P.CKA_CLASS,P.CKO_PRIVATE_KEY)])[0]
 if r['action']=='hold':
  print(json.dumps({'ready':True}),flush=True)
  assert sys.stdin.readline().strip()=='outage'
  try:session.sign(private,b'outage must not sign',P.Mechanism(P.CKM_SHA256_RSA_PKCS,None))
  except P.PyKCS11Error as error:assert error.value==P.CKR_DEVICE_ERROR
  else:raise RuntimeError('signing admitted during witness outage')
  session.logout();session.closeSession();library.unload();print(json.dumps({'denied':True,'cleanup_completed':True}),flush=True);raise SystemExit(0)
 phase='signing';n,e=session.getAttributeValue(public,[P.CKA_MODULUS,P.CKA_PUBLIC_EXPONENT]);key=rsa.RSAPublicNumbers(int.from_bytes(bytes(e),'big'),int.from_bytes(bytes(n),'big')).public_key();message=b'witnessed audit proof';signature=bytes(session.sign(private,message,P.Mechanism(P.CKM_SHA256_RSA_PKCS,None)));key.verify(signature,message,padding.PKCS1v15(),hashes.SHA256());assert session.getAttributeValue(private,[P.CKA_SENSITIVE,P.CKA_EXTRACTABLE])==[True,False]
 phase='cleanup';session.logout();session.closeSession();library.unload();print(json.dumps({'verified':True}))
if __name__=='__main__':
 try:main()
 except Exception as error:
  trace=error.__traceback__
  while trace.tb_next:trace=trace.tb_next
  value=getattr(error,'value',None)
  print(json.dumps({'failure':type(error).__name__,'phase':phase,'line':trace.tb_lineno,'rv':value if isinstance(value,int) else None}))
  raise SystemExit(1)
