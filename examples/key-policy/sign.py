#!/usr/bin/env python3
"""Verify a P2 RSA signature independently. Read private connection JSON from stdin."""
import json,os,sys
import PyKCS11 as P
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding,rsa

def main():
 config=json.load(sys.stdin)
 provider=P.PyKCS11Lib();provider.load(os.environ.get('PKCS11_MODULE','/opt/p11-kit-client.so'))
 session=None
 try:
  slot=next(s for s in provider.getSlotList(True) if provider.getTokenInfo(s).serialNumber.strip()==config['token'])
  session=provider.openSession(slot,P.CKF_SERIAL_SESSION|P.CKF_RW_SESSION);session.login(config['pin'])
  selector=bytes.fromhex(config['object_id'])
  def find(kind):
   matches=session.findObjects([(P.CKA_ID,selector),(P.CKA_CLASS,kind)])
   if len(matches)!=1:raise ValueError('Expected one visible object; check current admission and per-key grant.')
   return matches[0]
  public,private=find(P.CKO_PUBLIC_KEY),find(P.CKO_PRIVATE_KEY)
  message=b'P2 independent verification example'
  signature=bytes(session.sign(private,message,P.Mechanism(P.CKM_SHA256_RSA_PKCS,None)))
  modulus,exponent=session.getAttributeValue(public,[P.CKA_MODULUS,P.CKA_PUBLIC_EXPONENT])
  key=rsa.RSAPublicNumbers(int.from_bytes(bytes(exponent),'big'),int.from_bytes(bytes(modulus),'big')).public_key()
  key.verify(signature,message,padding.PKCS1v15(),hashes.SHA256())
  try:key.verify(signature,message+b'changed',padding.PKCS1v15(),hashes.SHA256())
  except InvalidSignature:pass
  else:raise ValueError('Modified message unexpectedly verified.')
  print('PASS RSA signature verified independently; modified message rejected.')
 finally:
  if session:
   try:session.logout()
   finally:session.closeSession()
  provider.unload()
if __name__=='__main__':
 try:main()
 except Exception as error:
  print('Signing example failed ('+type(error).__name__+'); check admission, grant, token and PIN privately.',file=sys.stderr);raise SystemExit(1)
