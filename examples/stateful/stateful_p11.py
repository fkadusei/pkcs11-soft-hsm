"""Bounded PKCS#11 HSS(level 1)/XMSS binding; no cryptographic primitives."""
import ctypes as C
import hashlib
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'pqc'))
from p11 import Client as BaseClient, Attribute, Mechanism, Error, template, U, B, P

PROFILES={'LMS':(0x4032,0x4033,0x46,32),'XMSS':(0x4034,0x4036,0x47,1024)}

class Client(BaseClient):
    def pair(self,algorithm,key_id,label='stateful-example'):
        generation,_,key_type,_=PROFILES[algorithm]
        common=[(1,True),(3,label),(0x102,key_id),(0x170,False),(0x171,False)]
        public=common+[(0x100,key_type),(0x10a,True)]
        private=common+[(0x100,key_type),(2,True),(0x103,True),(0x162,False),(0x108,True)]
        if algorithm=='LMS':private +=[(0x617,1),(0x61a,5),(0x61b,4)]
        else:public +=[(0x61d,1)]
        pub,k1=template(public);priv,k2=template(private);a,b=U(),U();mechanism=Mechanism(generation,None,0)
        self.call('GenerateKeyPair',[U,P,P,U,P,U,C.POINTER(U),C.POINTER(U)],self.session,C.byref(mechanism),pub,len(pub),priv,len(priv),C.byref(a),C.byref(b))
        return a.value,b.value
    def remaining(self,key):
        return int.from_bytes(self.attribute(key,0xc8534d02),sys.byteorder)
    def verify(self,key,data,signature,mechanism):
        m=Mechanism(mechanism,None,0)
        self.call('VerifyInit',[U,P,U],self.session,C.byref(m),key)
        self.call('Verify',[U,P,U,P,U],self.session,data,len(data),signature,len(signature))
    def authority_id(self,key,algorithm):
        return hashlib.sha256(b'hsm-stateful-key-v1\n'+bytes([1 if algorithm=='LMS' else 2])+self.attribute(key,0x11)).hexdigest()

def signature_index(algorithm,signature):
    offset=4 if algorithm=='LMS' else 0
    return int.from_bytes(signature[offset:offset+4],'big')
