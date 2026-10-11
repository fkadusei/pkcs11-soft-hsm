"""Small PKCS#11 3.2 ctypes binding for the qualified PQC subset.

All calls use the selected module's function table; the lab default is the
p11-kit socket client. This module contains no cryptographic primitives.
"""
import ctypes as C
import os

U = C.c_ulong
B = C.c_ubyte
P = C.c_void_p
class Version(C.Structure):
    _fields_ = [('major', B), ('minor', B)]
class Interface(C.Structure):
    _fields_ = [('name', C.c_char_p), ('functions', P), ('flags', U)]
class Mechanism(C.Structure):
    _fields_ = [('type', U), ('parameter', P), ('length', U)]
class Attribute(C.Structure):
    _fields_ = [('type', U), ('value', P), ('length', U)]
class TokenInfo(C.Structure):
    _fields_ = [('label', B*32), ('manufacturer', B*32), ('model', B*16),
                ('serial', B*16), ('numbers', U*11), ('hardware', Version),
                ('firmware', Version), ('utc', B*16)]
NAMES = '''Initialize Finalize GetInfo GetFunctionList GetSlotList GetSlotInfo GetTokenInfo
GetMechanismList GetMechanismInfo InitToken InitPIN SetPIN OpenSession CloseSession
CloseAllSessions GetSessionInfo GetOperationState SetOperationState Login Logout
CreateObject CopyObject DestroyObject GetObjectSize GetAttributeValue SetAttributeValue
FindObjectsInit FindObjects FindObjectsFinal EncryptInit Encrypt EncryptUpdate EncryptFinal
DecryptInit Decrypt DecryptUpdate DecryptFinal DigestInit Digest DigestUpdate DigestKey DigestFinal
SignInit Sign SignUpdate SignFinal SignRecoverInit SignRecover VerifyInit Verify VerifyUpdate
VerifyFinal VerifyRecoverInit VerifyRecover DigestEncryptUpdate DecryptDigestUpdate
SignEncryptUpdate DecryptVerifyUpdate GenerateKey GenerateKeyPair WrapKey UnwrapKey DeriveKey
SeedRandom GenerateRandom GetFunctionStatus CancelFunction WaitForSlotEvent GetInterfaceList
GetInterface LoginUser SessionCancel MessageEncryptInit EncryptMessage EncryptMessageBegin
EncryptMessageNext MessageEncryptFinal MessageDecryptInit DecryptMessage DecryptMessageBegin
DecryptMessageNext MessageDecryptFinal MessageSignInit SignMessage SignMessageBegin
SignMessageNext MessageSignFinal MessageVerifyInit VerifyMessage VerifyMessageBegin
VerifyMessageNext MessageVerifyFinal EncapsulateKey DecapsulateKey VerifySignatureInit
VerifySignature VerifySignatureUpdate VerifySignatureFinal GetSessionValidationFlags
AsyncComplete AsyncGetID AsyncJoin WrapKeyAuthenticated UnwrapKeyAuthenticated'''.split()
class Table(C.Structure):
    _fields_ = [('version', Version)] + [(n, P) for n in NAMES]

class Error(Exception):
    def __init__(self, function, code):
        self.code = code
        super().__init__(f'{function}: PKCS#11 return 0x{code:08x}')

def template(items):
    """Keep backing values alive for the duration of a native call."""
    keep = []
    attrs = (Attribute * len(items))()
    for i, (kind, value) in enumerate(items):
        if isinstance(value, bool): v = B(value)
        elif isinstance(value, int): v = U(value)
        else: v = C.create_string_buffer(value.encode() if isinstance(value,str) else value)
        keep.append(v)
        length = len(value.encode() if isinstance(value,str) else value) if isinstance(value,(bytes,str)) else C.sizeof(v)
        attrs[i] = Attribute(kind, C.cast(C.pointer(v), P), length)
    return attrs, keep

class Client:
    def __init__(self, selector, pin, module=None, serial=False):
        self.library = C.CDLL(module or os.environ.get('HSM_PKCS11_MODULE', '/opt/p11-kit-client.so'))
        get = self.library.C_GetInterface
        get.argtypes = [P, C.POINTER(Version), C.POINTER(C.POINTER(Interface)), U]
        get.restype = U
        interface = C.POINTER(Interface)()
        rv = get(b'PKCS 11', C.byref(Version(3,2)), C.byref(interface), 0)
        if rv: raise Error('GetInterface(3.2)', rv)
        self.table = C.cast(interface.contents.functions, C.POINTER(Table)).contents
        self.session = None
        self.call('Initialize', [P], None)
        try:
            count = U()
            self.call('GetSlotList', [B,P,C.POINTER(U)], True,None,C.byref(count))
            slots = (U*count.value)()
            self.call('GetSlotList', [B,P,C.POINTER(U)], True,slots,C.byref(count))
            matches=[]
            for slot in slots:
                info=TokenInfo()
                self.call('GetTokenInfo',[U,P],slot,C.byref(info))
                value=bytes(info.serial if serial else info.label).decode().strip()
                if value == selector: matches.append(slot)
            if len(matches)!=1: raise ValueError('token selector must match exactly one token')
            self.slot=matches[0]
            session=U()
            self.call('OpenSession',[U,U,P,P,C.POINTER(U)],self.slot,6,None,None,C.byref(session))
            self.session=session.value
            encoded=pin.encode()
            self.call('Login',[U,U,P,U],self.session,1,encoded,len(encoded))
        except BaseException:
            self.close(); raise
    def call(self, name, types, *args):
        rv=C.CFUNCTYPE(U,*types)(getattr(self.table,name))(*args)
        if rv: raise Error(name,rv)
    def close(self):
        if self.session is not None:
            try: self.call('CloseSession',[U],self.session)
            finally: self.session=None
        self.call('Finalize',[P],None)
    def __enter__(self): return self
    def __exit__(self,*args): self.close()
    def mechanisms(self):
        n=U();self.call('GetMechanismList',[U,P,C.POINTER(U)],self.slot,None,C.byref(n))
        items=(U*n.value)();self.call('GetMechanismList',[U,P,C.POINTER(U)],self.slot,items,C.byref(n))
        return list(items)[:n.value]
    def pair(self,algorithm,parameter_set,persistent=False,key_id=None,label='pqc-example'):
        kem=algorithm=='ML-KEM'
        choices=[512,768,1024] if kem else [44,65,87]
        value=choices.index(parameter_set)+1
        common=[(1,persistent),(3,label)]
        if key_id is not None: common.append((0x102,key_id))
        pub,k1=template(common+[(0x100,0x49 if kem else 0x4a),(0x61d,value),(0x633 if kem else 0x10a,True)])
        private,k2=template(common+[(0x634 if kem else 0x108,True)])
        a,b=U(),U();m=Mechanism(0x0f if kem else 0x1c,None,0)
        self.call('GenerateKeyPair',[U,P,P,U,P,U,C.POINTER(U),C.POINTER(U)],self.session,C.byref(m),pub,len(pub),private,len(private),C.byref(a),C.byref(b))
        return a.value,b.value
    def attribute(self,key,kind):
        attr=Attribute(kind,None,0)
        self.call('GetAttributeValue',[U,U,P,U],self.session,key,C.byref(attr),1)
        if attr.length>65536: raise ValueError('attribute exceeds example bound')
        buf=(B*attr.length)();attr.value=C.cast(buf,P)
        self.call('GetAttributeValue',[U,U,P,U],self.session,key,C.byref(attr),1)
        return bytes(buf)[:attr.length]
    def sign(self,key,data,mechanism=0x1d):
        m=Mechanism(mechanism,None,0)
        self.call('SignInit',[U,P,U],self.session,C.byref(m),key)
        n=U();self.call('Sign',[U,P,U,P,C.POINTER(U)],self.session,data,len(data),None,C.byref(n))
        out=(B*n.value)();self.call('Sign',[U,P,U,P,C.POINTER(U)],self.session,data,len(data),out,C.byref(n))
        return bytes(out)[:n.value]
    def verify(self,key,data,signature):
        m=Mechanism(0x1d,None,0)
        self.call('VerifyInit',[U,P,U],self.session,C.byref(m),key)
        self.call('Verify',[U,P,U,P,U],self.session,data,len(data),signature,len(signature))
    def secret_template(self,extra=()):
        return template([(0,4),(0x100,0x10),(1,False),(0x108,True),(0x10a,True)]+list(extra))
    def encapsulate(self,pub,extra=()):
        attrs,keep=self.secret_template(extra);m=Mechanism(0x17,None,0);n,key=U(),U()
        types=[U,P,U,P,U,P,C.POINTER(U),C.POINTER(U)]
        self.call('EncapsulateKey',types,self.session,C.byref(m),pub,attrs,len(attrs),None,C.byref(n),C.byref(key))
        assert key.value==0,'length query must not create a key'
        ciphertext=(B*n.value)()
        self.call('EncapsulateKey',types,self.session,C.byref(m),pub,attrs,len(attrs),ciphertext,C.byref(n),C.byref(key))
        return bytes(ciphertext)[:n.value],key.value
    def decapsulate(self,priv,ciphertext,extra=()):
        attrs,keep=self.secret_template(extra);m=Mechanism(0x17,None,0);key=U()
        self.call('DecapsulateKey',[U,P,U,P,U,P,U,C.POINTER(U)],self.session,C.byref(m),priv,attrs,len(attrs),ciphertext,len(ciphertext),C.byref(key))
        return key.value
    def find(self,key_id,klass):
        attrs,keep=template([(0x102,key_id),(0,klass)])
        self.call('FindObjectsInit',[U,P,U],self.session,attrs,len(attrs))
        try:
            out=(U*2)();n=U();self.call('FindObjects',[U,P,U,C.POINTER(U)],self.session,out,2,C.byref(n))
            if n.value!=1:raise ValueError('stable ID must select exactly one object')
            return out[0]
        finally:self.call('FindObjectsFinal',[U],self.session)
