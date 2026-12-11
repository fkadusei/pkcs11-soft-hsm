"""Disposable socket-only PKCS#11 proof. Secrets arrive only via stdin."""
import base64
import ctypes as C
import json
from pathlib import Path
import secrets
import sys

sys.path.insert(0,'/opt/examples/stateful')
from stateful_p11 import Client, PROFILES, signature_index, template, Attribute, Mechanism, Error, U, B, P

phase='initialize'
def main():
    global phase
    request=json.loads(sys.stdin.readline());algorithm=request['algorithm'];generation,mechanism,key_type,capacity=PROFILES[algorithm]
    with Client(request['token'],request['pin'],serial=True) as client:
        phase='key lookup'
        key_id=bytes.fromhex(request['id']) if request.get('id') else secrets.token_bytes(16)
        if request['action']=='generate':
            public,private=client.pair(algorithm,key_id)
        else:
            public,private=client.find(key_id,2),client.find(key_id,3)
        raw_public=client.attribute(public,0x11);before=client.remaining(private)
        authority=client.authority_id(public,algorithm)
        report={'id':key_id.hex(),'algorithm':algorithm,'authority_id':authority,'before':before,'capacity':capacity,'public_key':base64.b64encode(raw_public).decode()}
        phase='attributes'
        for attribute,expected in [(0x103,b'\x01'),(0x162,b'\x00'),(0x171,b'\x00'),(0x170,b'\x00')]:
            assert client.attribute(private,attribute)==expected
        for attribute in (0x11,0x637):
            try:client.attribute(private,attribute)
            except Error as error:assert error.code in (0x11,0x12)
            else:raise RuntimeError('protected material revealed')
        if algorithm=='LMS':
            assert int.from_bytes(client.attribute(private,0x61c),sys.byteorder)==before
            assert int.from_bytes(client.attribute(private,0x617),sys.byteorder)==1
            assert int.from_bytes(client.attribute(private,0x61a),sys.byteorder)==5
            assert int.from_bytes(client.attribute(private,0x61b),sys.byteorder)==4
        if request['action'] in ('generate','inspect'):
            assert client.remaining(private)==before;report['after']=before
            return report
        if request['action']=='denied':
            try:client.sign(private,b'retired material must not sign',mechanism)
            except Error as error:assert error.code==0x203
            else:raise RuntimeError('retired or exhausted material signed')
            assert client.remaining(private)==0
            return {**report,'denied':True,'after':0}
        message=b'isolated stateful signature verification'
        phase='sign'
        if request['action']=='hold':
            m=Mechanism(mechanism,None,0);client.call('SignInit',[U,P,U],client.session,C.byref(m),private)
            size=U();client.call('Sign',[U,P,U,P,C.POINTER(U)],client.session,message,len(message),None,C.byref(size))
            print(json.dumps({'ready':True,'authority_id':authority,'before':before}),flush=True)
            assert sys.stdin.readline().strip()=='go'
            output=(B*size.value)();client.call('Sign',[U,P,U,P,C.POINTER(U)],client.session,message,len(message),output,C.byref(size))
            # A successful signature here means the crash barrier was missed.
            return {'unexpected_signature_returned':True,'index':signature_index(algorithm,bytes(output))}
        if request['action']=='mutations':
            for name,args,types in [
                ('SetAttributeValue',None,None),('CopyObject',None,None)]:
                attrs,keep=template([(0x162,True)])
                try:
                    if name=='SetAttributeValue':client.call(name,[U,U,P,U],client.session,private,attrs,len(attrs))
                    else:
                        out=U();client.call(name,[U,U,P,U,C.POINTER(U)],client.session,private,attrs,len(attrs),C.byref(out))
                except Error:pass
                else:raise RuntimeError('stateful lifecycle bypass admitted')
            assert client.remaining(private)==before
            return {**report,'mutation_denials':True,'after':before}
        if request['action']=='protocol':
            invalid=C.create_string_buffer(b'forbidden-parameters');m=Mechanism(mechanism,C.cast(invalid,P),len(invalid))
            try:client.call('SignInit',[U,P,U],client.session,C.byref(m),private)
            except Error as error:assert error.code==0x71
            else:raise RuntimeError('invalid signature parameters were discarded or admitted')
            m=Mechanism(mechanism,None,0)
            for session,key in [(client.session,0xffffffff),(0xffffffff,private)]:
                try:client.call('SignInit',[U,P,U],session,C.byref(m),key)
                except Error:pass
                else:raise RuntimeError('invalid native handle admitted')
            public_template=[(1,True),(0x100,key_type),(0x10a,True)]
            private_template=[(1,True),(2,True),(0x100,key_type),(0x103,True),(0x162,False),(0x108,True)]
            if algorithm=='LMS':private_template += [(0x617,1),(0x61a,5),(0x61b,4)]
            else:public_template += [(0x61d,1)]
            public_attrs,keep1=template(public_template);private_attrs,keep2=template(private_template)
            bad=Mechanism(generation,C.cast(invalid,P),len(invalid));a,b=U(),U()
            try:client.call('GenerateKeyPair',[U,P,P,U,P,U,C.POINTER(U),C.POINTER(U)],client.session,C.byref(bad),public_attrs,len(public_attrs),private_attrs,len(private_attrs),C.byref(a),C.byref(b))
            except Error as error:assert error.code==0x71 and a.value==b.value==0
            else:raise RuntimeError('invalid generation parameters admitted')
            good=Mechanism(generation,None,0)
            for private_side in (False,True):
                for attr in (0,0x100):
                    for invalid_type in (b'\x01',0xffffffff):
                        pub=[(t,v) for t,v in public_template if t!=attr]
                        priv=[(t,v) for t,v in private_template if t!=attr]
                        (priv if private_side else pub).append((attr,invalid_type))
                        if attr==0x100:(pub if private_side else priv).append((attr,key_type))
                        pa,pk=template(pub);sa,sk=template(priv);a,b=U(),U()
                        phase='template '+('private' if private_side else 'public')+' '+hex(attr)+' '+('width' if isinstance(invalid_type,bytes) else 'value')
                        try:client.call('GenerateKeyPair',[U,P,P,U,P,U,C.POINTER(U),C.POINTER(U)],client.session,C.byref(good),pa,len(pa),sa,len(sa),C.byref(a),C.byref(b))
                        except Error as error:
                            # Pinned p11-kit rejects a short serialized ULONG as
                            # a protocol parse error before the gateway sees it.
                            expected=(0x30,) if isinstance(invalid_type,bytes) else (0x13,0xd1)
                            if error.code not in expected:raise
                            assert a.value==b.value==0
                        else:raise RuntimeError('malformed or inconsistent key type/class admitted')
            attrs,keep=template([(0,3),(0x100,key_type),(1,True),(2,True),(0x103,True),(0x162,False),(0x11,b'forbidden-private-import')])
            out=U()
            try:client.call('CreateObject',[U,P,U,C.POINTER(U)],client.session,attrs,len(attrs),C.byref(out))
            except Error:assert out.value==0
            else:raise RuntimeError('stateful private import admitted')
            assert client.remaining(private)==before
            return {**report,'protocol_denials':True,'after':before}
        count=before if request['action']=='exhaust' else 1
        indices=[];last=None
        for _ in range(count):
            start=client.remaining(private)
            m=Mechanism(mechanism,None,0);client.call('SignInit',[U,P,U],client.session,C.byref(m),private)
            length=U()
            for _ in range(2):client.call('Sign',[U,P,U,P,C.POINTER(U)],client.session,message,len(message),None,C.byref(length))
            required=length.value;tiny=(B*1)();short=U(1)
            try:client.call('Sign',[U,P,U,P,C.POINTER(U)],client.session,message,len(message),tiny,C.byref(short))
            except Error as error:assert error.code==0x150 and short.value==required
            else:raise RuntimeError('undersized output admitted')
            if not request.get('parallel'):assert client.remaining(private)==start,'buffer query consumed an index'
            signature=(B*required)();client.call('Sign',[U,P,U,P,C.POINTER(U)],client.session,message,len(message),signature,C.byref(length))
            signature=bytes(signature)[:length.value]
            index=signature_index(algorithm,signature)
            assert index>=capacity-start if request.get('parallel') else index==capacity-start
            client.verify(public,message,signature,mechanism)
            for bad_message,bad_signature in [(b'X'+message[1:],signature),(message,bytes([signature[0]^1])+signature[1:])]:
                try:client.verify(public,bad_message,bad_signature,mechanism)
                except Error:pass
                else:raise RuntimeError('invalid signature admitted')
            if not request.get('parallel'):assert client.remaining(private)==start-1
            indices.append(index);last=signature
        report.update(after=client.remaining(private),indices=indices,message=base64.b64encode(message).decode(),signature=base64.b64encode(last or b'').decode(),verified=True)
        if request['action']=='exhaust':
            assert report['after']==0
            try:client.sign(private,message,mechanism)
            except Error as error:assert error.code==0x203
            else:raise RuntimeError('exhausted key signed')
            report['exhaustion_rejected']=True
        return report

if __name__=='__main__':
    try:print(json.dumps(main()))
    except Exception as error:
        trace=error.__traceback__
        while trace.tb_next:trace=trace.tb_next
        print(json.dumps({'failure':type(error).__name__,'phase':phase,'line':trace.tb_lineno,'rv':getattr(error,'code',None)}))
        raise SystemExit(1)
