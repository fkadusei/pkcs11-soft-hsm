#!/usr/bin/env python3
"""Sign with one existing LMS/XMSS object selector and verify independently."""
import argparse
import getpass
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from stateful_p11 import Client, PROFILES, signature_index

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--token',required=True,help='exact token serial')
parser.add_argument('--algorithm',choices=['LMS','XMSS'],required=True)
parser.add_argument('--id',required=True,help='existing 16-byte CKA_ID as 32 hex characters')
parser.add_argument('--pin-file',help='owner-only token user PIN file')
parser.add_argument('--pin-stdin',action='store_true',help='read PIN from standard input in an isolated exercise')
parser.add_argument('--module',default='/opt/p11-kit-client.so')
args=parser.parse_args()
if bool(args.pin_file)+bool(args.pin_stdin)>1:parser.error('select one private PIN input')
try:
    key_id=bytes.fromhex(args.id)
    if len(key_id)!=16:raise ValueError()
except ValueError:parser.error('id must be exactly 16 bytes of hex')
if args.pin_file:
    fd=os.open(args.pin_file,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:raise SystemExit('private owner-only PIN file required')
        raw=f.read(1025)
elif args.pin_stdin:raw=sys.stdin.buffer.read(1025)
else:raw=None
if raw is not None:
    if len(raw)>1024:raise SystemExit('PIN input too large')
    pin=raw.decode().rstrip('\r\n')
else:pin=getpass.getpass('Token user PIN: ')
if not pin:raise SystemExit('token user PIN required')

with Client(args.token,pin,module=args.module,serial=True) as client:
    _,mechanism,key_type,_=PROFILES[args.algorithm]
    public,private=client.find(key_id,2),client.find(key_id,3)
    if int.from_bytes(client.attribute(public,0x100),sys.byteorder)!=key_type:raise SystemExit('object type differs from selected algorithm')
    message=b'PKCS11 stateful existing-key operation'
    signature=client.sign(private,message,mechanism)
    client.verify(public,message,signature,mechanism)
    raw_public=client.attribute(public,0x11)
    with tempfile.TemporaryDirectory() as d:
        folder=Path(d)
        for name,value in [('public',raw_public),('message',message),('signature',signature)]:
            (folder/name).write_bytes(value)
        binary='/opt/tests/reference/'+('lms' if args.algorithm=='LMS' else 'xmss')+'-reference-verify'
        if subprocess.run([binary,str(folder/'public'),str(folder/'signature'),str(folder/'message')],capture_output=True,timeout=30).returncode:
            raise RuntimeError('independent reference verification failed')
    print(json.dumps({'algorithm':args.algorithm,'id':key_id.hex(),'authority_id':client.authority_id(public,args.algorithm),'public_sha256':hashlib.sha256(raw_public).hexdigest(),
        'signature_index':signature_index(args.algorithm,signature),'remaining':client.remaining(private),'independently_verified':True}))
