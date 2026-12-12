#!/usr/bin/env python3
"""Prepare a new LMS/XMSS token key and verify it before application cutover.

The old key remains available. Move application trust and retire it separately.
"""
import argparse
import base64
import getpass
import hashlib
import json
import os
import secrets
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from stateful_p11 import Client, Error, PROFILES, signature_index

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--token',required=True,help='exact token serial')
parser.add_argument('--algorithm',choices=['LMS','XMSS'],required=True)
parser.add_argument('--old-id',required=True,help='existing 16-byte CKA_ID as 32 hex characters')
parser.add_argument('--pin-file',help='owner-only token user PIN file')
parser.add_argument('--pin-stdin',action='store_true',help='read token user PIN from standard input for an isolated exercise')
parser.add_argument('--module',default='/opt/p11-kit-client.so')
args=parser.parse_args()
if bool(args.pin_file)+bool(args.pin_stdin)>1:parser.error('select one private PIN input')
try:
    old_id=bytes.fromhex(args.old_id)
    if len(old_id)!=16:raise ValueError()
except ValueError:parser.error('old-id must be exactly 16 bytes of hex')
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
    generation,mechanism,key_type,capacity=PROFILES[args.algorithm]
    if generation not in client.mechanisms():raise SystemExit('selected witnessed profile does not expose this algorithm')
    old_public=client.find(old_id,2)
    old_private=client.find(old_id,3)
    old_type=int.from_bytes(client.attribute(old_public,0x100),sys.byteorder)
    if old_type!=key_type:raise SystemExit('old key type differs from the selected algorithm')
    old_remaining=client.remaining(old_private)
    if old_remaining==0:raise SystemExit('old key is exhausted or retired; inspect authority evidence')
    old_raw=client.attribute(old_public,0x11)
    new_id=secrets.token_bytes(16)
    new_public,new_private=client.pair(args.algorithm,new_id,label='rotation-'+args.algorithm.lower())
    new_raw=client.attribute(new_public,0x11)
    if new_raw==old_raw:raise RuntimeError('replacement public identity did not change')
    message=b'PKCS11 stateful rotation cutover rehearsal'
    signature=client.sign(new_private,message,mechanism)
    client.verify(new_public,message,signature,mechanism)
    try:client.verify(old_public,message,signature,mechanism)
    except Error:pass
    else:raise RuntimeError('old application trust accepted replacement signature')
    # The independent verifier receives public key, message and signature only.
    with tempfile.TemporaryDirectory() as d:
        folder=Path(d)
        for name,value in [('public',new_raw),('message',message),('signature',signature)]:
            (folder/name).write_bytes(value)
        binary='/opt/tests/reference/'+('lms' if args.algorithm=='LMS' else 'xmss')+'-reference-verify'
        result=subprocess.run([binary,str(folder/'public'),str(folder/'signature'),str(folder/'message')],capture_output=True,timeout=30)
        if result.returncode:raise RuntimeError('independent reference verification failed')
    print(json.dumps({'algorithm':args.algorithm,'old_id':old_id.hex(),'old_authority_id':client.authority_id(old_public,args.algorithm),'old_remaining':old_remaining,
        'old_public_sha256':hashlib.sha256(old_raw).hexdigest(),'id':new_id.hex(),
        'authority_id':client.authority_id(new_public,args.algorithm),'public_key':base64.b64encode(new_raw).decode(),
        'public_sha256':hashlib.sha256(new_raw).hexdigest(),'before':capacity,'after':client.remaining(new_private),
        'capacity':capacity,'indices':[signature_index(args.algorithm,signature)],
        'message':base64.b64encode(message).decode(),'signature':base64.b64encode(signature).decode(),
        'verified':True,'cutover_pending':True,'old_key_retired':False}))
