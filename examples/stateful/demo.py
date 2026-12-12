#!/usr/bin/env python3
"""Generate one bounded-profile token key and verify a native signature."""
import argparse
import base64
import getpass
import hashlib
import json
import os
import secrets
import stat
from stateful_p11 import Client, PROFILES, signature_index

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--token',required=True,help='exact token serial')
parser.add_argument('--algorithm',choices=['LMS','XMSS'],required=True)
parser.add_argument('--pin-file',help='owner-only normal-user PIN file; never put a PIN in an argument')
parser.add_argument('--module',default='/opt/p11-kit-client.so')
args=parser.parse_args()
if args.pin_file:
    fd=os.open(args.pin_file,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:raise SystemExit('private owner-only PIN file required')
        raw=f.read(1025)
        if len(raw)>1024:raise SystemExit('PIN file too large')
        pin=raw.decode().rstrip('\r\n')
else:pin=getpass.getpass('Token user PIN: ')
with Client(args.token,pin,module=args.module,serial=True) as client:
    generation,mechanism,key_type,capacity=PROFILES[args.algorithm]
    if generation not in client.mechanisms():raise SystemExit('selected witnessed profile/policy does not expose this algorithm')
    key_id=secrets.token_bytes(16);public,private=client.pair(args.algorithm,key_id)
    message=b'PKCS11 stateful signing lab';signature=client.sign(private,message,mechanism)
    client.verify(public,message,signature,mechanism)
    print(json.dumps({'algorithm':args.algorithm,'object_id':key_id.hex(),'authority_id':client.authority_id(public,args.algorithm),'public_sha256':hashlib.sha256(client.attribute(public,0x11)).hexdigest(),'signature_index':signature_index(args.algorithm,signature),'remaining':client.remaining(private),'verified':True}))
