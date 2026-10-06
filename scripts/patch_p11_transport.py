#!/usr/bin/env python3
"""Narrow p11-kit 0.26.2 RPC compatibility patch; no cryptographic implementation."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/'p11-kit/rpc-message.c'
s=p.read_text()
anchor='static p11_rpc_mechanism_serializer p11_rpc_mechanism_serializers[] = {'
if s.count(anchor)!=1 or '{ CKM_AES_KEY_WRAP,' in s:raise SystemExit('unexpected p11-kit source; inspect before patching')
extra='\n\t{ CKM_AES_KEY_WRAP, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },\n\t{ CKM_AES_KEY_WRAP_PAD, p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },'
p.write_text(s.replace(anchor,anchor+extra))
print('Added AES wrapping RPC serializers; existing byte-array encoding preserves optional parameters')
