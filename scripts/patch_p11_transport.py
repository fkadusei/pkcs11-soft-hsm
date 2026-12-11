#!/usr/bin/env python3
"""Narrow p11-kit pinned revision RPC compatibility patch; no cryptographic implementation."""
from pathlib import Path
import sys
p=Path(sys.argv[1])/'p11-kit/rpc-message.c'
s=p.read_text()
anchor='static p11_rpc_mechanism_serializer p11_rpc_mechanism_serializers[] = {'
if s.count(anchor)!=1 or '{ CKM_AES_KEY_WRAP,' in s:raise SystemExit('unexpected p11-kit source; inspect before patching')
strict=('CKM_ML_KEM','CKM_ML_KEM_KEY_PAIR_GEN','CKM_ML_DSA_KEY_PAIR_GEN','CKM_HSS_KEY_PAIR_GEN','CKM_HSS','CKM_XMSS_KEY_PAIR_GEN','CKM_XMSS')
extra=''.join('\n\t{ '+name+', p11_rpc_buffer_add_byte_array_value, p11_rpc_buffer_get_byte_array_value },' for name in ('CKM_AES_KEY_WRAP','CKM_AES_KEY_WRAP_PAD')+strict)
# Upstream silently strips parameters for mechanisms in its no-parameter list.
# Preserve the bytes of these requests so the server policy module can reject
# invalid parameters instead of executing a different request successfully.
for name in strict:
    case='\tcase '+name+':\n'
    if s.count(case)!=1:raise SystemExit('unexpected strict mechanism classification')
    s=s.replace(case,'')
p.write_text(s.replace(anchor,anchor+extra))
print('Added AES wrapping and strict PQC/HBS parameter RPC serialization')
