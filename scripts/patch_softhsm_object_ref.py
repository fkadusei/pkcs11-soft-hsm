#!/usr/bin/env python3
"""Pinned non-cryptographic backend extension: read-only persistent file-object ref.
The vendor attribute is not CKA_UNIQUE_ID and does not claim PKCS#11 conformance.
No key material, token-store path or cryptographic implementation is changed.
"""
from pathlib import Path
import sys
root=Path(sys.argv[1]);path=root/'src/lib/SoftHSM.cpp';text=path.read_text()
if 'HSM_LAB_OBJECT_REF_V1' in text:raise SystemExit('object-ref patch already applied')
anchor='#include "P11Objects.h"'
if text.count(anchor)!=1:raise SystemExit('unexpected pinned includes')
text=text.replace(anchor,anchor+'\n#include "ObjectFile.h" // HSM_LAB_OBJECT_REF_V1')
start=text.index('CK_RV SoftHSM::C_GetAttributeValue(');end=text.index('// Change or set the value',start)
section=text[start:end];anchor='\t// Wrap a P11Object around the OSObject'
if section.count(anchor)!=1:raise SystemExit('unexpected pinned attribute path')
section=section.replace(anchor,'''    // Gateway-only metadata projection. Identity is the store-assigned filename,
    // independent of mutable CKA_ID/CKA_LABEL. Session/database objects fail closed.
    if (ulCount == 1 && pTemplate[0].type == (CKA_VENDOR_DEFINED + 0x48534d01UL))
    {
        ObjectFile* file = dynamic_cast<ObjectFile*>(object);
        if (!isOnToken || file == NULL) return CKR_ATTRIBUTE_TYPE_INVALID;
        std::string reference = file->getFilename();
        if (reference.empty() || reference.size() > 128) return CKR_DEVICE_ERROR;
        CK_ULONG required = (CK_ULONG)reference.size();
        if (pTemplate[0].pValue == NULL) { pTemplate[0].ulValueLen = required; return CKR_OK; }
        if (pTemplate[0].ulValueLen < required) { pTemplate[0].ulValueLen = required; return CKR_BUFFER_TOO_SMALL; }
        memcpy(pTemplate[0].pValue, reference.data(), required);
        pTemplate[0].ulValueLen = required;
        return CKR_OK;
    }
'''+anchor)
text=text[:start]+section+text[end:]
start=text.index('CK_RV SoftHSM::C_SetAttributeValue(');section=text[start:];anchor='\tif (pTemplate == NULL) return CKR_ARGUMENTS_BAD;'
if not section.startswith('CK_RV SoftHSM::C_SetAttributeValue'):raise SystemExit('unexpected setter')
section=section.replace(anchor,anchor+'''
    for (CK_ULONG i=0;i<ulCount;i++)
        if (pTemplate[i].type == (CKA_VENDOR_DEFINED + 0x48534d01UL)) return CKR_ATTRIBUTE_READ_ONLY;
''',1);text=text[:start]+section;path.write_text(text)
