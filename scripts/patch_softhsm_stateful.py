#!/usr/bin/env python3
"""Opt-in pinned backend extension. No primitive is implemented by this patch.

Botan supplies HSS(level 1)/XMSS; a private capability-bound RPC obtains every
index from the existing independently witnessed journal before signing.
"""
from pathlib import Path
import re
import shutil
import sys

root=Path(sys.argv[1]);source=Path(__file__).resolve().parents[1]
path=root/'src/lib/SoftHSM.cpp';text=path.read_text()
if 'HSM_STATEFUL_BACKEND_H' in text:raise SystemExit('stateful patch already applied')
def once(old,new):
 global text
 if text.count(old)!=1:raise SystemExit('unexpected pinned stateful anchor: '+old[:70])
 text=text.replace(old,new,1)
once('#include "P11Objects.h"','#include "P11Objects.h"\n#include "HSMStateful.h" // HSM_STATEFUL_BACKEND_H')
for kind in ('Public','Private'):
 anchor='\t\t\tif (keyType == CKK_RSA)\n\t\t\t\t*p11object = new P11RSA'+kind+'KeyObj();'
 once(anchor,'\t\t\tif (keyType == CKK_HSS || keyType == CKK_XMSS)\n\t\t\t\t*p11object = new P11HBS'+kind+'KeyObj(keyType);\n\t\t\telse '+anchor.lstrip())
# Mechanisms are never advertised in the unchanged legacy profile.
anchor='\tt["CKM_RSA_PKCS_KEY_PAIR_GEN"]\t= CKM_RSA_PKCS_KEY_PAIR_GEN;'
once(anchor,anchor+'\n\tif(hbs_enabled()){t["CKM_HSS_KEY_PAIR_GEN"]=CKM_HSS_KEY_PAIR_GEN;t["CKM_HSS"]=CKM_HSS;t["CKM_XMSS_KEY_PAIR_GEN"]=CKM_XMSS_KEY_PAIR_GEN;t["CKM_XMSS"]=CKM_XMSS;}')
start=text.index('CK_RV SoftHSM::C_GetMechanismInfo(');end=text.index('\n}',start)
section=text[start:end];anchor='\t\tcase CKM_RSA_PKCS_KEY_PAIR_GEN:'
if section.count(anchor)!=1:raise SystemExit('unexpected mechanism-info switch')
section=section.replace(anchor,'''        case CKM_HSS_KEY_PAIR_GEN: case CKM_XMSS_KEY_PAIR_GEN:
            if(!hbs_enabled())return CKR_MECHANISM_INVALID;
            pInfo->ulMinKeySize=pInfo->ulMaxKeySize=0;pInfo->flags=CKF_GENERATE_KEY_PAIR;break;
        case CKM_HSS: case CKM_XMSS:
            if(!hbs_enabled())return CKR_MECHANISM_INVALID;
            pInfo->ulMinKeySize=pInfo->ulMaxKeySize=0;pInfo->flags=CKF_SIGN|CKF_VERIFY;break;
'''+anchor,1);text=text[:start]+section+text[end:]
# Standard read/authentication/sign/verify-permission checks execute first.
for function,signing in [('AsymSignInit','true'),('AsymVerifyInit','false')]:
 start=text.index('CK_RV SoftHSM::'+function+'(');end=text.index('\n}',start);section=text[start:end]
 anchor='\t// Get the asymmetric algorithm matching the mechanism'
 if section.count(anchor)!=1:raise SystemExit('unexpected sign/verify initialization')
 section=section.replace(anchor,'\tif(pMechanism->mechanism==CKM_HSS||pMechanism->mechanism==CKM_XMSS)return hbs_init(session,key,pMechanism,'+signing+');\n\n'+anchor)
 text=text[:start]+section+text[end:]
# Preserve standard buffer queries, then propagate exact authority exhaustion.
start=text.index('static CK_RV AsymSign(Session*');end=text.index('// Sign the data in a single pass operation',start)
section=text[start:end];anchor='''		session->resetOp();
		return CKR_GENERAL_ERROR;
	}

	// Check size'''
if section.count(anchor)!=1:raise SystemExit('unexpected single-part error path')
section=section.replace(anchor,'''        CK_RV failure=CKR_GENERAL_ERROR;
        if(HBSAlgorithm *hbs=dynamic_cast<HBSAlgorithm*>(asymCrypto))failure=hbs->lastError;
        session->resetOp();return failure;
	}

	// Check size''');text=text[:start]+section+text[end:]
# Extend generation using the existing permission/template/object lifecycle.
start=text.index('CK_RV SoftHSM::C_GenerateKeyPair');end=text.index('\n}',start);section=text[start:end]
anchor='\t\tcase CKM_RSA_PKCS_KEY_PAIR_GEN:'
section=section.replace(anchor,'\t\tcase CKM_HSS_KEY_PAIR_GEN:keyType=CKK_HSS;break;\n\t\tcase CKM_XMSS_KEY_PAIR_GEN:keyType=CKK_XMSS;break;\n'+anchor,1)
anchor='\t// Report errors caused by accidental template mix-ups in the application using this cryptoki lib.'
if section.count(anchor)!=2:raise SystemExit('unexpected generation template checks')
section=section.replace(anchor,'''    if((pMechanism->mechanism==CKM_HSS_KEY_PAIR_GEN&&keyType!=CKK_HSS)||(pMechanism->mechanism==CKM_XMSS_KEY_PAIR_GEN&&keyType!=CKK_XMSS))return CKR_TEMPLATE_INCONSISTENT;
'''+anchor)
anchor='\t// Generate RSA keys'
section=section.replace(anchor,'''    if(pMechanism->mechanism==CKM_HSS_KEY_PAIR_GEN||pMechanism->mechanism==CKM_XMSS_KEY_PAIR_GEN){
        if(pMechanism->pParameter||pMechanism->ulParameterLen)return CKR_MECHANISM_PARAM_INVALID;
        return generateHBS(hSession,pPublicKeyTemplate,ulPublicKeyAttributeCount,pPrivateKeyTemplate,ulPrivateKeyAttributeCount,phPublicKey,phPrivateKey,ispublicKeyToken,ispublicKeyPrivate,isprivateKeyToken,isprivateKeyPrivate,pMechanism->mechanism);
    }
'''+anchor,1);text=text[:start]+section+text[end:]
# No create/import/unwrap/copy path may fork signing material or reset state.
start=text.index('CK_RV SoftHSM::CreateObject');end=text.index('\n}',start);section=text[start:end]
anchor='\t// '
# Extracted keyType is available immediately before P11 object construction.
anchor='\tP11Object* p11object = NULL;'
if section.count(anchor)!=1:raise SystemExit('unexpected object constructor')
section=section.replace(anchor,'\tif(hbs_algorithm(keyType)&&op!=OBJECT_OP_GENERATE)return CKR_ACTION_PROHIBITED;\n'+anchor,1);text=text[:start]+section+text[end:]
for function in ('C_CopyObject','C_SetAttributeValue'):
 start=text.index('CK_RV SoftHSM::'+function+'(');end=text.index('\n}',start);section=text[start:end]
 anchor='\t// Check if the object is '+('copyable' if function=='C_CopyObject' else 'modifiable')
 if section.count(anchor)!=1:raise SystemExit('unexpected copy/set object check')
 section=section.replace(anchor,'\tif(hbs_object(object))return CKR_ATTRIBUTE_READ_ONLY;\n'+anchor,1);text=text[:start]+section+text[end:]
# Retirement is witnessed only after normal user/write/destroyability checks.
start=text.index('CK_RV SoftHSM::C_DestroyObject(');end=text.index('\n}',start);section=text[start:end]
anchor='\thandleManager->destroyObject(hObject);'
if section.count(anchor)!=1:raise SystemExit('unexpected destroy object path')
section=section.replace(anchor,'\tif(hbs_object(object)){CK_RV hbsRV=hbs_retire(session,object);if(hbsRV!=CKR_OK)return hbsRV;}\n'+anchor);text=text[:start]+section+text[end:]
# Project only public parameters / witnessed remaining counts. Private CKA_VALUE
# still uses normal sensitive/nonextractable P11Attribute retrieval.
start=text.index('CK_RV SoftHSM::C_GetAttributeValue(');end=text.index('\n}',start);section=text[start:end]
anchor='\t// Wrap a P11Object around the OSObject'
if section.count(anchor)!=1:raise SystemExit('unexpected attribute projection')
section=section.replace(anchor,'''    if(hbs_object(object)){
        bool projected=false;for(CK_ULONG i=0;i<ulCount;i++)projected=projected||hbs_projected_attribute(object,pTemplate[i].type);
        if(projected){CK_RV result=CKR_OK;for(CK_ULONG i=0;i<ulCount;i++){
            CK_RV current=hbs_projected_attribute(object,pTemplate[i].type)?hbs_attribute(session,object,pTemplate[i]):C_GetAttributeValue(hSession,hObject,&pTemplate[i],1);
            if(current!=CKR_OK)result=current;
        }return result;}
    }
'''+anchor);text=text[:start]+section+text[end:]
text+='\n#include "HSMStatefulGenerate.inc"\n';path.write_text(text)

header=root/'src/lib/SoftHSM.h';s=header.read_text();anchor='#ifdef WITH_ML_DSA\n\tCK_RV generateMLDSA'
if s.count(anchor)!=1:raise SystemExit('unexpected backend keygen declaration')
s=s.replace(anchor,'\tCK_RV generateHBS(CK_SESSION_HANDLE,CK_ATTRIBUTE_PTR,CK_ULONG,CK_ATTRIBUTE_PTR,CK_ULONG,CK_OBJECT_HANDLE_PTR,CK_OBJECT_HANDLE_PTR,CK_BBOOL,CK_BBOOL,CK_BBOOL,CK_BBOOL,CK_MECHANISM_TYPE);\n\n'+anchor);header.write_text(s)

header=root/'src/lib/crypto/AsymmetricAlgorithm.h';s=header.read_text();anchor='\t\tMLKEM\n'
if s.count(anchor)!=2:raise SystemExit('unexpected pinned asymmetric enum')
s=s.replace(anchor,'\t\tMLKEM,\n\t\tHBS\n');header.write_text(s)

header=root/'src/lib/P11Objects.h';s=header.read_text()
for kind in ('Public','Private'):
 pattern=r'class P11MLDSA'+kind+r'KeyObj.*?\n};'
 match=re.search(pattern,s,re.S)
 if not match:raise SystemExit('unexpected pinned P11 class declaration')
 block=match[0].replace('P11MLDSA','P11HBS').replace('KeyObj();','KeyObj(CK_KEY_TYPE type);').replace('\n};','\nprotected:\n CK_KEY_TYPE hbsType;\n};')
 s=s.replace(match[0],match[0]+'\n\n'+block,1)
header.write_text(s)
path=root/'src/lib/P11Objects.cpp';s=path.read_text()
for kind in ('Public','Private'):
 start=s.index('P11MLDSA'+kind+'KeyObj::P11MLDSA'+kind+'KeyObj()');start=s.rfind('// Constructor',0,start)
 end=s.index('// Constructor',start+len('// Constructor'))
 block=s[start:end].replace('P11MLDSA','P11HBS').replace('KeyObj::P11HBS'+kind+'KeyObj()','KeyObj::P11HBS'+kind+'KeyObj(CK_KEY_TYPE type)').replace('initialized = false;','initialized = false; hbsType=type;').replace('CKK_ML_DSA','hbsType')
 # HBS has one opaque encrypted private blob, never an externally readable seed.
 block='\n'.join(line for line in block.split('\n') if 'attrSeed' not in line)
 if kind=='Private':block=block.replace('!attrValue->init() ||','!attrValue->init()')
 s+= '\n'+block
path.write_text(s)
for name in ('HSMStateful.h','HSMStatefulGenerate.inc','hbs_crypto.h'):
 shutil.copyfile(source/'gateway'/name,root/'src/lib'/name)
# Export only the gateway-private capability setter, never through PKCS#11.
for path in (root/'src/lib').glob('*.map'):
 s=path.read_text()
 if 'C_GetFunctionList;' in s:s=s.replace('C_GetFunctionList;','C_GetFunctionList;\n HSM_StatefulGrant;');path.write_text(s)
print('Pinned opt-in stateful backend patch applied')
