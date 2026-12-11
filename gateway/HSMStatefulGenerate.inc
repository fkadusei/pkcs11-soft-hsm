/* Included in the pinned backend; all templates remain subject to P11 objects. */
static bool hbs_ulong(CK_ATTRIBUTE_PTR attributes,CK_ULONG count,CK_ATTRIBUTE_TYPE type,CK_ULONG expected){
 for(CK_ULONG i=0;i<count;i++)if(attributes[i].type==type)return attributes[i].pValue&&attributes[i].ulValueLen==sizeof(CK_ULONG)&&*(CK_ULONG*)attributes[i].pValue==expected;
 return false;
}
static CK_RV hbs_template(CK_ATTRIBUTE_PTR attributes,CK_ULONG count,bool privateKey,unsigned algorithm){
 if(count>32)return CKR_TEMPLATE_INCONSISTENT;std::set<CK_ATTRIBUTE_TYPE> seen;
 for(CK_ULONG i=0;i<count;i++){
  CK_ATTRIBUTE& a=attributes[i];if(!seen.insert(a.type).second)return CKR_TEMPLATE_INCONSISTENT;
  if(a.ulValueLen&&!a.pValue)return CKR_ATTRIBUTE_VALUE_INVALID;
  if(a.type==CKA_KEY_TYPE||a.type==CKA_CLASS){
   if(!a.pValue||a.ulValueLen!=sizeof(CK_ULONG))return CKR_ATTRIBUTE_VALUE_INVALID;
   CK_ULONG value;memcpy(&value,a.pValue,sizeof(value));
   CK_ULONG expected=a.type==CKA_KEY_TYPE?(algorithm==1?CKK_HSS:CKK_XMSS):(privateKey?CKO_PRIVATE_KEY:CKO_PUBLIC_KEY);
   if(value!=expected)return CKR_TEMPLATE_INCONSISTENT;
  }
  if((a.type==CKA_LABEL||a.type==CKA_ID)&&a.ulValueLen>128)return CKR_ATTRIBUTE_VALUE_INVALID;
  if(a.type==CKA_VALUE||a.type==CKA_SEED||a.type==CKA_LOCAL||a.type==CKA_KEY_GEN_MECHANISM||a.type==CKA_ALWAYS_SENSITIVE||a.type==CKA_NEVER_EXTRACTABLE||a.type==CKA_HSS_KEYS_REMAINING)return CKR_ATTRIBUTE_READ_ONLY;
  if(a.type==CKA_PARAMETER_SET&&(privateKey||algorithm!=2))return CKR_ATTRIBUTE_TYPE_INVALID;
  if(algorithm==1&&a.type>=CKA_HSS_LEVELS&&a.type<=CKA_HSS_KEYS_REMAINING&&(!privateKey||a.type==CKA_HSS_LMS_TYPE||a.type==CKA_HSS_LMOTS_TYPE))return CKR_ATTRIBUTE_READ_ONLY;
  bool mustTrue=a.type==CKA_TOKEN||(privateKey&&(a.type==CKA_PRIVATE||a.type==CKA_SENSITIVE));
  bool mustFalse=a.type==CKA_COPYABLE||a.type==CKA_MODIFIABLE||a.type==CKA_ALWAYS_AUTHENTICATE||a.type==CKA_DERIVE||a.type==CKA_WRAP||a.type==CKA_UNWRAP||a.type==CKA_ENCRYPT||a.type==CKA_DECRYPT||a.type==CKA_SIGN_RECOVER||a.type==CKA_VERIFY_RECOVER||(privateKey&&a.type==CKA_EXTRACTABLE);
  if((mustTrue||mustFalse)&&(!a.pValue||a.ulValueLen!=sizeof(CK_BBOOL)||*(CK_BBOOL*)a.pValue!=(mustTrue?CK_TRUE:CK_FALSE)))return CKR_TEMPLATE_INCONSISTENT;
  if(algorithm==2&&a.type>=CKA_HSS_LEVELS&&a.type<=CKA_HSS_KEYS_REMAINING)return CKR_ATTRIBUTE_TYPE_INVALID;
 }
 if(privateKey&&algorithm==1&&(!hbs_ulong(attributes,count,CKA_HSS_LEVELS,1)||!hbs_ulong(attributes,count,CKA_HSS_LMS_TYPES,5)||!hbs_ulong(attributes,count,CKA_HSS_LMOTS_TYPES,4)))return CKR_PARAMETER_SET_NOT_SUPPORTED;
 if(!privateKey&&algorithm==2&&!hbs_ulong(attributes,count,CKA_PARAMETER_SET,1))return CKR_PARAMETER_SET_NOT_SUPPORTED;
 return CKR_OK;
}
CK_RV SoftHSM::generateHBS(CK_SESSION_HANDLE hSession,CK_ATTRIBUTE_PTR pubTemplate,CK_ULONG pubCount,CK_ATTRIBUTE_PTR privTemplate,CK_ULONG privCount,CK_OBJECT_HANDLE_PTR pubHandle,CK_OBJECT_HANDLE_PTR privHandle,CK_BBOOL pubToken,CK_BBOOL pubPrivate,CK_BBOOL privToken,CK_BBOOL privPrivate,CK_MECHANISM_TYPE mechanism){
 *pubHandle=*privHandle=CK_INVALID_HANDLE;
 if(!hbs_enabled())return CKR_MECHANISM_INVALID;
 const unsigned algorithm=mechanism==CKM_HSS_KEY_PAIR_GEN?1:2;
 if(!pubToken||!privToken||!privPrivate)return CKR_TEMPLATE_INCONSISTENT;
 CK_RV rv=hbs_template(pubTemplate,pubCount,false,algorithm);if(rv!=CKR_OK)return rv;
 rv=hbs_template(privTemplate,privCount,true,algorithm);if(rv!=CKR_OK)return rv;
 Session *session=(Session*)handleManager->getSession(hSession);if(!session)return CKR_SESSION_HANDLE_INVALID;
 Token *token=session->getToken();if(!token)return CKR_DEVICE_ERROR;
 hbs_bytes priv={},pub={};hbs_info info={};
 if(hbs_generate(algorithm,&priv,&pub,&info))return CKR_DEVICE_ERROR;
 rv=hbs_authority("register",algorithm,token,info);
 CK_OBJECT_CLASS classes[2]={CKO_PUBLIC_KEY,CKO_PRIVATE_KEY};CK_KEY_TYPE type=algorithm==1?CKK_HSS:CKK_XMSS;CK_BBOOL yes=CK_TRUE,no=CK_FALSE;CK_ULONG parameter=1;
 for(unsigned part=0;part<2&&rv==CKR_OK;part++){
  CK_ATTRIBUTE_PTR input=part?privTemplate:pubTemplate;CK_ULONG count=part?privCount:pubCount;CK_BBOOL privateFlag=part?privPrivate:pubPrivate;
  std::vector<CK_ATTRIBUTE> attributes={{CKA_CLASS,&classes[part],sizeof(CK_OBJECT_CLASS)},{CKA_KEY_TYPE,&type,sizeof(type)},{CKA_TOKEN,&yes,sizeof(yes)},{CKA_PRIVATE,&privateFlag,sizeof(privateFlag)},{CKA_COPYABLE,&no,sizeof(no)},{CKA_MODIFIABLE,&no,sizeof(no)}};
  if(part){attributes.push_back({CKA_SENSITIVE,&yes,sizeof(yes)});attributes.push_back({CKA_EXTRACTABLE,&no,sizeof(no)});}
  else attributes.push_back({CKA_PARAMETER_SET,&parameter,sizeof(parameter)});
  for(CK_ULONG i=0;i<count;i++){
   const CK_ATTRIBUTE_TYPE a=input[i].type;
   if(a==CKA_CLASS||a==CKA_KEY_TYPE||a==CKA_TOKEN||a==CKA_PRIVATE||a==CKA_COPYABLE||a==CKA_MODIFIABLE||a==CKA_PARAMETER_SET||(a>=CKA_HSS_LEVELS&&a<=CKA_HSS_KEYS_REMAINING)||(part&&(a==CKA_SENSITIVE||a==CKA_EXTRACTABLE)))continue;
   attributes.push_back(input[i]);
  }
  CK_OBJECT_HANDLE_PTR handle=part?privHandle:pubHandle;
  rv=this->CreateObject(hSession,attributes.data(),attributes.size(),handle,OBJECT_OP_GENERATE);
  if(rv!=CKR_OK)break;
  OSObject *object=(OSObject*)handleManager->getObject(*handle);
  if(!object||!object->isValid()||!object->startTransaction()){rv=CKR_DEVICE_ERROR;break;}
  bool ok=true;ByteString value;
  const hbs_bytes& material=part?priv:pub;ByteString raw(material.data,material.size);
  if(privateFlag)ok=token->encrypt(raw,value);else value=raw;
  ok=ok&&object->setAttribute(CKA_LOCAL,true)&&object->setAttribute(CKA_KEY_GEN_MECHANISM,(unsigned long)mechanism)&&object->setAttribute(CKA_PARAMETER_SET,parameter)&&object->setAttribute(CKA_VALUE,value);
  if(part)ok=ok&&object->setAttribute(CKA_ALWAYS_SENSITIVE,true)&&object->setAttribute(CKA_NEVER_EXTRACTABLE,true);
  if(ok)ok=object->commitTransaction();else object->abortTransaction();
  if(!ok)rv=CKR_DEVICE_ERROR;
 }
 hbs_free(&priv);hbs_free(&pub);
 if(rv!=CKR_OK){for(unsigned i=0;i<2;i++){CK_OBJECT_HANDLE_PTR h=i?privHandle:pubHandle;if(*h!=CK_INVALID_HANDLE){OSObject *o=(OSObject*)handleManager->getObject(*h);handleManager->destroyObject(*h);if(o)o->destroyObject();*h=CK_INVALID_HANDLE;}}}
 return rv;
}
