/* Backend adapter only. Botan supplies all cryptographic primitives; the
 * management authority supplies a durably witnessed, single-use leaf index.
 * Included only by the pinned, opt-in SoftHSM backend patch.
 */
#ifndef HSM_STATEFUL_BACKEND_H
#define HSM_STATEFUL_BACKEND_H
#include "hbs_crypto.h"
#include "AsymmetricAlgorithm.h"
#include "Session.h"
#include "OSObject.h"
#include <cjson/cJSON.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>
#include <unistd.h>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <set>
#include <vector>

static thread_local std::string hbs_lease;
extern "C" __attribute__((visibility("default"))) void HSM_StatefulGrant(const char *grant){hbs_lease=(grant&&strlen(grant)==64)?grant:"";}
static bool hbs_enabled(){const char *p=getenv("HSM_STATEFUL");return p&&strcmp(p,"stateful-hbs-v1")==0;}
static unsigned hbs_algorithm(CK_KEY_TYPE type){return type==CKK_HSS?1:type==CKK_XMSS?2:0;}
static bool hbs_object(OSObject *key){return key&&hbs_algorithm(key->getUnsignedLongValue(CKA_KEY_TYPE,CKK_VENDOR_DEFINED))!=0;}
static std::string hbs_token(Token *token){CK_TOKEN_INFO info;if(!token||token->getTokenInfo(&info)!=CKR_OK)return "";std::string s((char*)info.serialNumber,16);while(!s.empty()&&s.back()==' ')s.pop_back();return s;}
static CK_RV hbs_authority(const char *action,unsigned algorithm,Token *token,const hbs_info& info,uint64_t *index=NULL,uint64_t *remaining=NULL){
 const char *path=getenv("HSM_STATEFUL_SOCKET");
 if(!hbs_enabled()||hbs_lease.size()!=64||!path||strlen(path)>=sizeof(((sockaddr_un*)0)->sun_path))return CKR_DEVICE_ERROR;
 int fd=socket(AF_UNIX,SOCK_STREAM,0);if(fd<0)return CKR_DEVICE_ERROR;
 timeval timeout={15,0};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
 sockaddr_un address={};address.sun_family=AF_UNIX;strcpy(address.sun_path,path);
 if(connect(fd,(sockaddr*)&address,sizeof(address))){close(fd);return CKR_DEVICE_ERROR;}
 cJSON *request=cJSON_CreateObject();cJSON_AddNumberToObject(request,"pid",getpid());cJSON_AddStringToObject(request,"lease",hbs_lease.c_str());
 cJSON_AddStringToObject(request,"action",action);cJSON_AddStringToObject(request,"id",info.id);cJSON_AddStringToObject(request,"token",hbs_token(token).c_str());cJSON_AddStringToObject(request,"algorithm",algorithm==1?"LMS":"XMSS");cJSON_AddNumberToObject(request,"capacity",info.capacity);
 char *raw=cJSON_PrintUnformatted(request);cJSON_Delete(request);if(!raw){close(fd);return CKR_HOST_MEMORY;}
 std::string message(raw);free(raw);message+='\n';size_t sent=0;
 while(sent<message.size()){ssize_t n=send(fd,message.data()+sent,message.size()-sent,MSG_NOSIGNAL);if(n<=0){close(fd);return CKR_DEVICE_ERROR;}sent+=(size_t)n;}
 char reply[1024];size_t count=0;bool complete=false;
 while(count<sizeof(reply)-1){ssize_t n=read(fd,reply+count,1);if(n!=1)break;if(reply[count++]=='\n'){complete=true;break;}}
 close(fd);reply[count]=0;if(!complete)return CKR_DEVICE_ERROR;
 cJSON *value=cJSON_Parse(reply);cJSON *rv=value?cJSON_GetObjectItemCaseSensitive(value,"rv"):NULL;
 CK_RV result=CKR_DEVICE_ERROR;
 if(cJSON_IsNumber(rv)&&(rv->valuedouble==CKR_OK||rv->valuedouble==CKR_KEY_EXHAUSTED))result=(CK_RV)rv->valuedouble;
 if(result==CKR_OK){cJSON *i=cJSON_GetObjectItemCaseSensitive(value,"index"),*r=cJSON_GetObjectItemCaseSensitive(value,"remaining");
 if(!cJSON_IsNumber(i)||!cJSON_IsNumber(r)||i->valuedouble<0||i->valuedouble>info.capacity||r->valuedouble<0||r->valuedouble>info.capacity||i->valuedouble!=(uint64_t)i->valuedouble||r->valuedouble!=(uint64_t)r->valuedouble)result=CKR_DEVICE_ERROR;
 else{if(index)*index=(uint64_t)i->valuedouble;if(remaining)*remaining=(uint64_t)r->valuedouble;}}
 if(result!=CKR_OK){cJSON *code=value?cJSON_GetObjectItemCaseSensitive(value,"reason_code"):NULL;int reason=cJSON_IsNumber(code)&&code->valuedouble>=0&&code->valuedouble<=255?(int)code->valuedouble:255;fprintf(stderr,"HSM HBS authority failure reason=%d\n",reason);}
 cJSON_Delete(value);return result;
}
static bool hbs_read(OSObject *key,Token *token,ByteString& value){
 if(key->getBooleanValue(CKA_PRIVATE,false))return token->decrypt(key->getByteStringValue(CKA_VALUE),value);
 value=key->getByteStringValue(CKA_VALUE);return true;
}
class HBSPrivateKey:public PrivateKey {
 public:ByteString value;hbs_info info;unsigned algorithm;
 bool isOfType(const char *t){return !strcmp(t,"HSM-HBS");}
 unsigned long getBitLength()const{return 256;}unsigned long getOutputLength()const{return (unsigned long)info.signature_size;}
 ByteString PKCS8Encode(){return ByteString();}bool PKCS8Decode(const ByteString&){return false;}
 ByteString serialise()const{return ByteString();}bool deserialise(ByteString&){return false;}
};
class HBSPublicKey:public PublicKey {
 public:ByteString value;hbs_info info;unsigned algorithm;
 bool isOfType(const char *t){return !strcmp(t,"HSM-HBS");}
 unsigned long getBitLength()const{return 256;}unsigned long getOutputLength()const{return (unsigned long)info.signature_size;}
 ByteString serialise()const{return value;}bool deserialise(ByteString&){return false;}
};
class HBSAlgorithm:public AsymmetricAlgorithm {
 Session *session;
 public:CK_RV lastError;explicit HBSAlgorithm(Session *s):session(s),lastError(CKR_DEVICE_ERROR){}
 bool sign(PrivateKey *key,const ByteString& message,ByteString& signature,AsymMech::Type,const MechanismParam* =NULL){
  HBSPrivateKey *privateKey=dynamic_cast<HBSPrivateKey*>(key);if(!privateKey)return false;
  if(message.size()>(1<<20)){lastError=CKR_DATA_LEN_RANGE;return false;}
  if(session->getState()!=CKS_RO_USER_FUNCTIONS&&session->getState()!=CKS_RW_USER_FUNCTIONS){lastError=CKR_USER_NOT_LOGGED_IN;return false;}
  // Serialize reservation + library use under the same process-wide lock as
  // Botan access. Different RPC callers must not reserve N/N+1 and then feed
  // the shared in-process index registry in the opposite execution order.
  struct Guard{Guard(){hbs_operation_lock();}~Guard(){hbs_operation_unlock();}} guard;
  uint64_t index=0;lastError=hbs_authority("reserve",privateKey->algorithm,session->getToken(),privateKey->info,&index);if(lastError!=CKR_OK){fprintf(stderr,"HSM HBS authority reservation denied rv=%lu\n",(unsigned long)lastError);return false;}
  // Root-controlled deterministic crash qualification barrier. Never a client parameter.
  const char *delay=getenv("HSM_HBS_TEST_RESERVATION_DELAY_MS");if(delay){long ms=strtol(delay,NULL,10);if(ms>0&&ms<=5000)usleep(ms*1000);}
  hbs_bytes result={};int rc=hbs_sign(privateKey->algorithm,privateKey->value.const_byte_str(),privateKey->value.size(),index,message.const_byte_str(),message.size(),&result);
  if(rc==0)signature=ByteString(result.data,result.size);else{lastError=CKR_DEVICE_ERROR;fprintf(stderr,"HSM HBS crypto failure phase=%d\n",-rc);}hbs_free(&result);return rc==0;
 }
 bool verify(PublicKey *key,const ByteString& message,const ByteString& signature,AsymMech::Type,const MechanismParam* =NULL){
  HBSPublicKey *publicKey=dynamic_cast<HBSPublicKey*>(key);return publicKey&&hbs_verify(publicKey->algorithm,publicKey->value.const_byte_str(),publicKey->value.size(),message.const_byte_str(),message.size(),signature.const_byte_str(),signature.size())==0;
 }
 bool encrypt(PublicKey*,const ByteString&,ByteString&,AsymMech::Type,const MechanismParam* =NULL){return false;}
 bool decrypt(PrivateKey*,const ByteString&,ByteString&,AsymMech::Type,const MechanismParam* =NULL){return false;}
 bool generateKeyPair(AsymmetricKeyPair**,AsymmetricParameters*,RNG* =NULL){return false;}
 bool reconstructKeyPair(AsymmetricKeyPair**,ByteString&){return false;}
 bool reconstructPublicKey(PublicKey**,ByteString&){return false;}
 bool reconstructPrivateKey(PrivateKey**,ByteString&){return false;}
 PublicKey *newPublicKey(){return NULL;}PrivateKey *newPrivateKey(){return NULL;}
 unsigned long getMinKeySize(){return 0;}unsigned long getMaxKeySize(){return 0;}
};
static CK_RV hbs_init(Session *session,OSObject *key,CK_MECHANISM_PTR mechanism,bool signing){
 if(!hbs_enabled())return CKR_MECHANISM_INVALID;
 unsigned algorithm=hbs_algorithm(key->getUnsignedLongValue(CKA_KEY_TYPE,CKK_VENDOR_DEFINED));
 if(!algorithm||mechanism->mechanism!=(algorithm==1?CKM_HSS:CKM_XMSS))return CKR_KEY_TYPE_INCONSISTENT;
 if(key->getUnsignedLongValue(CKA_CLASS,CKO_VENDOR_DEFINED)!=(signing?CKO_PRIVATE_KEY:CKO_PUBLIC_KEY))return CKR_KEY_TYPE_INCONSISTENT;
 if(signing&&(!key->getBooleanValue(CKA_PRIVATE,false)||!key->getBooleanValue(CKA_SENSITIVE,false)||key->getBooleanValue(CKA_EXTRACTABLE,true)))return CKR_KEY_FUNCTION_NOT_PERMITTED;
 if(mechanism->pParameter||mechanism->ulParameterLen)return CKR_MECHANISM_PARAM_INVALID;
 if(key->getBooleanValue(CKA_ALWAYS_AUTHENTICATE,false))return CKR_KEY_FUNCTION_NOT_PERMITTED;
 ByteString value;if(!hbs_read(key,session->getToken(),value))return CKR_DEVICE_ERROR;
 hbs_info info={};if(hbs_describe(algorithm,value.const_byte_str(),value.size(),signing?1:0,&info))return CKR_DEVICE_ERROR;
 session->setAsymmetricCryptoOp(new HBSAlgorithm(session));session->setMechanism(AsymMech::HBS);session->setMechanismParam(NULL);
 session->setAllowMultiPartOp(false);session->setAllowSinglePartOp(true);
 if(signing){HBSPrivateKey *p=new HBSPrivateKey();p->value=value;p->info=info;p->algorithm=algorithm;session->setPrivateKey(p);session->setOpType(SESSION_OP_SIGN);}
 else{HBSPublicKey *p=new HBSPublicKey();p->value=value;p->info=info;p->algorithm=algorithm;session->setPublicKey(p);session->setOpType(SESSION_OP_VERIFY);}
 return CKR_OK;
}
static CK_RV hbs_retire(Session *session,OSObject *key){
 if(key->getUnsignedLongValue(CKA_CLASS,CKO_VENDOR_DEFINED)!=CKO_PRIVATE_KEY)return CKR_OK;
 ByteString value;if(!hbs_read(key,session->getToken(),value))return CKR_DEVICE_ERROR;
 hbs_info info={};unsigned algorithm=hbs_algorithm(key->getUnsignedLongValue(CKA_KEY_TYPE,CKK_VENDOR_DEFINED));
 if(hbs_describe(algorithm,value.const_byte_str(),value.size(),1,&info))return CKR_DEVICE_ERROR;
 return hbs_authority("retire",algorithm,session->getToken(),info);
}
static bool hbs_virtual_attribute(CK_ATTRIBUTE_TYPE type){return (type>=CKA_HSS_LEVELS&&type<=CKA_HSS_KEYS_REMAINING)||type==(CKA_VENDOR_DEFINED+0x48534d02UL);}
static bool hbs_projected_attribute(OSObject *key,CK_ATTRIBUTE_TYPE type){return hbs_virtual_attribute(type)||(key->getUnsignedLongValue(CKA_CLASS,CKO_VENDOR_DEFINED)==CKO_PRIVATE_KEY&&(type==CKA_VALUE||type==CKA_SEED));}
static CK_RV hbs_attribute(Session *session,OSObject *key,CK_ATTRIBUTE& attribute){
 CK_KEY_TYPE type=key->getUnsignedLongValue(CKA_KEY_TYPE,CKK_VENDOR_DEFINED);unsigned algorithm=hbs_algorithm(type);
 const bool privateKey=key->getUnsignedLongValue(CKA_CLASS,CKO_VENDOR_DEFINED)==CKO_PRIVATE_KEY;
 if(privateKey&&(attribute.type==CKA_VALUE||attribute.type==CKA_SEED)){attribute.ulValueLen=CK_UNAVAILABLE_INFORMATION;return CKR_ATTRIBUTE_SENSITIVE;}
 CK_ULONG value=0;
 if(attribute.type==(CKA_VENDOR_DEFINED+0x48534d02UL)||(attribute.type==CKA_HSS_KEYS_REMAINING&&algorithm==1&&privateKey)){
  ByteString raw;if(!hbs_read(key,session->getToken(),raw))return CKR_DEVICE_ERROR;hbs_info info={};
  if(hbs_describe(algorithm,raw.const_byte_str(),raw.size(),privateKey?1:0,&info))return CKR_DEVICE_ERROR;
  uint64_t remaining=0;CK_RV rv=hbs_authority("query",algorithm,session->getToken(),info,NULL,&remaining);if(rv!=CKR_OK)return rv;value=(CK_ULONG)remaining;
 }else if(algorithm==1){
  if(attribute.type==CKA_HSS_LEVELS)value=1;
  else if(attribute.type==(privateKey?CKA_HSS_LMS_TYPES:CKA_HSS_LMS_TYPE))value=5;
  else if(attribute.type==(privateKey?CKA_HSS_LMOTS_TYPES:CKA_HSS_LMOTS_TYPE))value=4;
  else{attribute.ulValueLen=CK_UNAVAILABLE_INFORMATION;return CKR_ATTRIBUTE_TYPE_INVALID;}
 }else{attribute.ulValueLen=CK_UNAVAILABLE_INFORMATION;return CKR_ATTRIBUTE_TYPE_INVALID;}
 CK_ULONG capacity=attribute.ulValueLen;attribute.ulValueLen=sizeof(value);if(!attribute.pValue)return CKR_OK;
 if(capacity<sizeof(value))return CKR_BUFFER_TOO_SMALL;memcpy(attribute.pValue,&value,sizeof(value));return CKR_OK;
}
#endif
