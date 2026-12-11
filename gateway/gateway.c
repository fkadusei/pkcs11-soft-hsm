/* Policy boundary. Cryptographic operations are exclusively delegated to SoftHSM. */
#define _GNU_SOURCE
#include "pkcs11.h"
#include <cjson/cJSON.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>

static CK_FUNCTION_LIST_PTR backend;
static CK_FUNCTION_LIST_3_2_PTR backend32;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static void *engine;
static void (*stateful_grant)(const char *);
static int initialized;
typedef struct Operation { CK_SESSION_HANDLE session; CK_MECHANISM_TYPE mechanism[5]; char sign_ref[257]; char sign_epoch[65]; struct Operation *next; } Operation;
static Operation *operations;
static int family(const char *fn) {
  if(!strncmp(fn,"C_Encrypt",9))return 0;
  if(!strncmp(fn,"C_Decrypt",9))return 1;
  if(!strncmp(fn,"C_Sign",6))return 2;
  if(!strncmp(fn,"C_Verify",8))return 3;
  if(!strncmp(fn,"C_Digest",8))return 4;
  return -1;
}
static CK_MECHANISM_TYPE operation_mechanism(const char *fn, CK_SESSION_HANDLE session) {
  int f=family(fn);if(f<0)return (CK_MECHANISM_TYPE)-1;
  for(Operation *p=operations;p;p=p->next)if(p->session==session)return p->mechanism[f];
  return (CK_MECHANISM_TYPE)-1;
}
static int remember_mechanism(const char *fn,CK_SESSION_HANDLE session,CK_MECHANISM_TYPE mech) {
  int f=family(fn);if(f<0)return 0;Operation *p=operations;
  while(p&&p->session!=session)p=p->next;
  if(!p){p=calloc(1,sizeof(*p));if(!p)return 0;p->session=session;for(int i=0;i<5;i++)p->mechanism[i]=(CK_MECHANISM_TYPE)-1;p->next=operations;operations=p;}
  p->mechanism[f]=mech;return 1;
}
static void forget_session(CK_SESSION_HANDLE session,int all) {
  Operation **p=&operations;while(*p){if(all||(*p)->session==session){Operation *old=*p;*p=old->next;free(old);}else p=&(*p)->next;}
}
typedef struct { char key_epoch[65]; int fd; int extractable; int imports; int locked; CK_MECHANISM_TYPE mechanisms[128]; size_t count; } Lease;

static int allowed_mechanism(Lease *lease, CK_MECHANISM_TYPE mechanism) {
  for (size_t i=0; i<lease->count; i++) if (lease->mechanisms[i]==mechanism) return 1;
  return 0;
}
static long session_user(CK_SESSION_HANDLE session) {
  CK_SESSION_INFO info;
  if (!initialized || !backend || backend->C_GetSessionInfo(session,&info)!=CKR_OK) return -1;
  return info.state==CKS_RW_SO_FUNCTIONS ? CKU_SO : CKU_USER;
}

static int load_engine(void) {
  if (backend) return 1;
  const char *path = getenv("HSM_ENGINE");
  if (!path || !*path) return 0;
  engine = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  if (!engine) return 0;
  stateful_grant = (void (*)(const char *))dlsym(engine,"HSM_StatefulGrant");
  const char *stateful=getenv("HSM_STATEFUL");
  if(stateful&&*stateful&&!stateful_grant){dlclose(engine);engine=NULL;return 0;}
  CK_C_GetFunctionList get = (CK_C_GetFunctionList)dlsym(engine, "C_GetFunctionList");
  if (!get || get(&backend) != CKR_OK) { backend = NULL; return 0; }
  CK_C_GetInterface get_interface = (CK_C_GetInterface)dlsym(engine, "C_GetInterface");
  CK_VERSION version = {3, 2}; CK_INTERFACE_PTR interface = NULL;
  if (!get_interface || get_interface(NULL, &version, &interface, 0) != CKR_OK || !interface) {
    backend = NULL; return 0;
  }
  backend32 = interface->pFunctionList;
  return 1;
}

static CK_SLOT_ID session_slot(CK_SESSION_HANDLE session) {
  CK_SESSION_INFO info;
  if (!initialized || !backend || backend->C_GetSessionInfo(session, &info) != CKR_OK) return (CK_SLOT_ID)-1;
  return info.slotID;
}
static void forget_closed_sessions(void) {
 Operation **p=&operations;while(*p){if(session_slot((*p)->session)==(CK_SLOT_ID)-1){Operation *old=*p;*p=old->next;free(old);}else p=&(*p)->next;}
}

static cJSON *receive_json(int fd) {
  char data[4096]; size_t n = 0;
  while (n < sizeof(data)-1) {
    ssize_t got = read(fd, data+n, 1);
    if (got != 1) return NULL;
    if (data[n++] == '\n') { data[n] = 0; return cJSON_Parse(data); }
  }
  return NULL;
}

static int send_json(int fd, cJSON *msg) {
  char *data = cJSON_PrintUnformatted(msg);
  if (!data) return 0;
  size_t len = strlen(data), sent = 0;
  while (sent < len) {
    ssize_t n = send(fd, data+sent, len-sent, MSG_NOSIGNAL);
    if (n <= 0) { free(data); return 0; } sent += (size_t)n;
  }
  free(data);
  return send(fd, "\n", 1, MSG_NOSIGNAL) == 1;
}

#define CKA_HSM_BACKEND_REF (CKA_VENDOR_DEFINED + 0x48534d01UL)
static int key_policy_enabled(void){const char *mode=getenv("HSM_KEY_POLICY");return mode&&*mode;}
static Operation *operation_context(CK_SESSION_HANDLE session){for(Operation *p=operations;p;p=p->next)if(p->session==session)return p;return NULL;}
static CK_RV backend_reference(CK_SESSION_HANDLE session,CK_OBJECT_HANDLE object,char output[257],CK_OBJECT_CLASS *klass){
  unsigned char reference[128];CK_ATTRIBUTE attributes[2]={{CKA_HSM_BACKEND_REF,reference,sizeof(reference)},{CKA_CLASS,klass,sizeof(*klass)}};
  /* The private backend extension deliberately accepts one attribute per call. */
  CK_RV rv=backend->C_GetAttributeValue(session,object,attributes,1);if(rv!=CKR_OK)return rv;
  if(attributes[0].ulValueLen==0||attributes[0].ulValueLen>128)return CKR_ATTRIBUTE_TYPE_INVALID;
  rv=backend->C_GetAttributeValue(session,object,&attributes[1],1);if(rv!=CKR_OK)return rv;
  static const char hex[]="0123456789abcdef";for(CK_ULONG i=0;i<attributes[0].ulValueLen;i++){output[2*i]=hex[reference[i]>>4];output[2*i+1]=hex[reference[i]&15];}output[2*attributes[0].ulValueLen]=0;return CKR_OK;
}
static CK_RV begin_call(const char *fn, CK_SLOT_ID slot, CK_SESSION_HANDLE session,
                        CK_MECHANISM_TYPE mechanism, long user_type, Lease *lease, CK_OBJECT_HANDLE object) {
  memset(lease,0,sizeof(*lease)); lease->fd = -1;
  const char *path = getenv("HSM_POLICY_SOCKET");
  if (!path || strlen(path) >= sizeof(((struct sockaddr_un*)0)->sun_path)) return CKR_DEVICE_ERROR;
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return CKR_DEVICE_ERROR;
  struct timeval timeout = {15, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
  struct sockaddr_un addr = {.sun_family = AF_UNIX}; strcpy(addr.sun_path, path);
  if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) != 0) { close(fd); return CKR_DEVICE_ERROR; }
  char token[33] = "";
  CK_TOKEN_INFO info;
  if (initialized && slot != (CK_SLOT_ID)-1 && backend->C_GetTokenInfo(slot, &info) == CKR_OK) {
    memcpy(token, info.serialNumber, 16); token[16] = 0;
    for (int i=15; i>=0 && token[i]==' '; i--) token[i] = 0;
  }
  cJSON *msg = cJSON_CreateObject();
  cJSON_AddStringToObject(msg, "function", fn);
  cJSON_AddStringToObject(msg, "token", token);
  cJSON_AddNumberToObject(msg, "pid", getpid());
  cJSON_AddNumberToObject(msg, "session", session);
  if (mechanism != (CK_MECHANISM_TYPE)-1) cJSON_AddNumberToObject(msg, "mechanism", (double)mechanism);
  cJSON_AddBoolToObject(msg, "has_mechanism", mechanism != (CK_MECHANISM_TYPE)-1);
  cJSON_AddNumberToObject(msg, "user_type", user_type);
  const char *caller = getenv("HSM_CALLER");
  cJSON_AddStringToObject(msg, "caller", caller ? caller : "application");
  const char *partition = getenv("HSM_PARTITION");
  if (partition && *partition) {
    const char *application = getenv("HSM_APPLICATION"), *admission = getenv("HSM_ADMISSION");
    cJSON_AddStringToObject(msg, "partition", partition);
    cJSON_AddStringToObject(msg, "application", application ? application : "");
    cJSON_AddStringToObject(msg, "admission", admission ? admission : "");
    const char *principal=getenv("HSM_PRINCIPAL"), *role=getenv("HSM_PRINCIPAL_ROLE"), *hash=getenv("HSM_PRINCIPAL_HASH"), *generation=getenv("HSM_PRINCIPAL_GENERATION");
    cJSON_AddStringToObject(msg,"principal",principal?principal:"");
    cJSON_AddStringToObject(msg,"principal_role",role?role:"");
    cJSON_AddStringToObject(msg,"principal_hash",hash?hash:"");
    cJSON_AddNumberToObject(msg,"principal_generation",generation?strtoll(generation,NULL,10):0);
  }
  if(key_policy_enabled()){
    char reference[257]="";CK_OBJECT_CLASS klass=CKO_VENDOR_DEFINED;CK_RV object_error=CKR_OK;
    const char *epoch="";
    if(object!=CK_INVALID_HANDLE){object_error=backend_reference(session,object,reference,&klass);}
    else if(family(fn)==2){Operation *context=operation_context(session);if(context){strcpy(reference,context->sign_ref);epoch=context->sign_epoch;klass=CKO_PRIVATE_KEY;}}
    cJSON_AddStringToObject(msg,"key_policy",getenv("HSM_KEY_POLICY"));
    cJSON_AddStringToObject(msg,"object_ref",reference);cJSON_AddNumberToObject(msg,"object_class",klass);cJSON_AddNumberToObject(msg,"object_error",object_error);cJSON_AddStringToObject(msg,"key_epoch",epoch);
    const char *id=getenv("HSM_KEY_PROVISION_ID"),*nonce=getenv("HSM_KEY_PROVISION_NONCE");
    cJSON_AddStringToObject(msg,"provision_id",id?id:"");cJSON_AddStringToObject(msg,"provision_nonce",nonce?nonce:"");
  }
  int sent = send_json(fd, msg); cJSON_Delete(msg);
  cJSON *reply = sent ? receive_json(fd) : NULL;
  cJSON *rv = reply ? cJSON_GetObjectItem(reply, "rv") : NULL;
  CK_RV result = cJSON_IsNumber(rv) ? (CK_RV)rv->valuedouble : CKR_DEVICE_ERROR;
  if (result == CKR_OK) {
    cJSON *grant=cJSON_GetObjectItemCaseSensitive(reply,"stateful_lease");
    if(stateful_grant)stateful_grant(cJSON_IsString(grant)?grant->valuestring:NULL);
    cJSON *epoch=cJSON_GetObjectItem(reply,"key_epoch");if(cJSON_IsString(epoch)&&strlen(epoch->valuestring)==64)strcpy(lease->key_epoch,epoch->valuestring);
    lease->extractable = cJSON_IsTrue(cJSON_GetObjectItem(reply, "allow_extractable"));
    lease->imports = cJSON_IsTrue(cJSON_GetObjectItem(reply, "allow_import"));
    lease->locked = cJSON_IsTrue(cJSON_GetObjectItem(reply, "locked"));
    cJSON *item = NULL;
    cJSON_ArrayForEach(item,cJSON_GetObjectItem(reply,"mechanisms")) {
      if (lease->count<128 && cJSON_IsNumber(item)) lease->mechanisms[lease->count++]=(CK_MECHANISM_TYPE)item->valuedouble;
    }
    lease->fd = fd;
  } else close(fd);
  cJSON_Delete(reply); return result;
}

static CK_RV finish_call(Lease *lease, CK_RV result, unsigned long extra, int executed) {
  if(stateful_grant)stateful_grant(NULL);
  if (lease->fd < 0) return CKR_DEVICE_ERROR;
  cJSON *msg = cJSON_CreateObject();
  cJSON_AddNumberToObject(msg, "rv", result);
  cJSON_AddNumberToObject(msg, "extra", extra);
  if (result == CKR_OK && executed >= 0) cJSON_AddBoolToObject(msg,"executed",executed);
  int sent = send_json(lease->fd, msg); cJSON_Delete(msg);
  cJSON *reply = sent ? receive_json(lease->fd) : NULL;
  cJSON *rv = reply ? cJSON_GetObjectItem(reply, "rv") : NULL;
  int recorded = cJSON_IsNumber(rv) && rv->valuedouble == 0;
  cJSON_Delete(reply); close(lease->fd); lease->fd = -1;
  return recorded ? result : CKR_DEVICE_ERROR;
}

static CK_RV protect_template(CK_ATTRIBUTE_PTR input, CK_ULONG count, CK_OBJECT_CLASS inferred,
                             int extractable, int importing, int imports,
                             CK_ATTRIBUTE_PTR *output, CK_ULONG *output_count) {
  if (count > 1024 || (count && !input)) return CKR_ARGUMENTS_BAD;
  CK_OBJECT_CLASS klass = inferred;
  for (CK_ULONG i=0; i<count; i++) if (input[i].type == CKA_CLASS) {
    if (!input[i].pValue || input[i].ulValueLen != sizeof(klass)) return CKR_ATTRIBUTE_VALUE_INVALID;
    memcpy(&klass, input[i].pValue, sizeof(klass));
    if (inferred != CKO_VENDOR_DEFINED && klass != inferred) return CKR_TEMPLATE_INCONSISTENT;
  }
  *output_count = count; *output = NULL;
  int key = klass == CKO_PRIVATE_KEY || klass == CKO_SECRET_KEY;
  if (!key) return CKR_OK;
  if (importing && !imports) return CKR_ACTION_PROHIBITED;
  int sensitive = 0, can_extract = 0, is_private = 0;
  for (CK_ULONG i=0; i<count; i++) {
    if (input[i].type == CKA_SENSITIVE || input[i].type == CKA_EXTRACTABLE || input[i].type == CKA_PRIVATE) {
      if (!input[i].pValue || input[i].ulValueLen != sizeof(CK_BBOOL)) return CKR_ATTRIBUTE_VALUE_INVALID;
      CK_BBOOL value; memcpy(&value, input[i].pValue, sizeof(value));
      if (!extractable && ((input[i].type == CKA_SENSITIVE && value != CK_TRUE) ||
                          (input[i].type == CKA_EXTRACTABLE && value != CK_FALSE) ||
                          (input[i].type == CKA_PRIVATE && value != CK_TRUE))) return CKR_ACTION_PROHIBITED;
      sensitive |= input[i].type == CKA_SENSITIVE; can_extract |= input[i].type == CKA_EXTRACTABLE;
      is_private |= input[i].type == CKA_PRIVATE;
    }
  }
  CK_ATTRIBUTE *copy = calloc(count+3, sizeof(*copy));
  if (!copy) return CKR_HOST_MEMORY;
  if (count) memcpy(copy, input, count*sizeof(*copy));
  static CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
  if (!sensitive) copy[(*output_count)++] = (CK_ATTRIBUTE){CKA_SENSITIVE, &yes, sizeof(yes)};
  if (!can_extract) copy[(*output_count)++] = (CK_ATTRIBUTE){CKA_EXTRACTABLE, &no, sizeof(no)};
  if (!is_private) copy[(*output_count)++] = (CK_ATTRIBUTE){CKA_PRIVATE, &yes, sizeof(yes)};
  *output = copy; return CKR_OK;
}

static CK_RV validate_generation(CK_MECHANISM_PTR mechanism, CK_ATTRIBUTE_PTR templ, CK_ULONG count) {
  if(!mechanism || count>1024 || (count&&!templ)) return CKR_ARGUMENTS_BAD;
  if ((mechanism->mechanism == CKM_ML_KEM_KEY_PAIR_GEN || mechanism->mechanism == CKM_ML_DSA_KEY_PAIR_GEN) &&
      (mechanism->pParameter || mechanism->ulParameterLen)) return CKR_MECHANISM_PARAM_INVALID;
  for(CK_ULONG i=0;i<count;i++) {
    if(templ[i].type==CKA_MODULUS_BITS) {
      CK_ULONG bits=0;
      if(!templ[i].pValue||templ[i].ulValueLen!=sizeof(bits))return CKR_ATTRIBUTE_VALUE_INVALID;
      memcpy(&bits,templ[i].pValue,sizeof(bits));
      if(bits!=2048&&bits!=3072&&bits!=4096)return CKR_KEY_SIZE_RANGE;
    }
    if(mechanism->mechanism==CKM_AES_KEY_GEN && templ[i].type==CKA_VALUE_LEN) {
      CK_ULONG len=0;if(!templ[i].pValue||templ[i].ulValueLen!=sizeof(len))return CKR_ATTRIBUTE_VALUE_INVALID;
      memcpy(&len,templ[i].pValue,sizeof(len));if(len!=16&&len!=32)return CKR_KEY_SIZE_RANGE;
    }
    if(mechanism->mechanism==CKM_EC_KEY_PAIR_GEN && templ[i].type==CKA_EC_PARAMS) {
      const unsigned char p256[]={6,8,42,134,72,206,61,3,1,7},p384[]={6,5,43,129,4,0,34};
      if(!templ[i].pValue)return CKR_ATTRIBUTE_VALUE_INVALID;
      if(!((templ[i].ulValueLen==sizeof(p256)&&!memcmp(templ[i].pValue,p256,sizeof(p256))) ||
           (templ[i].ulValueLen==sizeof(p384)&&!memcmp(templ[i].pValue,p384,sizeof(p384)))))return CKR_CURVE_NOT_SUPPORTED;
    }
  }
  return CKR_OK;
}

/* Reject malformed KEM templates before older upstream implementations dereference
 * their values. Preserve the complete 32-byte KEM secret; this is key establishment,
 * not an application KDF or an AES key selection API. */
static CK_RV validate_kem(CK_MECHANISM_PTR m, CK_ATTRIBUTE_PTR t, CK_ULONG n) {
  if (!m || n > 1024 || (n && !t)) return CKR_ARGUMENTS_BAD;
  if (m->mechanism != CKM_ML_KEM) return CKR_MECHANISM_INVALID;
  if (m->pParameter || m->ulParameterLen) return CKR_MECHANISM_PARAM_INVALID;
  for (CK_ULONG i=0;i<n;i++) {
    if (t[i].type == CKA_VALUE) return CKR_ATTRIBUTE_READ_ONLY;
    if (t[i].type == CKA_KEY_TYPE || t[i].type == CKA_VALUE_LEN) {
      CK_ULONG v;
      if (!t[i].pValue || t[i].ulValueLen != sizeof(v)) return CKR_ATTRIBUTE_VALUE_INVALID;
      memcpy(&v,t[i].pValue,sizeof(v));
      if ((t[i].type == CKA_KEY_TYPE && v != CKK_GENERIC_SECRET) ||
          (t[i].type == CKA_VALUE_LEN && v != 32)) return CKR_TEMPLATE_INCONSISTENT;
    }
  }
  return CKR_OK;
}

static CK_RV encapsulate(CK_SESSION_HANDLE s, CK_MECHANISM_PTR m, CK_OBJECT_HANDLE pub,
                        CK_ATTRIBUTE_PTR t, CK_ULONG n, CK_BYTE_PTR ct,
                        CK_ULONG_PTR len, CK_OBJECT_HANDLE_PTR key) {
  if (!len || !key) return CKR_ARGUMENTS_BAD;
  *key = CK_INVALID_HANDLE;
  /* Upstream's small-buffer path does not report required size. Query before
   * execution so retries neither create an object nor consume encapsulation. */
  CK_ULONG required = 0;
  CK_RV rv = backend32->C_EncapsulateKey(s,m,pub,t,n,NULL,&required,key);
  if (rv != CKR_OK) return rv;
  if (!ct || *len < required) {
    *len = required; return ct ? CKR_BUFFER_TOO_SMALL : CKR_OK;
  }
  return backend32->C_EncapsulateKey(s,m,pub,t,n,ct,len,key);
}

static CK_OBJECT_CLASS object_class(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE object) {
  CK_OBJECT_CLASS klass = CKO_VENDOR_DEFINED;
  CK_ATTRIBUTE attr = {CKA_CLASS, &klass, sizeof(klass)};
  if (backend->C_GetAttributeValue(session, object, &attr, 1) != CKR_OK) return CKO_VENDOR_DEFINED;
  return klass;
}

static CK_RV list_mechanisms(CK_SLOT_ID slot, CK_MECHANISM_TYPE_PTR output, CK_ULONG_PTR count, Lease *lease) {
  if (!count) return CKR_ARGUMENTS_BAD;
  CK_ULONG n=0; CK_RV rv=backend->C_GetMechanismList(slot,NULL,&n);
  if (rv!=CKR_OK) return rv;
  if (n>4096) return CKR_DEVICE_ERROR;
  CK_MECHANISM_TYPE_PTR items=calloc(n?n:1,sizeof(*items));if(!items)return CKR_HOST_MEMORY;
  rv=backend->C_GetMechanismList(slot,items,&n);
  if(rv==CKR_OK) {
    CK_ULONG kept=0;
    for(CK_ULONG i=0;i<n;i++)if(allowed_mechanism(lease,items[i]))items[kept++]=items[i];
    if(output && *count<kept) rv=CKR_BUFFER_TOO_SMALL;
    else if(output)memcpy(output,items,kept*sizeof(*items));
    *count=kept;
  }
  free(items);return rv;
}

static CK_RV remember_sign_key(CK_SESSION_HANDLE session,CK_OBJECT_HANDLE key,Lease *lease){
 if(!key_policy_enabled())return CKR_OK;Operation *context=operation_context(session);if(!context)return CKR_HOST_MEMORY;CK_OBJECT_CLASS klass;
 CK_RV rv=backend_reference(session,key,context->sign_ref,&klass);if(rv!=CKR_OK)return rv;strcpy(context->sign_epoch,lease->key_epoch);return CKR_OK;
}
static CK_RV p2_find_objects(CK_SESSION_HANDLE session,CK_OBJECT_HANDLE_PTR output,CK_ULONG capacity,CK_ULONG_PTR count){
 if(!count||capacity>4096||(capacity&&!output))return CKR_ARGUMENTS_BAD;*count=0;
 while(*count<capacity){CK_OBJECT_HANDLE found[32];CK_ULONG n=0;CK_ULONG wanted=capacity-*count;if(wanted>32)wanted=32;
  CK_RV rv=backend->C_FindObjects(session,found,wanted,&n);if(rv!=CKR_OK)return rv;if(n==0)return CKR_OK;
  for(CK_ULONG i=0;i<n;i++){Lease check;CK_RV allowed=begin_call("C_P2Discover",session_slot(session),session,(CK_MECHANISM_TYPE)-1,-1,&check,found[i]);if(allowed==CKR_OK){allowed=finish_call(&check,CKR_OK,0,0);if(allowed!=CKR_OK)return allowed;output[(*count)++]=found[i];}else if(allowed!=CKR_ACTION_PROHIBITED)return allowed;}
 }
 return CKR_OK;
}
/* Generated, typed wrappers cover every legacy function-table entry. */
#include "wrappers.inc"
