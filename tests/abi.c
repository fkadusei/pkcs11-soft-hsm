#include "pkcs11.h"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#define REQUIRE(x) do { if(!(x)) { fprintf(stderr,"FAIL ABI line %d\n",__LINE__); return 1; } } while(0)
int main(void){
 void *module=dlopen("/opt/p11-kit-client.so",RTLD_NOW|RTLD_LOCAL);REQUIRE(module);
 CK_C_GetFunctionList get=(CK_C_GetFunctionList)dlsym(module,"C_GetFunctionList");REQUIRE(get);
 CK_FUNCTION_LIST_PTR p=NULL;REQUIRE(get(&p)==CKR_OK);REQUIRE(p);REQUIRE(p->C_Initialize(NULL)==CKR_OK);
 CK_INFO info;REQUIRE(p->C_GetInfo(&info)==CKR_OK);
 CK_ULONG n=0;REQUIRE(p->C_GetSlotList(CK_TRUE,NULL,&n)==CKR_OK);REQUIRE(n>0);
 CK_SLOT_ID_PTR slots=calloc(n,sizeof(*slots));REQUIRE(slots);CK_ULONG capacity=0;
 REQUIRE(p->C_GetSlotList(CK_TRUE,slots,&capacity)==CKR_BUFFER_TOO_SMALL);REQUIRE(capacity==n);
 capacity=n;REQUIRE(p->C_GetSlotList(CK_TRUE,slots,&capacity)==CKR_OK);
 CK_SESSION_INFO session;REQUIRE(p->C_GetSessionInfo(0xfffffffeUL,&session)==CKR_SESSION_HANDLE_INVALID);
 CK_ULONG count=0;REQUIRE(p->C_GetMechanismList(slots[0],NULL,&count)==CKR_OK);REQUIRE(count>0);
 CK_MECHANISM_TYPE_PTR mechanisms=calloc(count,sizeof(*mechanisms));REQUIRE(mechanisms);capacity=0;
 REQUIRE(p->C_GetMechanismList(slots[0],mechanisms,&capacity)==CKR_BUFFER_TOO_SMALL);REQUIRE(capacity==count);
 capacity=count;REQUIRE(p->C_GetMechanismList(slots[0],mechanisms,&capacity)==CKR_OK);
 for(CK_ULONG i=0;i<count;i++){CK_MECHANISM_INFO mechanism;REQUIRE(p->C_GetMechanismInfo(slots[0],mechanisms[i],&mechanism)==CKR_OK);REQUIRE(mechanisms[i]!=CKM_SHA_1);}
 REQUIRE(p->C_Finalize(NULL)==CKR_OK);free(slots);free(mechanisms);dlclose(module);
 puts("PASS native C ABI: length queries, undersized buffers, invalid handles, mechanism discovery");return 0;
}
