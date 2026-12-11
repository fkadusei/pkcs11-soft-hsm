/* Verification-only harness around the separately pinned RFC reference code.
 * Inputs are public key, signature and message files, never a private key.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef VERIFY_LMS
#include "hss_verify.h"
#else
#include "xmss.h"
#endif
static unsigned char *read_file(const char *path,size_t maximum,size_t *length){
 FILE *f=fopen(path,"rb");if(!f)return NULL;unsigned char *out=malloc(maximum+1);if(!out){fclose(f);return NULL;}
 *length=fread(out,1,maximum+1,f);int error=ferror(f);fclose(f);if(error||*length>maximum){free(out);return NULL;}return out;
}
int main(int argc,char **argv){
 if(argc!=4)return 2;size_t pn=0,sn=0,mn=0;unsigned char *p=read_file(argv[1],68,&pn),*s=read_file(argv[2],2500,&sn),*m=read_file(argv[3],1<<20,&mn);int valid=0;
 if(!p||!s||!m)goto done;
#ifdef VERIFY_LMS
 if(pn!=60||sn!=1296||memcmp(p,"\0\0\0\1\0\0\0\5\0\0\0\4",12))goto done;
 valid=hss_validate_signature(p,m,mn,s,sn,NULL);
#else
 if(pn!=68||sn!=2500||memcmp(p,"\0\0\0\1",4))goto done;
 unsigned char *combined=malloc(sn+mn),*recovered=malloc(sn+mn+1);if(!combined||!recovered){free(combined);free(recovered);goto done;}
 memcpy(combined,s,sn);memcpy(combined+sn,m,mn);unsigned long long length=0;
 valid=xmss_sign_open(recovered,&length,combined,sn+mn,p)==0&&length==mn&&!memcmp(recovered,m,mn);
 free(combined);free(recovered);
#endif
 done:free(p);free(s);free(m);if(valid){puts("reference verification PASS");return 0;}return 1;
}
