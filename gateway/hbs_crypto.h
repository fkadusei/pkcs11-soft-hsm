/* Narrow private ABI to pinned Botan. Never installed in client containers. */
#ifndef HSM_HBS_CRYPTO_H
#define HSM_HBS_CRYPTO_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct { unsigned char *data; size_t size; } hbs_bytes;
typedef struct { char id[65]; uint64_t capacity; size_t signature_size; } hbs_info;
int hbs_generate(unsigned algorithm,hbs_bytes *private_key,hbs_bytes *public_key,hbs_info *info);
int hbs_describe(unsigned algorithm,const unsigned char *key,size_t length,int private_key,hbs_info *info);
int hbs_sign(unsigned algorithm,const unsigned char *key,size_t length,uint64_t reserved_index,const unsigned char *message,size_t message_length,hbs_bytes *signature);
int hbs_verify(unsigned algorithm,const unsigned char *key,size_t length,const unsigned char *message,size_t message_length,const unsigned char *signature,size_t signature_length);
void hbs_free(hbs_bytes *bytes);
void hbs_operation_lock(void);
void hbs_operation_unlock(void);
#ifdef __cplusplus
}
#endif
#endif
