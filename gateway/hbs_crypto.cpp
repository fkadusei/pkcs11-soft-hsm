/* Cryptographic primitives are exclusively provided by Botan 3.14.1 (BSD-2).
 * This adapter changes only the documented pinned private-key index encoding.
 * It never obtains or invents an index: the witnessed authority must reserve it.
 */
#include "hbs_crypto.h"
#include <botan/auto_rng.h>
#include <botan/hash.h>
#include <botan/hex.h>
#include <botan/hss_lms.h>
#include <botan/mem_ops.h>
#include <botan/pk_algs.h>
#include <botan/pubkey.h>
#include <botan/xmss.h>
#include <cstring>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <vector>

namespace {
std::recursive_mutex mutex;
uint64_t capacity(unsigned a){if(a==1)return 32;if(a==2)return 1024;throw std::runtime_error("unsupported HBS profile");}
uint32_t u32(const uint8_t *p){return (uint32_t(p[0])<<24)|(uint32_t(p[1])<<16)|(uint32_t(p[2])<<8)|p[3];}
void check_public(unsigned a,const std::vector<uint8_t>& b){
 if(a==1 && b.size()==60 && u32(b.data())==1 && u32(b.data()+4)==5 && u32(b.data()+8)==4)return;
 if(a==2 && b.size()==68 && u32(b.data())==1)return;
 throw std::runtime_error("public profile differs");
}
std::unique_ptr<Botan::Public_Key> public_key(unsigned a,std::span<const uint8_t> b){
 if(a==1)return std::make_unique<Botan::HSS_LMS_PublicKey>(b);
 if(a==2)return std::make_unique<Botan::XMSS_PublicKey>(b);
 throw std::runtime_error("unsupported HBS profile");
}
std::unique_ptr<Botan::Private_Key> private_key(unsigned a,std::span<const uint8_t> b){
 if(a==1)return std::make_unique<Botan::HSS_LMS_PrivateKey>(b);
 if(a==2)return std::make_unique<Botan::XMSS_PrivateKey>(b);
 throw std::runtime_error("unsupported HBS profile");
}
Botan::secure_vector<uint8_t> raw_private(unsigned a,const Botan::Private_Key& k){
 if(a==1)return dynamic_cast<const Botan::HSS_LMS_PrivateKey&>(k).raw_private_key_bits();
 return dynamic_cast<const Botan::XMSS_PrivateKey&>(k).raw_private_key();
}
void describe(unsigned a,Botan::Private_Key& k,hbs_info *info){
 auto pub=k.public_key()->raw_public_key_bits();check_public(a,pub);
 auto hash=Botan::HashFunction::create_or_throw("SHA-256");hash->update("hsm-stateful-key-v1\n");
 uint8_t algorithm=static_cast<uint8_t>(a);hash->update(&algorithm,1);hash->update(pub);
 std::string id=Botan::hex_encode(hash->final(),false);std::memcpy(info->id,id.c_str(),65);
 info->capacity=capacity(a);
 // Length is fixed by the explicitly checked public parameter encoding. Do
 // not instantiate a signing operation merely to answer a buffer query.
 info->signature_size=a==1?1296:2500;
}
void describe_public(unsigned a,Botan::Public_Key& k,hbs_info *info){
 auto pub=k.raw_public_key_bits();check_public(a,pub);
 auto hash=Botan::HashFunction::create_or_throw("SHA-256");hash->update("hsm-stateful-key-v1\n");
 uint8_t algorithm=static_cast<uint8_t>(a);hash->update(&algorithm,1);hash->update(pub);
 auto id=Botan::hex_encode(hash->final(),false);std::memcpy(info->id,id.c_str(),65);
 info->capacity=capacity(a);info->signature_size=a==1?1296:2500;
}
void output(hbs_bytes *out,std::span<const uint8_t> raw){
 out->data=static_cast<unsigned char*>(std::malloc(raw.size()));if(!out->data)throw std::bad_alloc();
 out->size=raw.size();std::memcpy(out->data,raw.data(),raw.size());
}
}
extern "C" void hbs_operation_lock(void){mutex.lock();}
extern "C" void hbs_operation_unlock(void){mutex.unlock();}
extern "C" void hbs_free(hbs_bytes *b){if(b&&b->data){Botan::secure_scrub_memory(b->data,b->size);std::free(b->data);b->data=nullptr;b->size=0;}}
extern "C" int hbs_generate(unsigned a,hbs_bytes *priv,hbs_bytes *pub,hbs_info *info){
 std::lock_guard<std::recursive_mutex> guard(mutex);if(!priv||!pub||!info)return -1;*priv={};*pub={};
 try{Botan::AutoSeeded_RNG rng;capacity(a);
 auto key=Botan::create_private_key(a==1?"HSS-LMS":"XMSS",rng,a==1?"SHA-256,HW(5,8)":"XMSS-SHA2_10_256");
 if(!key||key->remaining_operations()!=capacity(a))throw std::runtime_error("key generation profile differs");
 describe(a,*key,info);auto private_bits=raw_private(a,*key);auto public_bits=key->public_key()->raw_public_key_bits();
 Botan::PK_Signer length_check(*key,rng,"");if(length_check.signature_length()!=info->signature_size||key->remaining_operations()!=capacity(a))throw std::runtime_error("signature layout differs");
 output(priv,private_bits);output(pub,public_bits);return 0;
 }catch(...){hbs_free(priv);hbs_free(pub);return -1;}
}
extern "C" int hbs_describe(unsigned a,const unsigned char *k,size_t n,int priv,hbs_info *info){
 std::lock_guard<std::recursive_mutex> guard(mutex);if(!k||!info||n>4096)return -1;
 try{if(priv){auto key=private_key(a,{k,n});describe(a,*key,info);}else{auto key=public_key(a,{k,n});describe_public(a,*key,info);}return 0;}catch(...){return -1;}
}
extern "C" int hbs_sign(unsigned a,const unsigned char *k,size_t n,uint64_t index,const unsigned char *m,size_t len,hbs_bytes *sig){
 std::lock_guard<std::recursive_mutex> guard(mutex);if(!k||!sig||(!m&&len)||len>(1<<20)||n>4096)return -1;*sig={};
 int phase=1;try{const auto total=capacity(a);if(index>=total)throw std::runtime_error("exhausted");
 Botan::secure_vector<uint8_t> raw(k,k+n);
 // Exact pinned Botan encodings: HSS level(4), index(8), types, seed, I;
 // XMSS public(68), index(4), PRF/seed, NIST derivation selector(1).
 const size_t offset=a==1?4:68,width=a==1?8:4;
 if((a==1&&(n!=68||u32(raw.data())!=1||u32(raw.data()+12)!=5||u32(raw.data()+16)!=4)) ||
    (a==2&&(n!=137||u32(raw.data())!=1||raw.back()!=static_cast<uint8_t>(Botan::WOTS_Derivation_Method::NIST_SP800_208))))throw std::runtime_error("private encoding differs");
 uint64_t old=0;for(size_t i=0;i<width;i++)old=(old<<8)|raw[offset+i];if(index<old)throw std::runtime_error("index decrease refused");
 for(size_t i=0;i<width;i++)raw[offset+width-1-i]=static_cast<uint8_t>(index>>(8*i));
 phase=2;auto key=private_key(a,raw);auto pub=key->public_key();check_public(a,pub->raw_public_key_bits());
 // Botan's process-wide registry may have a higher bound. Never sign under an
 // unreserved substitute index, even if the library would allow that advance.
 if(key->remaining_operations()!=total-index)throw std::runtime_error("reservation differs from library state");
 phase=3;Botan::AutoSeeded_RNG rng;Botan::PK_Signer signer(*key,rng,"");auto signature=signer.sign_message(m,len,rng);
 phase=4;const size_t wire_offset=a==1?4:0;
 if(signature.size()<(wire_offset+4)||u32(signature.data()+wire_offset)!=index || key->remaining_operations()!=total-index-1)throw std::runtime_error("used index differs from reservation");
 phase=5;Botan::PK_Verifier verifier(*pub,"");if(!verifier.verify_message(m,len,signature.data(),signature.size()))throw std::runtime_error("signature self verification failed");
 output(sig,signature);return 0;
 }catch(...){hbs_free(sig);return -phase;}
}
extern "C" int hbs_verify(unsigned a,const unsigned char *k,size_t n,const unsigned char *m,size_t len,const unsigned char *sig,size_t sn){
 std::lock_guard<std::recursive_mutex> guard(mutex);if(!k||!sig||(!m&&len)||len>(1<<20)||n>4096||sn>8192)return -1;
 try{auto key=public_key(a,{k,n});check_public(a,key->raw_public_key_bits());Botan::PK_Verifier verifier(*key,"");return verifier.verify_message(m,len,sig,sn)?0:1;}catch(...){return -1;}
}
