// Provider-aware EC operation bridge for the pinned OpenSSL 3 backend.
// EC_KEY is retained only as the existing token representation/encoding bridge.
#ifndef HSM_LAB_PROVIDER_EC_V1
#define HSM_LAB_PROVIDER_EC_V1
#include <memory>
#include <vector>
#include <limits>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/params.h>

#if OPENSSL_VERSION_NUMBER < 0x30000000L
#error "The HSM provider EC bridge requires OpenSSL 3"
#endif

namespace HsmProviderEC {
using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Context = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using Builder = std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)>;
using Parameters = std::unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)>;
using SecretNumber = std::unique_ptr<BIGNUM, decltype(&BN_clear_free)>;

inline const char* groupName(const EC_GROUP* group) {
    return group ? OBJ_nid2sn(EC_GROUP_get_curve_name(group)) : NULL;
}

inline EVP_PKEY* importKey(const EC_KEY* encoded, bool privateKey) {
    if (!encoded) return NULL;
    const EC_GROUP* group = EC_KEY_get0_group(encoded);
    const char* name = groupName(group);
    if (!name) return NULL;
    Builder builder(OSSL_PARAM_BLD_new(), OSSL_PARAM_BLD_free);
    if (!builder || !OSSL_PARAM_BLD_push_utf8_string(builder.get(), OSSL_PKEY_PARAM_GROUP_NAME, name, 0))
        return NULL;
    std::vector<unsigned char> publicBytes;
    const EC_POINT* point = EC_KEY_get0_public_key(encoded);
    if (point) {
        size_t length = EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, NULL, 0, NULL);
        if (!length) return NULL;
        publicBytes.resize(length);
        if (EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED,
                publicBytes.data(), length, NULL) != length ||
            !OSSL_PARAM_BLD_push_octet_string(builder.get(), OSSL_PKEY_PARAM_PUB_KEY,
                publicBytes.data(), length)) return NULL;
    } else if (!privateKey) {
        return NULL;
    }
    SecretNumber scalar(NULL, BN_clear_free);
    if (privateKey) {
        const BIGNUM* stored = EC_KEY_get0_private_key(encoded);
        scalar.reset(BN_secure_new());
        if (!stored || !scalar || !BN_copy(scalar.get(), stored) ||
            !OSSL_PARAM_BLD_push_BN(builder.get(), OSSL_PKEY_PARAM_PRIV_KEY, scalar.get())) return NULL;
    }
    Parameters parameters(OSSL_PARAM_BLD_to_param(builder.get()), OSSL_PARAM_free);
    Context context(EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL), EVP_PKEY_CTX_free);
    EVP_PKEY* imported = NULL;
    if (!parameters || !context || EVP_PKEY_fromdata_init(context.get()) <= 0 ||
        EVP_PKEY_fromdata(context.get(), &imported,
            privateKey ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, parameters.get()) <= 0) {
        EVP_PKEY_free(imported);
        return NULL;
    }
    Key key(imported, EVP_PKEY_free);
    Context check(EVP_PKEY_CTX_new_from_pkey(NULL, key.get(), NULL), EVP_PKEY_CTX_free);
    if (!EVP_PKEY_get0_provider(key.get()) || !check) return NULL;
    int valid = privateKey ? EVP_PKEY_private_check(check.get()) : EVP_PKEY_public_check(check.get());
    return valid == 1 ? key.release() : NULL;
}

inline EC_KEY* generate(const EC_GROUP* group) {
    const char* name = groupName(group);
    if (!name) return NULL;
    Context context(EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL), EVP_PKEY_CTX_free);
    EVP_PKEY* generated = NULL;
    if (!context || EVP_PKEY_keygen_init(context.get()) <= 0 ||
        EVP_PKEY_CTX_set_group_name(context.get(), name) <= 0 ||
        EVP_PKEY_generate(context.get(), &generated) <= 0) {
        EVP_PKEY_free(generated);
        return NULL;
    }
    Key key(generated, EVP_PKEY_free);
    if (!EVP_PKEY_get0_provider(key.get())) return NULL;
    // Export to the backend's existing representation without legacy key generation.
    return EVP_PKEY_get1_EC_KEY(key.get());
}

inline ECDSA_SIG* sign(const EC_KEY* encoded, const unsigned char* digest, size_t length) {
    Key key(importKey(encoded, true), EVP_PKEY_free);
    Context context(key ? EVP_PKEY_CTX_new_from_pkey(NULL, key.get(), NULL) : NULL, EVP_PKEY_CTX_free);
    size_t size = 0;
    if (!context || EVP_PKEY_sign_init(context.get()) <= 0 ||
        EVP_PKEY_sign(context.get(), NULL, &size, digest, length) <= 0 ||
        size == 0 || size > 1024) return NULL;
    std::vector<unsigned char> signature(size);
    if (EVP_PKEY_sign(context.get(), signature.data(), &size, digest, length) <= 0) return NULL;
    const unsigned char* cursor = signature.data();
    ECDSA_SIG* result = d2i_ECDSA_SIG(NULL, &cursor, static_cast<long>(size));
    if (result && cursor != signature.data() + size) {
        ECDSA_SIG_free(result);
        return NULL;
    }
    return result;
}

inline int verify(const EC_KEY* encoded, const unsigned char* digest, size_t length,
                  const ECDSA_SIG* signature) {
    Key key(importKey(encoded, false), EVP_PKEY_free);
    Context context(key ? EVP_PKEY_CTX_new_from_pkey(NULL, key.get(), NULL) : NULL, EVP_PKEY_CTX_free);
    int size = i2d_ECDSA_SIG(signature, NULL);
    if (!context || size <= 0 || EVP_PKEY_verify_init(context.get()) <= 0) return -1;
    std::vector<unsigned char> encodedSignature(static_cast<size_t>(size));
    unsigned char* cursor = encodedSignature.data();
    if (i2d_ECDSA_SIG(signature, &cursor) != size) return -1;
    return EVP_PKEY_verify(context.get(), encodedSignature.data(), encodedSignature.size(), digest, length);
}

inline int derive(const EC_KEY* encodedPrivate, const EC_KEY* encodedPublic,
                  unsigned char* output, size_t capacity) {
    Key privateKey(importKey(encodedPrivate, true), EVP_PKEY_free);
    Key publicKey(importKey(encodedPublic, false), EVP_PKEY_free);
    Context context(privateKey ? EVP_PKEY_CTX_new_from_pkey(NULL, privateKey.get(), NULL) : NULL,
                    EVP_PKEY_CTX_free);
    size_t size = 0;
    if (!publicKey || !context || EVP_PKEY_derive_init(context.get()) <= 0 ||
        EVP_PKEY_derive_set_peer(context.get(), publicKey.get()) <= 0 ||
        EVP_PKEY_derive(context.get(), NULL, &size) <= 0 || size == 0 || size > capacity ||
        size > static_cast<size_t>(std::numeric_limits<int>::max())) return 0;
    if (EVP_PKEY_derive(context.get(), output, &size) <= 0 || size == 0 || size > capacity) return 0;
    return static_cast<int>(size);
}
} // namespace HsmProviderEC
#endif
