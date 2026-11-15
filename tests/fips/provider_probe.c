/* Synthetic provider experiment. No lab keys, PINs or credentials are inputs. */
#include <stdio.h>
#include <string.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/params.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/self_test.h>

#define REQUIRE(condition, stage) do { \
    if (!(condition)) { \
        printf("{\"ok\":false,\"stage\":\"%s\"}\n", stage); \
        return 1; \
    } \
} while (0)

static int reject_self_test(const OSSL_PARAM parameters[], void *argument) {
    (void)parameters;
    (void)argument;
    return 0;
}

static int from_fips(const OSSL_PROVIDER *provider) {
    return provider && strcmp(OSSL_PROVIDER_get0_name(provider), "fips") == 0;
}

int main(int argc, char **argv) {
    REQUIRE(argc == 4 || argc == 5, "arguments");
    OSSL_LIB_CTX *context = OSSL_LIB_CTX_new();
    REQUIRE(context, "context");
    if (argc == 5 && strcmp(argv[4], "reject-self-test") == 0)
        OSSL_SELF_TEST_set_callback(context, reject_self_test, NULL);
    REQUIRE(OSSL_LIB_CTX_load_config(context, argv[1]) == 1, "configuration");
    REQUIRE(EVP_default_properties_is_fips_enabled(context) == 1, "properties");
    OSSL_PROVIDER *provider = OSSL_PROVIDER_load(context, "fips");
    REQUIRE(provider, "provider-load");
    REQUIRE(OSSL_PROVIDER_self_test(provider) == 1, "self-tests");
    char *version = NULL;
    OSSL_PARAM parameters[] = {
        OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_VERSION, &version, 0),
        OSSL_PARAM_construct_end()
    };
    REQUIRE(OSSL_PROVIDER_get_params(provider, parameters) == 1 && version &&
            strcmp(version, "3.1.2") == 0, "provider-version");

    EVP_MD *digest = EVP_MD_fetch(context, "SHA256", "fips=yes");
    REQUIRE(digest && from_fips(EVP_MD_get0_provider(digest)), "digest-provider");
    static const unsigned char expected[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_length = 0;
    REQUIRE(EVP_Digest("abc", 3, hash, &hash_length, digest, NULL) == 1 &&
            hash_length == 32 && CRYPTO_memcmp(hash, expected, 32) == 0, "sha256-known-answer");
    EVP_MD_free(digest);
    EVP_MD *forbidden_digest = EVP_MD_fetch(context, "MD5", "fips=yes");
    EVP_CIPHER *forbidden_cipher = EVP_CIPHER_fetch(context, "CHACHA20-POLY1305", "fips=yes");
    EVP_PKEY_CTX *kem = EVP_PKEY_CTX_new_from_name(context, "ML-KEM-768", "fips=yes");
    EVP_PKEY_CTX *dsa = EVP_PKEY_CTX_new_from_name(context, "ML-DSA-65", "fips=yes");
    REQUIRE(!forbidden_digest && !forbidden_cipher && !kem && !dsa, "non-covered-fetches");

    unsigned char random_bytes[32];
    REQUIRE(RAND_bytes_ex(context, random_bytes, sizeof(random_bytes), 256) == 1,
            "provider-random");
    EVP_RAND_CTX *random_context = RAND_get0_public(context);
    REQUIRE(random_context && from_fips(EVP_RAND_get0_provider(
            EVP_RAND_CTX_get0_rand(random_context))), "random-provider");
    OPENSSL_cleanse(random_bytes, sizeof(random_bytes));

    EVP_PKEY *key = EVP_PKEY_Q_keygen(context, "fips=yes", "RSA", 2048);
    REQUIRE(key && from_fips(EVP_PKEY_get0_provider(key)), "rsa-provider");
    EVP_MD_CTX *sign = EVP_MD_CTX_new();
    EVP_PKEY_CTX *sign_key = NULL;
    REQUIRE(sign && EVP_DigestSignInit_ex(sign, &sign_key, "SHA256", context,
            "fips=yes", key, NULL) == 1, "sign-init");
    REQUIRE(EVP_PKEY_CTX_set_rsa_padding(sign_key, RSA_PKCS1_PSS_PADDING) == 1 &&
            EVP_PKEY_CTX_set_rsa_pss_saltlen(sign_key, 32) == 1, "pss-parameters");
    unsigned char signature[512];
    size_t signature_length = sizeof(signature);
    REQUIRE(EVP_DigestSign(sign, signature, &signature_length,
            (const unsigned char *)"provider foundation", 19) == 1, "signature");
    EVP_MD_CTX *verify = EVP_MD_CTX_new();
    EVP_PKEY_CTX *verify_key = NULL;
    REQUIRE(verify && EVP_DigestVerifyInit_ex(verify, &verify_key, "SHA256", context,
            "fips=yes", key, NULL) == 1, "verify-init");
    REQUIRE(EVP_PKEY_CTX_set_rsa_padding(verify_key, RSA_PKCS1_PSS_PADDING) == 1 &&
            EVP_PKEY_CTX_set_rsa_pss_saltlen(verify_key, 32) == 1, "verify-parameters");
    REQUIRE(EVP_DigestVerify(verify, signature, signature_length,
            (const unsigned char *)"provider foundation", 19) == 1, "verify");
    REQUIRE(EVP_DigestVerify(verify, signature, signature_length,
            (const unsigned char *)"modified foundation", 19) == 0, "changed-message");
    FILE *public_file = fopen(argv[2], "wb");
    REQUIRE(public_file && i2d_PUBKEY_fp(public_file, key) == 1 &&
            fclose(public_file) == 0, "public-output");
    FILE *signature_file = fopen(argv[3], "wb");
    REQUIRE(signature_file && fwrite(signature, 1, signature_length, signature_file) ==
            signature_length && fclose(signature_file) == 0, "signature-output");

    /* This deliberate legacy call demonstrates why configuration alone cannot
       qualify the current engine. Both the global and explicit contexts have
       fips=yes while this low-level ECDSA operation bypasses provider fetching. */
    REQUIRE(OSSL_LIB_CTX_load_config(NULL, argv[1]) == 1 &&
            EVP_default_properties_is_fips_enabled(NULL) == 1, "global-properties");
    EVP_MD *global_md5 = EVP_MD_fetch(NULL, "MD5", "fips=yes");
    REQUIRE(!global_md5, "global-fetch-denial");
    EC_KEY *legacy_key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    BIGNUM *private_value = BN_new();
    REQUIRE(legacy_key && private_value && BN_one(private_value), "legacy-fixture");
    const EC_GROUP *group = EC_KEY_get0_group(legacy_key);
    EC_POINT *point = EC_POINT_new(group);
    REQUIRE(point && EC_POINT_mul(group, point, private_value, NULL, NULL, NULL) == 1 &&
            EC_KEY_set_private_key(legacy_key, private_value) == 1 &&
            EC_KEY_set_public_key(legacy_key, point) == 1, "legacy-fixture-key");
    ECDSA_SIG *legacy_signature = ECDSA_do_sign(expected, 32, legacy_key);
    REQUIRE(legacy_signature && ECDSA_do_verify(expected, 32, legacy_signature, legacy_key) == 1,
            "legacy-bypass-observation");
    ECDSA_SIG_free(legacy_signature);
    EC_POINT_free(point);
    BN_clear_free(private_value);
    EC_KEY_free(legacy_key);
    EVP_MD_CTX_free(sign);
    EVP_MD_CTX_free(verify);
    EVP_PKEY_free(key);
    OSSL_PROVIDER_unload(provider);
    OSSL_LIB_CTX_free(context);
    puts("{\"ok\":true,\"provider\":\"fips\",\"provider_version\":\"3.1.2\","
         "\"checks\":[\"self_tests\",\"sha256_known_answer\",\"provider_random\","
         "\"rsa_pss_signature\",\"changed_message_rejection\",\"non_covered_fetch_denial\"],"
         "\"legacy_ecdsa_bypass_observed\":true}");
    return 0;
}
