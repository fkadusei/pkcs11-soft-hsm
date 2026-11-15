/* Test-only provider trace and operation failures. Never built into the HSM image. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

static void event(const char* operation, const OSSL_PROVIDER* provider) {
    const char* path = getenv("HSM_EC_TEST_TRACE");
    if (!path) return;
    const char* name = provider ? OSSL_PROVIDER_get0_name(provider) : "missing";
    char line[160];
    int length = snprintf(line, sizeof(line), "%s:%s\n", operation, name);
    if (length <= 0 || (size_t)length >= sizeof(line)) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd >= 0) { (void)write(fd, line, (size_t)length); close(fd); }
}

static int fail(const char* operation) {
    const char* path = getenv("HSM_EC_TEST_CONTROL");
    if (!path) return 0;
    char mode[32] = {0};
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t count = read(fd, mode, sizeof(mode) - 1);
    close(fd);
    if (count <= 0 || strcmp(mode, operation) != 0) return 0;
    char label[64];
    snprintf(label, sizeof(label), "denied-%s", operation);
    event(label, NULL);
    return 1;
}

int EVP_PKEY_fromdata(EVP_PKEY_CTX* context, EVP_PKEY** key, int selection, OSSL_PARAM parameters[]) {
    if (fail("import")) return 0;
    typedef int (*Function)(EVP_PKEY_CTX*, EVP_PKEY**, int, OSSL_PARAM[]);
    Function original = (Function)dlsym(RTLD_NEXT, "EVP_PKEY_fromdata");
    int result = original ? original(context, key, selection, parameters) : 0;
    if (result > 0 && key && *key && EVP_PKEY_is_a(*key, "EC"))
        event("import", EVP_PKEY_get0_provider(*key));
    return result;
}

int EVP_PKEY_generate(EVP_PKEY_CTX* context, EVP_PKEY** key) {
    if (fail("generate")) return 0;
    typedef int (*Function)(EVP_PKEY_CTX*, EVP_PKEY**);
    Function original = (Function)dlsym(RTLD_NEXT, "EVP_PKEY_generate");
    int result = original ? original(context, key) : 0;
    if (result > 0 && key && *key && EVP_PKEY_is_a(*key, "EC"))
        event("generate", EVP_PKEY_get0_provider(*key));
    return result;
}

int EVP_PKEY_sign(EVP_PKEY_CTX* context, unsigned char* signature, size_t* length,
                  const unsigned char* digest, size_t digestLength) {
    if (fail("sign")) return 0;
    typedef int (*Function)(EVP_PKEY_CTX*, unsigned char*, size_t*, const unsigned char*, size_t);
    Function original = (Function)dlsym(RTLD_NEXT, "EVP_PKEY_sign");
    int result = original ? original(context, signature, length, digest, digestLength) : 0;
    if (result > 0 && signature) event("sign", EVP_PKEY_CTX_get0_provider(context));
    return result;
}

int EVP_PKEY_verify(EVP_PKEY_CTX* context, const unsigned char* signature, size_t length,
                    const unsigned char* digest, size_t digestLength) {
    if (fail("verify")) return -1;
    typedef int (*Function)(EVP_PKEY_CTX*, const unsigned char*, size_t, const unsigned char*, size_t);
    Function original = (Function)dlsym(RTLD_NEXT, "EVP_PKEY_verify");
    int result = original ? original(context, signature, length, digest, digestLength) : -1;
    event("verify", EVP_PKEY_CTX_get0_provider(context));
    return result;
}

int EVP_PKEY_derive(EVP_PKEY_CTX* context, unsigned char* secret, size_t* length) {
    if (fail("derive")) return 0;
    typedef int (*Function)(EVP_PKEY_CTX*, unsigned char*, size_t*);
    Function original = (Function)dlsym(RTLD_NEXT, "EVP_PKEY_derive");
    int result = original ? original(context, secret, length) : 0;
    if (result > 0 && secret) event("derive", EVP_PKEY_CTX_get0_provider(context));
    return result;
}
