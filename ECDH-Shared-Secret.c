#include "EncryptionProtocol.h"


int ecdh_compute_shared_secret(
    EC_KEY *key,
    const EC_POINT *other_public,
    unsigned char *secret_out_buffer,
    int *secret_len_out
) {
    if (!key || !other_public || !secret_out_buffer || !secret_len_out){
        fprintf(stderr, "ECDH SHARED SECRET: Got NULL pointer\n");
        ERR_print_errors_fp(stderr);
        fflush(stderr);
        return -1;
    }
    int len = ECDH_compute_key(
        secret_out_buffer,
        32,
        other_public,
        key,
        NULL);
    if (len <= 0){
        fprintf(stderr, "ECDH SHARED SECRET: Error while computing shared secret\n");
        ERR_print_errors_fp(stderr);
        fflush(stderr);
        return -1;
    }
    *secret_len_out = len;
    return 0;
}


int hkdf_derive(
    const unsigned char *shared_secret,
    int shared_secret_len,
    const unsigned char *salt,
    int salt_len,
    const unsigned char *info,
    int info_len,
    unsigned char *out_key,
    int out_len
) {
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (!pctx){
        fprintf(stderr, "HKDF DERIVE: Error creating context\n");\
        goto cleanup;
    }
    
    if (EVP_PKEY_derive_init(pctx) <= 0){
        fprintf(stderr, "HKDF DERIVE: Error initializing context\n");
        goto cleanup;
    }
    
    if (EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) <= 0){
        fprintf(stderr, "HKDF DERIVE: Error setting hash function SHA256\n");
        goto cleanup;
    }
    
    if (EVP_PKEY_CTX_set1_hkdf_salt(pctx, salt, salt_len) <= 0){
        fprintf(stderr, "HKDF DERIVE: Error while setting salt\n");
        goto cleanup;
    }
    
    if (EVP_PKEY_CTX_set1_hkdf_key(pctx, shared_secret, shared_secret_len) <= 0){
        fprintf(stderr, "HKDF DERIVE: Error while setting shared secret\n");
        goto cleanup;
    }
    
    if (EVP_PKEY_CTX_add1_hkdf_info(pctx, info, info_len) <= 0){
        fprintf(stderr, "HKDF DERIVE: Error while setting additional info\n");
        goto cleanup;
    }
    
    size_t len = out_len;
    if (EVP_PKEY_derive(pctx, out_key, &len) <= 0){
        fprintf(stderr, "HRDF DERIVE: Error while deriving keys");
        goto cleanup;
    }
    
    EVP_PKEY_CTX_free(pctx);
    return 0;
    cleanup:
        ERR_print_errors_fp(stderr);
        fflush(stderr);
        return -1;

}