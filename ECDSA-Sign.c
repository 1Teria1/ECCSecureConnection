#include "EncryptionProtocol.h"


int ecdsa_sign(
    const unsigned char *data,
    int data_len,
    EC_KEY *key,
    unsigned char **sig_out,
    int *sig_len
) {
    if (!data || !key || !sig_out || !sig_len){
        fprintf(stderr, "ECDSA SIGN: Got NULL pointer\n");
        ERR_print_errors_fp(stderr);
        fflush(stderr);
        return -1;
    }

    int ret = -1;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mdctx = NULL;

    *sig_out = NULL;
    *sig_len = 0;

    // EC_KEY → EVP_PKEY: Перевод ключа в универсальный формат для подписи 
    pkey = EVP_PKEY_new();
    if (!pkey){
        fprintf(stderr, "ECDSA SIGN: Error while creating EVP key\n");
        return -1;
    }

    if (EVP_PKEY_set1_EC_KEY(pkey, key) != 1){
        fprintf(stderr, "ECDSA SIGN: Error while translating EC key to EVP key\n");
        goto cleanup;
    }

    mdctx = EVP_MD_CTX_new();
    if (!mdctx){
        fprintf(stderr, "ECDSA SIGN: Error while creating EVP Sign context\n");
        goto cleanup;
    }

    // Инициализация подписи (SHA-256 + ECDSA)
    if (EVP_DigestSignInit(mdctx, NULL, EVP_sha256(), NULL, pkey) != 1){
        fprintf(stderr, "ECDSA SIGN: Error initializing the Sign\n");
        goto cleanup;
    }

    // Подписываем данные
    if (EVP_DigestSignUpdate(mdctx, data, data_len) != 1){
        fprintf(stderr, "ECDSA SIGN: Error while signing the data\n");
        goto cleanup;
    }

    // Получаем размер подписи
    size_t len = 0;
    if (EVP_DigestSignFinal(mdctx, NULL, &len) != 1){
        fprintf(stderr, "ECDSA SIGN: Error getting the Sign size\n");
        goto cleanup;
    }

    *sig_out = (unsigned char *)malloc(len);
    if (!*sig_out){
        fprintf(stderr, "ECDSA SIGN: Error while allocating memory\n");
        goto cleanup;
    }

    // Получаем подпись
    if (EVP_DigestSignFinal(mdctx, *sig_out, &len) != 1){
        fprintf(stderr, "ECDSA SIGN: Error while digesting sign\n");
        goto cleanup;
    }

    *sig_len = (int)len;
    ret = 0;

cleanup:
    ERR_print_errors_fp(stderr);
    fflush(stderr);
    if (ret != 0 && *sig_out) {
        free(*sig_out);
        *sig_out = NULL;
    }

    if (mdctx)
        EVP_MD_CTX_free(mdctx);

    if (pkey)
        EVP_PKEY_free(pkey);

    return ret;
}



int ecdsa_verify(
    const unsigned char *data,
    int data_len,
    const unsigned char *signature,
    int signature_len,
    EC_KEY *public_key
) {
    if (!data || !signature || !public_key){
        fprintf(stderr, "ECDSA VERIFY: Got NULL pointer\n");
        ERR_print_errors_fp(stderr);
        return -1;
    }

    int ret = -1;

    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mdctx = NULL;

    // EC_KEY -> EVP_PKEY
    pkey = EVP_PKEY_new();
    if (!pkey){
        fprintf(stderr, "ECDSA VERIFY: Error while creating EVP key\n");
        ERR_print_errors_fp(stderr);
        fflush(stderr);
        return -1;
    }

    if (EVP_PKEY_set1_EC_KEY(pkey, public_key) != 1){
        fprintf(stderr, "ECDSA VERIFY: Error translating EC key to EVP key\n");
        goto cleanup;
    }

    // Контекст проверки
    mdctx = EVP_MD_CTX_new();
    if (!mdctx){
        fprintf(stderr, "ECDSA VERIFY: Error creating Sign context\n");
        goto cleanup;
    }

    // SHA-256 + ECDSA
    if (EVP_DigestVerifyInit(mdctx, NULL, EVP_sha256(), NULL, pkey) != 1){
        fprintf(stderr, "ECDSA VERIFY: Error initializing verification context\n");
        goto cleanup;
    }

    // Передаём данные
    if (EVP_DigestVerifyUpdate(mdctx, data, data_len) != 1){
        fprintf(stderr, "ECDSA VERIFY: Error while updating context data\n");
        goto cleanup;
    }

    // Проверка подписи
    ret = EVP_DigestVerifyFinal(
        mdctx,
        signature,
        signature_len
    );
    if (!ret)
        printf("Incorrect sign -> Unauthorized message!\n");

cleanup:
    ERR_print_errors_fp(stderr);
    fflush(stderr);
    if (mdctx)
        EVP_MD_CTX_free(mdctx);

    if (pkey)
        EVP_PKEY_free(pkey);

    return ret;
}