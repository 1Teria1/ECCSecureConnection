#include <stdio.h>
#include <stdint.h>
#include <openssl/ssl.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <openssl/err.h>


typedef struct Message_s {
    uint8_t *encrypted_text;
    int text_len;
    uint8_t iv[12];
    uint8_t tag[16];
    char *sign;
    int sign_len;
    uint8_t *aad;
    int aad_len;
    uint8_t *public_key;
    int public_key_len;
} Message;


/**
 * Выполняет полный цикл:
 * 1. Генерация EC ключей (secp256k1)
 * 2. ECDH → общий секрет
 * 3. HKDF → enc_key (32 байта)
 * 4. AES-256-GCM шифрование
 *
 * @param plaintext входные данные
 * @param plaintext_len длина входных данных
 * @param aad дополнительные данные (может быть NULL)
 * @param aad_len длина AAD
 * @param ciphertext выходной буфер
 * @param ciphertext_len длина ciphertext
 * @param iv 12-байтовый IV
 * @param tag 16-байтовый тег
 *
 * @return 0 при успехе, -1 при ошибке
 */
int full_encrypt_pipeline(
    const unsigned char *plaintext,
    int plaintext_len,
    const unsigned char *aad,
    int aad_len,
    unsigned char *ciphertext,
    int *ciphertext_len,
    unsigned char iv[12],
    unsigned char tag[16]
) {
    int ret = -1;

    EC_KEY *alice = NULL;
    EC_KEY *bob = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    EVP_PKEY_CTX *hkdf_ctx = NULL;

    unsigned char shared_secret[32];
    int secret_len = 0;

    unsigned char enc_key[32];
    size_t key_len = 32;

    int len = 0;
    int out_len = 0;

    const unsigned char salt[] = "fixed_salt";

    // 1. Генерация ключей
    alice = EC_KEY_new_by_curve_name(NID_secp256k1);
    bob   = EC_KEY_new_by_curve_name(NID_secp256k1);
    if (!alice || !bob) goto cleanup;

    if (!EC_KEY_generate_key(alice) || !EC_KEY_generate_key(bob))
        goto cleanup;

    // 2. ECDH
    const EC_POINT *pub_bob = EC_KEY_get0_public_key(bob);
    secret_len = ECDH_compute_key(shared_secret, sizeof(shared_secret), pub_bob, alice, NULL);
    if (secret_len <= 0) goto cleanup;

    // 3. HKDF → enc_key
    hkdf_ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (!hkdf_ctx) goto cleanup;

    if (EVP_PKEY_derive_init(hkdf_ctx) <= 0) goto cleanup;
    if (EVP_PKEY_CTX_set_hkdf_md(hkdf_ctx, EVP_sha256()) <= 0) goto cleanup;
    if (EVP_PKEY_CTX_set1_hkdf_salt(hkdf_ctx, salt, sizeof(salt)) <= 0) goto cleanup;
    if (EVP_PKEY_CTX_set1_hkdf_key(hkdf_ctx, shared_secret, secret_len) <= 0) goto cleanup;
    if (EVP_PKEY_CTX_add1_hkdf_info(hkdf_ctx, (unsigned char*)"enc", 3) <= 0) goto cleanup;
    if (EVP_PKEY_derive(hkdf_ctx, enc_key, &key_len) <= 0) goto cleanup;

    // 4. Генерация IV
    if (RAND_bytes(iv, 12) != 1) goto cleanup;

    // 5. AES-256-GCM
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) goto cleanup;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, enc_key, iv) != 1)
        goto cleanup;

    // AAD
    if (aad && aad_len > 0) {
        if (EVP_EncryptUpdate(ctx, NULL, &len, aad, aad_len) != 1)
            goto cleanup;
    }

    // Шифрование
    if (EVP_EncryptUpdate(ctx, ciphertext, &out_len, plaintext, plaintext_len) != 1)
        goto cleanup;

    *ciphertext_len = out_len;

    // Финализация
    if (EVP_EncryptFinal_ex(ctx, ciphertext + out_len, &len) != 1)
        goto cleanup;

    *ciphertext_len += len;

    // Tag
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1)
        goto cleanup;

    ret = 0;

cleanup:
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    if (hkdf_ctx) EVP_PKEY_CTX_free(hkdf_ctx);
    if (alice) EC_KEY_free(alice);
    if (bob) EC_KEY_free(bob);

    return ret;
}
