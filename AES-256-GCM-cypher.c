#include "EncryptionProtocol.h"


int aes_gcm_encrypt(const unsigned char *plaintext, int plaintext_len,
                    const unsigned char *aad, int aad_len,
                    const unsigned char *enc_key,
                    const unsigned char *iv,
                    unsigned char *ciphertext,
                    unsigned char *tag) {
    
    if (plaintext == NULL || enc_key == NULL || iv == NULL || ciphertext == NULL || tag == NULL){
        fprintf(stderr, "AES GCM ENCRYPT: Got NULL pointer\n");
        fflush(stderr);
        return -1;
    }
    EVP_CIPHER_CTX *ctx = NULL;
    int len = 0;
    int ciphertext_len = 0;
    int ret = 0;
    
    // 1. Создание контекста шифрования
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        fprintf(stderr, "AES GCM ENCRYPT: Error while creating cypher context\n");
        ERR_print_errors_fp(stderr);
        fflush(stderr);
        return -1;
    }
    
    // 2. Инициализация операции шифрования
    //    EVP_aes_256_gcm() - указывает алгоритм: AES с ключом 256 бит в режиме GCM
    //    NULL - движок (аппаратное ускорение), обычно NULL
    //    enc_key - ключ шифрования (32 байта)
    //    iv - вектор инициализации (12 байт - рекомендуется для GCM)
    ret = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, enc_key, iv);
    if (ret != 1) {
        fprintf(stderr, "AES GCM ENCRYPT: Error initializing context\n");
        goto cleanup;
    }
    
    // 3. Добавление AAD (Additional Authenticated Data)
    //    Эти данные будут аутентифицированы (защищены тегом), но НЕ зашифрованы
    //    NULL в качестве выходного буфера означает, что мы только "кормим" AAD в алгоритм
    //    len здесь не используется, но функция требует указатель
    if (aad && aad_len > 0) {
        ret = EVP_EncryptUpdate(ctx, NULL, &len, aad, aad_len);
        if (ret != 1) {
            fprintf(stderr, "AES GCM ENCRYPT: Error while adding aad\n");
            goto cleanup;
        }
    }
    
    // 4. Шифрование данных
    //    ciphertext - буфер для зашифрованных данных
    //    ciphertext_len - сюда запишется количество зашифрованных байт
    //    plaintext - исходные данные
    //    plaintext_len - длина исходных данных
    ret = EVP_EncryptUpdate(ctx, ciphertext, &ciphertext_len, plaintext, plaintext_len);
    if (ret != 1) {
        fprintf(stderr, "AES GCM ENCRYPT: Error while encrypting data\n");
        goto cleanup;
    }
    
    // 5. Завершение шифрования
    //    ciphertext + ciphertext_len - записываем остаток после предыдущих данных
    //    len - количество дописанных байт
    ret = EVP_EncryptFinal_ex(ctx, ciphertext + ciphertext_len, &len);
    if (ret != 1) {
        fprintf(stderr, "AES GCM ENCRYPT: Error while finalizing encryption\n");
        goto cleanup;
    }
    
    ciphertext_len += len;  // Увеличиваем общую длину на остаток
    
    // 6. Получение тега аутентификации
    //    EVP_CTRL_GCM_GET_TAG - управляющий код для получения тега GCM
    //    16 - размер тега в байтах (рекомендуется 16 для AES-GCM)
    //    tag - буфер для сохранения тега
    ret = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
    if (ret != 1) {
        fprintf(stderr, "AES GCM ENCRYPT: Error getting GCM tag\n");
        goto cleanup;
    }
    
    // Всё успешно, возвращаем длину зашифрованного текста
    ret = ciphertext_len;
    
    cleanup:
        ERR_print_errors_fp(stderr);
        fflush(stderr);
        // 7. Очистка контекста
        if (ctx) EVP_CIPHER_CTX_free(ctx);
        return ret;
}


int aes_gcm_decrypt(
    const unsigned char *ciphertext,
    int ciphertext_len,
    const unsigned char *aad,
    int aad_len,
    const unsigned char *tag,
    const unsigned char *enc_key,
    const unsigned char *iv,
    unsigned char *plaintext
) {
    if (ciphertext == NULL || tag == NULL || enc_key == NULL || plaintext == NULL){
        fprintf(stderr, "AES GCM DECRYPT: Got NULL pointer\n"); 
        ERR_print_errors_fp(stderr);
        fflush(stderr);
        return -1;
    }
    EVP_CIPHER_CTX *ctx = NULL;

    int len = 0;
    int plaintext_len = 0;
    int ret = -1;

    // 1. Создание контекста
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        fprintf(stderr, "AES GCM DECRYPT: Error creating context\n");
        ERR_print_errors_fp(stderr);
        fflush(stderr);
        return -1;
    }

    // 2. Инициализация AES-256-GCM
    if (EVP_DecryptInit_ex(
            ctx,
            EVP_aes_256_gcm(),
            NULL,
            enc_key,
            iv
        ) != 1){
        fprintf(stderr, "AES GCM DECRYPT: Error while initializing context\n");
        goto cleanup;
    }

    // 3. AAD
    if (aad && aad_len > 0) {
        if (EVP_DecryptUpdate(
                ctx,
                NULL,
                &len,
                aad,
                aad_len
            ) != 1){
            fprintf(stderr, "AES GCM DECRYPT: Error while setting aad\n");
            goto cleanup;
        }
    }

    // 4. Расшифровка ciphertext
    if (EVP_DecryptUpdate(
            ctx,
            plaintext,
            &len,
            ciphertext,
            ciphertext_len
        ) != 1){
        fprintf(stderr, "AES GCM DECRYPT: Error while decyphering message\n");
        goto cleanup;
    }

    plaintext_len = len;

    // 5. Устанавливаем ожидаемый tag
    if (EVP_CIPHER_CTX_ctrl(
            ctx,
            EVP_CTRL_GCM_SET_TAG,
            16,
            (void *)tag
        ) != 1) {
        fprintf(stderr, "AES GCM DECRYPT: Error while setting message tag\n");
        goto cleanup;
    }

    // 6. Проверка tag + финализация
    ret = EVP_DecryptFinal_ex(
        ctx,
        plaintext + plaintext_len,
        &len
    );

    // ret <= 0 -> tag неверный
    if (ret <= 0) {
        printf("Incorrect tag -> The message was changed\n");
        ret = -1;
        goto cleanup;
    }

    plaintext_len += len;
    ret = plaintext_len;

cleanup:
    ERR_print_errors_fp(stderr);
    fflush(stderr);
    if (ctx)
        EVP_CIPHER_CTX_free(ctx);

    return ret;
}