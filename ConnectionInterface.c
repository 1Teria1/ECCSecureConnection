#include "EncryptionProtocol.h"

// Fixed salt
const unsigned char salt[] = "Protocol 25949";


int generate_keys(EncryptionContext *ctx, Message *init_message) {
    if (!ctx || !init_message)
        return -1;

    // Генерация EC ключевой пары
    if (generate_ec_keypair(&ctx->key_pair) != 0)
        return -1;

    const EC_POINT *public = EC_KEY_get0_public_key(ctx->key_pair);

    const EC_GROUP *group = EC_KEY_get0_group(ctx->key_pair);

    // Сначала узнаём размер сериализованного ключа
    init_message->public_key_len = EC_POINT_point2oct(
        group,
        public,
        POINT_CONVERSION_UNCOMPRESSED,
        NULL,
        0,
        NULL
    );

    if (init_message->public_key_len <= 0)
        return -1;

    init_message->public_key = malloc(init_message->public_key_len);

    if (!init_message->public_key)
        return -1;

    // Сериализация EC_POINT -> bytes
    // Это нужно, потому что точки эллиптической кривой нельзя
    // напрямую отправлять по сети.
    if (EC_POINT_point2oct(
            group,
            public,
            POINT_CONVERSION_UNCOMPRESSED,
            init_message->public_key,
            init_message->public_key_len,
            NULL
        ) == 0)
        return -1;

    return 0;
}

int start_encryption(EncryptionContext *ctx, Message *init_message) {
    if (!ctx || !init_message)
        return -1;

    const EC_GROUP *group = EC_KEY_get0_group(ctx->key_pair);

    EC_POINT *other_public = EC_POINT_new(group);

    if (!other_public)
        return -1;

    // Восстанавливаем публичный ключ другой стороны из байтов
    if (!EC_POINT_oct2point(
            group,
            other_public,
            init_message->public_key,
            init_message->public_key_len,
            NULL
        )) {
        EC_POINT_free(other_public);
        return -1;
    }
    

    // ECDH -> shared_secret
    if (ecdh_compute_shared_secret(
            ctx->key_pair,
            other_public,
            ctx->shared_secret,
            &ctx->secret_len
        ) != 0) {
        EC_POINT_free(other_public);
        return -1;
    }

    // shared_secret нельзя использовать напрямую как AES ключ.
    // HKDF делает из него криптографически хороший ключ.
    if (hkdf_derive(
            ctx->shared_secret,
            ctx->secret_len,
            salt,
            sizeof(salt),
            (unsigned char *)"enc",
            3,
            ctx->encryption_key,
            32
        ) != 0) {
        EC_POINT_free(other_public);
        return -1;
    }

    EC_POINT_free(other_public);

    return 0;
}


int encrypt_message(
    EncryptionContext *ctx,
    const char *text,
    const char *aad,
    Message *out
) {
    if (!ctx || !text || !out)
        return -1;

    memset(out, 0, sizeof(Message));

    int text_len = strlen(text);

    out->encrypted_text = malloc(text_len);

    if (!out->encrypted_text)
        return -1;

    // IV обязан быть случайным и уникальным для каждого сообщения.
    // Повтор IV в GCM критически опасен.
    if (RAND_bytes(out->iv, 12) != 1)
        return -1;

    /*
    |--------------------------------------------------------------------------
    | AAD
    |--------------------------------------------------------------------------
    |
    | AAD не шифруется,
    | но защищается через GCM tag.
    |
    */

    out->aad_len = strlen(aad);

    out->aad = malloc(out->aad_len);

    if (!out->aad)
        return -1;

    memcpy(out->aad, aad, out->aad_len);

    // AES-GCM шифрование
    out->text_len = aes_gcm_encrypt(
        (unsigned char *)text,
        text_len,
        out->aad,
        out->aad_len,
        ctx->encryption_key,
        out->iv,
        out->encrypted_text,
        out->tag
    );

    if (out->text_len < 0)
        return -1;

    /*
    |--------------------------------------------------------------------------
    | ECDSA подпись
    |--------------------------------------------------------------------------
    |
    | Подписываем ciphertext, а не plaintext.
    */

    if (ecdsa_sign(
            out->encrypted_text,
            out->text_len,
            ctx->key_pair,
            (unsigned char **)&out->sign,
            &out->sign_len
        ) != 0)
        return -1;
    
    // Также отправляем публичный ключ
    const EC_POINT *public = EC_KEY_get0_public_key(ctx->key_pair);

    const EC_GROUP *group = EC_KEY_get0_group(ctx->key_pair);
    out->public_key_len = EC_POINT_point2oct(
        group,
        public,
        POINT_CONVERSION_UNCOMPRESSED,
        NULL,
        0,
        NULL
    );

    out->public_key = malloc(out->public_key_len);
    if (EC_POINT_point2oct(
            group,
            public,
            POINT_CONVERSION_UNCOMPRESSED,
            out->public_key,
            out->public_key_len,
            NULL
        ) == 0)
        return -1;

    return 0;
}

/*
|--------------------------------------------------------------------------
| decrypt_message
|--------------------------------------------------------------------------
|
| Расшифровывает сообщение AES-256-GCM,
| проверяет tag,
| проверяет подпись ECDSA.
|
| Возвращает:
| 0  -> успех
| 1  -> подпись/tag невалидны
| -1 -> внутренняя ошибка
|
*/

int decrypt_message(
    EncryptionContext *ctx,
    Message *encrypted_message,
    char *out
) {
    if (!ctx || !encrypted_message)
        return -1;

    /*
    |--------------------------------------------------------------------------
    | 1. Восстановление публичного ключа отправителя
    |--------------------------------------------------------------------------
    |
    | Подпись проверяется через публичный ключ отправителя.
    | Поэтому сначала нужно восстановить EC_POINT из байтов.
    |
    */

    const EC_GROUP *group = EC_KEY_get0_group(ctx->key_pair);

    EC_POINT *sender_public = EC_POINT_new(group);

    if (!sender_public)
        return -1;

    if (!EC_POINT_oct2point(
            group,
            sender_public,
            encrypted_message->public_key,
            encrypted_message->public_key_len,
            NULL
        )) {
        EC_POINT_free(sender_public);
        return -1;
    }

    /*
    |--------------------------------------------------------------------------
    | 2. Создание временного EC_KEY только с публичным ключом
    |--------------------------------------------------------------------------
    |
    | ECDSA verify требует EC_KEY.
    | Приватный ключ тут не нужен.
    |
    */

    EC_KEY *verify_key = EC_KEY_new_by_curve_name(NID_secp256k1);

    if (!verify_key) {
        EC_POINT_free(sender_public);
        return -1;
    }

    if (!EC_KEY_set_public_key(verify_key, sender_public)) {
        EC_POINT_free(sender_public);
        EC_KEY_free(verify_key);
        return -1;
    }

    /*
    |--------------------------------------------------------------------------
    | 3. Проверка подписи
    |--------------------------------------------------------------------------
    |
    | Проверяем:
    | действительно ли ciphertext был подписан
    | владельцем приватного ключа.
    |
    */

    int verify_result = ecdsa_verify(
        encrypted_message->encrypted_text,
        encrypted_message->text_len,
        (unsigned char *)encrypted_message->sign,
        encrypted_message->sign_len,
        verify_key
    );

    EC_POINT_free(sender_public);
    EC_KEY_free(verify_key);

    if (verify_result != 1) {
        // подпись неверна
        return 1;
    }

    /*
    |--------------------------------------------------------------------------
    | 4. Расшифровка AES-GCM
    |--------------------------------------------------------------------------
    |
    | Во время EVP_DecryptFinal_ex OpenSSL:
    | - пересчитывает GHASH
    | - проверяет tag
    |
    | Если ciphertext/AAD/tag были изменены —
    | расшифровка провалится.
    |
    */

    int decrypted_len = aes_gcm_decrypt(
        encrypted_message->encrypted_text,
        encrypted_message->text_len,
        encrypted_message->aad,
        encrypted_message->aad_len,
        encrypted_message->tag,
        ctx->encryption_key,
        encrypted_message->iv,
        out
    );

    if (decrypted_len < 0) {
        // tag неверный / сообщение изменено
        return 1;
    }

    out[decrypted_len] = '\0';

    return 0;
}