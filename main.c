#include <stdio.h>
#include <openssl/ssl.h>
#include <openssl/crypto.h>
#include <string.h>
#include <stdlib.h>

#include "Message-Structure.c"
#include "Key-Generation.c"
#include "AES-256-GCM-cypher.c"
#include "ECDM-Shared-Secret.c"
#include "ECDSA-Sign.c"

// функция подписи (предполагается, что ты её добавил)
int ecdsa_sign(
    const unsigned char *data,
    int data_len,
    EC_KEY *key,
    unsigned char **sig_out,
    int *sig_len
);

int main() {
    EC_KEY *alice = NULL;
    EC_KEY *bob = NULL;

    Message msg = {0};

    // 1. Генерация ключей
    if (generate_ec_keypair(&alice) != 0 || generate_ec_keypair(&bob) != 0) {
        printf("Ошибка генерации ключей\n");
        return 1;
    }
    printf("Ключи успешно сгенерированы\n");

    // 2. Обмен публичными ключами
    const EC_POINT *alice_pub = EC_KEY_get0_public_key(alice);
    const EC_POINT *bob_pub = EC_KEY_get0_public_key(bob);

    // 3. ECDH
    unsigned char alice_secret[32];
    unsigned char bob_secret[32];
    int alice_secret_len = 0;
    int bob_secret_len = 0;

    if (ecdh_compute_shared_secret(alice, bob_pub, alice_secret, &alice_secret_len) != 0 ||
        ecdh_compute_shared_secret(bob, alice_pub, bob_secret, &bob_secret_len) != 0) {
        printf("Ошибка ECDH\n");
        return 1;
    }

    if (memcmp(alice_secret, bob_secret, alice_secret_len) != 0) {
        printf("Секреты не совпадают!\n");
        return 1;
    }

    printf("Общий секрет совпадает\n");

    // 4. HKDF → ключи
    unsigned char alice_enc_key[32];
    unsigned char bob_enc_key[32];
    const unsigned char salt[] = "fixed_salt";
    
    if (hkdf_derive(alice_secret, alice_secret_len, salt, sizeof(salt),
                    (unsigned char*)"enc", 3, alice_enc_key, 32) != 0 ||
        hkdf_derive(bob_secret, bob_secret_len, salt, sizeof(salt),
                    (unsigned char*)"enc", 3, bob_enc_key, 32) != 0) {
        printf("Ошибка HKDF\n");
        return 1;
    }

    // 5. AAD (пример: простые метаданные)
    const char *aad_data = "Alice->Bob";

    msg.aad_len = strlen(aad_data);
    msg.aad = malloc(msg.aad_len);

    if (!msg.aad) {
        printf("Ошибка выделения памяти под AAD\n");
        return 1;
    }

    memcpy(msg.aad, aad_data, msg.aad_len);

    // 6. Алиса шифрует сообщение
    const char *message = "Hello Bob!";
    msg.encrypted_text = malloc(128);

    if (!msg.encrypted_text) {
        printf("Ошибка выделения памяти\n");
        return 1;
    }

    if (RAND_bytes(msg.iv, 12) != 1) {
        printf("Ошибка генерации IV\n");
        return 1;
    }

    msg.text_len = aes_gcm_encrypt(
        (unsigned char*)message,
        strlen(message),
        msg.aad,
        msg.aad_len,
        alice_enc_key,
        msg.iv,
        msg.encrypted_text,
        msg.tag
    );

    if (msg.text_len < 0) {
        printf("Ошибка шифрования\n");
        return 1;
    }

    printf("Сообщение Алисы успешно зашифровано\n");

    // 7. Сериализация публичного ключа Алисы
    const EC_GROUP *group = EC_KEY_get0_group(alice);

    msg.public_key_len = EC_POINT_point2oct(
        group,
        alice_pub,
        POINT_CONVERSION_UNCOMPRESSED,
        NULL,
        0,
        NULL
    );

    msg.public_key = malloc(msg.public_key_len);

    if (!msg.public_key) {
        printf("Ошибка выделения памяти\n");
        return 1;
    }

    if (EC_POINT_point2oct(
            group,
            alice_pub,
            POINT_CONVERSION_UNCOMPRESSED,
            msg.public_key,
            msg.public_key_len,
            NULL
        ) == 0) {
        printf("Ошибка сериализации ключа\n");
        return 1;
    }

    // 8. ПОДПИСЬ (реальная)
    if (ecdsa_sign(
            msg.encrypted_text,
            msg.text_len,
            alice,
            (unsigned char**)&msg.sign,
            &msg.sign_len
        ) != 0) {
        printf("Ошибка подписи\n");
        return 1;
    }

    printf("Подпись успешно создана\n");

    printf("Сообщение полностью готово (шифрование + подпись)\n");

    // Очистка
    free(msg.encrypted_text);
    free(msg.public_key);
    free(msg.sign);

    EC_KEY_free(alice);
    EC_KEY_free(bob);

    return 0;
}