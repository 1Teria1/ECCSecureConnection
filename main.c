#include "EncryptionProtocol.h"


int main() {
    // 1. Генерация Ключей:

    // Генерация ключей Бобом
    EncryptionContext *Bob_ctx = (EncryptionContext*)calloc(1, sizeof(EncryptionContext));
    Message Bob_init_message = {0};
    generate_keys(Bob_ctx, &Bob_init_message);
    // Сообщение Bob_init_message отправлено Алисе

    // Генерация ключей Алисой
    EncryptionContext *Alice_ctx = (EncryptionContext*)calloc(1, sizeof(EncryptionContext));
    Message Alice_init_message = {0};
    generate_keys(Alice_ctx, &Alice_init_message);
    // Сообщение Alice_init_message отправлено Бобу

    // 2. Обмен ключами -> Общий секрет -> Ключи:
    // (Инициализация шифрования)
    start_encryption(Bob_ctx, &Alice_init_message);
    start_encryption(Alice_ctx, &Bob_init_message);

    // 3. Шифрование (От Алисы Бобу)
    char secret_message[] = "Hello Bob!";
    char aad[] = "From Alice to Bob";
    printf("Starting Text: %s\n", secret_message);
    Message message_to_Bob = {0};
    int code = encrypt_message(Alice_ctx, secret_message, aad, &message_to_Bob);
    // message_to_Bob отправлено Бобу

    // Пространство для атак
    message_to_Bob.encrypted_text[1] = 0xFF;

    // 4. Дешифровка и проверка
    char *buffer = (char*)malloc(sizeof(char) * (message_to_Bob.text_len + 1));
    code = decrypt_message(Bob_ctx, &message_to_Bob, buffer);
    if (!code)
        printf("Resulting Text: %s\n", buffer);

    printf("Completed!\n");

    return 0;
}