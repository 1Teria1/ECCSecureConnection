#include "EncryptionProtocol.h"


int generate_ec_keypair(EC_KEY **out_key) {
    if (!out_key){
        fprintf(stderr, "GENERATE EC KEYPAIR: Got NULL pointer\n");
        goto cleanup;
    }

    EC_KEY *key = NULL;

    // 1. Создаём объект ключа для кривой secp256k1
    key = EC_KEY_new_by_curve_name(NID_secp256k1);
    if (!key){
        fprintf(stderr, "GENERATE EC KEYPAIR: Error while creating EC key\n");
        goto cleanup;
    }

    // 2. Генерируем ключевую пару
    //    Внутри:
    //    - генерируется случайный приватный скаляр d
    //    - вычисляется публичная точка Q = d * G
    if (EC_KEY_generate_key(key) != 1) {
        EC_KEY_free(key);
        fprintf(stderr, "GENERATE EC KEYPAIR: Error while generating an EC key\n");
        goto cleanup;
    }

    // 3. Дополнительно проверяем корректность ключа
    if (EC_KEY_check_key(key) != 1) {
        EC_KEY_free(key);
        fprintf(stderr, "GENERATE EC KEYPAIR: Error while checking the key\n");
        goto cleanup;
    }

    *out_key = key;
    return 0;
    cleanup:
        ERR_print_errors_fp(stderr);
        fflush(stderr);
        return -1;
}