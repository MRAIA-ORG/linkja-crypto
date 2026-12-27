#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>
#include <openssl/evp.h>

#include "../../linkja-crypto.h"

static void test_aes_encrypt_no_data(void **state) {
    unsigned char key[AES_KEY_SIZE];
    assert_true(generate_key(AES_KEY_SIZE, key));

    size_t iv_len = AES_DEFAULT_IV_LEN;
    unsigned char iv[iv_len];
    assert_true(generate_iv(iv_len, iv));

    // Message to be encrypted
    unsigned char *plaintext =
        (unsigned char *)"The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog";

    // Additional data
    unsigned char *additional = (unsigned char *)"The five boxing wizards jump quickly.";

    // Buffer for ciphertext. Ensure the buffer is long enough for the
    // ciphertext which may be longer than the plaintext, depending on the
    // algorithm and mode.
    unsigned char ciphertext[ENCRYPTED_ARRAY_LEN(strlen((char *)plaintext))];
    int cipher_len;

    // Buffer for the tag
    unsigned char tag[AES_TAG_LEN] = { 0 };

    // All empty
    assert_false(aes_gcm_encrypt(NULL, 0,
                    NULL, 0,
                    NULL, 0,
                    NULL, 0,
                    ciphertext, &cipher_len, tag));

    // Plaintext only
    assert_false(aes_gcm_encrypt(plaintext, strlen ((char *)plaintext),
                    NULL, 0,
                    NULL, 0,
                    NULL, 0,
                    ciphertext, &cipher_len, tag));

    // Plaintext + AAD
    assert_false(aes_gcm_encrypt(plaintext, strlen ((char *)plaintext),
                    additional, strlen ((char *)additional),
                    NULL, 0,
                    NULL, 0,
                    ciphertext, &cipher_len, tag));

    // Plaintext + AAD + KEY
    assert_false(aes_gcm_encrypt(plaintext, strlen ((char *)plaintext),
                    additional, strlen ((char *)additional),
                    key, AES_KEY_SIZE,
                    NULL, 0,
                    ciphertext, &cipher_len, tag));


    // All set - key wrong size
    assert_false(aes_gcm_encrypt(plaintext, strlen ((char *)plaintext),
                    additional, strlen ((char *)additional),
                    key, AES_KEY_SIZE - 2,
                    iv, iv_len,
                    ciphertext, &cipher_len, tag));


    // All set - IV wrong size
    assert_false(aes_gcm_encrypt(plaintext, strlen ((char *)plaintext),
                    additional, strlen ((char *)additional),
                    key, AES_KEY_SIZE,
                    iv, 0,
                    ciphertext, &cipher_len, tag));
}

static void test_aes_decrypt_no_data(void **state) {
    // We're reusing data from the encrypt test - it's fine that this is never
    // able to actually decrypt, we just need memory locations to be set and filled.
    unsigned char key[AES_KEY_SIZE];
    assert_true(generate_key(AES_KEY_SIZE, key));

    size_t iv_len = AES_DEFAULT_IV_LEN;
    unsigned char iv[iv_len];
    assert_true(generate_iv(iv_len, iv));

    // Message to be decrypted
    unsigned char *ciphertext =
        (unsigned char *)"The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog";

    // Additional data
    unsigned char *additional = (unsigned char *)"The five boxing wizards jump quickly.";

    // Buffer for plaintext.
    unsigned char plaintext[strlen((char *)ciphertext)];
    int plaintext_len;

    // Buffer for the tag
    unsigned char tag[AES_TAG_LEN] = { 0 };

    // All empty
    assert_false(aes_gcm_decrypt(NULL, 0,
                    NULL, 0,
                    NULL,
                    NULL, 0,
                    NULL, 0,
                    plaintext, &plaintext_len));

    // Plaintext only
    assert_false(aes_gcm_decrypt(ciphertext, strlen ((char *)ciphertext),
                    NULL, 0,
                    NULL,
                    NULL, 0,
                    NULL, 0,
                    plaintext, &plaintext_len));

    // Plaintext + AAD
    assert_false(aes_gcm_decrypt(ciphertext, strlen ((char *)ciphertext),
                    additional, strlen ((char *)additional),
                    NULL,
                    NULL, 0,
                    NULL, 0,
                    plaintext, &plaintext_len));


    // Plaintext + AAD + tag
    assert_false(aes_gcm_decrypt(ciphertext, strlen ((char *)ciphertext),
                    additional, strlen ((char *)additional),
                    tag,
                    NULL, 0,
                    NULL, 0,
                    plaintext, &plaintext_len));

    // Plaintext + AAD + tag + key
    assert_false(aes_gcm_decrypt(ciphertext, strlen ((char *)ciphertext),
                    additional, strlen ((char *)additional),
                    tag,
                    key, AES_KEY_SIZE,
                    NULL, 0,
                    plaintext, &plaintext_len));


    // All set - invalid tag
    unsigned char invalid_tag[AES_TAG_LEN] = { 0x01, 0x02, 0x03, 0x04 };
    assert_false(aes_gcm_decrypt(ciphertext, strlen ((char *)ciphertext),
                    additional, strlen ((char *)additional),
                    invalid_tag,
                    key, AES_KEY_SIZE,
                    iv, iv_len,
                    plaintext, &plaintext_len));

    // All set - key wrong size
    assert_false(aes_gcm_decrypt(ciphertext, strlen ((char *)ciphertext),
                    additional, strlen ((char *)additional),
                    tag,
                    key, AES_KEY_SIZE - 2,
                    iv, iv_len,
                    plaintext, &plaintext_len));

    // All set - IV wrong size
    assert_false(aes_gcm_decrypt(ciphertext, strlen ((char *)ciphertext),
                    additional, strlen ((char *)additional),
                    tag,
                    key, AES_KEY_SIZE,
                    iv, 0,
                    plaintext, &plaintext_len));
}

// https://wiki.openssl.org/images/0/08/Evp-gcm-encrypt.c
// https://github.com/kulkarniamit/openssl-evp-demo/blob/master/openssl_evp_demo.c
static void test_aes_roundtrip(void **state) {
    unsigned char key[AES_KEY_SIZE];
    assert_true(generate_key(AES_KEY_SIZE, key));

    size_t iv_len = AES_DEFAULT_IV_LEN;
    unsigned char iv[iv_len];
    assert_true(generate_iv(iv_len, iv));

    // Message to be encrypted
    unsigned char *plaintext =
        (unsigned char *)"The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog The quick brown fox jumps over the lazy dog";
    int plaintext_len = strlen((char *)plaintext);

    // Buffer for ciphertext. Ensure the buffer is long enough for the
    // ciphertext which may be longer than the plaintext, depending on the
    // algorithm and mode.
    unsigned char ciphertext[AES_BLOCK_SIZE + plaintext_len];
    int cipher_len;

    // Buffer for the tag
    unsigned char tag[AES_TAG_LEN] = { 0 };

    // Additional data
    unsigned char *additional = (unsigned char *)"The five boxing wizards jump quickly.";
    int aad_len = strlen((char *)additional);

    assert_true(aes_gcm_encrypt(plaintext, plaintext_len,
                    additional, aad_len,
                    key, AES_KEY_SIZE,
                    iv, iv_len,
                    ciphertext, &cipher_len, tag));

    // Decrypt the ciphertext
    int decrypted_len = 0;
    unsigned char decryptedtext[plaintext_len];
    assert_true(aes_gcm_decrypt(ciphertext, cipher_len,
                           additional, aad_len,
                           tag,
                           key, AES_KEY_SIZE, iv, iv_len,
                           decryptedtext, &decrypted_len));
    assert_true(decrypted_len == plaintext_len);
    assert_true(strncmp((char*)decryptedtext, (char*)plaintext, plaintext_len) == 0);
    assert_true(strlen((char*)plaintext) == decrypted_len);

    // Flipped 16-byte tag must fail authentication
    unsigned char wrong_tag[AES_TAG_LEN];
    memcpy(wrong_tag, tag, AES_TAG_LEN);
    wrong_tag[0] ^= 0xff;
    // It must also leave no unauthenticated plaintext behind.
    unsigned char zeros[plaintext_len];
    memset(zeros, 0, plaintext_len);
    memset(decryptedtext, 0xA5, plaintext_len);
    decrypted_len = 123;
    assert_false(aes_gcm_decrypt(ciphertext, cipher_len,
                           additional, aad_len,
                           wrong_tag,
                           key, AES_KEY_SIZE, iv, iv_len,
                           decryptedtext, &decrypted_len));
    assert_int_equal(decrypted_len, 0);
    assert_memory_equal(decryptedtext, zeros, plaintext_len);

    // Reject incorrect key lengths even with valid ciphertext and tag
    unsigned char oversized_key[AES_KEY_SIZE + 1];
    memcpy(oversized_key, key, AES_KEY_SIZE);
    oversized_key[AES_KEY_SIZE] = 0;
    assert_false(aes_gcm_decrypt(ciphertext, cipher_len,
                           additional, aad_len,
                           tag,
                           key, 1, iv, iv_len,
                           decryptedtext, &decrypted_len));
    assert_false(aes_gcm_decrypt(ciphertext, cipher_len,
                           additional, aad_len,
                           tag,
                           key, AES_KEY_SIZE - 2, iv, iv_len,
                           decryptedtext, &decrypted_len));
    assert_false(aes_gcm_decrypt(ciphertext, cipher_len,
                           additional, aad_len,
                           tag,
                           oversized_key, AES_KEY_SIZE + 1, iv, iv_len,
                           decryptedtext, &decrypted_len));
}

#define SHORT_DATA_LEN 16
static unsigned char short_data[SHORT_DATA_LEN] = { 1 };
static unsigned char short_aad[4] = { 2 };
static unsigned char fixed_key[AES_KEY_SIZE] = { 3 };
static unsigned char long_iv[IV_MAX_LEN + 1] = { 4 };

// Encrypts short_data with OpenSSL directly, so that the IV length has no library check.
static void openssl_encrypt(int iv_len, unsigned char *ciphertext, unsigned char *tag) {
    int len = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    assert_non_null(ctx);
    assert_int_equal(EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL), 1);
    assert_int_equal(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, iv_len, NULL), 1);
    assert_int_equal(EVP_EncryptInit_ex(ctx, NULL, NULL, fixed_key, long_iv), 1);
    assert_int_equal(EVP_EncryptUpdate(ctx, NULL, &len, short_aad, sizeof(short_aad)), 1);
    assert_int_equal(EVP_EncryptUpdate(ctx, ciphertext, &len, short_data, SHORT_DATA_LEN), 1);
    assert_int_equal(EVP_EncryptFinal_ex(ctx, ciphertext + len, &len), 1);
    assert_int_equal(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, AES_TAG_LEN, tag), 1);
    EVP_CIPHER_CTX_free(ctx);
}

static bool encrypt_with_iv_len(int iv_len, unsigned char *ciphertext, int *len, unsigned char *tag) {
    return aes_gcm_encrypt(short_data, SHORT_DATA_LEN, short_aad, sizeof(short_aad),
        fixed_key, AES_KEY_SIZE, long_iv, iv_len, ciphertext, len, tag);
}

static bool decrypt_with_iv_len(int iv_len, unsigned char *ciphertext, unsigned char *tag,
    unsigned char *plaintext, int *len) {
    return aes_gcm_decrypt(ciphertext, SHORT_DATA_LEN, short_aad, sizeof(short_aad), tag,
        fixed_key, AES_KEY_SIZE, long_iv, iv_len, plaintext, len);
}

static void test_aes_encrypt_iv_out_of_range(void **state) {
    const int lengths[] = { -1, 1, IV_MIN_LEN - 1, IV_MAX_LEN + 1 };
    for (size_t index = 0; index < sizeof(lengths) / sizeof(lengths[0]); index++) {
        unsigned char ciphertext[ENCRYPTED_ARRAY_LEN(SHORT_DATA_LEN)];
        unsigned char tag[AES_TAG_LEN];
        int len = 123;
        assert_false(encrypt_with_iv_len(lengths[index], ciphertext, &len, tag));
        assert_int_equal(len, 0);
    }
}

// For a short IV, the ciphertext and the tag are correct, so only the IV length can cause the failure.
// OpenSSL cannot make a ciphertext for the long IV.
static void test_aes_decrypt_iv_out_of_range(void **state) {
    const int lengths[] = { 1, IV_MIN_LEN - 1, IV_MAX_LEN + 1 };
    for (size_t index = 0; index < sizeof(lengths) / sizeof(lengths[0]); index++) {
        unsigned char ciphertext[ENCRYPTED_ARRAY_LEN(SHORT_DATA_LEN)] = { 0 };
        unsigned char tag[AES_TAG_LEN] = { 0 }, plaintext[SHORT_DATA_LEN];
        int len = 123;
        if (lengths[index] < IV_MIN_LEN) {
            openssl_encrypt(lengths[index], ciphertext, tag);
        }
        assert_false(decrypt_with_iv_len(lengths[index], ciphertext, tag, plaintext, &len));
        assert_int_equal(len, 0);
    }
}

static void test_aes_iv_in_range(void **state) {
    const int lengths[] = { IV_MIN_LEN, 16 };
    for (size_t index = 0; index < sizeof(lengths) / sizeof(lengths[0]); index++) {
        unsigned char ciphertext[ENCRYPTED_ARRAY_LEN(SHORT_DATA_LEN)], expected[ENCRYPTED_ARRAY_LEN(SHORT_DATA_LEN)];
        unsigned char tag[AES_TAG_LEN], expected_tag[AES_TAG_LEN], plaintext[SHORT_DATA_LEN];
        int len = 0;
        openssl_encrypt(lengths[index], expected, expected_tag);
        assert_true(encrypt_with_iv_len(lengths[index], ciphertext, &len, tag));
        assert_int_equal(len, SHORT_DATA_LEN);
        assert_memory_equal(ciphertext, expected, SHORT_DATA_LEN);
        assert_memory_equal(tag, expected_tag, AES_TAG_LEN);
        len = 0;
        assert_true(decrypt_with_iv_len(lengths[index], ciphertext, tag, plaintext, &len));
        assert_int_equal(len, SHORT_DATA_LEN);
        assert_memory_equal(plaintext, short_data, SHORT_DATA_LEN);
    }
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_aes_encrypt_no_data),
    	cmocka_unit_test(test_aes_decrypt_no_data),
		cmocka_unit_test(test_aes_roundtrip),
        cmocka_unit_test(test_aes_encrypt_iv_out_of_range),
        cmocka_unit_test(test_aes_decrypt_iv_out_of_range),
        cmocka_unit_test(test_aes_iv_in_range)
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
