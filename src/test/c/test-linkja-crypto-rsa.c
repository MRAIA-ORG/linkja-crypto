#include <stdarg.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <setjmp.h>
#include <string.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <cmocka.h>

#include "../../linkja-crypto.h"

static unsigned char* read_pem_key(const char *file_name, size_t *file_len) {
    FILE *fp = fopen(file_name, "rb");
    if (fp == NULL) {
        return NULL;
    }

    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long len = ftell(fp);
    if (len < 0) {
        fclose(fp);
        return NULL;
    }
    *file_len = (size_t)len;
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return NULL;
    }

    unsigned char* buffer = malloc(*file_len + 1);
    if (buffer == NULL) {
        fclose(fp);
        return NULL;
    }
    if (*file_len > 0 && fread(buffer, 1, *file_len, fp) != *file_len) {
        free(buffer);
        fclose(fp);
        return NULL;
    }
    buffer[*file_len] = '\0';
    fclose(fp);

    return buffer;
}

static void test_rsa_encrypt_no_data(void **state) {
    // Message to be encrypted
    unsigned char *plaintext =
        (unsigned char *)"The quick brown fox jumps over the lazy dog";

    // Buffer for ciphertext. Ensure the buffer is long enough for the
    // ciphertext which equals the RSA key length we've chosen.
    unsigned char ciphertext[RSA_KEY_SIZE];
    int cipher_len;

    // All empty
    assert_false(rsa_encrypt(NULL, 0,
                    NULL, 0,
                    NULL, &cipher_len));

    // Output array specified
    assert_false(rsa_encrypt(NULL, 0,
                    NULL, 0,
                    ciphertext, &cipher_len));

    // Plaintext only
    assert_false(rsa_encrypt(plaintext, strlen ((char *)plaintext),
                    NULL, 0,
                    ciphertext, &cipher_len));

    // All set - key invalid
    size_t file_len = 0;
    unsigned char *public_key = read_pem_key("invalid-public-test.key", &file_len);
    assert_non_null(public_key);
    assert_false(rsa_encrypt(plaintext, strlen ((char *)plaintext),
                    public_key, file_len,
                    ciphertext, &cipher_len));
    free(public_key);

    // All set - plaintext too short
    file_len = 0;
    public_key = read_pem_key("public-test.key", &file_len);
    assert_non_null(public_key);
    assert_false(rsa_encrypt(plaintext, MIN_PLAINTEXT_LEN - 5,
                    public_key, file_len,
                    ciphertext, &cipher_len));
    free(public_key);

    // All set - plaintext too long
    file_len = 0;
    public_key = read_pem_key("public-test.key", &file_len);
    assert_non_null(public_key);
    assert_false(rsa_encrypt(plaintext, MAX_PLAINTEXT_LEN + 1,
                    public_key, file_len,
                    ciphertext, &cipher_len));
    free(public_key);
}

static void test_rsa_decrypt_no_data(void **state) {
    // Message to be decrypted
    unsigned char ciphertext[RSA_KEY_SIZE + 1] = "The quick brown fox jumps over the lazy dog";

    // Buffer for plaintext. Ensure the buffer is long enough for the
    // plaintext which can't exceed the RSA key length we've chosen.
    unsigned char plaintext[RSA_KEY_SIZE];
    int plain_len;

    // All empty
    assert_false(rsa_decrypt(NULL, 0,
                    NULL, 0,
                    NULL, &plain_len));

    // Output array specified
    assert_false(rsa_decrypt(NULL, 0,
                    NULL, 0,
                    plaintext, &plain_len));

    // Ciphertext only
    assert_false(rsa_decrypt(ciphertext, strlen ((char *)ciphertext),
                    NULL, 0,
                    plaintext, &plain_len));

    // All set - key invalid
    size_t file_len = 0;
    unsigned char *private_key = read_pem_key("invalid-private-test.key", &file_len);
    assert_non_null(private_key);
    assert_false(rsa_decrypt(ciphertext, RSA_KEY_SIZE,
                    private_key, file_len,
                    plaintext, &plain_len));
    free(private_key);

    // All set - ciphertext too short
    file_len = 0;
    private_key = read_pem_key("private-test.key", &file_len);
    assert_non_null(private_key);
    assert_false(rsa_decrypt(ciphertext, MIN_PLAINTEXT_LEN - 5,
                    private_key, file_len,
                    plaintext, &plain_len));
    free(private_key);

    // All set - ciphertext too long
    file_len = 0;
    private_key = read_pem_key("private-test.key", &file_len);
    assert_non_null(private_key);
    assert_false(rsa_decrypt(ciphertext, RSA_KEY_SIZE + 1,
                    private_key, file_len,
                    plaintext, &plain_len));
    free(private_key);
}

static void test_rsa_roundtrip(void **state) {
    unsigned char *original_data = (unsigned char*)"This is a test string";
    int original_data_len = 21;

    // Encrypt using the public key
    size_t file_len = 0;
    unsigned char *public_key = read_pem_key("public-test.key", &file_len);
    assert_non_null(public_key);
    unsigned char encrypted[RSA_KEY_SIZE];
    int encrypted_len = 0;
    bool result = rsa_encrypt(original_data, original_data_len, public_key, file_len, encrypted, &encrypted_len);
    // Confirm encryption works as expected
    assert_true(result);
    assert_true(RSA_KEY_SIZE == encrypted_len);
    free(public_key);
    public_key = NULL;

    // Perform decryption using the private key
    file_len = 0;
    unsigned char *private_key = read_pem_key("private-test.key", &file_len);
    assert_non_null(private_key);
    unsigned char decrypted[RSA_KEY_SIZE];
    int decrypted_len = 0;
    result = rsa_decrypt(encrypted, encrypted_len, private_key, file_len, decrypted, &decrypted_len);
    // Confirm decryption works, and returned data matches
    assert_true(result);
    assert_true(original_data_len == decrypted_len);
    assert_memory_equal(decrypted, original_data, original_data_len);
    free(private_key);
}

// PEM text of a key pair. The text ends with a zero byte.
typedef struct { unsigned char public_key[4096], private_key[4096]; int public_len, private_len; } KeyPair;

static int read_bio(BIO *bio, unsigned char *out) {
    int len = BIO_read(bio, out, 4095);
    assert_true(len > 0);
    out[len] = '\0';
    BIO_free(bio);
    return len;
}

static void make_key_pair(unsigned int bits, KeyPair *pair) {
    EVP_PKEY *pkey = EVP_RSA_gen(bits);
    BIO *public_bio = BIO_new(BIO_s_mem());
    BIO *private_bio = BIO_new(BIO_s_mem());
    assert_true(pkey != NULL && public_bio != NULL && private_bio != NULL);
    assert_int_equal(PEM_write_bio_PUBKEY(public_bio, pkey), 1);
    assert_int_equal(PEM_write_bio_PrivateKey(private_bio, pkey, NULL, NULL, 0, NULL, NULL), 1);
    pair->public_len = read_bio(public_bio, pair->public_key);
    pair->private_len = read_bio(private_bio, pair->private_key);
    EVP_PKEY_free(pkey);
}

static unsigned char message[MAX_PLAINTEXT_LEN] = { 7, 8, 9 };

// In both helpers, the call must fail, report a length of 0 and leave only zeros in the output.
static void assert_encrypt_fails(int message_len, unsigned char *key, int key_len) {
    unsigned char output[RSA_KEY_SIZE];
    const unsigned char zeros[RSA_KEY_SIZE] = { 0 };
    int len = 123;
    memset(output, 0xA5, sizeof(output));
    assert_false(rsa_encrypt(message, message_len, key, key_len, output, &len));
    assert_int_equal(len, 0);
    assert_memory_equal(output, zeros, sizeof(output));
}

static void assert_decrypt_fails(unsigned char *ciphertext, unsigned char *key, int key_len) {
    unsigned char output[RSA_KEY_SIZE];
    const unsigned char zeros[RSA_KEY_SIZE] = { 0 };
    int len = 123;
    memset(output, 0xA5, sizeof(output));
    assert_false(rsa_decrypt(ciphertext, RSA_KEY_SIZE, key, key_len, output, &len));
    assert_int_equal(len, 0);
    assert_memory_equal(output, zeros, sizeof(output));
}

// A complete key of the wrong size gets past the PEM reader and reaches the size check.
static void test_rsa_key_size_1024(void **state) {
    KeyPair pair;
    unsigned char ciphertext[RSA_KEY_SIZE] = { 1 };
    make_key_pair(1024, &pair);
    assert_encrypt_fails(16, pair.public_key, pair.public_len);
    assert_decrypt_fails(ciphertext, pair.private_key, pair.private_len);
}

// The key text is valid and ends with a zero byte, so strlen would find a usable key.
static void test_rsa_key_len_not_positive(void **state) {
    KeyPair pair;
    unsigned char ciphertext[RSA_KEY_SIZE];
    int len = 0;
    make_key_pair(2048, &pair);
    assert_true(rsa_encrypt(message, 16, pair.public_key, pair.public_len, ciphertext, &len));
    for (int key_len = -1; key_len <= 0; key_len++) {
        assert_encrypt_fails(16, pair.public_key, key_len);
        assert_decrypt_fails(ciphertext, pair.private_key, key_len);
    }
}

static void test_rsa_rejected_length_sets_zero(void **state) {
    unsigned char output[RSA_KEY_SIZE];
    int len = 123;
    assert_false(rsa_encrypt(message, MAX_PLAINTEXT_LEN + 1, message, 1, output, &len));
    assert_int_equal(len, 0);
    len = 123;
    assert_false(rsa_decrypt(message, RSA_KEY_SIZE - 1, message, 1, output, &len));
    assert_int_equal(len, 0);
}

static void test_rsa_roundtrip_length_limits(void **state) {
    const int lengths[] = { MIN_PLAINTEXT_LEN, MAX_PLAINTEXT_LEN };
    KeyPair pair;
    make_key_pair(2048, &pair);
    for (size_t index = 0; index < sizeof(lengths) / sizeof(lengths[0]); index++) {
        unsigned char ciphertext[RSA_KEY_SIZE], output[RSA_KEY_SIZE];
        int len = 0;
        assert_true(rsa_encrypt(message, lengths[index], pair.public_key, pair.public_len, ciphertext, &len));
        assert_int_equal(len, RSA_KEY_SIZE);
        assert_true(rsa_decrypt(ciphertext, len, pair.private_key, pair.private_len, output, &len));
        assert_int_equal(len, lengths[index]);
        assert_memory_equal(output, message, len);
    }
}

static void test_rsa_tampered_or_wrong_key(void **state) {
    KeyPair pair, other;
    unsigned char ciphertext[RSA_KEY_SIZE];
    int len = 0;
    make_key_pair(2048, &pair);
    make_key_pair(2048, &other);
    assert_true(rsa_encrypt(message, 16, pair.public_key, pair.public_len, ciphertext, &len));
    assert_decrypt_fails(ciphertext, other.private_key, other.private_len);
    ciphertext[RSA_KEY_SIZE - 1] ^= 1;
    assert_decrypt_fails(ciphertext, pair.private_key, pair.private_len);
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_rsa_encrypt_no_data),
    	cmocka_unit_test(test_rsa_decrypt_no_data),
		cmocka_unit_test(test_rsa_roundtrip),
        cmocka_unit_test(test_rsa_key_size_1024),
        cmocka_unit_test(test_rsa_key_len_not_positive),
        cmocka_unit_test(test_rsa_rejected_length_sets_zero),
        cmocka_unit_test(test_rsa_roundtrip_length_limits),
        cmocka_unit_test(test_rsa_tampered_or_wrong_key)
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
