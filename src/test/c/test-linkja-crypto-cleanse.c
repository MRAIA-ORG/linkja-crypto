/*
  Checks that the library erases each sensitive buffer before it releases it.
  CMakeLists.txt renames malloc, free and OPENSSL_cleanse to the spies below in
  the library sources. This file removes the new names, so that the spies and
  the test code call the real functions.
*/
#undef malloc
#undef free
#undef OPENSSL_cleanse

#include <stdarg.h>
#include <stddef.h>
#include <stdlib.h>
#include <setjmp.h>
#include <string.h>
#include <openssl/crypto.h>
#include <cmocka.h>

#include "fake-jni.h"

#define SPY_MAX_BLOCKS 8
#define SPY_MAX_CLEANSES 32
#define DATA_LEN 20           // Differs from each length that count_cleanses gets.
#define DIGEST_TEXT_LEN 66    // The text buffer of a digest in the library.

static struct {
  struct { unsigned char *data; size_t len; } blocks[SPY_MAX_BLOCKS];
  int block_count, freed, dirty;
  size_t cleansed[SPY_MAX_CLEANSES];
  int cleanse_count;
} spy;

// Each block starts as zeros, so a nonzero byte is always a byte that the library wrote.
void *spy_malloc(size_t len) {
  assert_true(spy.block_count < SPY_MAX_BLOCKS);
  unsigned char *data = calloc(1, len);
  assert_non_null(data);
  spy.blocks[spy.block_count].data = data;
  spy.blocks[spy.block_count].len = len;
  spy.block_count++;
  return data;
}

static bool all_zero(const void *data, size_t len) {
  const unsigned char *bytes = data;
  for (size_t index = 0; index < len; index++) {
    if (bytes[index] != 0) return false;
  }
  return true;
}

void spy_free(void *data) {
  for (int index = 0; index < spy.block_count; index++) {
    if (data != NULL && spy.blocks[index].data == data) {
      spy.freed++;
      if (!all_zero(data, spy.blocks[index].len)) spy.dirty++;
      spy.blocks[index].data = NULL;
    }
  }
  free(data);
}

void spy_cleanse(void *data, size_t len) {
  assert_true(spy.cleanse_count < SPY_MAX_CLEANSES);
  spy.cleansed[spy.cleanse_count++] = len;
  OPENSSL_cleanse(data, len);
}

static int count_cleanses(size_t len) {
  int count = 0;
  for (int index = 0; index < spy.cleanse_count; index++) {
    if (spy.cleansed[index] == len) count++;
  }
  return count;
}

static void reset(jboolean is_copy) {
  memset(&spy, 0, sizeof(spy));
  reset_mock();
  mock.is_copy = is_copy;
}

// Fresh inputs for one JNI call. The library erases them when is_copy is true.
typedef struct {
  FakeArray data, aad, key, iv, tag, public_key, private_key, encrypted;
  char text[8], row_id[8], third[8], secure_hash[HASH_OUTPUT_BUFFER_LEN * 2 + 1];
} Inputs;

static void fill(FakeArray *array, jsize len, int value) {
  array->len = len;
  memset(array->bytes, value, (size_t)len);
}

static void make_inputs(Inputs *in) {
  memset(in, 0, sizeof(*in));
  fill(&in->data, DATA_LEN, 1);
  fill(&in->aad, 4, 2);
  fill(&in->key, AES_KEY_SIZE, 3);
  fill(&in->iv, AES_DEFAULT_IV_LEN, 4);
  strcpy(in->text, "linkja");
  strcpy(in->row_id, "1001");
  strcpy(in->third, "third");
  memset(in->secure_hash, 'a', HASH_OUTPUT_BUFFER_LEN * 2);
  read_key("public-test.key", &in->public_key);
  read_key("private-test.key", &in->private_key);
}

#define BYTES(array) ((unsigned char *)(array).bytes)

// Replaces 'data' with its AES-GCM ciphertext and sets 'tag'.
static void encrypt_data_aes(Inputs *in) {
  int len = 0;
  assert_true(aes_gcm_encrypt(BYTES(in->data), in->data.len, BYTES(in->aad), in->aad.len,
    BYTES(in->key), in->key.len, BYTES(in->iv), in->iv.len, BYTES(in->encrypted), &len, BYTES(in->tag)));
  in->tag.len = AES_TAG_LEN;
  in->encrypted.len = len;
  in->data = in->encrypted;
}

// Replaces 'data' with its RSA ciphertext.
static void encrypt_data_rsa(Inputs *in) {
  int len = 0;
  assert_true(rsa_encrypt(BYTES(in->data), in->data.len, BYTES(in->public_key), in->public_key.len,
    BYTES(in->encrypted), &len));
  in->encrypted.len = len;
  in->data = in->encrypted;
}

static jobject call_aes_encrypt(Inputs *in) {
  return Java_org_linkja_crypto_Library_aesEncrypt(&env, NULL,
    ARRAY(in->data), ARRAY(in->aad), ARRAY(in->key), ARRAY(in->iv));
}
static jobject call_aes_decrypt(Inputs *in) {
  return Java_org_linkja_crypto_Library_aesDecrypt(&env, NULL,
    ARRAY(in->data), ARRAY(in->aad), ARRAY(in->key), ARRAY(in->iv), ARRAY(in->tag));
}
static jobject call_rsa_encrypt(Inputs *in) {
  return Java_org_linkja_crypto_Library_rsaEncrypt(&env, NULL, ARRAY(in->data), ARRAY(in->public_key));
}
static jobject call_rsa_decrypt(Inputs *in) {
  return Java_org_linkja_crypto_Library_rsaDecrypt(&env, NULL, ARRAY(in->data), ARRAY(in->private_key));
}
static jobject call_hash(Inputs *in) {
  return Java_org_linkja_crypto_Library_hash(&env, NULL, STRING(in->text));
}
static jobject call_revert(Inputs *in) {
  return Java_org_linkja_crypto_Library_revertSecureHash(&env, NULL,
    STRING(in->secure_hash), ARRAY(in->key), STRING(in->row_id), STRING(in->third));
}
#ifdef INCLUDE_SECRETS
static jobject call_create(Inputs *in) {
  return Java_org_linkja_crypto_Library_createSecureHash(&env, NULL,
    STRING(in->text), ARRAY(in->key), STRING(in->row_id), STRING(in->third));
}
#endif

static void assert_heap_clean(void) {
  assert_int_equal(spy.block_count, 1);
  assert_int_equal(spy.freed, 1);
  assert_int_equal(spy.dirty, 0);
}

static void test_heap_random(void **state) {
  char hex[2 * KEY_MIN_LEN + 1];
  reset(JNI_FALSE);
  assert_true(generate_token(KEY_MIN_LEN, hex));
  assert_heap_clean();

  reset(JNI_FALSE);
  assert_non_null(Java_org_linkja_crypto_Library_generateToken(&env, NULL, KEY_MIN_LEN));
  assert_int_equal(spy.block_count, 2);
  assert_int_equal(spy.freed, 2);
  assert_int_equal(spy.dirty, 0);

  reset(JNI_FALSE);
  assert_non_null(Java_org_linkja_crypto_Library_generateKey(&env, NULL, KEY_MIN_LEN));
  assert_heap_clean();

  reset(JNI_FALSE);
  assert_non_null(Java_org_linkja_crypto_Library_generateIV(&env, NULL, IV_MIN_LEN));
  assert_heap_clean();
}

// Also counts the cleanse calls for the 16-byte GCM tag on the stack.
static void test_aes_output_and_tag(void **state) {
  Inputs in;
  make_inputs(&in);
  reset(JNI_FALSE);
  assert_non_null(call_aes_encrypt(&in));
  assert_heap_clean();
  assert_int_equal(count_cleanses(AES_TAG_LEN), 1);

  // The output block is also erased when the JVM cannot give the inputs.
  reset(JNI_FALSE);
  mock.fail_elements_at = 1;
  assert_null(call_aes_encrypt(&in));
  assert_heap_clean();
  assert_int_equal(count_cleanses(ENCRYPTED_ARRAY_LEN(DATA_LEN)), 1);

  encrypt_data_aes(&in);
  reset(JNI_FALSE);
  assert_non_null(call_aes_decrypt(&in));
  assert_heap_clean();
  assert_int_equal(count_cleanses(AES_TAG_LEN), 1);
}

// After 'call', each used input is erased if it was a JNI copy, and unchanged if not.
#define ASSERT_INPUT(in, before, field, len) do { \
    if (mock.is_copy) assert_true(all_zero((in).field, (len))); \
    else assert_memory_equal((in).field, (before).field, (len)); \
  } while (0)
#define ASSERT_ARRAY(in, before, array) ASSERT_INPUT(in, before, array.bytes, (size_t)(before).array.len)
#define ASSERT_STRING(in, before, string) ASSERT_INPUT(in, before, string, strlen((before).string))

static void check_jni_copies(jboolean is_copy) {
  Inputs in, before;

  make_inputs(&in);
  before = in;
  reset(is_copy);
  assert_non_null(call_aes_encrypt(&in));
  ASSERT_ARRAY(in, before, data);
  ASSERT_ARRAY(in, before, aad);
  ASSERT_ARRAY(in, before, key);
  ASSERT_ARRAY(in, before, iv);

  make_inputs(&in);
  encrypt_data_rsa(&in);
  before = in;
  reset(is_copy);
  assert_non_null(call_rsa_decrypt(&in));
  ASSERT_ARRAY(in, before, data);
  ASSERT_ARRAY(in, before, private_key);

  make_inputs(&in);
  before = in;
  reset(is_copy);
  assert_non_null(call_hash(&in));
  ASSERT_STRING(in, before, text);

  reset(is_copy);
  make_inputs(&in);
  before = in;
  assert_non_null(call_revert(&in));
  ASSERT_STRING(in, before, secure_hash);
  ASSERT_ARRAY(in, before, key);
  ASSERT_STRING(in, before, row_id);
  ASSERT_STRING(in, before, third);

#ifdef INCLUDE_SECRETS
  reset(is_copy);
  make_inputs(&in);
  before = in;
  assert_non_null(call_create(&in));
  ASSERT_STRING(in, before, text);
  ASSERT_ARRAY(in, before, key);
  ASSERT_STRING(in, before, row_id);
  ASSERT_STRING(in, before, third);
#endif
}

static void test_jni_copies_erased(void **state) {
  check_jni_copies(JNI_TRUE);
}

static void test_jni_originals_unchanged(void **state) {
  check_jni_copies(JNI_FALSE);
}

static void assert_stack_cleanses(int contexts, int digests, int texts, int rsa_outputs) {
  assert_int_equal(count_cleanses(sizeof(SHA256_CTX)), contexts);
  assert_int_equal(count_cleanses(HASH_OUTPUT_BUFFER_LEN), digests);
  assert_int_equal(count_cleanses(DIGEST_TEXT_LEN), texts);
  assert_int_equal(count_cleanses(RSA_KEY_SIZE), rsa_outputs);
}

static void test_stack_hashes(void **state) {
  Inputs in;
  make_inputs(&in);
  reset(JNI_FALSE);
  assert_non_null(call_hash(&in));
  assert_stack_cleanses(1, 1, 1, 0);

  reset(JNI_FALSE);
  assert_non_null(call_revert(&in));
  assert_stack_cleanses(1, 3, 1, 0);

#ifdef INCLUDE_SECRETS
  reset(JNI_FALSE);
  assert_non_null(call_create(&in));
  assert_stack_cleanses(2, 4, 1, 0);

  // The row ID fails after the input hash exists.
  reset(JNI_FALSE);
  mock.fail_utf_at = 2;
  assert_null(call_create(&in));
  assert_int_equal(count_cleanses(HASH_OUTPUT_BUFFER_LEN), 4);
  assert_clean();
#endif
}

static void test_stack_rsa(void **state) {
  Inputs in;
  make_inputs(&in);
  reset(JNI_FALSE);
  assert_non_null(call_rsa_encrypt(&in));
  assert_stack_cleanses(0, 0, 0, 1);

  encrypt_data_rsa(&in);
  reset(JNI_FALSE);
  assert_non_null(call_rsa_decrypt(&in));
  assert_stack_cleanses(0, 0, 0, 1);

  // A direct C caller gets an erased buffer when the decrypt call fails.
  unsigned char output[RSA_KEY_SIZE];
  int output_len = 0;
  in.data.bytes[RSA_KEY_SIZE - 1] ^= 1;
  reset(JNI_FALSE);
  assert_false(rsa_decrypt(BYTES(in.data), in.data.len, BYTES(in.private_key), in.private_key.len,
    output, &output_len));
  assert_stack_cleanses(0, 0, 0, 1);
  assert_true(all_zero(output, sizeof(output)));
}

int main(void) {
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(test_heap_random),
    cmocka_unit_test(test_aes_output_and_tag),
    cmocka_unit_test(test_jni_copies_erased),
    cmocka_unit_test(test_jni_originals_unchanged),
    cmocka_unit_test(test_stack_hashes),
    cmocka_unit_test(test_stack_rsa),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
