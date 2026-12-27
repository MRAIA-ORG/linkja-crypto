/*
  Error paths of the JNI wrappers, run against a mock JNIEnv. It makes the calls
  that a real JVM cannot be told to fail: a NULL from GetByteArrayElements,
  GetStringUTFChars or NewByteArray, and an array of INT_MAX bytes.
  As in the JVM, a NULL return leaves an exception pending. From then on only
  ExceptionCheck and the Release calls are permitted.
*/
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <setjmp.h>
#include <string.h>
#include <limits.h>
#include <cmocka.h>

#include "fake-jni.h"
#include "../../jni-buffers.h"

static jobject aes_encrypt(void) {
  return Java_org_linkja_crypto_Library_aesEncrypt(&env, NULL,
    ARRAY(data), ARRAY(aad), ARRAY(key), ARRAY(iv));
}

static void test_aes_encrypt_int_max_data(void **state) {
  static FakeArray huge = { INT_MAX, { 0 } };
  reset_mock();
  assert_null(Java_org_linkja_crypto_Library_aesEncrypt(&env, NULL,
    ARRAY(huge), ARRAY(aad), ARRAY(key), ARRAY(iv)));
  assert_int_equal(mock.elements_calls, 0);
  assert_clean();
}

// The wrapper rejects the IV length before it reads any array.
static void test_aes_iv_out_of_range(void **state) {
  static FakeArray tag = { AES_TAG_LEN, { 5 } };
  const int lengths[] = { 1, IV_MIN_LEN - 1, IV_MAX_LEN + 1 };
  for (size_t index = 0; index < sizeof(lengths) / sizeof(lengths[0]); index++) {
    FakeArray bad_iv = { lengths[index], { 4 } };
    reset_mock();
    assert_null(Java_org_linkja_crypto_Library_aesEncrypt(&env, NULL,
      ARRAY(data), ARRAY(aad), ARRAY(key), ARRAY(bad_iv)));
    assert_null(Java_org_linkja_crypto_Library_aesDecrypt(&env, NULL,
      ARRAY(data), ARRAY(aad), ARRAY(key), ARRAY(bad_iv), ARRAY(tag)));
    assert_int_equal(mock.elements_calls, 0);
    assert_clean();
  }
}

static void test_aes_get_elements_null(void **state) {
  reset_mock();
  mock.fail_elements_at = 3;
  assert_null(aes_encrypt());
  assert_int_equal(mock.releases, 2);
  assert_clean();
}

static void test_aes_new_data_array_null(void **state) {
  reset_mock();
  mock.fail_new_array_at = 1;
  assert_null(aes_encrypt());
  assert_int_equal(mock.new_array_calls, 1);
  assert_clean();
}

// Fail each of the four arrays of aesDecrypt in turn.
static void test_aes_decrypt_get_elements_null(void **state) {
  static FakeArray tag = { AES_TAG_LEN, { 5 } };
  for (int fail_at = 1; fail_at <= 4; fail_at++) {
    reset_mock();
    mock.fail_elements_at = fail_at;
    assert_null(Java_org_linkja_crypto_Library_aesDecrypt(&env, NULL,
      ARRAY(data), ARRAY(aad), ARRAY(key), ARRAY(iv), ARRAY(tag)));
    assert_int_equal(mock.elements_calls, fail_at);
    assert_int_equal(mock.releases, fail_at - 1);
    assert_clean();
  }
}

static void test_aes_new_tag_array_null(void **state) {
  reset_mock();
  mock.fail_new_array_at = 2;
  assert_null(aes_encrypt());
  assert_clean();
}

static void test_rsa_get_elements_null(void **state) {
  reset_mock();
  mock.fail_elements_at = 2;
  assert_null(Java_org_linkja_crypto_Library_rsaEncrypt(&env, NULL, ARRAY(data), ARRAY(key)));
  assert_int_equal(mock.releases, 1);
  assert_clean();
}

static void test_rsa_new_array_null(void **state) {
  static FakeArray public_key;
  read_key("public-test.key", &public_key);
  reset_mock();
  mock.fail_new_array_at = 1;
  assert_null(Java_org_linkja_crypto_Library_rsaEncrypt(&env, NULL, ARRAY(data), ARRAY(public_key)));
  assert_int_equal(mock.new_array_calls, 1);
  assert_clean();
}

static void test_generate_key_and_iv_new_array_null(void **state) {
  reset_mock();
  mock.fail_new_array_at = 1;
  assert_null(Java_org_linkja_crypto_Library_generateKey(&env, NULL, KEY_MIN_LEN));
  assert_clean();
  reset_mock();
  mock.fail_new_array_at = 1;
  assert_null(Java_org_linkja_crypto_Library_generateIV(&env, NULL, IV_MIN_LEN));
  assert_clean();
}

static void test_hash_get_chars_null(void **state) {
  reset_mock();
  mock.fail_utf_at = 1;
  assert_null(Java_org_linkja_crypto_Library_hash(&env, NULL, STRING("linkja")));
  assert_clean();
}

// Fail each string of revertSecureHash in turn (row ID, token ID, input),
// then the session key bytes.
static void test_revert_secure_hash_get_null(void **state) {
  for (int fail_at = 1; fail_at <= 4; fail_at++) {
    reset_mock();
    if (fail_at <= 3) mock.fail_utf_at = fail_at; else mock.fail_elements_at = 1;
    assert_null(Java_org_linkja_crypto_Library_revertSecureHash(&env, NULL,
      STRING("00"), ARRAY(key), STRING("1001"), STRING("token")));
    assert_true(mock.pending);
    assert_clean();
  }
}

#ifdef INCLUDE_SECRETS
// Fail each string of createSecureHash in turn: input, row ID, token ID.
static void test_create_secure_hash_get_chars_null(void **state) {
  for (int fail_at = 1; fail_at <= 3; fail_at++) {
    reset_mock();
    mock.fail_utf_at = fail_at;
    assert_null(Java_org_linkja_crypto_Library_createSecureHash(&env, NULL,
      STRING("linkja"), ARRAY(key), STRING("1001"), STRING("token")));
    assert_true(mock.pending);
    assert_clean();
  }
}
#endif

// The first array is never held. The second is held once and released two times.
static void test_release_arrays_not_held(void **state) {
  reset_mock();
  JniByteArray arrays[] = { wrap_byte_array(&env, ARRAY(data)), wrap_byte_array(&env, ARRAY(key)) };
  assert_true(get_byte_arrays(&env, &arrays[1], 1));
  release_byte_arrays(&env, arrays, 2);
  release_byte_arrays(&env, arrays, 2);
  assert_int_equal(mock.releases, 1);
  assert_clean();
}

int main(void) {
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(test_aes_encrypt_int_max_data),
    cmocka_unit_test(test_aes_iv_out_of_range),
    cmocka_unit_test(test_aes_get_elements_null),
    cmocka_unit_test(test_aes_new_data_array_null),
    cmocka_unit_test(test_aes_decrypt_get_elements_null),
    cmocka_unit_test(test_aes_new_tag_array_null),
    cmocka_unit_test(test_rsa_get_elements_null),
    cmocka_unit_test(test_rsa_new_array_null),
    cmocka_unit_test(test_generate_key_and_iv_new_array_null),
    cmocka_unit_test(test_hash_get_chars_null),
    cmocka_unit_test(test_revert_secure_hash_get_null),
    cmocka_unit_test(test_release_arrays_not_held),
#ifdef INCLUDE_SECRETS
    cmocka_unit_test(test_create_secure_hash_get_chars_null),
#endif
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
