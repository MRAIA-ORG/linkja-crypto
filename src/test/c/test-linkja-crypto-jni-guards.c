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

#include "../../linkja-crypto.h"
#include "../../include/org_linkja_crypto_Library.h"

typedef struct { jsize len; jbyte bytes[1024]; } FakeArray;

static struct {
  // The 1-based call that returns NULL. 0 means that no call fails.
  int fail_elements_at, fail_utf_at, fail_new_array_at;
  int elements_calls, utf_calls, new_array_calls;
  int releases, null_releases, null_writes, calls_while_pending;
  bool pending;
} mock;

static FakeArray new_arrays[4];
static int dummy;  // Stands in for a class, an object and a field ID.

static void jni_call(void) {
  if (mock.pending) mock.calls_while_pending++;
}

static bool fails(int *calls, int fail_at) {
  jni_call();
  if (++*calls != fail_at) return false;
  mock.pending = true;
  return true;
}

static void released(const void *handle) {
  if (handle == NULL) mock.null_releases++; else mock.releases++;
}

static jsize JNICALL get_array_length(JNIEnv *env, jarray array) {
  jni_call();
  return ((FakeArray *)array)->len;
}
static jbyte *JNICALL get_byte_elements(JNIEnv *env, jbyteArray array, jboolean *is_copy) {
  return fails(&mock.elements_calls, mock.fail_elements_at) ? NULL : ((FakeArray *)array)->bytes;
}
static void JNICALL release_byte_elements(JNIEnv *env, jbyteArray array, jbyte *elements, jint mode) {
  released(elements);
}
static void JNICALL get_byte_region(JNIEnv *env, jbyteArray array, jsize start, jsize len, jbyte *buf) {
  jni_call();
  memcpy(buf, ((FakeArray *)array)->bytes + start, len);
}
static jbyteArray JNICALL new_byte_array(JNIEnv *env, jsize len) {
  if (fails(&mock.new_array_calls, mock.fail_new_array_at)) return NULL;
  return (jbyteArray)&new_arrays[mock.new_array_calls - 1];
}
static void JNICALL set_byte_region(JNIEnv *env, jbyteArray array, jsize start, jsize len, const jbyte *buf) {
  jni_call();
  if (array == NULL) mock.null_writes++;
}
static jsize JNICALL get_utf_length(JNIEnv *env, jstring string) {
  jni_call();
  return (jsize)strlen((const char *)string);
}
static const char *JNICALL get_utf_chars(JNIEnv *env, jstring string, jboolean *is_copy) {
  return fails(&mock.utf_calls, mock.fail_utf_at) ? NULL : (const char *)string;
}
static void JNICALL release_utf_chars(JNIEnv *env, jstring string, const char *chars) {
  released(chars);
}
static jstring JNICALL new_string_utf(JNIEnv *env, const char *chars) {
  jni_call();
  return (jstring)&dummy;
}
static jboolean JNICALL exception_check(JNIEnv *env) {
  return mock.pending;
}
static jclass JNICALL find_class(JNIEnv *env, const char *name) {
  jni_call();
  return (jclass)&dummy;
}
static jobject JNICALL alloc_object(JNIEnv *env, jclass clazz) {
  jni_call();
  return (jobject)&dummy;
}
static jfieldID JNICALL get_field_id(JNIEnv *env, jclass clazz, const char *name, const char *sig) {
  jni_call();
  return (jfieldID)&dummy;
}
static void JNICALL set_object_field(JNIEnv *env, jobject obj, jfieldID field, jobject value) {
  jni_call();
}
static void JNICALL set_int_field(JNIEnv *env, jobject obj, jfieldID field, jint value) {
  jni_call();
}

static const struct JNINativeInterface_ functions = {
  .GetArrayLength = get_array_length,
  .GetByteArrayElements = get_byte_elements,
  .ReleaseByteArrayElements = release_byte_elements,
  .GetByteArrayRegion = get_byte_region,
  .NewByteArray = new_byte_array,
  .SetByteArrayRegion = set_byte_region,
  .GetStringUTFLength = get_utf_length,
  .GetStringUTFChars = get_utf_chars,
  .ReleaseStringUTFChars = release_utf_chars,
  .NewStringUTF = new_string_utf,
  .ExceptionCheck = exception_check,
  .FindClass = find_class,
  .AllocObject = alloc_object,
  .GetFieldID = get_field_id,
  .SetObjectField = set_object_field,
  .SetIntField = set_int_field,
};
static JNIEnv env = &functions;

static FakeArray data = { 16, { 1 } };
static FakeArray aad = { 4, { 2 } };
static FakeArray key = { AES_KEY_SIZE, { 3 } };
static FakeArray iv = { AES_DEFAULT_IV_LEN, { 4 } };
#define ARRAY(fake) ((jbyteArray)&(fake))
#define STRING(chars) ((jstring)(chars))

static void reset_mock(void) {
  memset(&mock, 0, sizeof(mock));
}

// What every case must hold, whichever call failed.
static void assert_clean(void) {
  assert_int_equal(mock.null_releases, 0);
  assert_int_equal(mock.null_writes, 0);
  assert_int_equal(mock.calls_while_pending, 0);
}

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

// Reads the key from the working directory, src/test/c.
static void read_public_key(FakeArray *out) {
  FILE *file = fopen("public-test.key", "rb");
  assert_non_null(file);
  out->len = (jsize)fread(out->bytes, 1, sizeof(out->bytes), file);
  fclose(file);
  assert_true(out->len > 0);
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
  read_public_key(&public_key);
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

int main(void) {
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(test_aes_encrypt_int_max_data),
    cmocka_unit_test(test_aes_get_elements_null),
    cmocka_unit_test(test_aes_new_data_array_null),
    cmocka_unit_test(test_aes_decrypt_get_elements_null),
    cmocka_unit_test(test_aes_new_tag_array_null),
    cmocka_unit_test(test_rsa_get_elements_null),
    cmocka_unit_test(test_rsa_new_array_null),
    cmocka_unit_test(test_generate_key_and_iv_new_array_null),
    cmocka_unit_test(test_hash_get_chars_null),
    cmocka_unit_test(test_revert_secure_hash_get_null),
#ifdef INCLUDE_SECRETS
    cmocka_unit_test(test_create_secure_hash_get_chars_null),
#endif
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
