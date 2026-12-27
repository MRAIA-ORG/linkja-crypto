/*
  A fake JNIEnv for the C tests. Include it once, in a test file, after cmocka.h.
  A jbyteArray is a FakeArray and a jstring is a char array.
  Call reset_mock before each JNI function, then set the calls that must fail.
*/
#ifndef FAKE_JNI_H
#define FAKE_JNI_H

#include <stdio.h>
#include <string.h>

#include "../../linkja-crypto.h"
#include "../../include/org_linkja_crypto_Library.h"

typedef struct { jsize len; jbyte bytes[2048]; } FakeArray;

static struct {
  // The 1-based call that returns NULL. 0 means that no call fails.
  int fail_elements_at, fail_utf_at, fail_new_array_at;
  int elements_calls, utf_calls, new_array_calls;
  int releases, null_releases, null_writes, calls_while_pending;
  bool pending;
  jboolean is_copy;  // What each Get call reports. The pointer is always the fake data itself.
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

static void report_copy(jboolean *is_copy) {
  if (is_copy != NULL) *is_copy = mock.is_copy;
}

static void released(const void *handle) {
  if (handle == NULL) mock.null_releases++; else mock.releases++;
}

static jsize JNICALL get_array_length(JNIEnv *env, jarray array) {
  jni_call();
  return ((FakeArray *)array)->len;
}
static jbyte *JNICALL get_byte_elements(JNIEnv *env, jbyteArray array, jboolean *is_copy) {
  if (fails(&mock.elements_calls, mock.fail_elements_at)) return NULL;
  report_copy(is_copy);
  return ((FakeArray *)array)->bytes;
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
  if (fails(&mock.utf_calls, mock.fail_utf_at)) return NULL;
  report_copy(is_copy);
  return (const char *)string;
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

// Reads a key file from the working directory, src/test/c.
static void read_key(const char *file_name, FakeArray *out) {
  FILE *file = fopen(file_name, "rb");
  assert_non_null(file);
  out->len = (jsize)fread(out->bytes, 1, sizeof(out->bytes), file);
  fclose(file);
  assert_true(out->len > 0);
}

#endif
