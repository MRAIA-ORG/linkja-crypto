#include "fortify.h"

#include <stddef.h>
#include <openssl/crypto.h>

#include "jni-buffers.h"

JniByteArray wrap_byte_array(JNIEnv *env, jbyteArray array)
{
  JniByteArray wrapped = { array, NULL, (*env)->GetArrayLength(env, array), JNI_FALSE };
  return wrapped;
}

JniString wrap_string(JNIEnv *env, jstring string)
{
  JniString wrapped = { string, NULL, (*env)->GetStringUTFLength(env, string), JNI_FALSE };
  return wrapped;
}

// Erases a JNI copy. When is_copy is false, the pointer is the data of the JVM.
static void cleanse_copy(void *data, jsize len, jboolean is_copy)
{
  if (is_copy == JNI_TRUE && len > 0) {
    OPENSSL_cleanse(data, (size_t)len);
  }
}

bool get_byte_arrays(JNIEnv *env, JniByteArray arrays[], int count)
{
  for (int index = 0; index < count; index++) {
    JniByteArray *item = &arrays[index];
    item->is_copy = JNI_FALSE;
    item->data = (*env)->GetByteArrayElements(env, item->array, &item->is_copy);
    if (item->data == NULL) {
      release_byte_arrays(env, arrays, index);
      return false;
    }
  }
  return true;
}

// The arrays are only read, so JNI_ABORT releases them with no copy back.
void release_byte_arrays(JNIEnv *env, JniByteArray arrays[], int count)
{
  for (int index = 0; index < count; index++) {
    JniByteArray *item = &arrays[index];
    if (item->data == NULL) {
      continue;
    }
    cleanse_copy(item->data, item->len, item->is_copy);
    (*env)->ReleaseByteArrayElements(env, item->array, item->data, JNI_ABORT);
    item->data = NULL;
  }
}

bool get_string(JNIEnv *env, JniString *string)
{
  string->is_copy = JNI_FALSE;
  string->chars = (*env)->GetStringUTFChars(env, string->string, &string->is_copy);
  return string->chars != NULL;
}

void release_string(JNIEnv *env, JniString *string)
{
  if (string->chars == NULL) {
    return;
  }
  cleanse_copy((void *)string->chars, string->len, string->is_copy);
  (*env)->ReleaseStringUTFChars(env, string->string, string->chars);
  string->chars = NULL;
}

jbyteArray bytes_to_jbyte_array(JNIEnv *env, const unsigned char *buf, jsize len)
{
  jbyteArray array = (*env)->NewByteArray(env, len);
  if (array != NULL) {
    (*env)->SetByteArrayRegion(env, array, 0, len, (const jbyte*)buf);
  }
  return array;
}

jobject new_result_object(JNIEnv *env, const char *class_name, jclass *java_class)
{
  *java_class = (*env)->FindClass(env, class_name);
  if (*java_class == NULL) {
    return NULL;
  }
  return (*env)->AllocObject(env, *java_class);
}

bool set_byte_array_field(JNIEnv *env, jclass java_class, jobject result_obj,
    const char *name, const unsigned char *buf, jsize len)
{
  jfieldID field_id = (*env)->GetFieldID(env, java_class, name, "[B");
  if (field_id == NULL) {
    return false;
  }
  jbyteArray array = bytes_to_jbyte_array(env, buf, len);
  if (array == NULL) {
    return false;
  }
  (*env)->SetObjectField(env, result_obj, field_id, array);
  return true;
}
