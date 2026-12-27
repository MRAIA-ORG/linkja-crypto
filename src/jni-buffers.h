/*
  Helpers that read Java byte arrays and strings, and that fill result objects.

  The JVM can give a copy of a Java array or string, or its own data. The release
  functions erase a copy. They never write to the data of the JVM.

  Use: 1. wrap each input, 2. get, 3. read 'data' or 'chars', 4. release.
  Wrap all inputs before the first get. A failed get leaves an exception pending,
  and then only release calls are permitted.
*/
#ifndef LINKJA_JNI_BUFFERS_H
#define LINKJA_JNI_BUFFERS_H

#include <stdbool.h>
#include <jni.h>

typedef struct {
  jbyteArray array;
  jbyte *data;       // NULL until get_byte_arrays.
  jsize len;
  jboolean is_copy;
} JniByteArray;

typedef struct {
  jstring string;
  const char *chars;  // NULL until get_string.
  jsize len;          // Bytes in 'chars', without the NULL terminator.
  jboolean is_copy;
} JniString;

// Reads the length only. The input must not be NULL.
JniByteArray wrap_byte_array(JNIEnv *env, jbyteArray array);
JniString wrap_string(JNIEnv *env, jstring string);

// Gets each array. Returns false at the first failure, with no array held.
// release_byte_arrays accepts an array that is not held.
bool get_byte_arrays(JNIEnv *env, JniByteArray arrays[], int count);
void release_byte_arrays(JNIEnv *env, JniByteArray arrays[], int count);

// Returns false on failure. release_string accepts a string that is not held.
bool get_string(JNIEnv *env, JniString *string);
void release_string(JNIEnv *env, JniString *string);

// Returns a Java byte array copy of 'buf', or NULL with an exception pending.
jbyteArray bytes_to_jbyte_array(JNIEnv *env, const unsigned char *buf, jsize len);

// Returns a new, empty object of the result class 'class_name', or NULL.
jobject new_result_object(JNIEnv *env, const char *class_name, jclass *java_class);

// Copies 'buf' to the byte[] field 'name' of the result object. Returns false if
// the field is missing or the array cannot be allocated.
bool set_byte_array_field(JNIEnv *env, jclass java_class, jobject result_obj,
    const char *name, const unsigned char *buf, jsize len);

#endif
