#ifdef INCLUDE_SECRETS

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>

#include "../../linkja-crypto.h"
#include "include/linkja_secret.h"

const char input[] = "This is a test of data";
const jsize input_len = 22;

static void test_hash_input_data_input_null(void **state) {
	unsigned char output[HASH_OUTPUT_BUFFER_LEN];
	assert_false(hash_input_data(NULL, input_len, output));
}

static void test_hash_input_data_input_invalid_size(void **state) {
	unsigned char output[HASH_OUTPUT_BUFFER_LEN];
	assert_false(hash_input_data(input, -1, output));
}

// The hash of the secret followed by the data, made in one buffer.
static void expected_hash(const char *data, size_t data_len, unsigned char output[]) {
	const unsigned char secret[LINKJA_SECRET_LEN] = LINKJA_SECRET;
	unsigned char joined[LINKJA_SECRET_LEN + sizeof(input)];
	memcpy(joined, secret, LINKJA_SECRET_LEN);
	memcpy(joined + LINKJA_SECRET_LEN, data, data_len);
	assert_true(hash_data(joined, LINKJA_SECRET_LEN + data_len, output));
}

static void test_hash_input_data_empty(void **state) {
	unsigned char output[HASH_OUTPUT_BUFFER_LEN];
	unsigned char expected[HASH_OUTPUT_BUFFER_LEN];
	assert_true(hash_input_data("", 0, output));
	expected_hash("", 0, expected);
	assert_memory_equal(output, expected, HASH_OUTPUT_BUFFER_LEN);
}

static void test_hash_input_data_valid(void **state) {
	unsigned char output[HASH_OUTPUT_BUFFER_LEN];
	assert_true(hash_input_data(input, input_len, output));

	// The secret changes from build to build, so the expected value is made here.
	unsigned char expected[HASH_OUTPUT_BUFFER_LEN];
	expected_hash(input, input_len, expected);
	assert_memory_equal(output, expected, HASH_OUTPUT_BUFFER_LEN);
}

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_hash_input_data_input_null),
		cmocka_unit_test(test_hash_input_data_input_invalid_size),
		cmocka_unit_test(test_hash_input_data_valid),
		cmocka_unit_test(test_hash_input_data_empty)
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}

#endif
