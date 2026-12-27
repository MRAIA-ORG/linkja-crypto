# Derived from https://github.com/lperkov/cmocka-hello/blob/master/tests/CMakeLists.txt

cmake_minimum_required (VERSION 3.12)

FILE(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/out)

SET(CMAKE_MODULE_PATH ${CMAKE_MODULE_PATH} "${CMAKE_SOURCE_DIR}/../build/modules")
SET(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/out)

# The library sources, which each test compiles for itself.
SET(CRYPTO_SOURCES
	../../linkja-crypto.c
	../../jni-buffers.c
)

SET(SOURCES
	${CRYPTO_SOURCES}
	test-linkja-crypto-hash.c
)
ADD_EXECUTABLE(test-linkja-crypto-hash ${SOURCES})
SET(SOURCES
	${CRYPTO_SOURCES}
	test-linkja-crypto-token.c
)
ADD_EXECUTABLE(test-linkja-crypto-token ${SOURCES})

if(INCLUDE_SECRETS)
SET(SOURCES
	${CRYPTO_SOURCES}
	test-linkja-crypto-hash-input-data.c
)
ADD_EXECUTABLE(test-linkja-crypto-hash-input-data ${SOURCES})
endif()

SET(SOURCES
	${CRYPTO_SOURCES}
	test-linkja-crypto-hash-supplemental-data.c
)
ADD_EXECUTABLE(test-linkja-crypto-hash-supplemental-data ${SOURCES})
SET(SOURCES
	${CRYPTO_SOURCES}
	test-linkja-crypto-conversions.c
)
ADD_EXECUTABLE(test-linkja-crypto-conversions ${SOURCES})
SET(SOURCES
	${CRYPTO_SOURCES}
	test-linkja-crypto-aes.c
)
ADD_EXECUTABLE(test-linkja-crypto-aes ${SOURCES})
SET(SOURCES
	${CRYPTO_SOURCES}
	test-linkja-crypto-rsa.c
)
ADD_EXECUTABLE(test-linkja-crypto-rsa ${SOURCES})
SET(SOURCES
	${CRYPTO_SOURCES}
	test-linkja-crypto-jni-guards.c
)
ADD_EXECUTABLE(test-linkja-crypto-jni-guards ${SOURCES})
SET(SOURCES
	${CRYPTO_SOURCES}
	test-linkja-crypto-cleanse.c
)
ADD_EXECUTABLE(test-linkja-crypto-cleanse ${SOURCES})
# The spies in the test file see each malloc, free and cleanse call of the library.
target_compile_definitions(test-linkja-crypto-cleanse PRIVATE malloc=spy_malloc free=spy_free OPENSSL_cleanse=spy_cleanse)

FIND_PACKAGE(CMOCKA REQUIRED)
INCLUDE_DIRECTORIES(${LIBCMOCKA_INCLUDE_DIR})
TARGET_LINK_LIBRARIES(test-linkja-crypto-hash ${LIBCMOCKA_LIBRARIES})
TARGET_LINK_LIBRARIES(test-linkja-crypto-token ${LIBCMOCKA_LIBRARIES})
if(INCLUDE_SECRETS)
TARGET_LINK_LIBRARIES(test-linkja-crypto-hash-input-data ${LIBCMOCKA_LIBRARIES})
endif()
TARGET_LINK_LIBRARIES(test-linkja-crypto-hash-supplemental-data ${LIBCMOCKA_LIBRARIES})
TARGET_LINK_LIBRARIES(test-linkja-crypto-conversions ${LIBCMOCKA_LIBRARIES})
TARGET_LINK_LIBRARIES(test-linkja-crypto-aes ${LIBCMOCKA_LIBRARIES})
TARGET_LINK_LIBRARIES(test-linkja-crypto-rsa ${LIBCMOCKA_LIBRARIES})
TARGET_LINK_LIBRARIES(test-linkja-crypto-jni-guards ${LIBCMOCKA_LIBRARIES})
TARGET_LINK_LIBRARIES(test-linkja-crypto-cleanse ${LIBCMOCKA_LIBRARIES})

# Install and register our test programs
INSTALL(TARGETS test-linkja-crypto-hash RUNTIME DESTINATION out)
add_test(test-linkja-crypto-hash ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/test-linkja-crypto-hash)
INSTALL(TARGETS test-linkja-crypto-token RUNTIME DESTINATION out)
add_test(test-linkja-crypto-token ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/test-linkja-crypto-token)
if(INCLUDE_SECRETS)
INSTALL(TARGETS test-linkja-crypto-hash-input-data RUNTIME DESTINATION out)
add_test(test-linkja-crypto-hash-input-data ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/test-linkja-crypto-hash-input-data)
endif()
INSTALL(TARGETS test-linkja-crypto-hash-supplemental-data RUNTIME DESTINATION out)
add_test(test-linkja-crypto-hash-supplemental-data ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/test-linkja-crypto-hash-supplemental-data)
INSTALL(TARGETS test-linkja-crypto-conversions RUNTIME DESTINATION out)
add_test(test-linkja-crypto-conversions ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/test-linkja-crypto-conversions)
INSTALL(TARGETS test-linkja-crypto-aes RUNTIME DESTINATION out)
add_test(test-linkja-crypto-aes ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/test-linkja-crypto-aes)
INSTALL(TARGETS test-linkja-crypto-rsa RUNTIME DESTINATION out)
add_test(NAME test-linkja-crypto-rsa COMMAND test-linkja-crypto-rsa WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")
INSTALL(TARGETS test-linkja-crypto-jni-guards RUNTIME DESTINATION out)
add_test(NAME test-linkja-crypto-jni-guards COMMAND test-linkja-crypto-jni-guards WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")
INSTALL(TARGETS test-linkja-crypto-cleanse RUNTIME DESTINATION out)
add_test(NAME test-linkja-crypto-cleanse COMMAND test-linkja-crypto-cleanse WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")


# Add the dependency to link to the openssl library
target_link_libraries(test-linkja-crypto-hash OpenSSL::Crypto)
target_link_libraries(test-linkja-crypto-token OpenSSL::Crypto)
if(INCLUDE_SECRETS)
target_link_libraries(test-linkja-crypto-hash-input-data OpenSSL::Crypto)
endif()
target_link_libraries(test-linkja-crypto-hash-supplemental-data OpenSSL::Crypto)
target_link_libraries(test-linkja-crypto-conversions OpenSSL::Crypto)
target_link_libraries(test-linkja-crypto-aes OpenSSL::Crypto)
target_link_libraries(test-linkja-crypto-rsa OpenSSL::Crypto)
target_link_libraries(test-linkja-crypto-jni-guards OpenSSL::Crypto)
target_link_libraries(test-linkja-crypto-cleanse OpenSSL::Crypto)

# The library signature exists only in the secret build.
if(INCLUDE_SECRETS)
ADD_EXECUTABLE(test-linkja-crypto-signature test-linkja-crypto-signature.c)
TARGET_LINK_LIBRARIES(test-linkja-crypto-signature ${LIBCMOCKA_LIBRARIES})
add_test(test-linkja-crypto-signature ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}/test-linkja-crypto-signature)
endif()

# Linux only: the released library must have full RELRO.
if(UNIX AND NOT APPLE)
  find_program(READELF_EXECUTABLE readelf)
  if(READELF_EXECUTABLE)
    add_test(NAME test-linkja-crypto-relro COMMAND sh -c
      "\"$0\" -lW \"$1\" | grep -q GNU_RELRO && \"$0\" -dW \"$1\" | grep -q BIND_NOW"
      "${READELF_EXECUTABLE}" "$<TARGET_FILE:linkjacrypto>")
  else()
    message(STATUS "readelf not found: skipping the RELRO test")
  endif()
endif()
