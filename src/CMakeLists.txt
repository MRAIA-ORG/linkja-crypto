# CMakeList.txt : CMake project for the main src/ directory of linkja-crypto
#
cmake_minimum_required (VERSION 3.12)

# Define how many bytes should be in the secret value
SET(SECRET_LEN 32)
# Define how many characters of the secret value's hash we should display.
# By showing less than the whole string, we are minimizing information disclosure.
SET(SECRET_HASH_LEN 32)

if(INCLUDE_SECRETS)
  set(SOURCE_SECRET_HEADER "${CMAKE_CURRENT_SOURCE_DIR}/include/linkja_secret.h")
  set(BUILD_SECRET_HEADER "${CMAKE_CURRENT_BINARY_DIR}/include/linkja_secret.h")

  if(EXISTS "${SOURCE_SECRET_HEADER}")
    get_filename_component(source_real "${SOURCE_SECRET_HEADER}" REALPATH)
    get_filename_component(build_real "${BUILD_SECRET_HEADER}" REALPATH)
    if(EXISTS "${BUILD_SECRET_HEADER}" AND NOT source_real STREQUAL build_real)
      message(FATAL_ERROR "Two secret headers. Remove one: ${SOURCE_SECRET_HEADER} or ${BUILD_SECRET_HEADER}")
    endif()
    message(WARNING "*** The secret header file (${SOURCE_SECRET_HEADER}) already exists ***\nIf you need a new secret generated, please delete the header first.")
  elseif(EXISTS "${BUILD_SECRET_HEADER}")
    message(WARNING "*** The secret header file (${BUILD_SECRET_HEADER}) already exists ***\nIf you need a new secret generated, please delete the header first.")
  else()
    message(STATUS "Generating the secret header file (${BUILD_SECRET_HEADER}).")

    # Use openssl to generate random hex digits and use those to populate the secret
    # value in the header file.
    if(WIN32)
      set(rand_cmd cmd /c openssl rand -hex ${SECRET_LEN})
    else()
      set(rand_cmd openssl rand -hex ${SECRET_LEN})
    endif()
    execute_process(
      COMMAND ${rand_cmd}
      RESULT_VARIABLE rand_rc
      OUTPUT_VARIABLE RANDOM_VALUE
      OUTPUT_STRIP_TRAILING_WHITESPACE
    )
    math(EXPR expected_hex_len "${SECRET_LEN} * 2")
    string(LENGTH "${RANDOM_VALUE}" rand_len)
    if(NOT "${rand_rc}" STREQUAL "0" OR NOT rand_len EQUAL expected_hex_len OR NOT RANDOM_VALUE MATCHES "^[0-9a-fA-F]+$")
      message(FATAL_ERROR "Failed to generate ${SECRET_LEN} random bytes with openssl rand.")
    endif()

    string(SHA256 RANDOM_VALUE_HASH "${RANDOM_VALUE}")
    string(SUBSTRING "${RANDOM_VALUE_HASH}" 0 ${SECRET_HASH_LEN} RANDOM_VALUE_HASH)

    set(SECRET_BYTES "")
    foreach(gen_loop RANGE 1 ${SECRET_LEN})
      math(EXPR str_start "(${gen_loop}*2)-2")
      string(SUBSTRING "${RANDOM_VALUE}" ${str_start} 2 VALUE)
      string(APPEND SECRET_BYTES "0x${VALUE}")
      if(NOT gen_loop EQUAL ${SECRET_LEN})
        string(APPEND SECRET_BYTES ", ")
      endif()
    endforeach(gen_loop)

    file(WRITE "${BUILD_SECRET_HEADER}"
      "// This is an automatically generated file\n\n"
      "#ifndef LINKJA_SECRET_H\n#define LINKJA_SECRET_H\n\n"
      "#define LINKJA_SECRET_LEN ${SECRET_LEN}\n"
      "#define LINKJA_SECRET {${SECRET_BYTES}}\n"
      "#define LINKJA_SECRET_HASH \"${RANDOM_VALUE_HASH}\"\n\n"
      "#endif\n"
    )
  endif()
  # Re-run configure on build if a source secret header appears.
  if(NOT EXISTS "${SOURCE_SECRET_HEADER}")
    # Escape [ to [[] because file(GLOB) reads [...] as a character set.
    string(REPLACE "[" "[[]" source_secret_glob_pattern "${SOURCE_SECRET_HEADER}")
    file(GLOB source_secret_glob CONFIGURE_DEPENDS "${source_secret_glob_pattern}")
  endif()
endif()


# Specify the .c files that create our shared library
add_library(linkjacrypto SHARED "linkja-crypto.c" "jni-buffers.c")

# A library for tests only: the same code, with random number calls that fail.
# It is never released. FailedRandomTest loads it from target-failrand.
add_library(linkjacrypto-failrand SHARED "linkja-crypto.c" "jni-buffers.c" "test/c/fail-rand.c")
target_compile_definitions(linkjacrypto-failrand PRIVATE RAND_bytes=fail_rand RAND_priv_bytes=fail_rand)

foreach(crypto_lib linkjacrypto linkjacrypto-failrand)
    # Add some additional compiler options for strict warning checks.
    if(UNIX OR APPLE)
        target_compile_options(${crypto_lib} PRIVATE -Wall -Wextra -Wpedantic -Werror)
        # Stop the process if a stack buffer overflows. fortify.h adds the libc checks.
        target_compile_options(${crypto_lib} PRIVATE -fstack-protector-strong)
    elseif(WIN32)
        target_compile_options(${crypto_lib} PRIVATE -Wall)
    endif()

    # Add the dependency to link to the openssl library
    target_link_libraries(${crypto_lib} OpenSSL::Crypto)
    if(WIN32)
        target_link_libraries(${crypto_lib} crypt32 ws2_32)
    endif()

    # Linux: make the function address tables read-only after the library loads.
    if(UNIX AND NOT APPLE)
        target_link_libraries(${crypto_lib} "-Wl,-z,relro,-z,now")
    endif()

    # Export only the JNI functions. JNIEXPORT marks them visible, everything
    # else in the library sources stays hidden. On Linux, a static libcrypto would
    # still export its symbols. CI links the shared one.
    set_target_properties(${crypto_lib} PROPERTIES C_VISIBILITY_PRESET hidden)
    # The static libcrypto linked on macOS brings its own visible symbols.
    # Keep only the JNI functions in the export table.
    if(APPLE)
        target_link_libraries(${crypto_lib} "-Wl,-exported_symbol,_Java_*")
    endif()
endforeach()

# Specify the directory where we want our final library written
set_target_properties(linkjacrypto
    PROPERTIES
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/target"
)
# The test library has the same file name, so that Java loads it in place of the
# released one. On Windows the DLL and the import library need their own folder
# too, or they overwrite the released files.
set_target_properties(linkjacrypto-failrand
    PROPERTIES
    OUTPUT_NAME linkjacrypto
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/target-failrand"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/target-failrand"
    ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/target-failrand"
)

# macOS universal library, e.g. -DLINKJA_OSX_ARCHITECTURES="arm64;x86_64".
# It needs an OpenSSL with every listed architecture (build-openssl-universal.sh).
# Only linkjacrypto gets these architectures. linkjacrypto-failrand and the C tests
# stay native (Homebrew cmocka has one architecture, and universal libcrypto.a
# holds the native slice).
if(APPLE AND LINKJA_OSX_ARCHITECTURES)
  set_target_properties(linkjacrypto PROPERTIES OSX_ARCHITECTURES "${LINKJA_OSX_ARCHITECTURES}")
  # Stop the build if the library lacks a listed architecture, e.g. when the
  # line above is lost and the library is silently arm64 only. The bad library
  # is deleted, so a second make does not treat it as up to date.
  add_custom_command(TARGET linkjacrypto POST_BUILD
    COMMAND sh -c "lipo \"$0\" -verify_arch \"$@\" || { echo \"error: $0 lacks an architecture in LINKJA_OSX_ARCHITECTURES ($*). It has: $(lipo -archs \"$0\")\" >&2; rm -f \"$0\"; exit 1; }"
      $<TARGET_FILE:linkjacrypto> ${LINKJA_OSX_ARCHITECTURES}
    VERBATIM)
endif()
