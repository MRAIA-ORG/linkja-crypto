# CMakeLists.txt : Top-level CMake project file, do global configuration
# and include sub-projects here.
#
cmake_minimum_required (VERSION 3.12)

# Lowest macOS the universal library runs on. The value and its source live
# in macos-deployment-target.txt, which build-openssl-universal.sh also reads,
# so the library and its OpenSSL agree. The default build links Homebrew
# OpenSSL, which is built for the macOS of the build Mac, so it keeps that
# minimum. It must be set before project(). Other platforms ignore it.
if(LINKJA_OSX_ARCHITECTURES)
  file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/macos-deployment-target.txt" LINKJA_MACOS_MIN LIMIT_COUNT 1 REGEX "^[0-9]")
  if(NOT LINKJA_MACOS_MIN)
    message(FATAL_ERROR "macos-deployment-target.txt has no macOS version")
  endif()
  if(NOT CMAKE_OSX_DEPLOYMENT_TARGET)
    set(CMAKE_OSX_DEPLOYMENT_TARGET "${LINKJA_MACOS_MIN}" CACHE STRING "Lowest macOS the library runs on" FORCE)
  endif()
endif()

project("linkja-crypto")

option(INCLUDE_SECRETS "Include the hashing secrets in the library" ON)

if(INCLUDE_SECRETS)
  add_definitions(-DINCLUDE_SECRETS)
  message(STATUS "INCLUDE_SECRETS")
else()
  add_definitions(-DEXCLUDE_SECRETS)
  message(STATUS "EXCLUDE_SECRETS")
endif()

find_package(Java REQUIRED)
set(JAVA_AWT_LIBRARY NotNeeded)
set(JAVA_JVM_LIBRARY NotNeeded)
find_package(JNI REQUIRED)
include(UseJava)
message(STATUS "Using Java ${Java_VERSION_STRING}")
message(STATUS "  - Java compiler ${Java_JAVAC_EXECUTABLE}")

# OpenSSL 3 comes from the system: Homebrew on macOS, libssl-dev on Linux,
# vcpkg on Windows. Point CMake at it with -DOPENSSL_ROOT_DIR=<prefix>.
# On macOS and Windows a static libcrypto keeps the built library
# self-contained to distribute. Linux links the distro's shared libcrypto.
if (APPLE OR WIN32)
	set(OPENSSL_USE_STATIC_LIBS TRUE)
endif()
find_package(OpenSSL 3 REQUIRED)
message(STATUS "Using OpenSSL ${OPENSSL_VERSION}: ${OPENSSL_CRYPTO_LIBRARY}")
# The code uses the OpenSSL 1.1.1 API (SHA256_*, RSA_*), which OpenSSL 3 marks
# deprecated. Declare that API level so -Werror does not fail on it.
add_definitions(-DOPENSSL_API_COMPAT=10101)

if (UNIX)
	SET(CMAKE_MODULE_PATH ${CMAKE_MODULE_PATH} "${CMAKE_SOURCE_DIR}/build/modules")
	find_package(CMOCKA QUIET)
endif()

project ("liblinkjacrypto")

include_directories(${CMAKE_CURRENT_SOURCE_DIR})
include_directories("${CMAKE_CURRENT_SOURCE_DIR}/src" "${CMAKE_CURRENT_BINARY_DIR}/src")
include_directories(${JNI_INCLUDE_DIRS})

# try to extract the version from the VERSION file
FILE(READ ${CMAKE_CURRENT_SOURCE_DIR}/VERSION VERSION)
SET(LC_VERSION ${VERSION})
# Make sure to strip trailing newline
string(REGEX REPLACE "\n$" "" LC_VERSION "${LC_VERSION}")
if(LC_VERSION STREQUAL "") # lookup failed
	set(LC_VERSION "unknown")
endif()
message(STATUS "Detected version: ${LC_VERSION}")
unset(VERSION)

# Include our actual source.
add_subdirectory ("src")

# Include our C unit tests. They need cmocka. Without it, build the library only.
if (UNIX AND CMOCKA_FOUND)
	enable_testing()
	add_subdirectory(src/test/c)
elseif (UNIX)
	message(STATUS "cmocka not found: skipping the C tests")
endif()
