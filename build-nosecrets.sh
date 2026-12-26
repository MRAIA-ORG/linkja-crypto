#!/bin/bash
set -e

JAVA_HOME=${JAVA_HOME:-$(/usr/libexec/java_home)}
export JAVA_HOME
# CMake reads OPENSSL_ROOT_DIR from the environment to find OpenSSL 3.
OPENSSL_ROOT_DIR=${OPENSSL_ROOT_DIR:-$(brew --prefix openssl@3)}
export OPENSSL_ROOT_DIR

# Clean up previous CMake cache
rm -f CMakeCache.txt

# Create the JNI header file without leaving .class files in src/main/java/
mkdir -p ./target/classes
"$JAVA_HOME/bin/javac" -h ./src/include -d ./target/classes ./src/main/java/AesResult.java ./src/main/java/RsaResult.java ./src/main/java/Library.java

# Ensure cmake targets are updated. Arguments go to cmake, e.g.
# ./build-nosecrets.sh -DLINKJA_OSX_ARCHITECTURES="arm64;x86_64"
cmake . -DCMAKE_BUILD_TYPE=Release -DINCLUDE_SECRETS=OFF "$@"

mvn clean package

make clean
make
