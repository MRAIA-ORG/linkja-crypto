#!/bin/bash
set -eu

# Because maven and cmake can run at different times and clobber the target
# directory, we need to make an explicit check that the dylib exists.  If not,
# we will build it quick
if [[ "${OSTYPE:-}" == "darwin"* ]]; then
  if [ ! -f "./target/liblinkjacrypto.dylib" ]; then
    make clean
    make
  fi
fi

# Run the C unit tests
ctest -V --no-tests=error

# Run the simple Java integration test
JAVA_HOME=${JAVA_HOME:-$(/usr/libexec/java_home)}
export JAVA_HOME

shopt -s nullglob
jars=(./target/linkja-crypto-*.jar)
if [ "${#jars[@]}" -ne 1 ]; then
  echo "Expected exactly one jar matching ./target/linkja-crypto-*.jar, found ${#jars[@]}" >&2
  exit 1
fi
jar="${jars[0]}"

# Compile our simple test program
mkdir -p ./target/test-classes
"$JAVA_HOME/bin/javac" -cp "$jar" -d ./target/test-classes ./src/test/java/Test.java

# Run the test program, ensuring that we specify where our Java library exists,
# as well as the path where the dylib exists (both in ./target)
"$JAVA_HOME/bin/java" -cp "$jar:./target/test-classes" -Djava.library.path=./target Test
