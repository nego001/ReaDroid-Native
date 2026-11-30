#!/usr/bin/env bash
# Run after locked release build of the Rust bridge. Host only.
set -euo pipefail
root="$(cd "$(dirname "$0")/../../.." && pwd)"
bridge="$root/engine/android-bridge"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/classes" "$work/headers"
javac -encoding UTF-8 -h "$work/headers" -d "$work/classes" \
  "$bridge/java/com/readroid/app/NativeInstructionBridge.java" \
  "$bridge/tests/java/NativeInstructionContract.java"
cc -std=c11 -Wall -Wextra -Werror -fPIC -shared \
  -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux" -I"$work/headers" \
  "$bridge/src/jni_instruction.c" "$bridge/target/release/libnegrodroid_jni_bridge.a" \
  -ldl -lpthread -lm -o "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.NativeInstructionContract "$work/libnegrodroid_instruction_lab.so"
