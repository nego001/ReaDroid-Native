#!/usr/bin/env bash
set -euo pipefail
testclass=com.readroid.app.NativeDisassemblyInstrumentedTest
mkdir -p disassembly-ci-diagnostics
phase=initial
trap 'status=$?; if [ "$status" -ne 0 ]; then printf "%s\n" "$phase" > disassembly-ci-diagnostics/failed-phase.txt; adb logcat -d -t 2500 > disassembly-ci-diagnostics/logcat.txt 2>&1 || true; fi; exit "$status"' EXIT
for phase in default-initial native-opt-in default-restored; do
  echo "NDOP_ANDROID_PHASE=$phase"
  if [ "$phase" = native-opt-in ]; then
    gradle --no-daemon :app:connectedDebugAndroidTest "-PnegrodroidNativeDisassemblyDir=$NATIVE_DISASSEMBLY_DIR" -Pandroid.testInstrumentationRunnerArguments.nativeDisassemblyExpected=true "-Pandroid.testInstrumentationRunnerArguments.class=$testclass"
    python3 engine/android-bridge/android/verify_disassembly_package.py app/build true
    adb logcat -d -s 'NegroDroidPerf:I' '*:S' | grep 'NDUC_ANDROID_PERF_SAMPLE' | tee "disassembly-ci-diagnostics/universal-performance-api-${1}.txt"
  else
    gradle --no-daemon :app:connectedDebugAndroidTest -Pandroid.testInstrumentationRunnerArguments.nativeDisassemblyExpected=false "-Pandroid.testInstrumentationRunnerArguments.class=$testclass"
    python3 engine/android-bridge/android/verify_disassembly_package.py app/build false
  fi
  adb shell am force-stop com.readroid.app
done
echo "NDOP_ANDROID_DEFAULT_NATIVE_DEFAULT_PASS api=${1:?missing API}"
