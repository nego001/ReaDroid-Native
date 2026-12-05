#!/usr/bin/env bash
set -euo pipefail
api=${1:?Android API required}
case "$api" in 29|35) ;; *) exit 2;; esac
: "${NATIVE_HEX_DIR:?native Hex library directory required}"
testclasses=com.readroid.app.NativeHexSessionInstrumentedTest,com.readroid.app.NativeHexIntegrationInstrumentedTest,com.readroid.app.ApkHexPreviewInstrumentedTest
mkdir -p hex-ci-diagnostics
phase=default-initial
trap 'status=$?; if [ "$status" -ne 0 ]; then printf "%s\n" "$phase" > hex-ci-diagnostics/failed-phase.txt || true; timeout 15s adb logcat -d -t 2500 > hex-ci-diagnostics/logcat.txt 2>&1 || true; fi; exit "$status"' EXIT
for phase in default-initial native-opt-in default-restored; do
  echo "HEX_CI_PHASE=$phase"
  if [ "$phase" = native-opt-in ]; then
    gradle --no-daemon :app:connectedDebugAndroidTest "-PnegrodroidNativeHexDir=$NATIVE_HEX_DIR" -Pandroid.testInstrumentationRunnerArguments.nativeHexExpected=true "-Pandroid.testInstrumentationRunnerArguments.class=$testclasses"
    python3 engine/android-bridge/android/verify_debug_apk.py app/build/outputs/apk/debug/app-debug.apk true
  else
    gradle --no-daemon :app:connectedDebugAndroidTest -Pandroid.testInstrumentationRunnerArguments.nativeHexExpected=false "-Pandroid.testInstrumentationRunnerArguments.class=$testclasses"
    python3 engine/android-bridge/android/verify_debug_apk.py app/build/outputs/apk/debug/app-debug.apk false
  fi
  if [ "$phase" != default-restored ]; then
    adb shell am force-stop com.readroid.app
  fi
done
echo "U2_6_DEFAULT_NATIVE_DEFAULT_PASS api=$api"
