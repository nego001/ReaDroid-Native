#!/usr/bin/env bash
set -eu
api=${1:?Android API required}
case "$api" in 29|35) ;; *) exit 2;; esac
mkdir -p f1-ci-diagnostics
phase=fixture-build
trap 'status=$?; if [ "$status" -ne 0 ]; then
  printf "%s\n" "$phase" > f1-ci-diagnostics/failed-phase.txt
  timeout 15s adb logcat -d -t 5000 > f1-ci-diagnostics/logcat.txt 2>&1 || true
  timeout 10s adb shell dumpsys window > f1-ci-diagnostics/window.txt 2>&1 || true
  timeout 10s adb shell dumpsys power > f1-ci-diagnostics/power.txt 2>&1 || true
  timeout 10s adb shell dumpsys activity activities > f1-ci-diagnostics/activities.txt 2>&1 || true
  timeout 10s adb logcat -d -s F1UiContract:E HexUiContract:E > f1-ci-diagnostics/ui-contract.txt 2>&1 || true
  printf "F1_FAILED_PHASE=%s\n" "$phase"
  printf "F1_UI_FAILURE_STAGES\n"
  grep -E "Missing UI stage:|package=.*interactive=.*keyguardLocked=" f1-ci-diagnostics/ui-contract.txt | head -c 16000 || true
  printf "\nF1_WINDOW_STATE\n"
  grep -E "mCurrentFocus|mFocusedApp|mShowingLockscreen|mDreamingLockscreen|isKeyguardShowing" f1-ci-diagnostics/window.txt | head -c 8000 || true
  printf "\nF1_POWER_STATE\n"
  grep -E "mWakefulness=|mInteractive=|Display Power:|state=OFF|state=ON" f1-ci-diagnostics/power.txt | head -c 8000 || true
  printf "\nF1_ACTIVITY_STATE\n"
  grep -E "mResumedActivity|topResumedActivity" f1-ci-diagnostics/activities.txt | head -c 8000 || true
  printf "\nF1_UI_HIERARCHY_FIRST\n"
  head -c 32000 f1-ci-diagnostics/ui-contract.txt || true
  printf "\nF1_UI_HIERARCHY_LAST\n"
  tail -c 16000 f1-ci-diagnostics/ui-contract.txt || true
  printf "\nF1_DIAGNOSTICS_END\n"
fi; exit "$status"' EXIT
# Separate disposable Android application: own UID and remote provider.
gradle --no-daemon :f130fixture:assembleDebug
adb install -r f130fixture/build/outputs/apk/debug/f130fixture-debug.apk
phase=instrumentation
gradle --no-daemon :app:connectedDebugAndroidTest -Pandroid.testInstrumentationRunnerArguments.f149DisposableVault=true -Pandroid.testInstrumentationRunnerArguments.nativeHexExpected=false -Pandroid.testInstrumentationRunnerArguments.class=com.readroid.app.NativeHexSessionInstrumentedTest,com.readroid.app.NativeHexIntegrationInstrumentedTest,com.readroid.app.ApkHexPreviewInstrumentedTest,com.readroid.app.ApkImagePreviewInstrumentedTest,com.readroid.app.EditPlanStateInstrumentedTest,com.readroid.app.RecoveryVaultInstrumentedTest,com.readroid.app.F133RecoverySpaceConcurrencyInstrumentedTest,com.readroid.app.F134RecoveryStageIntegrityInstrumentedTest,com.readroid.app.F135StageVerificationInstrumentedTest,com.readroid.app.F136PreMoveRaceInstrumentedTest,com.readroid.app.F137DescriptorPinnedStageInstrumentedTest,com.readroid.app.F138DirectoryCommitInstrumentedTest,com.readroid.app.F139PostMoveBoundaryInstrumentedTest,com.readroid.app.F140PostSyncIntegrityInstrumentedTest,com.readroid.app.F141FinalReadInstrumentedTest,com.readroid.app.F142PostAttestationInstrumentedTest,com.readroid.app.F143RecoverySaveBindingInstrumentedTest,com.readroid.app.F144RecoverySourceBindingInstrumentedTest,com.readroid.app.F145PostCommitSourceInstrumentedTest,com.readroid.app.F146RecoveryAcknowledgementInstrumentedTest,com.readroid.app.F147RecoveryRestoreConsentInstrumentedTest,com.readroid.app.F149RecoveryDialogInstrumentedTest,com.readroid.app.RecoveryResumeGateInstrumentedTest,com.readroid.app.ProjectRecreationInstrumentedTest,com.readroid.app.ApkImportPreflightInstrumentedTest,com.readroid.app.ApkImportStagingInstrumentedTest,com.readroid.app.ImportConcurrencyInstrumentedTest,com.readroid.app.ImportWorkerLaneInstrumentedTest,com.readroid.app.ImportActivityScopeInstrumentedTest,com.readroid.app.ImportCrashJanitorInstrumentedTest,com.readroid.app.ApkZipIntegrityInstrumentedTest,com.readroid.app.ApkCacheAdmissionInstrumentedTest,com.readroid.app.SavedProjectResumeInstrumentedTest,com.readroid.app.F129RealProviderInstrumentedTest,com.readroid.app.F130ProviderDeathInstrumentedTest,com.readroid.app.ImportCacheAuditInstrumentedTest,com.readroid.app.ApkRebuilderInstrumentedTest,com.readroid.app.RebuildTempJanitorInstrumentedTest,com.readroid.app.RebuildStorageBudgetInstrumentedTest,com.readroid.app.SafExportVerifierInstrumentedTest,com.readroid.app.ExportSessionGuardInstrumentedTest
echo "F1_FUNCTIONAL_REGRESSIONS_PASS api=$api"
# F1.27: host-driven real app process termination; run AFTER
# the normal in-process instrumentation has finished.
phase=f127
bash tests/f127_android_process_death.sh
echo "F127_REAL_FORCE_STOP_PASS api=$api"
# F1.28: real system DocumentsUI read grant + cold-process revocation.
# Independent test sessions prevent an in-process mock result.
phase=f128
bash tests/f128_real_saf_grant.sh
echo "F128_REAL_SAF_PERMISSION_PASS api=$api"
# F1.30: deliberately terminate the fixture provider from ADB
# AFTER all instrumentation sessions have exited.
phase=f130
bash tests/f130_external_provider_death.sh
echo "F130_EXTERNAL_PROVIDER_DEATH_PASS api=$api"
# F1.32: real process kill after a synced encrypted stage and
# before RecoveryVault atomically replaces a prior checkpoint.
phase=f132
bash tests/f132_checkpoint_process_death.sh
echo "F132_CHECKPOINT_ATOMIC_CRASH_PASS api=$api"
# F1.35: host-driven process termination while the AES-GCM
# stage integrity verifier has bytes left to read.
phase=f135
bash tests/f135_verifier_process_death.sh
echo "F135_VERIFIER_PROCESS_DEATH_PASS api=$api"
# F1.39: post-rename process termination before directory fsync.
phase=f139
bash tests/f139_postrename_process_death.sh
echo "F139_POSTRENAME_PROCESS_DEATH_PASS api=$api"
# F1.40: terminate app AFTER directory fsync, before final attestation.
phase=f140
bash tests/f140_postsync_process_death.sh
echo "F140_POSTSYNC_PROCESS_DEATH_PASS api=$api"
# F1.41: kill the process DURING the post-fsync final ciphertext read.
phase=f141
bash tests/f141_final_read_process_death.sh
echo "F141_FINAL_READ_PROCESS_DEATH_PASS api=$api"
# F1.42: full attestation completed, but save() not returned.
phase=f142
bash tests/f142_post_attestation_process_death.sh
echo "F142_POST_ATTESTATION_PROCESS_DEATH_PASS api=$api"

