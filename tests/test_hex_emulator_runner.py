"""Host-only Hex runner tests: subprocess stubs, no emulator or APK required."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "engine/android-bridge/android/test-hex-emulator.sh"
WORKFLOW = ROOT / ".github/workflows/android-hex-integration.yml"
CLASSES = "com.readroid.app.NativeHexSessionInstrumentedTest,com.readroid.app.NativeHexIntegrationInstrumentedTest,com.readroid.app.ApkHexPreviewInstrumentedTest"
PHASES = ["default-initial", "native-opt-in", "default-restored"]
STUB = """
import json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
log = pathlib.Path(os.environ["CALLS"])
calls = json.loads(log.read_text()) if log.exists() else []
calls.append([name, *args])
log.write_text(json.dumps(calls))
if name == "adb" and args[:1] == ["logcat"]:
    print("synthetic diagnostic")
    sys.exit(int(os.environ["DIAGNOSTIC_EXIT"]))
if len(calls) == int(os.environ["FAIL_AT"]):
    sys.exit(37)
"""

class HexRunnerTests(unittest.TestCase):
    def run_case(self, api="29", fail_at=0, diagnostic_exit=0, native=True):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for name in ("gradle", "adb", "python3"):
                stub = bin_dir / name
                stub.write_text("#!" + sys.executable + "\n" + STUB, encoding="utf-8")
                stub.chmod(0o755)
            env = dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ["PATH"],
                       CALLS=str(root / "calls.json"), FAIL_AT=str(fail_at),
                       DIAGNOSTIC_EXIT=str(diagnostic_exit))
            env.pop("NATIVE_HEX_DIR", None)
            if native:
                env["NATIVE_HEX_DIR"] = "/synthetic/native libs"
            result = subprocess.run(["bash", str(RUNNER), api], cwd=root, env=env,
                                    capture_output=True, text=True, timeout=30)
            calls = json.loads((root / "calls.json").read_text()) if (root / "calls.json").exists() else []
            diagnostic = root / "hex-ci-diagnostics"
            phase = diagnostic / "failed-phase.txt"
            log = diagnostic / "logcat.txt"
            return result, calls, phase.read_text().strip() if phase.exists() else None, log.read_text() if log.exists() else None

    def expected_calls(self):
        calls = []
        for phase in PHASES:
            native = phase == "native-opt-in"
            expected = str(native).lower()
            gradle = ["gradle", "--no-daemon", ":app:connectedDebugAndroidTest"]
            if native:
                gradle.append("-PnegrodroidNativeHexDir=/synthetic/native libs")
            gradle += ["-Pandroid.testInstrumentationRunnerArguments.nativeHexExpected=" + expected,
                       "-Pandroid.testInstrumentationRunnerArguments.class=" + CLASSES]
            calls += [gradle, ["python3", "engine/android-bridge/android/verify_debug_apk.py",
                               "app/build/outputs/apk/debug/app-debug.apk", expected]]
            if phase != "default-restored":
                calls.append(["adb", "shell", "am", "force-stop", "com.readroid.app"])
        return calls

    def test_success_both_apis(self):
        for api in ("29", "35"):
            with self.subTest(api=api):
                result, calls, phase, log = self.run_case(api)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls, self.expected_calls())
                self.assertEqual(result.stdout.splitlines(), ["HEX_CI_PHASE=" + p for p in PHASES] +
                                 ["U2_6_DEFAULT_NATIVE_DEFAULT_PASS api=" + api])
                self.assertIsNone(phase)
                self.assertIsNone(log)

    def test_each_command_failure_stops_and_records_phase(self):
        expected = self.expected_calls()
        for index, phase in enumerate([PHASES[0]] * 3 + [PHASES[1]] * 3 + [PHASES[2]] * 2, 1):
            with self.subTest(command=index):
                result, calls, actual_phase, log = self.run_case(fail_at=index)
                self.assertEqual(result.returncode, 37)
                self.assertEqual(actual_phase, phase)
                self.assertEqual(calls, expected[:index] + [["adb", "logcat", "-d", "-t", "2500"]])
                self.assertIn("synthetic diagnostic", log)
                self.assertNotIn("U2_6_DEFAULT_NATIVE_DEFAULT_PASS", result.stdout)

    def test_diagnostic_failure_preserves_original_status(self):
        result, calls, phase, log = self.run_case(fail_at=4, diagnostic_exit=9)
        self.assertEqual(result.returncode, 37)
        self.assertEqual(phase, "native-opt-in")
        self.assertEqual(calls[-1], ["adb", "logcat", "-d", "-t", "2500"])
        self.assertNotIn("U2_6_DEFAULT_NATIVE_DEFAULT_PASS", result.stdout)

    def test_invalid_api_stops_before_commands(self):
        result, calls, phase, log = self.run_case(api="34")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(calls, [])

    def test_missing_native_directory_stops_before_commands(self):
        result, calls, phase, log = self.run_case(native=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, [])

    def test_workflow_calls_single_shell_and_checks_contract(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        scripts = [line.strip() for line in source.splitlines() if line.strip().startswith("script:")]
        self.assertEqual(scripts, ["script: bash engine/android-bridge/android/test-hex-emulator.sh \x24{{ matrix.api }}"])
        self.assertIn("run: python3 tests/test_hex_emulator_runner.py", source)
        subprocess.run(["bash", "-n", str(RUNNER)], check=True, timeout=5)

if __name__ == "__main__":
    unittest.main(verbosity=2)
