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
  "$bridge/tests/java/NativeInstructionContract.java" \
  "$bridge/java/com/readroid/app/DisassemblyViewerModel.java" \
  "$bridge/tests/java/DisassemblyViewerContract.java" \
  "$bridge/java/com/readroid/app/NativeOperandBridge.java" \
  "$bridge/tests/java/NativeOperandContract.java" \
  "$bridge/java/com/readroid/app/OperandPresentation.java" \
  "$bridge/java/com/readroid/app/InteractiveDisassemblyModel.java" \
  "$bridge/tests/java/InteractiveDisassemblyContract.java" \
  "$bridge/java/com/readroid/app/InstructionSearchModel.java" \
  "$bridge/tests/java/InstructionSearchContract.java" \
  "$bridge/java/com/readroid/app/NativeElfExplorerBridge.java" \
  "$bridge/tests/java/NativeElfExplorerContract.java" \
  "$bridge/java/com/readroid/app/NativePeExplorerBridge.java" \
  "$bridge/tests/java/NativePeExplorerContract.java" \
  "$bridge/java/com/readroid/app/NativeExecutableBridge.java" \
  "$bridge/tests/java/NativeExecutableContract.java" \
  "$bridge/java/com/readroid/app/ExecutablePagination.java" \
  "$bridge/tests/java/ExecutablePaginationContract.java" \
  "$bridge/java/com/readroid/app/CrossWindowInstructionSearch.java" \
  "$bridge/tests/java/CrossWindowSearchContract.java" \
  "$bridge/java/com/readroid/app/NativeSymbolBridge.java" \
  "$bridge/tests/java/NativeSymbolContract.java" \
  "$bridge/java/com/readroid/app/NativeControlFlowBridge.java" \
  "$bridge/tests/java/NativeControlFlowContract.java" \
  "$bridge/java/com/readroid/app/GraphViewport.java" \
  "$bridge/tests/java/GraphViewportContract.java" \
  "$bridge/java/com/readroid/app/NativeReferenceBridge.java" \
  "$bridge/tests/java/NativeReferenceContract.java" \
  "$bridge/java/com/readroid/app/NativeFunctionBridge.java" \
  "$bridge/tests/java/NativeFunctionContract.java" \
  "$bridge/java/com/readroid/app/NativeDataFlowBridge.java" \
  "$bridge/tests/java/NativeDataFlowContract.java" \
  "$bridge/java/com/readroid/app/NativeIrBridge.java" \
  "$bridge/tests/java/NativeIrTransportContract.java" \
  "$bridge/tests/java/NativeIrParserContract.java" \
  "$bridge/java/com/readroid/app/IrNavigation.java" \
  "$bridge/tests/java/NativeIrNavigationContract.java"
cc -std=c11 -Wall -Wextra -Werror -fPIC -shared \
  -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux" -I"$work/headers" \
  "$bridge/src/jni_instruction.c" "$bridge/src/jni_operands.c" "$bridge/src/jni_elf_explorer.c" "$bridge/src/jni_pe_explorer.c" "$bridge/src/jni_unified_executable.c" "$bridge/src/jni_symbol_navigation.c" "$bridge/src/jni_control_flow.c" "$bridge/src/jni_cross_reference.c" "$bridge/src/jni_function_metadata.c" "$bridge/src/jni_data_flow.c" "$bridge/src/jni_ir.c" "$bridge/target/release/libnegrodroid_jni_bridge.a" \
  -ldl -lpthread -lm -o "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.NativeInstructionContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.DisassemblyViewerContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.NativeOperandContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.InteractiveDisassemblyContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.InstructionSearchContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.NativeElfExplorerContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.NativePeExplorerContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.NativeExecutableContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.ExecutablePaginationContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.CrossWindowSearchContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.NativeSymbolContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.NativeControlFlowContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.GraphViewportContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.NativeReferenceContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.NativeFunctionContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.NativeDataFlowContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.NativeIrTransportContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.NativeIrParserContract "$work/libnegrodroid_instruction_lab.so"
java -Xcheck:jni -cp "$work/classes" com.readroid.app.NativeIrNavigationContract "$work/libnegrodroid_instruction_lab.so"
# Ensure presentation names never drift from the frozen Rust registry.
python3 - "$root" <<'PY'
import pathlib, re, sys
root = pathlib.Path(sys.argv[1])
rust = (root / "engine/core/src/instruction_metadata.rs").read_text()
java = (root / "engine/android-bridge/java/com/readroid/app/DisassemblyViewerModel.java").read_text()
section = rust.split("pub fn family_name", 1)[1].split("fn x86_family", 1)[0]
blocks = re.findall(r"Architecture::(?:X86\|Architecture::X64|A32|Thumb|A64)=>match id\{(.*?)_=>None", section, re.S)
expected = []
for index, block in enumerate(blocks):
    values = {int(i): name for i, name in re.findall(r'(\d+)=>Some\("([^"]+)"\)', block)}
    if index == 0:
        values[0] = ""
    expected.append([values[i] for i in range(len(values))])
registry = java.split("String[][] FAMILIES = {", 1)[1].split("};", 1)[0]
actual = [re.findall(r'"([^"]*)"', line) for line in registry.splitlines() if line.strip().startswith("{")]
assert len(expected) == 4 and actual == expected, "NDIM family registry drift"
print("NDIM_VIEWER_REGISTRY_PARITY_PASS")
PY
