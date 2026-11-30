"""Verify opt-in package and QA/release isolation, without publishing APKs."""
import pathlib,re,sys,zipfile
root=pathlib.Path(sys.argv[1])
enabled=sys.argv[2]=="true"
with zipfile.ZipFile(root/"outputs/apk/debug/app-debug.apk") as z:
    names=sorted(n for n in z.namelist() if n.endswith("/libnegrodroid_disassembly.so"))
    expected=["lib/arm64-v8a/libnegrodroid_disassembly.so","lib/x86_64/libnegrodroid_disassembly.so"] if enabled else []
    assert names==expected,(names,expected)
    assert all(z.getinfo(n).file_size>0 for n in names)
for variant in ("qa","release"):
    configs=list((root/"generated/source/buildConfig"/variant).rglob("BuildConfig.java"))
    assert len(configs)==1,(variant,configs)
    assert re.search(r"\bboolean\s+NATIVE_DISASSEMBLY_ENABLED\s*=\s*false\s*;",configs[0].read_text())
    assert not list((root/"intermediates/merged_native_libs"/variant).rglob("libnegrodroid_disassembly.so"))
print("NDOP_ANDROID_PACKAGE_ISOLATION_PASS",enabled)
