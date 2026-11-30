package com.readroid.app;

/** Explicit debug gate; no code execution or loading of inspected ELF bytes. */
final class NativeElfBackend {
    private NativeElfBackend(){}
    private static boolean ready,failed;
    private static synchronized void initialize(){
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED||failed)throw new IllegalStateException("Motor ELF indisponível");
        if(ready)return;
        try{
            System.loadLibrary("negrodroid_disassembly");
            if(NativeElfExplorerBridge.abiVersion()!=1||NativeInstructionBridge.abiVersion()!=1||NativeOperandBridge.abiVersion()!=1)
                throw new IllegalStateException("ABI incompatível");
            ready=true;
        }catch(LinkageError|SecurityException|IllegalStateException failure){
            failed=true;throw new IllegalStateException("Motor ELF indisponível",failure);
        }
    }
    static NativeElfExplorerBridge.Session open(byte[] snapshot){
        initialize();
        return NativeElfExplorerBridge.open(snapshot);
    }
}
