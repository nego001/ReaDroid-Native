package com.readroid.app;

/** Explicit debug gate; no code execution or loading of inspected PE bytes. */
final class NativePeBackend {
    private NativePeBackend(){}
    private static boolean ready,failed;
    private static synchronized void initialize(){
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED||failed)throw new IllegalStateException("Motor PE indisponível");
        if(ready)return;
        try{
            System.loadLibrary("negrodroid_disassembly");
            if(NativePeExplorerBridge.abiVersion()!=1||NativeInstructionBridge.abiVersion()!=1||NativeOperandBridge.abiVersion()!=1)
                throw new IllegalStateException("ABI incompatível");
            ready=true;
        }catch(LinkageError|SecurityException|IllegalStateException failure){
            failed=true;throw new IllegalStateException("Motor PE indisponível",failure);
        }
    }
    static NativePeExplorerBridge.Session open(byte[] snapshot){
        initialize();
        return NativePeExplorerBridge.open(snapshot);
    }
}
