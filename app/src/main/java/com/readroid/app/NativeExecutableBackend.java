package com.readroid.app;

/** Explicit debug gate; no code execution or loading of inspected PE bytes. */
final class NativeExecutableBackend {
    private NativeExecutableBackend(){}
    private static boolean ready,failed;
    private static synchronized void initialize(){
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED||failed)throw new IllegalStateException("Motor de executáveis indisponível");
        if(ready)return;
        try{
            System.loadLibrary("negrodroid_disassembly");
            if(NativeExecutableBridge.abiVersion()!=1||NativeInstructionBridge.abiVersion()!=1||NativeOperandBridge.abiVersion()!=1)
                throw new IllegalStateException("ABI incompatível");
            ready=true;
        }catch(LinkageError|SecurityException|IllegalStateException failure){
            failed=true;throw new IllegalStateException("Motor de executáveis indisponível",failure);
        }
    }
    static NativeExecutableBridge.Session openEntry(java.io.File apk,String path)throws java.io.IOException{
        initialize();
        // The fresh CRC-verified array has no external alias; transfer ownership.
        byte[] snapshot=ApkElfSnapshot.readVerified(apk,path,52);
        if(Thread.currentThread().isInterrupted())throw new java.io.InterruptedIOException();
        return NativeExecutableBridge.openOwned(snapshot);
    }
    static NativeExecutableBridge.Session open(byte[] snapshot){
        initialize();
        return NativeExecutableBridge.open(snapshot);
    }
}
