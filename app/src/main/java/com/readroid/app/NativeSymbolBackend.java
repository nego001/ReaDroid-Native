package com.readroid.app;
/** Debug-only symbol inspection; reads a verified entry without extracting it. */
final class NativeSymbolBackend {
    private NativeSymbolBackend(){}
    private static boolean ready,failed;
    private static synchronized void initialize(){
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED||failed)throw new IllegalStateException("Motor de símbolos indisponível");
        if(ready)return;
        try{
            System.loadLibrary("negrodroid_disassembly");
            if(NativeSymbolBridge.abiVersion()!=1||NativeExecutableBridge.abiVersion()!=1||
                NativeInstructionBridge.abiVersion()!=1||NativeOperandBridge.abiVersion()!=1)
                throw new IllegalStateException("ABI incompatível");
            ready=true;
        }catch(LinkageError|SecurityException|IllegalStateException e){
            failed=true;throw new IllegalStateException("Motor de símbolos indisponível",e);
        }
    }
    static NativeSymbolBridge.Session openEntry(java.io.File apk,String path)throws java.io.IOException{
        initialize();
        byte[] input=ApkElfSnapshot.readVerified(apk,path,52);
        if(Thread.currentThread().isInterrupted())throw new java.io.InterruptedIOException();
        return NativeSymbolBridge.openOwned(input);
    }
}
