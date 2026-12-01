package com.readroid.app;
/** Raw NDIR transport. Strict typed response parsing belongs to the next layer. */
final class NativeIrBridge {
    private NativeIrBridge(){}
    static native int abiVersion();
    static native byte[] nativePage(byte[] input,int arch,long pc,int mode,int owner,int start,int limit);
    static final class BudgetExceeded extends IllegalStateException {
        BudgetExceeded(String message){super(message);}
    }
}
