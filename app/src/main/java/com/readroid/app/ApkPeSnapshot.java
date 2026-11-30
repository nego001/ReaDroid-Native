package com.readroid.app;
import java.io.*;
/** Read-only CRC-verified PE snapshot. Structural validation belongs to native core. */
final class ApkPeSnapshot {
    private ApkPeSnapshot(){}
    static byte[] read(File apk,String path)throws IOException{
        byte[] data=ApkElfSnapshot.readVerified(apk,path,64);
        if(data[0]!='M'||data[1]!='Z')throw new IOException("Entrada não PE");
        return data;
    }
}
