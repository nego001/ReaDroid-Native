package com.readroid.app;

import java.io.*;
import java.util.zip.*;

/** Fully verified, bounded APK entry snapshot. No extraction or native loading of entry contents. */
final class ApkElfSnapshot {
    private ApkElfSnapshot(){}
    static byte[] read(File apk,String path)throws IOException{
        if(apk==null||path==null||path.isEmpty()||path.startsWith("/")||path.contains("\\")||path.contains("../")||path.equals("..")||path.endsWith("/.."))
            throw new IOException("Caminho inválido");
        try(ZipFile zip=new ZipFile(apk)){
            ZipEntry e=zip.getEntry(path);
            if(e==null||e.isDirectory()||e.getSize()<52||e.getSize()>NativeElfExplorerBridge.MAX_INPUT)
                throw new IOException("ELF fora do limite experimental de 8 MiB");
            byte[] data=new byte[(int)e.getSize()];
            CRC32 crc=new CRC32();
            try(InputStream in=zip.getInputStream(e)){
                int at=0;
                while(at<data.length){
                    if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();
                    int n=in.read(data,at,Math.min(65536,data.length-at));
                    if(n<=0)throw new IOException("Entrada incompleta");
                    crc.update(data,at,n);at+=n;
                }
                if(in.read()!=-1||crc.getValue()!=e.getCrc())throw new IOException("CRC inválido");
            }
            if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();
            if(data[0]!=0x7f||data[1]!='E'||data[2]!='L'||data[3]!='F')throw new IOException("Entrada não ELF");
            int header=data[4]==1?52:data[4]==2?64:Integer.MAX_VALUE;
            if(data.length<header)throw new IOException("Cabeçalho ELF inválido ou incompleto");
            return data;
        }
    }
}
