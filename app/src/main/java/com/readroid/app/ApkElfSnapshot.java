package com.readroid.app;

import java.io.*;
import java.util.zip.*;

/** Fully verified, bounded APK entry snapshot. No extraction or native loading of entry contents. */
final class ApkElfSnapshot {
    private ApkElfSnapshot(){}
    // The wire ceiling is not a promise that every Android heap can hold it.
    // Keep most of the managed heap available for UI, prior sessions and decoder results.
    static int snapshotLimit(long heapMax){
        if(heapMax<=0)throw new IllegalArgumentException("heap limit");
        return (int)Math.min((long)NativeElfExplorerBridge.MAX_INPUT,heapMax/8);
    }
    static int snapshotLimit(){return snapshotLimit(Runtime.getRuntime().maxMemory());}
    static byte[] read(File apk,String path)throws IOException{
        byte[] data=readVerified(apk,path,52);
        if(data[0]!=0x7f||data[1]!='E'||data[2]!='L'||data[3]!='F')throw new IOException("Entrada não ELF");
        int header=data[4]==1?52:data[4]==2?64:Integer.MAX_VALUE;
        if(data.length<header)throw new IOException("Cabeçalho ELF inválido ou incompleto");
        return data;
    }
    static byte[] readVerified(File apk,String path,int minimum)throws IOException{
        if(apk==null||path==null||path.isEmpty()||path.startsWith("/")||path.contains("\\")||path.contains("../")||path.equals("..")||path.endsWith("/.."))
            throw new IOException("Caminho inválido");
        try(ZipFile zip=new ZipFile(apk)){
            // Reject ambiguous duplicate names instead of trusting ZipFile's selection.
            ZipEntry e=null;
            java.util.Enumeration<? extends ZipEntry> entries=zip.entries();
            while(entries.hasMoreElements()){
                if(Thread.currentThread().isInterrupted())throw new InterruptedIOException();
                ZipEntry candidate=entries.nextElement();
                if(path.equals(candidate.getName())){
                    if(e!=null)throw new IOException("Entrada duplicada");
                    e=candidate;
                }
            }
            if(e==null||e.isDirectory()||e.getSize()<minimum||e.getSize()>NativeElfExplorerBridge.MAX_INPUT)
                throw new IOException("Entrada fora do limite experimental de 8 MiB");
            if(e.getSize()>snapshotLimit())
                throw new IOException("Entrada acima do orçamento de memória deste dispositivo");
            byte[] data;
            try{data=new byte[(int)e.getSize()];}
            catch(OutOfMemoryError exhausted){throw new IOException("Memória insuficiente para a entrada",exhausted);}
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
            return data;
        }
    }
}
