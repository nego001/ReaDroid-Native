package com.readroid.app;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.concurrent.*;
public final class NativeOperandContract {
    private static void check(boolean b){if(!b)throw new AssertionError("NDOP contract");}
    private static byte[] bytes(int... a){byte[] b=new byte[a.length];for(int i=0;i<a.length;i++)b[i]=(byte)a[i];return b;}
    private static NativeOperandBridge.Page page(int a,long pc,int... b){return NativeOperandBridge.decodeVerified(bytes(b),a,pc);}
    private static void reject(byte[] wire,byte[] input){
        try{NativeOperandBridge.parse(wire,input,2,0);throw new AssertionError("malformed wire accepted");}
        catch(IllegalStateException expected){}
    }
    public static void main(String[] args)throws Exception{
        System.load(args[0]);check(NativeOperandBridge.abiVersion()==1);
        check(page(1,0,0x90).rows.size()==1);
        check(page(2,0,0x90,0x0f).stop==2);
        check(page(3,0,0,0xf0,0x20,0xe3).rows.get(0).state==0);
        check(page(4,0,0x2a,0x21).rows.get(0).operands.get(0).tag==2);
        check(page(5,0,255,255,255,255).rows.get(0).state==1);
        check(page(2,0,0x62,0xf2,0x7d,0x4b,0x92,0x4c,0xa0,0x7f).rows.get(0).state==2);
        NativeOperandBridge.Page v=page(2,0,0x62,0x01,0x0c,0xc7,0x58,0xfd);
        check(v.rows.get(0).operands.get(0).tag==15);
        byte[] payload=v.rows.get(0).operands.get(0).payload();
        check(Arrays.equals(payload,bytes(31,0,2,2,7)));payload[0]=0;
        check(v.rows.get(0).operands.get(0).payload()[0]==31);
        try{v.rows.clear();throw new AssertionError("mutable page");}catch(UnsupportedOperationException expected){}
        try{v.rows.get(0).operands.clear();throw new AssertionError("mutable row");}catch(UnsupportedOperationException expected){}
        check(page(5,0,0xff,7,0,0xf1).rows.get(0).operands.get(0).tag==3);
        check(page(2,0,0x64,0x48,0x8b,0x43,0xf8).rows.get(0).operands.get(1).tag==5);
        byte[] nop=bytes(78,68,79,80,1,2,0,0,1,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0);
        check(NativeOperandBridge.parse(nop,bytes(0x90),2,0).rows.size()==1);
        for(int i=0;i<nop.length;i++)reject(Arrays.copyOf(nop,i),bytes(0x90));
        for(int i:new int[]{0,4,5,6,7,8,12,16,24,26,27,28,29}){
            byte[] bad=nop.clone();bad[i]=(byte)255;reject(bad,bytes(0x90));
        }
        reject(Arrays.copyOf(nop,nop.length+1),bytes(0x90));
        byte[] bad=Arrays.copyOf(nop,35);bad[28]=1;bad[30]=20;bad[31]=3;reject(bad,bytes(0x90));
        bad[30]=1;bad[34]=2;reject(bad,bytes(0x90));
        byte[] full=new byte[4096];Arrays.fill(full,(byte)0x90);
        check(NativeOperandBridge.decodeVerified(full,2,0).rows.size()==4096);
        check(page(2,-2L,0x90).rows.get(0).address==-2L);
        ExecutorService pool=Executors.newFixedThreadPool(8);
        try{
            ArrayList<Future<?>> work=new ArrayList<>();
            for(int worker=0;worker<8;worker++){
                final int w=worker;
                work.add(pool.submit(()->{for(int i=0;i<32;i++)check(page(2,w*4096L+i*16L,0x90,0x0f).consumed==1);}));
            }
            for(Future<?> f:work)f.get();
        }finally{pool.shutdownNow();}
        System.out.println("NDOP_V1_HOST_JNI_PASS five_modes strict_parser immutable cross_protocol max_page unsigned concurrent=256");
    }
}
