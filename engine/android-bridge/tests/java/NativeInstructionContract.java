package com.readroid.app;
import java.util.Arrays;
public final class NativeInstructionContract {
    private static void check(boolean ok){if(!ok)throw new AssertionError("NDIM contract");}
    private static void invalid(Runnable r){try{r.run();throw new AssertionError("expected rejection");}catch(IllegalArgumentException|IllegalStateException expected){}}
    private static byte[] b(int... values){byte[] out=new byte[values.length];for(int i=0;i<values.length;i++)out[i]=(byte)values[i];return out;}
    public static void main(String[] args)throws Exception{
        System.load(args[0]);
        check(NativeInstructionBridge.abiVersion()==1);
        byte[][] inputs={b(0x90),b(0x90,0x0f),b(0,0xf0,0x20,0xe3),b(0,0xbf),b(0x1f,0x20,3,0xd5)};
        for(int arch=1;arch<=5;arch++){
            NativeInstructionBridge.Page p=NativeInstructionBridge.decode(inputs[arch-1],arch,0x1000);
            check(p.architecture==arch&&p.rows.size()==1&&p.rows.get(0).address==0x1000&&p.rows.get(0).family==1);
            check(p.stop==(arch==2?2:0));
        }
        NativeInstructionBridge.Page unknown=NativeInstructionBridge.decode(b(255,255,255,255),5,0);
        check(unknown.rows.get(0).family==0);
        NativeInstructionBridge.Page p=NativeInstructionBridge.decode(b(0x90),2,0);
        byte[] copy=p.rows.get(0).bytes();copy[0]=0;check(p.rows.get(0).bytes()[0]==(byte)0x90);
        try{p.rows.clear();throw new AssertionError("mutable rows");}catch(UnsupportedOperationException expected){}
        byte[] raw=b(78,68,73,77,1,2,0,0,1,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,1,1,0,144);
        check(NativeInstructionBridge.parse(raw,b(144),2,0).rows.size()==1);
        for(int offset:new int[]{0,4,5,6,7,8,12,16,24,25,27}){
            byte[] broken=raw.clone();broken[offset]^=(byte)0x80;
            invalid(()->NativeInstructionBridge.parse(broken,b(144),2,0));
        }
        for(int n=0;n<raw.length;n++){byte[] shortWire=Arrays.copyOf(raw,n);invalid(()->NativeInstructionBridge.parse(shortWire,b(144),2,0));}
        byte[] tail=Arrays.copyOf(raw,raw.length+1);invalid(()->NativeInstructionBridge.parse(tail,b(144),2,0));
        invalid(()->NativeInstructionBridge.decode(null,2,0));
        invalid(()->NativeInstructionBridge.decode(new byte[4097],2,0));
        invalid(()->NativeInstructionBridge.decode(b(144),0,0));
        invalid(()->NativeInstructionBridge.decode(b(144),2,-1L));
        invalid(()->NativeInstructionBridge.decode(b(0,0xf0),4,0));
        byte[] full=new byte[4096];Arrays.fill(full,(byte)144);
        check(NativeInstructionBridge.decode(full,2,0).rows.size()==4096);
        check(NativeInstructionBridge.decode(b(144),2,-2L).rows.get(0).address==-2L);
        java.util.concurrent.ExecutorService pool=java.util.concurrent.Executors.newFixedThreadPool(8);
        try{
            java.util.List<java.util.concurrent.Future<?>> jobs=new java.util.ArrayList<>();
            for(int i=0;i<256;i++){final long pc=i*16L;jobs.add(pool.submit(()->check(NativeInstructionBridge.decode(b(144,15),2,pc).rows.get(0).address==pc)));}
            for(java.util.concurrent.Future<?> job:jobs)job.get();
        }finally{pool.shutdownNow();}
        System.out.println("NDIM_V1_HOST_JNI_PASS five_modes unknown partial strict_parser immutable maximum unsigned_pc concurrent=256");
    }
}
