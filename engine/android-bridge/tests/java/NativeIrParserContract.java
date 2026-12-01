package com.readroid.app;
import java.util.Arrays;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
public final class NativeIrParserContract {
    private static void check(boolean b){if(!b)throw new AssertionError("NDIR parser");}
    private static void bad(Runnable r){try{r.run();throw new AssertionError("invalid NDIR accepted");}catch(IllegalStateException expected){}}
    private static byte[] setInt(byte[] bytes,int at,int value){
        byte[] copy=bytes.clone();ByteBuffer.wrap(copy).order(ByteOrder.LITTLE_ENDIAN).putInt(at,value);return copy;
    }
    private static NativeIrBridge.Page parse(byte[] bytes,int mode,int owner,int start,int limit){
        return NativeIrBridge.parse(bytes,8,2,0x1000,mode,owner,start,limit);
    }
    public static void main(String[] args){
        System.load(args[0]);
        byte[] raw={(byte)0xb8,42,0,0,0,0x48,(byte)0x89,(byte)0xc1};
        NativeIrBridge.Session s=NativeIrBridge.open(raw,2,0x1000);
        for(int mode=1;mode<=8;mode++){
            NativeIrBridge.Page p=s.page(mode,0,0,128);
            check(p.rows==2&&p.mode==mode&&p.pc==0x1000&&p.requested==8);
        }
        NativeIrBridge.Page p=s.page(1,0,0,1);
        check(p.next.getAsInt()==1&&p.records.size()==1);
        check(!s.page(1,0,1,1).next.isPresent());
        check(s.page(1,0,2,1).records.isEmpty());
        int id=p.records.get(0).field(3);
        NativeIrBridge.Record fact=s.page(8,0,id,1).records.get(0);
        check(fact.word(0)==-1L&&fact.word(1)==42);
        NativeIrBridge.Record literal=s.page(5,0,0,1).records.get(0);
        byte[] copy=literal.payload();copy[0]=0;check(literal.payload()[0]==42);
        try{p.records.clear();throw new AssertionError("mutable records");}catch(UnsupportedOperationException expected){}
        byte[] packet=NativeIrBridge.nativePage(raw,2,0x1000,1,0,0,128);
        for(int i=0;i<packet.length;i++){byte[] truncated=Arrays.copyOf(packet,i);bad(()->parse(truncated,1,0,0,128));}
        for(int i:new int[]{0,4,5,6,7,8,16,20,24,28,36,40,44,48,52,56,60,64,68,72,76,80,84,88,92,104,112,120}){
            byte[] altered=packet.clone();altered[i]^=(byte)0x80;bad(()->parse(altered,1,0,0,128));
        }
        bad(()->parse(setInt(packet,32,-1),1,0,0,128));
        byte[] expr=NativeIrBridge.nativePage(raw,2,0x1000,5,0,0,128);
        bad(()->parse(setInt(expr,64+8,513),5,0,0,128));
        bad(()->parse(setInt(expr,64+24,65),5,0,0,128));
        byte[] payload=expr.clone();payload[124]=1;bad(()->parse(payload,5,0,0,128));
        byte[] defs=NativeIrBridge.nativePage(raw,2,0x1000,2,0,0,128);
        bad(()->parse(setInt(defs,68,95),2,0,0,128));
        byte[] phi=NativeIrBridge.nativePage(raw,2,0x1000,3,0,0,128);
        bad(()->parse(setInt(phi,76,0),3,0,0,128));
        byte[] facts=NativeIrBridge.nativePage(raw,2,0x1000,8,0,id,1);
        byte[] inconsistent=facts.clone();Arrays.fill(inconsistent,96,104,(byte)0);
        bad(()->parse(inconsistent,8,0,id,1));
        raw[0]=0;
        check(s.page(5,0,0,1).records.get(0).payload()[0]==42);
        Thread.currentThread().interrupt();
        try{try{s.page(1,0,0,1);throw new AssertionError("cancel");}catch(java.util.concurrent.CancellationException expected){}}
        finally{Thread.interrupted();}
        System.out.println("NDIR_PARSER_PASS eight_modes immutable_snapshot pagination malformed_packets cancellation");
    }
}
