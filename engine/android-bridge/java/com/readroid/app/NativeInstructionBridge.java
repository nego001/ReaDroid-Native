package com.readroid.app;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Host laboratory only; no automatic library load or Android UI exposure. */
final class NativeInstructionBridge {
    static final int MAX_INPUT=4096, MAX_OUTPUT=16+MAX_INPUT*12;
    private NativeInstructionBridge(){}
    static native int abiVersion();
    private static native byte[] nativeDecode(byte[] input,int arch,long pc);
    static final class Row {
        final long address;
        final int family;
        private final byte[] bytes;
        private Row(long address,int family,byte[] bytes){this.address=address;this.family=family;this.bytes=bytes;}
        byte[] bytes(){return bytes.clone();}
    }
    static final class Page {
        final int architecture,stop,consumed;
        final List<Row> rows;
        private Page(int architecture,int stop,int consumed,List<Row> rows){
            this.architecture=architecture;this.stop=stop;this.consumed=consumed;
            this.rows=Collections.unmodifiableList(rows);
        }
    }
    private static void request(byte[] input,int arch,long pc){
        if(input==null||input.length==0||input.length>MAX_INPUT||arch<1||arch>5)
            throw new IllegalArgumentException("invalid NDIM request");
        long end=pc+input.length;
        if(Long.compareUnsigned(end,pc)<0||(arch==1||arch==3||arch==4)&&Long.compareUnsigned(end,0x100000000L)>0)
            throw new IllegalArgumentException("NDIM address overflow");
    }
    static Page decode(byte[] input,int arch,long pc){
        request(input,arch,pc);
        byte[] snapshot=input.clone();
        if(abiVersion()!=1)throw new IllegalStateException("unsupported NDIM ABI");
        return parse(nativeDecode(snapshot,arch,pc),snapshot,arch,pc);
    }
    private static int u8(byte[] b,int i){return b[i]&255;}
    private static int u16(byte[] b,int i){return u8(b,i)|(u8(b,i+1)<<8);}
    private static long u32(byte[] b,int i){return (long)u16(b,i)|((long)u16(b,i+2)<<16);}
    private static long u64(byte[] b,int i){return u32(b,i)|(u32(b,i+4)<<32);}
    private static void require(boolean ok){if(!ok)throw new IllegalStateException("invalid NDIM response");}
    static Page parse(byte[] wire,byte[] input,int arch,long pc){
        request(input,arch,pc);
        require(wire!=null&&wire.length>=16&&wire.length<=MAX_OUTPUT);
        require(wire[0]=='N'&&wire[1]=='D'&&wire[2]=='I'&&wire[3]=='M'&&u8(wire,4)==1&&u8(wire,5)==arch&&wire[7]==0);
        int stop=u8(wire,6);
        long consumed=u32(wire,8), count=u32(wire,12);
        require(stop<=2&&(arch<=2||stop==0)&&consumed<=input.length&&count<=consumed&&(stop==0)==(consumed==input.length));
        int maxFamily=arch<=2?119:arch==3?13:arch==4?17:25;
        List<Row> rows=new ArrayList<>((int)count);
        int at=16,off=0;
        for(int n=0;n<count;n++){
            require(wire.length-at>=11);
            long address=u64(wire,at);
            int size=u8(wire,at+8),family=u16(wire,at+9);
            require(address==pc+off&&size>=1&&size<=15&&family<=maxFamily&&(arch>2||family!=0));
            require(arch<=2||(arch==4?(size==2||size==4):size==4));
            at+=11;
            require(size<=wire.length-at&&size<=consumed-off);
            for(int k=0;k<size;k++)require(wire[at+k]==input[off+k]);
            rows.add(new Row(address,family,Arrays.copyOfRange(wire,at,at+size)));
            at+=size;off+=size;
        }
        require(at==wire.length&&off==consumed);
        return new Page(arch,stop,(int)consumed,rows);
    }
}
