package com.readroid.app;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Host-only NDOP v1 bridge. Operands are immutable tagged binary payloads. */
final class NativeOperandBridge {
    static final int MAX_INPUT=4096,MAX_OUTPUT=1024*1024;
    private NativeOperandBridge(){}
    static native int abiVersion();
    private static native byte[] nativeDecode(byte[] input,int arch,long pc);
    static final class Operand {
        final int tag;
        private final byte[] payload;
        private Operand(int tag,byte[] payload){this.tag=tag;this.payload=payload;}
        byte[] payload(){return payload.clone();}
    }
    static final class Row {
        final long address;
        final int offset,length,state;
        final List<Operand> operands;
        private Row(long address,int offset,int length,int state,List<Operand> operands){
            this.address=address;this.offset=offset;this.length=length;this.state=state;
            this.operands=Collections.unmodifiableList(new ArrayList<>(operands));
        }
    }
    static final class Page {
        final int architecture,stop,consumed;
        final List<Row> rows;
        private Page(int architecture,int stop,int consumed,List<Row> rows){
            this.architecture=architecture;this.stop=stop;this.consumed=consumed;
            this.rows=Collections.unmodifiableList(new ArrayList<>(rows));
        }
    }
    private static void request(byte[] input,int arch,long pc){
        if(input==null||input.length==0||input.length>MAX_INPUT||arch<1||arch>5)
            throw new IllegalArgumentException("invalid NDOP request");
        long end=pc+input.length;
        if(Long.compareUnsigned(end,pc)<0||(arch==1||arch==3||arch==4)&&Long.compareUnsigned(end,0x100000000L)>0)
            throw new IllegalArgumentException("NDOP address overflow");
    }
    static Page decode(byte[] input,int arch,long pc){
        request(input,arch,pc);
        byte[] snapshot=input.clone();
        if(abiVersion()!=1)throw new IllegalStateException("unsupported NDOP ABI");
        return parse(nativeDecode(snapshot,arch,pc),snapshot,arch,pc);
    }
    private static int u8(byte[] b,int i){return b[i]&255;}
    private static int u16(byte[] b,int i){return u8(b,i)|(u8(b,i+1)<<8);}
    private static long u32(byte[] b,int i){return (long)u16(b,i)|((long)u16(b,i+2)<<16);}
    private static long u64(byte[] b,int i){return u32(b,i)|(u32(b,i+4)<<32);}
    private static void require(boolean ok){if(!ok)throw new IllegalStateException("invalid NDOP response");}
    private static boolean oneOf(int n,int... values){for(int v:values)if(v==n)return true;return false;}
    private static void bool(byte[] b,int at){require(u8(b,at)<=1);}
    private static void arm64(byte[] b,int at){
        int k=u8(b,at),w=u8(b,at+1),r=u8(b,at+2);
        require(k<=2&&w<=1&&(k==0?r<31:r==31));
    }
    private static void target(byte[] b,int at){int k=u8(b,at);require(k<=1&&(k==0||u64(b,at+1)==0));}
    private static void mask(byte[] b,int at){int k=u8(b,at),n=u8(b,at+1);require(k<=2&&(k==0?n==0:n>=1&&n<=7));}
    private static void memory(byte[] b,int at){
        int base=u8(b,at),r=u8(b,at+1),index=u8(b,at+2),scale=u8(b,at+3),kind=u8(b,at+12);
        require(base<=3&&(base==1?r<16:r==0)&&(index==255||index<16)&&oneOf(scale,1,2,4,8));
        require(kind<=2&&(kind==1||u64(b,at+13)==0));
    }
    private static void shift(byte[] b,int at,int maxKind,int maxAmount){
        int k=u8(b,at),n=u8(b,at+1);require(k<=maxKind&&n<=maxAmount&&(k!=4||n==0));
    }
    private static final int[] LENGTH={0,3,1,3,18,24,9,3,3,8,10,2,5,3,10,5,28,2,3,1};
    private static void validate(int tag,byte[] b,int p,int arch){
        switch(tag){
            case 1: require(arch<=2&&u8(b,p)<16&&oneOf(u8(b,p+1),8,16,32,64));bool(b,p+2);
                require(u8(b,p+2)==0||(u8(b,p)<4&&u8(b,p+1)==8));break;
            case 2: require((arch==3||arch==4)&&u8(b,p)<16);break;
            case 3: require(arch==5);arm64(b,p);break;
            case 4: require(u8(b,p+16)<=64&&u8(b,p+17)<64);break;
            case 5: require(arch<=2);memory(b,p);require(oneOf(u8(b,p+21),16,32,64)&&oneOf(u8(b,p+22),8,16,32,64)&&u8(b,p+23)<=6);break;
            case 6: target(b,p);break;
            case 7: require(arch==3&&u8(b,p)<16);shift(b,p+1,4,32);break;
            case 8: require(arch==3&&u8(b,p)<16&&u8(b,p+1)<=3&&u8(b,p+2)<16);break;
            case 9: require((arch==3||arch==4)&&u8(b,p)<16&&oneOf(u8(b,p+1),8,16,32)&&u8(b,p+2)<=2&&u8(b,p+3)<=1);
                if(u8(b,p+3)==1){require(u8(b,p+4)<16);bool(b,p+5);shift(b,p+6,4,32);}break;
            case 10: require(arch==5);arm64(b,p);require(oneOf(u8(b,p+7),8,16,32,64));bool(b,p+8);bool(b,p+9);break;
            case 11: require((arch==3||arch==4)&&u16(b,p)!=0);break;
            case 12: require(arch==5);arm64(b,p);shift(b,p+3,3,63);break;
            case 13: require(arch==4&&u8(b,p)<16);shift(b,p+1,2,32);break;
            case 14: require(arch==4||arch==5);target(b,p);require(oneOf(u8(b,p+9),32,64));break;
            case 15: require(arch<=2&&u8(b,p)<32&&oneOf(u16(b,p+1),128,256,512));mask(b,p+3);break;
            case 16: require(arch<=2);memory(b,p);require(oneOf(u8(b,p+21),16,32,64)&&oneOf(u16(b,p+22),8,16,32,64,128,256,512)&&u8(b,p+24)<=6);mask(b,p+25);bool(b,p+27);break;
            case 17: require(arch==5&&u8(b,p)<32&&oneOf(u8(b,p+1),32,64));break;
            case 18: require(arch==5&&u8(b,p)<32&&oneOf(u8(b,p+1),64,128)&&oneOf(u8(b,p+2),8,16,32,64));break;
            case 19: require(arch<=2&&u8(b,p)<=5);break;
            default: throw new IllegalStateException("unknown NDOP operand");
        }
    }
    static Page parse(byte[] wire,byte[] input,int arch,long pc){
        request(input,arch,pc);
        require(wire!=null&&wire.length>=16&&wire.length<=MAX_OUTPUT);
        require(wire[0]=='N'&&wire[1]=='D'&&wire[2]=='O'&&wire[3]=='P'&&u8(wire,4)==1&&u8(wire,5)==arch&&wire[7]==0);
        int stop=u8(wire,6);long consumed=u32(wire,8),count=u32(wire,12);
        require(stop<=2&&(arch<=2||stop==0)&&consumed<=input.length&&count<=consumed&&(stop==0)==(consumed==input.length));
        List<Row> rows=new ArrayList<>((int)count);int at=16,off=0;
        for(int i=0;i<count;i++){
            require(wire.length-at>=14);
            long address=u64(wire,at);int offset=u16(wire,at+8),len=u8(wire,at+10),state=u8(wire,at+11),n=u8(wire,at+12);
            require(address==pc+off&&offset==off&&len>=1&&len<=15&&len<=consumed-off&&state<=2&&n<=8&&(state==0||n==0)&&wire[at+13]==0);
            require(arch<=2?state!=1:arch==4?(len==2||len==4):len==4);
            at+=14;List<Operand> operands=new ArrayList<>(n);
            for(int j=0;j<n;j++){
                require(wire.length-at>=2);int tag=u8(wire,at),size=u8(wire,at+1);at+=2;
                require(tag>0&&tag<LENGTH.length&&size==LENGTH[tag]&&size<=wire.length-at);
                validate(tag,wire,at,arch);operands.add(new Operand(tag,Arrays.copyOfRange(wire,at,at+size)));at+=size;
            }
            rows.add(new Row(address,offset,len,state,operands));off+=len;
        }
        require(at==wire.length&&off==consumed);
        return new Page(arch,stop,(int)consumed,rows);
    }
    /** Cross-check independently produced metadata before presenting combined rows. */
    static Page decodeVerified(byte[] input,int arch,long pc){
        request(input,arch,pc);
        byte[] snapshot=input.clone();
        Page p=decode(snapshot,arch,pc);
        NativeInstructionBridge.Page m=NativeInstructionBridge.decode(snapshot,arch,pc);
        verify(p,m);
        return p;
    }
    static void verify(Page p,NativeInstructionBridge.Page m){
        require(p.architecture==m.architecture&&p.stop==m.stop&&p.consumed==m.consumed&&p.rows.size()==m.rows.size());
        for(int i=0;i<p.rows.size();i++){
            Row r=p.rows.get(i);NativeInstructionBridge.Row n=m.rows.get(i);
            require(r.address==n.address&&r.length==n.bytes().length&&(r.state==1)==(n.family==0));
        }
    }
}
