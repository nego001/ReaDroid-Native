package com.readroid.app;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/** Read-only structured operand labels, not canonical assembly mnemonics. */
final class OperandPresentation {
    private OperandPresentation(){}
    private static int u(byte[] b,int p){return b[p]&255;}
    private static int u16(byte[] b,int p){return u(b,p)|(u(b,p+1)<<8);}
    private static int i32(byte[] b,int p){return u16(b,p)|(u16(b,p+2)<<16);}
    private static long i64(byte[] b,int p){return Integer.toUnsignedLong(i32(b,p))|((long)i32(b,p+4)<<32);}
    static String hex(long n){return "0x"+Long.toUnsignedString(n,16).toUpperCase(Locale.ROOT);}
    private static String signed(long n){return (n<0?" - ":" + ")+hex(n<0?-n:n);}
    private static final String[][] GPR={
        {"al","cl","dl","bl","spl","bpl","sil","dil"},
        {"ax","cx","dx","bx","sp","bp","si","di"},
        {"eax","ecx","edx","ebx","esp","ebp","esi","edi"},
        {"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi"}
    };
    private static String gpr(int index,int bits,boolean high){
        if(high)return new String[]{"ah","ch","dh","bh"}[index];
        if(index>=8)return "r"+index+(bits==8?"b":bits==16?"w":bits==32?"d":"");
        return GPR[bits==8?0:bits==16?1:bits==32?2:3][index];
    }
    private static String arm(int n){return n==13?"sp":n==14?"lr":n==15?"pc":"r"+n;}
    private static String arm64(byte[] b,int p){
        boolean wide=u(b,p+1)==1;
        switch(u(b,p)){
            case 0:return (wide?"x":"w")+u(b,p+2);
            case 1:return wide?"sp":"wsp";
            default:return wide?"xzr":"wzr";
        }
    }
    private static String target(byte[] b,int p){return u(b,p)==0?hex(i64(b,p+1)):"<overflow>";}
    private static final String[] SHIFTS={"lsl","lsr","asr","ror","rrx"};
    private static String shift(byte[] b,int p){int k=u(b,p);return SHIFTS[k]+(k==4?"":" #"+u(b,p+1));}
    private static String mask(byte[] b,int p){return u(b,p)==0?"":" {k"+u(b,p+1)+"}"+(u(b,p)==2?"{z}":"");}
    private static String vector(int r,int bits){return (bits==128?"xmm":bits==256?"ymm":"zmm")+r;}
    private static final String[] SEG={"","es:","cs:","ss:","ds:","fs:","gs:"};
    private static String xmem(byte[] b,int addressBits,int bits,int seg){
        int base=u(b,0),index=u(b,2);long disp=i64(b,4);StringBuilder s=new StringBuilder();
        if(base==1)s.append(gpr(u(b,1),addressBits,false));else if(base==2)s.append("rip");else if(base==3)s.append("eip");
        if(index!=255){if(s.length()>0)s.append(" + ");s.append(gpr(index,addressBits,false));if(u(b,3)!=1)s.append('*').append(u(b,3));}
        if(s.length()==0)s.append(disp<0?"-"+hex(-disp):hex(disp));else if(disp!=0)s.append(signed(disp));
        String relative=u(b,12)==0?"":u(b,12)==1?" -> "+hex(i64(b,13)):" -> <overflow>";
        return bits+"-bit "+SEG[seg]+"["+s+"]"+relative;
    }
    private static String amem(byte[] b){
        String offset=u(b,3)==0?"#"+i32(b,4):(u(b,5)==0?"-":"")+arm(u(b,4))+", "+shift(b,6);
        String base=arm(u(b,0)),prefix=u(b,1)+"-bit ";
        return prefix+(u(b,2)==2?"["+base+"], "+offset:"["+base+", "+offset+"]"+(u(b,2)==1?"!":""));
    }
    static String label(NativeOperandBridge.Operand operand){
        byte[] b=operand.payload();
        switch(operand.tag){
            case 1:return gpr(u(b,0),u(b,1),u(b,2)==1);
            case 2:return arm(u(b,0));
            case 3:return arm64(b,0);
            case 4:return "#"+hex(i64(b,0))+" (raw "+hex(i64(b,8))+", "+u(b,16)+" bits"+(u(b,17)==0?"":", shift "+u(b,17))+")";
            case 5:return xmem(b,u(b,21),u(b,22),u(b,23));
            case 6:return target(b,0);
            case 7:return arm(u(b,0))+", "+shift(b,1);
            case 8:return arm(u(b,0))+", "+SHIFTS[u(b,1)]+" "+arm(u(b,2));
            case 9:return amem(b);
            case 10:return u(b,7)+"-bit "+(u(b,9)==1?"pair ":"")+"["+arm64(b,0)+", #"+i32(b,3)+"]"+(u(b,8)==1?" scaled":" unscaled");
            case 11:{List<String> regs=new ArrayList<>();for(int n=0;n<16;n++)if((u16(b,0)&(1<<n))!=0)regs.add(arm(n));return "{"+String.join(", ",regs)+"}";}
            case 12:return arm64(b,0)+", "+shift(b,3);
            case 13:return arm(u(b,0))+", "+shift(b,1);
            case 14:return u(b,9)+"-bit ["+target(b,0)+"]";
            case 15:return vector(u(b,0),u16(b,1))+mask(b,3);
            case 16:return xmem(b,u(b,21),u16(b,22),u(b,24))+mask(b,25)+(u(b,27)==1?" {broadcast}":"");
            case 17:return (u(b,1)==32?"s":"d")+u(b,0);
            case 18:{int e=u(b,2);return "v"+u(b,0)+"."+(u(b,1)/e)+(e==8?"b":e==16?"h":e==32?"s":"d");}
            case 19:return new String[]{"default","sae","rn-sae","rd-sae","ru-sae","rz-sae"}[u(b,0)];
            default:throw new IllegalStateException("unknown operand tag");
        }
    }
    static List<String> labels(NativeOperandBridge.Row row){
        List<String> out=new ArrayList<>(row.operands.size());
        for(NativeOperandBridge.Operand o:row.operands)out.add(label(o));
        return Collections.unmodifiableList(out);
    }
}
