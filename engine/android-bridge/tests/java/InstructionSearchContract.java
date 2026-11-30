package com.readroid.app;

import java.util.Arrays;
import java.util.Locale;
import java.util.Collections;
import static com.readroid.app.InstructionSearchModel.Mode.*;

public final class InstructionSearchContract {
    private static void check(boolean b){if(!b)throw new AssertionError("instruction search contract");}
    private static byte[] bytes(int... v){byte[] b=new byte[v.length];for(int i=0;i<v.length;i++)b[i]=(byte)v[i];return b;}
    private static InteractiveDisassemblyModel.View view(int arch,long pc,int... v){return InteractiveDisassemblyModel.decode(bytes(v),arch,pc);}
    private static InstructionSearchModel.Result search(InteractiveDisassemblyModel.View p,InstructionSearchModel.Mode m,String q){return InstructionSearchModel.search(p,m,q);}
    private static void matches(InteractiveDisassemblyModel.View p,InstructionSearchModel.Mode m,String q,Integer... rows){
        check(search(p,m,q).indices.equals(Arrays.asList(rows)));
    }
    private static void reject(InteractiveDisassemblyModel.View p,InstructionSearchModel.Mode m,String q){
        try{search(p,m,q);throw new AssertionError("invalid query accepted: "+q);}catch(IllegalArgumentException expected){}
    }
    public static void main(String[] args){
        System.load(args[0]);
        InteractiveDisassemblyModel.View p=view(2,0x1000,0x90,0x48,0x83,0xc0,0xff,0x90,0xc3,0x0f);
        matches(p,ADDRESS,"0x1001",1);matches(p,ADDRESS,"1002");matches(p,ADDRESS,"1007");
        matches(p,OFFSET,"5",2);matches(p,OFFSET,"0x6",3);matches(p,OFFSET,"2");matches(p,OFFSET,"7");
        matches(p,FAMILY,"nop",0,2);matches(p,FAMILY,"IMMEDIATE",1);matches(p,OPERAND,"RaX",1);
        matches(p,HEX,"48 83",1);matches(p,HEX,"83c0",1);matches(p,HEX,"90",0,2);
        matches(p,HEX,"883C");matches(p,HEX,"FF90");matches(p,HEX,"0F");
        matches(p,COVERAGE,"explicit",0,1,2,3);
        InstructionSearchModel.Result n=search(p,FAMILY,"nop");
        check(n.next(-1).getAsInt()==0&&n.next(0).getAsInt()==2&&!n.next(2).isPresent());
        check(n.previous(3).getAsInt()==2&&n.previous(2).getAsInt()==0&&!n.previous(0).isPresent());
        try{n.indices.clear();throw new AssertionError("mutable result");}catch(UnsupportedOperationException expected){}
        for(String q:new String[]{""," ","8 3","0","0x90","zz","AA BBBB","AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})reject(p,HEX,q);
        for(String q:new String[]{"-1","+1","0x","10000000000000000","\uFF11"})reject(p,ADDRESS,q);
        for(String q:new String[]{"-1","2147483648","0x80000000","1.0"})reject(p,OFFSET,q);
        reject(p,COVERAGE,"unsupported");reject(p,FAMILY,String.join("",Collections.nCopies(257,"x")));
        InteractiveDisassemblyModel.View high=view(2,Long.MAX_VALUE,0x90,0x90,0x90);
        matches(high,ADDRESS,"8000000000000000",1);
        InteractiveDisassemblyModel.View a32=view(3,0,0,0xf0,0x20,0xe3);
        matches(a32,FAMILY,"nop",0);reject(a32,ADDRESS,"100000000");
        matches(view(1,0,0x90),HEX,"90",0);
        matches(view(4,0,0x2a,0x21),OPERAND,"r1",0);
        matches(view(5,0,255,255,255,255),COVERAGE,"unknown",0);
        matches(view(2,0,0x62,0xf2,0x7d,0x4b,0x92,0x4c,0xa0,0x7f),COVERAGE,"not_projected",0);
        matches(view(2,0,0x0f),HEX,"0F");
        Locale old=Locale.getDefault();
        try{Locale.setDefault(Locale.forLanguageTag("tr-TR"));matches(p,FAMILY,"IMMEDIATE",1);}finally{Locale.setDefault(old);}
        byte[] full=new byte[4096];Arrays.fill(full,(byte)0x90);
        InstructionSearchModel.Result max=search(InteractiveDisassemblyModel.decode(full,2,0),HEX,"90");
        check(max.indices.size()==4096&&max.next(4094).getAsInt()==4095&&!max.next(4095).isPresent());
        System.out.println("NDOP_INSTRUCTION_SEARCH_PASS six_modes exact_boundaries byte_aligned no_cross_row unsigned strict_queries immutable max_page");
    }
}
