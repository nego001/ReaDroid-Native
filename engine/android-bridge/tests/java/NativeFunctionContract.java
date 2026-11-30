package com.readroid.app;
import java.util.*;
import java.lang.reflect.Method;
public final class NativeFunctionContract {
    private static void check(boolean b){if(!b)throw new AssertionError("NDFN contract");}
    private static void bad(Runnable r){try{r.run();throw new AssertionError("malformed NDFN accepted");}catch(IllegalStateException expected){}}
    public static void main(String[] args)throws Exception{
        System.load(args[0]);check(NativeFunctionBridge.abiVersion()==1);
        byte[] raw={(byte)0xe8,1,0,0,0,(byte)0xc3,(byte)0xc3};long pc=0x1000;long[] seeds={pc};
        NativeFunctionBridge.Session session=NativeFunctionBridge.open(raw,2,pc,seeds);
        int[] totals={2,2,1,1,1,1,0,1,1,1};
        for(int mode=1;mode<=10;mode++){
            NativeFunctionBridge.Page page=session.page(mode,0,0,128);
            check(page.total==totals[mode-1]&&page.functions==2&&page.sites==1&&page.blocks==3);
        }
        NativeFunctionBridge.Page functions=session.page(1,0,0,1);
        check(functions.next.getAsInt()==1&&functions.records.get(0).address==pc&&functions.records.get(0).payload==1);
        check(session.page(1,0,1,1).records.get(0).address==pc+6);
        try{functions.records.clear();throw new AssertionError("mutable records");}catch(UnsupportedOperationException expected){}
        Method nativePage=NativeFunctionBridge.class.getDeclaredMethod("nativePage",byte[].class,int.class,long.class,long[].class,int.class,int.class,int.class,int.class);nativePage.setAccessible(true);
        byte[] packet=(byte[])nativePage.invoke(null,raw,2,pc,seeds,1,0,0,128);
        NativeInstructionBridge.Page meta=NativeInstructionBridge.decode(raw,2,pc);
        NativeOperandBridge.Page operands=NativeOperandBridge.decode(raw,2,pc);
        for(int n=0;n<packet.length;n++){byte[] truncated=Arrays.copyOf(packet,n);bad(()->NativeFunctionBridge.parse(truncated,raw.length,pc,seeds,meta,operands,1,0,0,128));}
        for(int i:new int[]{0,4,5,6,7,8,16,20,24,44,48,52,56,60,64,72,80,84,104,112}){
            byte[] changed=packet.clone();changed[i]^=(byte)0x80;
            bad(()->NativeFunctionBridge.parse(changed,raw.length,pc,seeds,meta,operands,1,0,0,128));
        }
        byte[] site=(byte[])nativePage.invoke(null,raw,2,pc,seeds,3,0,0,128);
        byte[] badRow=site.clone();badRow[76]=1; // RET is not a call.
        java.nio.ByteBuffer.wrap(badRow).order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(104,pc+5);
        bad(()->NativeFunctionBridge.parse(badRow,raw.length,pc,seeds,meta,operands,3,0,0,128));
        byte[] badPredicate=site.clone();badPredicate[92]=1;
        bad(()->NativeFunctionBridge.parse(badPredicate,raw.length,pc,seeds,meta,operands,3,0,0,128));
        byte[] badCount=packet.clone();badCount[32]=0;
        bad(()->NativeFunctionBridge.parse(badCount,raw.length,pc,seeds,meta,operands,1,0,0,128));
        byte[] ext={(byte)0xe8,0x20,0,0,0,(byte)0xc3};
        long[] zero={0};
        byte[] outside=(byte[])nativePage.invoke(null,ext,2,0L,zero,3,0,0,128);
        outside[112]=38; // structurally external but not the encoded target.
        NativeInstructionBridge.Page em=NativeInstructionBridge.decode(ext,2,0);
        NativeOperandBridge.Page eo=NativeOperandBridge.decode(ext,2,0);
        bad(()->NativeFunctionBridge.parse(outside,ext.length,0,zero,em,eo,3,0,0,128));
        byte[][] calls={{0,0,0,0x1b,0,0,(byte)0xa0,(byte)0xe1,0,0,(byte)0xa0,(byte)0xe1},{0,(byte)0xf0,0,(byte)0xf8,0,(byte)0xbf},{1,0,0,(byte)0x94,(byte)0xc0,3,0x5f,(byte)0xd6}};
        for(int i=0;i<calls.length;i++){
            NativeFunctionBridge.Page cp=NativeFunctionBridge.open(calls[i],i+3,0,zero).page(3,0,0,128);
            check(cp.total==1&&cp.records.get(0).field(4)==0);
        }
        session.verifyView(InteractiveDisassemblyModel.decode(raw,2,pc));
        final NativeFunctionBridge.Session identity=session;
        byte[] diff=raw.clone();diff[1]=0;
        bad(()->identity.verifyView(InteractiveDisassemblyModel.decode(diff,2,pc)));
        System.out.println("NDFN_FUNCTION_AUDIT_PASS call_opcode predicate target exact_window");
        raw[0]=0;seeds[0]=pc+1;check(session.page(1,0,0,128).functions==2);
        Thread.currentThread().interrupt();try{try{session.page(1,0,0,1);throw new AssertionError("cancel");}catch(java.util.concurrent.CancellationException expected){}}finally{Thread.interrupted();}
        byte[] chain=new byte[3601];for(int i=0;i<600;i++){chain[i*6]=(byte)0xe8;chain[i*6+1]=1;chain[i*6+5]=(byte)0xc3;}chain[3600]=(byte)0xc3;
        session=NativeFunctionBridge.open(chain,2,0,new long[]{0});int start=0,seen=0;
        while(true){NativeFunctionBridge.Page page=session.page(1,0,start,128);check(page.total==601);
            for(NativeFunctionBridge.Record record:page.records)check(record.field(0)==seen++);
            if(!page.next.isPresent())break;start=page.next.getAsInt();}
        check(seen==601);
        session=NativeFunctionBridge.open(new byte[]{(byte)0xe8,(byte)0xfb,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xc3},2,0,new long[]{0});
        check(session.page(1,0,0,1).records.get(0).payload==3);
        session=NativeFunctionBridge.open(new byte[]{0,0,0x3f,(byte)0xd6},5,0,new long[]{0});
        check(session.page(3,0,0,1).records.get(0).field(4)==5);
        session=NativeFunctionBridge.open(new byte[]{(byte)0xc3},2,-256L,new long[]{-256L});
        check(session.page(1,0,0,1).records.get(0).address==-256L);
        for(int arch=1;arch<=5;arch++){
            byte[] bytes=arch<=2?new byte[]{(byte)0x90}:arch==3?new byte[]{0,(byte)0xf0,0x20,(byte)0xe3}:arch==4?new byte[]{0,(byte)0xbf}:new byte[]{0x1f,0x20,3,(byte)0xd5};
            check(NativeFunctionBridge.open(bytes,arch,0,new long[]{0}).page(1,0,0,1).total==1);
        }
        System.out.println("NDFN_HOST_JNI_PASS ten_modes five_architectures immutable_inputs strict_packets pagination cycles cancellation");
    }
}
