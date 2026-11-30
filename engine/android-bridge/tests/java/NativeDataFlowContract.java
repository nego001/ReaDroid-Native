package com.readroid.app;
import java.util.*;
import java.lang.reflect.Method;
public final class NativeDataFlowContract {
    private static void check(boolean b){if(!b)throw new AssertionError("NDDF contract");}
    private static void bad(Runnable r){try{r.run();throw new AssertionError("malformed NDDF accepted");}catch(IllegalStateException expected){}}
    public static void main(String[] args)throws Exception{
        System.load(args[0]);check(NativeDataFlowBridge.abiVersion()==1);
        byte[] raw={(byte)0x89,(byte)0xd8,0x48,(byte)0x89,(byte)0xc1,(byte)0x90,(byte)0xc3};long pc=0x1000;
        NativeDataFlowBridge.Session session=NativeDataFlowBridge.open(raw,2,pc);
        for(int mode=1;mode<=10;mode++){
            NativeDataFlowBridge.Page p=session.page(mode,0,0,128);
            check(p.rows==4&&p.blocks==1&&p.mode==mode&&p.pc==pc);
        }
        NativeDataFlowBridge.Page p=session.page(2,0,0,1);
        check(p.total==2&&p.next.getAsInt()==1&&p.records.get(0).value(2)==0xffffffff00000000L);
        check(session.page(4,1,0,128).records.get(0).value(0)==-1L);
        check(session.page(5,0,0,128).flags==3);
        check(session.page(8,0,0,128).flags==8);
        try{p.records.clear();throw new AssertionError("mutable list");}catch(UnsupportedOperationException expected){}
        Method n=NativeDataFlowBridge.class.getDeclaredMethod("nativePage",byte[].class,int.class,long.class,int.class,int.class,int.class,int.class);n.setAccessible(true);
        NativeInstructionBridge.Page meta=NativeInstructionBridge.decode(raw,2,pc);
        NativeOperandBridge.Page operands=NativeOperandBridge.decode(raw,2,pc);
        NativeControlFlowBridge.Graph graph=NativeControlFlowBridge.decode(raw,2,pc);
        byte[] packet=(byte[])n.invoke(null,raw,2,pc,1,0,0,128);
        for(int i=0;i<packet.length;i++){
            byte[] truncated=Arrays.copyOf(packet,i);
            bad(()->NativeDataFlowBridge.parse(truncated,raw.length,pc,meta,operands,graph,1,0,0,128));
        }
        for(int i:new int[]{0,4,5,6,7,8,16,20,24,28,32,36,40,44,48,52,56,60,64,68,72,76,80,88,96,104}){
            byte[] changed=packet.clone();changed[i]^=(byte)0x80;
            bad(()->NativeDataFlowBridge.parse(changed,raw.length,pc,meta,operands,graph,1,0,0,128));
        }
        byte[] access=(byte[])n.invoke(null,raw,2,pc,2,0,0,128);
        byte[] wrongStorage=access.clone();wrongStorage[68]=64;
        bad(()->NativeDataFlowBridge.parse(wrongStorage,raw.length,pc,meta,operands,graph,2,0,0,128));
        byte[] overlap=access.clone();overlap[96]=1;
        bad(()->NativeDataFlowBridge.parse(overlap,raw.length,pc,meta,operands,graph,2,0,0,128));
        byte[] invalidKill=access.clone();invalidKill[104]=0;
        bad(()->NativeDataFlowBridge.parse(invalidKill,raw.length,pc,meta,operands,graph,2,0,0,128));
        byte[] invalidZero=access.clone();invalidZero[100]=0;invalidZero[108]=0;
        bad(()->NativeDataFlowBridge.parse(invalidZero,raw.length,pc,meta,operands,graph,2,0,0,128));
        byte[] invalidPred=packet.clone();invalidPred[77]=1;
        bad(()->NativeDataFlowBridge.parse(invalidPred,raw.length,pc,meta,operands,graph,1,0,0,128));
        NativeDataFlowBridge.Page reads=session.page(2,1,0,128);
        byte[] links=(byte[])n.invoke(null,raw,2,pc,4,1,0,128);
        byte[] wrongReg=links.clone();wrongReg[68]=3;
        NativeDataFlowBridge.Page forged=NativeDataFlowBridge.parse(wrongReg,raw.length,pc,meta,operands,graph,4,1,0,128);
        bad(()->NativeDataFlowBridge.verifyDependencies(forged,reads));
        byte[] partialMask=links.clone();partialMask[80]=0;
        NativeDataFlowBridge.Page incomplete=NativeDataFlowBridge.parse(partialMask,raw.length,pc,meta,operands,graph,4,1,0,128);
        bad(()->NativeDataFlowBridge.verifyDependencies(incomplete,reads));
        NativeDataFlowBridge.verifyDependencies(session.page(4,1,0,128),reads);
        byte[] arm={1,0,(byte)0xa0,0x13,0x00,(byte)0xf0,0x20,(byte)0xe3};
        NativeDataFlowBridge.Session predicated=NativeDataFlowBridge.open(arm,3,0);
        check(predicated.page(1,0,0,128).records.get(0).extra==0x101);
        check(predicated.page(2,0,0,128).records.get(0).value(3)==0);
        System.out.println("NDDF_AUDIT_HOST_PASS predicate definite_kill zero_extension dependency_read_coverage");
        session.verifyView(InteractiveDisassemblyModel.decode(raw,2,pc));
        final NativeDataFlowBridge.Session original=session;
        byte[] changed=raw.clone();changed[1]=(byte)0xc8;
        bad(()->original.verifyView(InteractiveDisassemblyModel.decode(changed,2,pc)));
        raw[0]=0;check(session.page(1,0,0,128).rows==4);
        Thread.currentThread().interrupt();
        try{try{session.page(1,0,0,1);throw new AssertionError("cancel");}catch(java.util.concurrent.CancellationException expected){}}finally{Thread.interrupted();}
        byte[] dense=new byte[2000];for(int i=0;i<dense.length;i+=2){dense[i]=1;dense[i+1]=0x30;}
        session=NativeDataFlowBridge.open(dense,4,0);
        try{session.page(3,999,0,128);throw new AssertionError("budget");}catch(NativeDataFlowBridge.BudgetExceeded expected){}
        check(session.page(2,999,0,128).total==1);
        check(session.page(6,999,0,128).total==15);
        byte[] maximum=new byte[4096];Arrays.fill(maximum,(byte)0x90);
        session=NativeDataFlowBridge.open(maximum,2,0);
        check(session.page(1,0,0,128).next.getAsInt()==128);
        check(session.page(1,0,4095,128).records.get(0).owner==4095);
        check(session.page(1,0,4096,128).records.isEmpty());
        for(int arch=1;arch<=5;arch++){
            byte[] bytes=arch<=2?new byte[]{(byte)0x90}:arch==3?new byte[]{0,(byte)0xf0,0x20,(byte)0xe3}:arch==4?new byte[]{0,(byte)0xbf}:new byte[]{0x1f,0x20,3,(byte)0xd5};
            check(NativeDataFlowBridge.open(bytes,arch,0).page(1,0,0,1).total==1);
        }
        check(NativeDataFlowBridge.open(new byte[]{(byte)0xc3},2,-256L).page(1,0,0,1).records.get(0).value(0)==-256L);
        System.out.println("NDDF_HOST_JNI_PASS ten_modes five_architectures strict_packets immutable_snapshot budget_isolation cancellation max_page");
    }
}
