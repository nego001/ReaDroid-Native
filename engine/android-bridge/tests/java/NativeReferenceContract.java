package com.readroid.app;
import java.util.*;
import java.lang.reflect.Method;
public final class NativeReferenceContract {
    private static void check(boolean b){if(!b)throw new AssertionError("NDXR contract");}
    private static void malformed(Runnable r){try{r.run();throw new AssertionError("malformed NDXR accepted");}catch(IllegalStateException expected){}}
    public static void main(String[] args)throws Exception{
        System.load(args[0]);check(NativeReferenceBridge.abiVersion()==1);
        byte[] raw={(byte)0x90,(byte)0x90,0x75,(byte)0xfd,(byte)0xe8,(byte)0xf7,(byte)0xff,(byte)0xff,(byte)0xff,(byte)0xc3};
        long pc=0x1000;
        NativeReferenceBridge.Session session=NativeReferenceBridge.open(raw,2,pc);
        NativeReferenceBridge.Page p=session.page(3,0,0x1001,0,128);
        check(p.total==1&&p.allReferences==2&&p.references.get(0).row==2&&p.references.get(0).target==0x1001);
        check(session.page(1,0,0x1002,0,1).references.get(0).id==0);
        check(session.page(2,0,2,0,1).references.get(0).id==0);
        try{p.references.clear();throw new AssertionError("mutable references");}catch(UnsupportedOperationException expected){}
        Method m=NativeReferenceBridge.class.getDeclaredMethod("nativePage",byte[].class,int.class,long.class,int.class,int.class,long.class,int.class,int.class);m.setAccessible(true);
        byte[] packet=(byte[])m.invoke(null,raw,2,pc,3,0,0x1001L,0,128);
        NativeInstructionBridge.Page meta=NativeInstructionBridge.decode(raw,2,pc);
        NativeOperandBridge.Page operands=NativeOperandBridge.decode(raw,2,pc);
        for(int i=0;i<packet.length;i++){
            byte[] bad=Arrays.copyOf(packet,i);
            malformed(()->NativeReferenceBridge.parse(bad,raw.length,pc,meta,operands,3,0,0x1001,0,128));
        }
        for(int i:new int[]{0,4,5,6,7,8,16,20,28,32,36,40,44,48,52,53,54,56,68,70,72,80,81,83,84,85,88}){
            byte[] bad=packet.clone();bad[i]^=1;
            malformed(()->NativeReferenceBridge.parse(bad,raw.length,pc,meta,operands,3,0,0x1001,0,128));
        }
        session.verifyView(InteractiveDisassemblyModel.decode(raw,2,pc));
        final NativeReferenceBridge.Session verified=session;
        byte[] changed=raw.clone();changed[3]=(byte)0xfe;
        malformed(()->verified.verifyView(InteractiveDisassemblyModel.decode(changed,2,pc)));
        malformed(()->verified.verifyView(InteractiveDisassemblyModel.decode(raw,2,pc+1)));
        Thread.currentThread().interrupt();
        try{
            try{verified.page(3,0,0x1001,0,1);throw new AssertionError("cancelled query");}catch(java.util.concurrent.CancellationException expected){}
            try{NativeReferenceBridge.open(raw,2,pc);throw new AssertionError("cancelled session");}catch(java.util.concurrent.CancellationException expected){}
        }finally{Thread.interrupted();}
        raw[2]=0;check(session.page(3,0,0x1001,0,1).total==1);
        byte[] dense=new byte[3501];java.nio.ByteBuffer bb=java.nio.ByteBuffer.wrap(dense).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        for(int i=0;i<700;i++){bb.put((byte)0xe9);bb.putInt(3500-(i+1)*5);}bb.put((byte)0xc3);
        session=NativeReferenceBridge.open(dense,2,0);int cursor=0,seen=0;
        do{p=session.page(3,0,3500,cursor,128);check(p.total==700);
            for(NativeReferenceBridge.Reference ref:p.references)check(ref.id==seen++);
            if(!p.next.isPresent())break;cursor=p.next.getAsInt();
        }while(true);check(seen==700);
        session=NativeReferenceBridge.open(new byte[]{0x64,0x48,(byte)0x8b,5,0,0,0,0,(byte)0x90},2,0x1000);
        check(session.page(4,5,0x1008,0,1).references.get(0).targetKind==2);
        check(session.page(3,0,0x1008,0,1).total==0);
        check(NativeReferenceBridge.open(new byte[]{0,0,0x1f,(byte)0xd6},5,0).page(5,0,0,0,1).references.get(0).targetKind==4);
        check(NativeReferenceBridge.open(new byte[]{(byte)0xeb,(byte)0xfc},2,0).page(6,0,0,0,1).references.get(0).targetKind==3);
        check(NativeReferenceBridge.open(new byte[]{(byte)0xeb,(byte)0xfe},2,-256L).page(3,0,-256L,0,1).total==1);
        check(NativeReferenceBridge.open(new byte[]{0x0f},2,0).page(1,0,0,0,1).stop==2);
        for(int a=1;a<=5;a++){
            byte[] bytes=a<=2?new byte[]{(byte)0x90}:a==3?new byte[]{0,(byte)0xf0,0x20,(byte)0xe3}:a==4?new byte[]{0,(byte)0xbf}:new byte[]{0x1f,0x20,3,(byte)0xd5};
            check(NativeReferenceBridge.open(bytes,a,0).page(1,0,0,0,128).total==0);
        }
        System.out.println("NDXR_REFERENCE_AUDIT_PASS exact_bytes mismatch cancellation");
        System.out.println("NDXR_HOST_JNI_PASS five_modes stable_pages operand_validation immutable_snapshot segmented indirect unsigned");
    }
}
