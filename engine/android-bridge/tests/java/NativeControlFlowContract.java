package com.readroid.app;
import java.util.*;
import java.lang.reflect.Method;
public final class NativeControlFlowContract {
    private static void check(boolean b){if(!b)throw new AssertionError("graph contract");}
    private static void malformed(Runnable r){try{r.run();throw new AssertionError("malformed graph accepted");}catch(IllegalStateException expected){}}
    public static void main(String[] args)throws Exception{
        System.load(args[0]);check(NativeControlFlowBridge.abiVersion()==1);
        byte[] raw={(byte)0x90,(byte)0x90,0x75,(byte)0xfd,(byte)0x90,(byte)0xc3};
        long pc=0x1000;
        NativeControlFlowBridge.Graph g=NativeControlFlowBridge.decode(raw,2,pc);
        check(g.blocks.size()==3&&g.edges.size()==4&&g.consumed==6);
        check(g.blocks.get(1).address==0x1001&&g.blocks.get(1).rowCount==2);
        check(g.outgoing(1).get(0).kind==1&&g.outgoing(1).get(0).payload==1);
        check(g.outgoing(1).get(1).kind==4&&g.outgoing(1).get(1).payload==2);
        try{g.edges.clear();throw new AssertionError("mutable graph");}catch(UnsupportedOperationException expected){}
        Method m=NativeControlFlowBridge.class.getDeclaredMethod("nativeDecode",byte[].class,int.class,long.class);m.setAccessible(true);
        byte[] packet=(byte[])m.invoke(null,raw,2,pc);
        NativeInstructionBridge.Page meta=NativeInstructionBridge.decode(raw,2,pc);
        NativeOperandBridge.Page op=NativeOperandBridge.decode(raw,2,pc);
        for(int i=0;i<packet.length;i++){
            byte[] bad=Arrays.copyOf(packet,i);
            malformed(()->NativeControlFlowBridge.parse(bad,raw.length,pc,meta,op));
        }
        for(int i:new int[]{0,4,5,6,7,8,16,20,24,28,32,40,42,44,46,48,51,52,54,104,106,107,110,112,128,136}){
            byte[] bad=packet.clone();bad[i]^=1;
            malformed(()->NativeControlFlowBridge.parse(bad,raw.length,pc,meta,op));
        }
        for(int a=1;a<=5;a++){
            byte[] bytes=a<=2?new byte[]{(byte)0x90}:a==3?new byte[]{0,(byte)0xf0,0x20,(byte)0xe3}:a==4?new byte[]{0,(byte)0xbf}:new byte[]{0x1f,0x20,3,(byte)0xd5};
            NativeControlFlowBridge.Graph one=NativeControlFlowBridge.decode(bytes,a,0);
            check(one.architecture==a&&one.blocks.size()==1&&one.edges.size()==1&&one.edges.get(0).destination==9);
        }
        check(NativeControlFlowBridge.decode(new byte[]{0x0f},2,0).blocks.isEmpty());
        NativeControlFlowBridge.Graph partial=NativeControlFlowBridge.decode(new byte[]{(byte)0x90,0x0f},2,-256L);
        check(partial.stop==2&&partial.edges.get(0).destination==2&&partial.edges.get(0).payload==-255L);
        NativeControlFlowBridge.Graph indirect=NativeControlFlowBridge.decode(new byte[]{0,0,0x1f,(byte)0xd6},5,0);
        check(indirect.edges.get(0).destination==4);
        byte[] max=new byte[4096];Arrays.fill(max,(byte)0xc3);
        check(NativeControlFlowBridge.decode(max,2,0).blocks.size()==4096);
        System.out.println("NDCF_HOST_JNI_PASS five_modes exact_partition typed_edges cross_protocol strict_parser unsigned_pc maximum");
    }
}
