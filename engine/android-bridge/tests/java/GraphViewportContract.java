package com.readroid.app;
import java.util.Arrays;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public final class GraphViewportContract {
    private static void check(boolean v){if(!v)throw new AssertionError("graph viewport");}
    public static void main(String[] args){
        System.load(args[0]);
        byte[] raw=new byte[4096];Arrays.fill(raw,(byte)0xc3);
        NativeControlFlowBridge.Graph g=NativeControlFlowBridge.decode(raw,2,0);
        GraphViewport v=new GraphViewport(g);
        check(v.first(0)==0&&v.end(180)==3);
        check(v.first(61)==1&&v.end(87)==1);
        check(v.first(88)==1&&v.end(88)==2);
        check(v.first(12+4095*76)==4095&&v.end(60+4095*76)==4096);
        check(v.first(1e7f)==4096&&v.end(-1)==0);
        int[] out=new int[GraphViewport.EDGE_DRAW_BUDGET];
        check(v.edges(0,180,out)==0);
        // 700 forward jumps to a shared exact boundary; no execution.
        byte[] branches=new byte[3501];ByteBuffer bytes=ByteBuffer.wrap(branches).order(ByteOrder.LITTLE_ENDIAN);
        for(int i=0;i<700;i++){bytes.put((byte)0xe9);bytes.putInt(3500-(i+1)*5);}
        bytes.put((byte)0xc3);
        g=NativeControlFlowBridge.decode(branches,2,0);
        check(g.blocks.size()==701&&g.edges.size()==701);
        v=new GraphViewport(g);
        float top=12+699*76,bottom=60+700*76;
        check(v.edges(top,bottom,out)==700);
        for(int i=0;i<out.length;i++)check(out[i]==i);
        check(v.edges(top,bottom,699,out)==700&&out[0]==699);
        check(v.edges(top,bottom,700,out)==700&&out[0]==0);
        check(v.edges(0,60,out)==1&&out[0]==0);
        check(v.edges(12+500*76,60+500*76,out)==501);
        check(v.edges(12+701*76,60+701*76,out)==0);
        check(v.first(top)==699&&v.end(bottom)==701);
        try{v.edges(2,1,out);throw new AssertionError("reversed viewport");}catch(IllegalArgumentException expected){}
        try{v.edges(top,bottom,701,out);throw new AssertionError("invalid selected block");}catch(IllegalArgumentException expected){}
        System.out.println("NDCF_VIEWPORT_HOST_PASS maximum_nodes crossing_edges explicit_budget exact_visible_range");
    }
}
