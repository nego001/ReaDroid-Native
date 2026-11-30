package com.readroid.app;

/** Allocation-free viewport queries after construction. Geometry uses logical
 * dp: node i occupies [12+76*i, 60+76*i]. A conservative edge interval
 * retains crossing edges even when neither endpoint is visible.
 */
final class GraphViewport {
    static final int EDGE_DRAW_BUDGET=192;
    static final int MAX_NODES=4096;
    private final int count;
    private final int[] edgeIds,low,high;
    GraphViewport(NativeControlFlowBridge.Graph graph){
        count=graph.blocks.size();
        if(count>MAX_NODES||graph.edges.size()>3*count)throw new IllegalArgumentException("graph limits");
        int n=0;
        for(NativeControlFlowBridge.Edge e:graph.edges)if(e.destination==0)n++;
        edgeIds=new int[n];low=new int[n];high=new int[n];
        int k=0;
        for(int i=0;i<graph.edges.size();i++){
            NativeControlFlowBridge.Edge e=graph.edges.get(i);
            if(e.destination!=0)continue;
            int to=(int)e.payload;
            edgeIds[k]=i;low[k]=12+76*Math.min(e.from,to);high[k]=60+76*Math.max(e.from,to);k++;
        }
    }
    int first(float top){
        if(!Float.isFinite(top))throw new IllegalArgumentException("viewport");
        return Math.max(0,Math.min(count,(int)Math.ceil((top-60)/76)));
    }
    int end(float bottom){
        if(!Float.isFinite(bottom))throw new IllegalArgumentException("viewport");
        return Math.max(0,Math.min(count,(int)Math.floor((bottom-12)/76)+1));
    }
    /** Returns total overlapping internal edges; stores first bounded subset.
     * O(E) primitive checks, no per-frame allocations. Full graph remains intact.
     */
    int edges(float top,float bottom,int[] out){
        if(!Float.isFinite(top)||!Float.isFinite(bottom)||top>bottom||out==null||out.length>EDGE_DRAW_BUDGET)
            throw new IllegalArgumentException("viewport");
        int found=0;
        for(int i=0;i<edgeIds.length;i++)if(low[i]<=bottom&&high[i]>=top){
            if(found<out.length)out[found]=edgeIds[i];
            found++;
        }
        return found;
    }
}
