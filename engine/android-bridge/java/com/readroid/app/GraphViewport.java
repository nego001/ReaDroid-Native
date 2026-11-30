package com.readroid.app;

/** Allocation-free viewport queries after construction. Geometry uses logical
 * dp: node i occupies [12+76*i, 60+76*i]. A conservative edge interval
 * retains crossing edges even when neither endpoint is visible.
 */
final class GraphViewport {
    static final int EDGE_DRAW_BUDGET=192;
    static final int MAX_NODES=4096;
    private final int count;
    private final int[] edgeIds,low,high,source,target;
    GraphViewport(NativeControlFlowBridge.Graph graph){
        count=graph.blocks.size();
        if(count>MAX_NODES||graph.edges.size()>3*count)throw new IllegalArgumentException("graph limits");
        int n=0;
        for(NativeControlFlowBridge.Edge e:graph.edges)if(e.destination==0)n++;
        edgeIds=new int[n];low=new int[n];high=new int[n];source=new int[n];target=new int[n];
        int k=0;
        for(int i=0;i<graph.edges.size();i++){
            NativeControlFlowBridge.Edge e=graph.edges.get(i);
            if(e.destination!=0)continue;
            int to=(int)e.payload;
            source[k]=e.from;target[k]=to;edgeIds[k]=i;low[k]=12+76*Math.min(e.from,to);high[k]=60+76*Math.max(e.from,to);k++;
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
    int edges(float top,float bottom,int[] out){return edges(top,bottom,-1,out);}
    /** Prioritize visible outgoing edges from the selected node, then incoming. */
    int edges(float top,float bottom,int selected,int[] out){
        if(!Float.isFinite(top)||!Float.isFinite(bottom)||top>bottom||out==null||out.length>EDGE_DRAW_BUDGET||selected< -1||selected>=count)
            throw new IllegalArgumentException("viewport");
        int found=0;
        for(int pass=0;pass<3;pass++){
            for(int i=0;i<edgeIds.length;i++){
                int priority=selected<0?2:source[i]==selected?0:target[i]==selected?1:2;
                if(priority!=pass||low[i]>bottom||high[i]<top)continue;
                if(found<out.length)out[found]=edgeIds[i];found++;
            }
        }
        return found;
    }
}
