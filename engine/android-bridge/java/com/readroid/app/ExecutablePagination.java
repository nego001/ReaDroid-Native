package com.readroid.app;

import java.util.ArrayList;
import java.util.List;
import java.util.OptionalLong;

/** Bounded navigation over one immutable executable section and explicit ARM state.
 *  Only verified complete windows supply candidate forward boundaries.
 *  No inference of a new instruction boundary from a partial decode.
 */
final class ExecutablePagination {
    static final int MAX_HISTORY=128;
    private static final class Request {
        final long offset; final int length;
        Request(long offset,int length){this.offset=offset;this.length=length;}
    }
    private final NativeExecutableBridge.Session session;
    private final int format,section,state,pageSize,alignment;
    private final List<Request> history=new ArrayList<>();
    private int index;
    private NativeExecutableBridge.Window current;

    private ExecutablePagination(NativeExecutableBridge.Session session,int format,int section,long offset,int length,int state){
        if(session==null)throw new IllegalArgumentException("missing executable session");
        this.session=session;this.format=format;this.section=section;this.state=state;pageSize=length;
        Request initial=new Request(offset,length);
        current=decode(initial);
        int arch=current.view.architecture;
        alignment=arch==3||arch==5?4:arch==4?2:1;
        history.add(initial);
    }
    static ExecutablePagination open(NativeExecutableBridge.Session session,int format,int section,long offset,int length,int state){
        return new ExecutablePagination(session,format,section,offset,length,state);
    }
    private static void checkCancelled(){
        if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException("pagination interrupted");
    }
    private NativeExecutableBridge.Window decode(Request request){
        checkCancelled();
        NativeExecutableBridge.Window w=session.window(format,section,request.offset,request.length,state);
        checkCancelled();
        return w;
    }
    synchronized NativeExecutableBridge.Window current(){return current;}
    synchronized NativeIrBridge.Session ir(){
        checkCancelled();NativeIrBridge.Session result=session.ir(current);checkCancelled();return result;
    }
    synchronized NativeDataFlowBridge.Session dataFlow(){
        checkCancelled();NativeDataFlowBridge.Session result=session.dataFlow(current);checkCancelled();return result;
    }
    synchronized NativeFunctionBridge.Session functions(long[] seeds){
        checkCancelled();NativeFunctionBridge.Session result=session.functions(current,seeds);checkCancelled();return result;
    }
    synchronized NativeReferenceBridge.Session references(){
        checkCancelled();NativeReferenceBridge.Session result=session.references(current);checkCancelled();return result;
    }
    synchronized NativeControlFlowBridge.Graph graph(){
        checkCancelled();NativeControlFlowBridge.Graph graph=session.graph(current);checkCancelled();return graph;
    }
    synchronized CrossWindowInstructionSearch.Result search(InstructionSearchModel.Mode mode,String query){
        checkCancelled();
        return CrossWindowInstructionSearch.search(session,format,section,current.relative,
            current.view.consumed+current.view.remaining,state,mode,query,
            CrossWindowInstructionSearch.MAX_WINDOWS,CrossWindowInstructionSearch.MAX_BYTES,CrossWindowInstructionSearch.MAX_MATCHES);
    }
    synchronized ExecutablePagination openMatch(CrossWindowInstructionSearch.Match match){
        checkCancelled();
        if(match==null)throw new IllegalArgumentException("missing match");
        ExecutablePagination target=open(session,format,section,match.windowOffset,match.windowLength,state);
        NativeExecutableBridge.Window w=target.current();
        if(match.rowIndex<0||match.rowIndex>=w.view.lines.size())throw new IllegalStateException("invalid match row");
        InteractiveDisassemblyModel.Line row=w.view.lines.get(match.rowIndex);
        if(row.address!=match.address||w.relative+row.offset!=match.sectionOffset||
            w.fileOffset+row.offset!=match.fileOffset||row.length!=match.length||
            !row.family.equals(match.family)||!row.bytesText.equals(match.bytes))
            throw new IllegalStateException("match changed");
        checkCancelled();
        return target;
    }
    synchronized boolean canPrevious(){return index>0;}
    synchronized OptionalLong nextOffset(){
        if(!current.next.isPresent())return OptionalLong.empty();
        long offset=current.next.getAsLong();
        long remaining=current.region.size-offset;
        // Never skip an unaligned suffix in fixed-width architectures.
        if(remaining<alignment)return OptionalLong.empty();
        return OptionalLong.of(offset);
    }
    synchronized boolean canNext(){return nextOffset().isPresent();}
    synchronized int historySize(){return history.size();}
    synchronized NativeExecutableBridge.Window next(){
        OptionalLong candidate=nextOffset();
        if(!candidate.isPresent())throw new IllegalStateException("no verified continuation");
        long offset=candidate.getAsLong();
        long limit=Math.min((long)pageSize,current.region.size-offset);
        int length=(int)(limit-limit%alignment);
        if(length<=0)throw new IllegalStateException("no aligned continuation");
        Request request=new Request(offset,length);
        NativeExecutableBridge.Window decoded=decode(request);
        // Mutation follows successful, uncancelled decoding only.
        while(history.size()>index+1)history.remove(history.size()-1);
        history.add(request);index++;
        if(history.size()>MAX_HISTORY){history.remove(0);index--;}
        current=decoded;
        return current;
    }
    synchronized NativeExecutableBridge.Window previous(){
        if(index==0)throw new IllegalStateException("no retained previous boundary");
        NativeExecutableBridge.Window decoded=decode(history.get(index-1));
        index--;current=decoded;return current;
    }
}
