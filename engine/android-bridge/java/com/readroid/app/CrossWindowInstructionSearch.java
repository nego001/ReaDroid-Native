package com.readroid.app;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Searches verified instruction rows in a single explicitly selected section.
 *  OFFSET means section-relative byte offset, not a page-relative offset.
 *  No raw fallback, cross-instruction byte matches, or speculative resync.
 */
final class CrossWindowInstructionSearch {
    static final int MAX_WINDOWS=64, MAX_BYTES=256*1024, MAX_MATCHES=512;
    enum Stop { SECTION_END, PARTIAL, UNALIGNED_TAIL, WINDOW_LIMIT, BYTE_LIMIT, MATCH_LIMIT }
    static final class Match {
        final long address,sectionOffset,fileOffset,windowOffset;
        final int windowLength,rowIndex,length;
        final String family,bytes;
        Match(NativeExecutableBridge.Window w,int i){
            InteractiveDisassemblyModel.Line row=w.view.lines.get(i);
            address=row.address;sectionOffset=w.relative+row.offset;fileOffset=w.fileOffset+row.offset;
            windowOffset=w.relative;windowLength=w.view.consumed+w.view.remaining;
            rowIndex=i;length=row.length;family=row.family;bytes=row.bytesText;
        }
    }
    static final class Result {
        final List<Match> matches;
        final Stop stop;
        final int windows,requestedBytes,decodedBytes;
        Result(List<Match> matches,Stop stop,int windows,int requestedBytes,int decodedBytes){
            this.matches=Collections.unmodifiableList(new ArrayList<>(matches));this.stop=stop;
            this.windows=windows;this.requestedBytes=requestedBytes;this.decodedBytes=decodedBytes;
        }
    }
    private CrossWindowInstructionSearch(){}
    private static void cancelled(){
        if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException("cross-window search interrupted");
    }
    private static long sectionOffset(String input){
        if(input==null||input.length()>InstructionSearchModel.MAX_QUERY)throw new IllegalArgumentException("invalid offset");
        String q=input.trim();boolean hex=q.startsWith("0x")||q.startsWith("0X");
        if(hex)q=q.substring(2);
        if(q.isEmpty()||q.length()>(hex?8:10))throw new IllegalArgumentException("invalid offset");
        for(int i=0;i<q.length();i++){
            char c=q.charAt(i);
            if(!(c>='0'&&c<='9'||hex&&(c>='a'&&c<='f'||c>='A'&&c<='F')))throw new IllegalArgumentException("invalid offset");
        }
        long n=Long.parseLong(q,hex?16:10);
        if(n>Integer.MAX_VALUE)throw new IllegalArgumentException("invalid offset");
        return n;
    }
    static Result search(NativeExecutableBridge.Session session,int format,int section,long start,int pageSize,int state,
                         InstructionSearchModel.Mode mode,String query,int maxWindows,int maxBytes,int maxMatches){
        if(session==null||mode==null||pageSize<1||pageSize>4096||maxWindows<1||maxWindows>MAX_WINDOWS||
            maxBytes<1||maxBytes>MAX_BYTES||maxMatches<1||maxMatches>MAX_MATCHES||pageSize>maxBytes)
            throw new IllegalArgumentException("invalid search limits");
        long target=mode==InstructionSearchModel.Mode.OFFSET?sectionOffset(query):-1;
        List<Match> hits=new ArrayList<>();
        int windows=0,requested=0,decoded=0;
        long offset=start;int length=pageSize;
        while(true){
            cancelled();
            NativeExecutableBridge.Window w=session.window(format,section,offset,length,state);
            cancelled();
            windows++;requested+=length;decoded+=w.view.consumed;
            List<Integer> indices;
            if(mode==InstructionSearchModel.Mode.OFFSET){
                long relative=target-w.relative;
                indices=new ArrayList<>(1);
                if(relative>=0&&relative<w.view.consumed)w.view.findOffset((int)relative).ifPresent(indices::add);
            }else indices=InstructionSearchModel.search(w.view,mode,query).indices;
            for(int i:indices){
                cancelled();
                if(hits.size()==maxMatches)return new Result(hits,Stop.MATCH_LIMIT,windows,requested,decoded);
                hits.add(new Match(w,i));
            }
            if(w.view.stop!=DisassemblyViewerModel.Stop.COMPLETE)return new Result(hits,Stop.PARTIAL,windows,requested,decoded);
            if(w.remaining==0)return new Result(hits,Stop.SECTION_END,windows,requested,decoded);
            if(!w.next.isPresent())throw new IllegalStateException("missing verified continuation");
            offset=w.next.getAsLong();
            int arch=w.view.architecture,align=arch==3||arch==5?4:arch==4?2:1;
            long remaining=w.region.size-offset;
            if(remaining<align)return new Result(hits,Stop.UNALIGNED_TAIL,windows,requested,decoded);
            if(hits.size()==maxMatches)return new Result(hits,Stop.MATCH_LIMIT,windows,requested,decoded);
            if(windows==maxWindows)return new Result(hits,Stop.WINDOW_LIMIT,windows,requested,decoded);
            long limit=Math.min(Math.min((long)pageSize,remaining),maxBytes-requested);
            length=(int)(limit-limit%align);
            if(length==0)return new Result(hits,Stop.BYTE_LIMIT,windows,requested,decoded);
        }
    }
}
