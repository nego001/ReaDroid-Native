package com.readroid.app;
import java.util.*;

/** Immutable, bounded NDDF pages over an exact, read-only instruction window.
 * Structural checks do not certify complete architectural data-flow semantics. */
final class NativeDataFlowBridge {
    static final int MAX_INPUT=4096,MAX_PAGE=128,MAX_OUTPUT=64+48*128,MAX_FACTS=262144,MAX_WORK=4194304;
    private NativeDataFlowBridge(){}
    static native int abiVersion();
    private static native byte[] nativePage(byte[] input,int arch,long pc,int mode,int owner,int start,int limit);
    static final class BudgetExceeded extends IllegalStateException {
        public BudgetExceeded(String message){super(message);}
    }
    static final class Record {
        final int owner,kind,detail,extra;
        private final long[] values;
        private Record(int[] f,long[] q){owner=f[0];kind=f[1];detail=f[2];extra=f[3];values=q;}
        long value(int i){return values[i];}
    }
    static final class Page {
        final int architecture,stop,mode,requested,consumed,rows,blocks,owner,start,total,flags,work;
        final long pc;final OptionalInt next;final List<Record> records;
        private Page(int a,int s,int m,long pc,int[] h,List<Record> records){
            architecture=a;stop=s;mode=m;this.pc=pc;requested=h[0];consumed=h[1];rows=h[2];blocks=h[3];owner=h[4];start=h[5];total=h[6];flags=h[9];work=h[10];
            next=h[8]==0?OptionalInt.empty():OptionalInt.of(h[8]);this.records=Collections.unmodifiableList(records);
        }
    }
    static final class Session {
        private final byte[] snapshot;
        private final NativeInstructionBridge.Page meta;
        private final NativeOperandBridge.Page operands;
        private final NativeControlFlowBridge.Graph graph;
        final int architecture;final long pc;
        private Session(byte[] bytes,int arch,long pc){
            snapshot=bytes;architecture=arch;this.pc=pc;
            meta=NativeInstructionBridge.decode(bytes,arch,pc);
            operands=NativeOperandBridge.decode(bytes,arch,pc);NativeOperandBridge.verify(operands,meta);
            graph=NativeControlFlowBridge.decode(bytes,arch,pc);
        }
        void verifyView(InteractiveDisassemblyModel.View view){
            require(view!=null&&view.architecture==architecture&&view.start==pc&&view.consumed==meta.consumed&&view.remaining==snapshot.length-meta.consumed&&view.stop.ordinal()==meta.stop&&view.lines.size()==meta.rows.size());
            final String digits="0123456789ABCDEF";
            for(int i=0;i<view.lines.size();i++){
                InteractiveDisassemblyModel.Line line=view.lines.get(i);
                NativeInstructionBridge.Row m=meta.rows.get(i);NativeOperandBridge.Row o=operands.rows.get(i);
                require(line.address==m.address&&line.offset==o.offset&&line.length==o.length&&line.familyId==m.family&&line.coverage.ordinal()==o.state);
                StringBuilder hex=new StringBuilder();for(byte v:m.bytes()){if(hex.length()>0)hex.append(' ');hex.append(digits.charAt((v&255)>>>4)).append(digits.charAt(v&15));}
                require(line.bytesText.equals(hex.toString()));
            }
        }
        Page page(int mode,int owner,int start,int limit){
            query(mode,owner,start,limit);cancel();
            Page page=parse(nativePage(snapshot,architecture,pc,mode,owner,start,limit),snapshot.length,pc,meta,operands,graph,mode,owner,start,limit);
            if(mode==3||mode==4){
                cancel();
                Page reads=parse(nativePage(snapshot,architecture,pc,2,owner,0,MAX_PAGE),snapshot.length,pc,meta,operands,graph,2,owner,0,MAX_PAGE);
                verifyDependencies(page,reads);
            }
            cancel();return page;
        }
    }
    static Session open(byte[] input,int arch,long pc){
        if(input==null||input.length==0||input.length>MAX_INPUT||arch<1||arch>5)throw new IllegalArgumentException("invalid NDDF session");
        cancel();if(abiVersion()!=1)throw new IllegalStateException("unsupported NDDF ABI");
        Session s=new Session(input.clone(),arch,pc);cancel();return s;
    }
    private static void cancel(){if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();}
    private static void require(boolean valid){if(!valid)throw new IllegalStateException("invalid NDDF response");}
    private static boolean global(int mode){return mode==1||mode==10;}
    private static boolean blockMode(int mode){return mode==5||mode==8||mode==9;}
    private static void query(int m,int o,int s,int l){
        if(m<1||m>10||o<0||o>4096||(global(m)&&o!=0)||s<0||s>MAX_FACTS||l<1||l>MAX_PAGE)throw new IllegalArgumentException("invalid NDDF query");
    }
    private static int u8(byte[] b,int p){return b[p]&255;}
    private static long u32(byte[] b,int p){return (long)u8(b,p)|((long)u8(b,p+1)<<8)|((long)u8(b,p+2)<<16)|((long)u8(b,p+3)<<24);}
    private static long u64(byte[] b,int p){return u32(b,p)|(u32(b,p+4)<<32);}
    private static boolean storage(int a,int s){return a==1?s<8:a==2?s<16:a==3||a==4?s>=32&&s<47:s>=64&&s<=95;}
    private static int domain(int a){return a==1?8:a==2?16:a==5?32:15;}
    private static long full(int a){return a==2||a==5?-1L:0xffffffffL;}
    private static boolean pred(int arch,int p){return arch==4?p==0x300:p==0||(p>=0x100&&p<=0x10f)||arch==5&&p==0x200;}
    private static int blockAt(NativeControlFlowBridge.Graph graph,int row){
        int lo=0,hi=graph.blocks.size();while(lo<hi){int mid=(lo+hi)>>>1;if(graph.blocks.get(mid).firstRow<=row)lo=mid+1;else hi=mid;}
        require(lo>0);NativeControlFlowBridge.Block b=graph.blocks.get(lo-1);require(row-b.firstRow<b.rowCount);return lo-1;
    }
    private static int expectedPredicate(NativeInstructionBridge.Page meta,NativeControlFlowBridge.Graph graph,int row){
        NativeControlFlowBridge.Block block=graph.blocks.get(blockAt(graph,row));
        if(row==block.firstRow+block.rowCount-1){
            return block.predicate==0?0:block.predicate==1?0x100+block.value:block.predicate==2?0x200:0x300;
        }
        if(meta.architecture==4)return 0x300;
        if(meta.architecture==3){int condition=u8(meta.rows.get(row).bytes(),3)>>>4;return condition==14?0:0x100+condition;}
        return 0;
    }
    // Every dependency must refer to a read bit. A complete, reachable
    // result must cover all read bits, including alternative origins.
    static void verifyDependencies(Page links,Page accesses){
        require((links.mode==3||links.mode==4)&&accesses.mode==2&&links.owner==accesses.owner&&links.pc==accesses.pc&&links.architecture==accesses.architecture&&links.requested==accesses.requested&&links.consumed==accesses.consumed&&links.rows==accesses.rows&&links.blocks==accesses.blocks&&accesses.start==0&&!accesses.next.isPresent());
        Map<Integer,Long> reads=new HashMap<>(),covered=new HashMap<>();
        for(Record r:accesses.records)if(r.value(0)!=0)reads.put(r.kind,r.value(0));
        for(Record r:links.records){
            long mask=reads.getOrDefault(r.kind,0L);require((r.value(0)&~mask)==0);
            covered.merge(r.kind,r.value(0),(a,b)->a|b);
        }
        if(links.start==0&&!links.next.isPresent()&&(links.mode==3||(links.flags&1)!=0))require(covered.equals(reads));
    }
    static Page parse(byte[] w,int requested,long pc,NativeInstructionBridge.Page meta,NativeOperandBridge.Page operands,NativeControlFlowBridge.Graph graph,int mode,int owner,int start,int limit){
        query(mode,owner,start,limit);
        NativeOperandBridge.verify(operands,meta);
        int arch=meta.architecture,rows=meta.rows.size(),blocks=graph.blocks.size();
        require(graph.architecture==arch&&graph.pc==pc&&graph.requested==requested&&graph.consumed==meta.consumed&&graph.stop==meta.stop);
        require(w!=null&&w.length>=64&&w.length<=MAX_OUTPUT&&w[0]=='N'&&w[1]=='D'&&w[2]=='D'&&w[3]=='F'&&w[4]==1&&u8(w,5)==arch&&u8(w,6)==meta.stop&&u8(w,7)==mode&&u64(w,8)==pc);
        int[] h=new int[12];for(int i=0;i<h.length;i++){long n=u32(w,16+i*4);require(n<=MAX_WORK);h[i]=(int)n;}
        int total=h[6],count=h[7],next=h[8],flags=h[9];
        require(h[0]==requested&&h[1]==meta.consumed&&h[2]==rows&&h[3]==blocks&&h[4]==owner&&h[5]==start&&h[11]==0);
        require(global(mode)||owner<(blockMode(mode)?blocks:rows));
        int bound=mode==1?rows:mode==10?blocks:mode==2||mode>=6&&mode<=9?domain(arch):mode==5?MAX_FACTS:65536;
        require(total<=bound&&(!global(mode)||total==bound)&&start<=total&&count==Math.min(limit,total-start)&&next==(start+count<total?start+count:0)&&w.length==64+48*count);
        int allowed=mode==4||mode==5?3:mode==6||mode==7?4:mode==8||mode==9?8:0;
        require((flags&~allowed)==0&&((flags&2)==0||(flags&1)!=0));
        require((mode>=4&&mode<=9)?h[10]>0:h[10]==0);
        if((mode==4||mode==5)&&(flags&1)==0)require(total==0);
        List<Record> result=new ArrayList<>();int lastStorage=-1,lastKind=-1,lastId=-1;long full=full(arch);
        Set<String> seen=new HashSet<>();
        for(int i=0;i<count;i++){
            int p=64+i*48;int[] f=new int[4];long[] q=new long[4];
            for(int j=0;j<4;j++){long n=u32(w,p+j*4);require(n<=4096);f[j]=(int)n;q[j]=u64(w,p+16+j*8);}
            if(mode==1){
                int id=start+i;NativeInstructionBridge.Row m=meta.rows.get(id);NativeOperandBridge.Row o=operands.rows.get(id);
                require(f[0]==id&&f[1]==blockAt(graph,id)&&f[2]<=2&&pred(arch,f[3])&&f[3]==expectedPredicate(meta,graph,id)&&q[0]==m.address&&q[1]==o.offset&&q[2]==o.length&&q[3]>=0&&q[3]<=domain(arch));
                require(f[2]==0||q[3]==0);
                if(meta.architecture>=3&&m.family==0)require(f[2]==1);
            }else if(mode==10){
                int id=start+i;NativeControlFlowBridge.Block b=graph.blocks.get(id);
                require(f[0]==id&&f[1]==b.firstRow&&f[2]==b.rowCount&&f[3]==0&&q[0]==b.address&&q[1]==b.offset&&q[2]==b.length&&q[3]==0);
            }else{
                require(f[0]==owner&&storage(arch,f[1])&&f[1]>=lastStorage);
                if(mode==2){
                    require(f[1]>lastStorage&&f[2]==0&&f[3]==0&&((q[0]|q[1]|q[2]|q[3])&~full)==0&&(q[0]|q[1]|q[2])!=0&&(q[1]&q[2])==0&&(q[3]&~(q[1]|q[2]))==0);
                    require(q[3]==(expectedPredicate(meta,graph,owner)==0?(q[1]|q[2]):0));
                    require(q[2]==0||((arch==2||arch==5)&&q[2]==0xffffffff00000000L&&q[1]==0xffffffffL));
                }else if(mode>=6){
                    require(f[1]>lastStorage&&f[2]==0&&f[3]==0&&q[0]!=0&&(q[0]&~full)==0&&q[1]==0&&q[2]==0&&q[3]==0);
                }else{
                    require(f[2]>=1&&f[2]<=(mode==3?3:4)&&f[3]<(f[2]==1?blocks:rows)&&q[0]!=0&&(q[0]&~full)==0&&(q[1]&~q[0])==0&&q[2]==0&&q[3]==0);
                    require(f[2]==2||q[1]==0);
                    if(f[2]==4){
                        NativeControlFlowBridge.Block source=graph.blocks.get(blockAt(graph,f[3]));
                        require(source.end==4&&f[3]==source.firstRow+source.rowCount-1);
                    }
                    if(mode==3){require(f[2]==1?f[3]==blockAt(graph,owner):f[3]<owner&&blockAt(graph,f[3])==blockAt(graph,owner));}
                    else if(f[1]==lastStorage){require(f[2]>lastKind||f[2]==lastKind&&f[3]>lastId);}
                    require(seen.add(f[1]+":"+f[2]+":"+f[3]));
                }
                lastStorage=f[1];lastKind=f[2];lastId=f[3];
            }
            result.add(new Record(f,q));
        }
        return new Page(arch,meta.stop,mode,pc,h,result);
    }
}
