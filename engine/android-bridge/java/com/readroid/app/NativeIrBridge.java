package com.readroid.app;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

/** NDIR v1, immutable window-scoped records. Structural validation is not
 * a proof of the recovered instruction semantics or CFG completeness. */
final class NativeIrBridge {
    static final int HEADER=64, RECORD=120, MAX_PAGE=128, MAX_INPUT=4096, MAX_DEFS=262144;
    static final int MAX_OUTPUT=HEADER+RECORD*MAX_PAGE, NONE=-1;
    private NativeIrBridge(){}
    static native int abiVersion();
    static native byte[] nativePage(byte[] input,int arch,long pc,int mode,int owner,int start,int limit);
    static final class BudgetExceeded extends IllegalStateException {
        BudgetExceeded(String message){super(message);}
    }
    static final class Record {
        private final int[] fields;
        private final long[] words;
        private final byte[] bytes;
        private Record(int[] f,long[] w,byte[] b){fields=f;words=w;bytes=b;}
        int field(int i){return fields[i];}
        long word(int i){return words[i];}
        byte[] payload(){return bytes.clone();}
    }
    static final class Page {
        final int architecture,stop,mode,requested,consumed,rows,blocks,definitions,owner,start,total,flags;
        final long pc;
        final OptionalInt next;
        final List<Record> records;
        private Page(int arch,int stop,int mode,long pc,int[] h,List<Record> records){
            architecture=arch;this.stop=stop;this.mode=mode;this.pc=pc;
            requested=h[0];consumed=h[1];rows=h[2];blocks=h[3];definitions=h[4];
            owner=h[5];start=h[6];total=h[7];flags=h[10];
            next=h[9]==NONE?OptionalInt.empty():OptionalInt.of(h[9]);
            this.records=Collections.unmodifiableList(new ArrayList<>(records));
        }
    }
    static final class Session {
        private final byte[] snapshot;
        final int architecture;
        final long pc;
        private final NativeInstructionBridge.Page meta;
        private final NativeControlFlowBridge.Graph graph;
        private Session(byte[] bytes,int arch,long pc){
            snapshot=bytes;architecture=arch;this.pc=pc;
            meta=NativeInstructionBridge.decode(snapshot,arch,pc);
            graph=NativeControlFlowBridge.decode(snapshot,arch,pc);
        }
        void verifyView(InteractiveDisassemblyModel.View view){
            require(view!=null&&view.architecture==architecture&&view.start==pc&&view.consumed==meta.consumed
                &&view.remaining==snapshot.length-meta.consumed&&view.stop.ordinal()==meta.stop&&view.lines.size()==meta.rows.size());
            for(int i=0;i<view.lines.size();i++){
                InteractiveDisassemblyModel.Line line=view.lines.get(i);
                NativeInstructionBridge.Row m=meta.rows.get(i);
                byte[] bytes=m.bytes();
                require(line.address==m.address&&line.length==bytes.length&&line.familyId==m.family);
                StringBuilder hex=new StringBuilder();
                for(byte v:bytes){if(hex.length()>0)hex.append(' ');hex.append("0123456789ABCDEF".charAt((v&255)>>>4)).append("0123456789ABCDEF".charAt(v&15));}
                require(line.bytesText.equals(hex.toString()));
            }
        }
        Page page(int mode,int owner,int start,int limit){
            query(mode,owner,start,limit);cancel();
            Page p= parse(nativePage(snapshot,architecture,pc,mode,owner,start,limit),snapshot.length,architecture,pc,mode,owner,start,limit);
            require(p.rows==meta.rows.size()&&p.consumed==meta.consumed&&p.stop==meta.stop&&p.blocks==graph.blocks.size());
            if(mode==1)for(Record r:p.records){
                NativeInstructionBridge.Row m=meta.rows.get(r.field(0));
                require(r.word(0)==m.address&&r.word(1)==m.bytes().length);
                NativeControlFlowBridge.Block b=graph.blocks.get(r.field(1));
                require(r.field(0)>=b.firstRow&&r.field(0)-b.firstRow<b.rowCount);
            }
            cancel();return p;
        }
    }
    static Session open(byte[] input,int arch,long pc){
        if(input==null||input.length==0||input.length>MAX_INPUT||arch<1||arch>5)throw new IllegalArgumentException("invalid NDIR input");
        cancel();if(abiVersion()!=1)throw new IllegalStateException("unsupported NDIR ABI");
        Session s=new Session(input.clone(),arch,pc);cancel();return s;
    }
    private static void cancel(){if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();}
    private static void require(boolean v){if(!v)throw new IllegalStateException("invalid NDIR packet");}
    private static boolean range(int v,int max){return v>=0&&v<max;}
    private static boolean between(int v,int min,int max){return v>=min&&v<=max;}
    private static boolean global(int m){return m==1||m==2||m==8;}
    private static void query(int m,int o,int s,int l){
        if(!between(m,1,8)||!between(o,0,MAX_DEFS)||!between(s,0,MAX_DEFS)||!between(l,1,MAX_PAGE)||(global(m)&&o!=0))
            throw new IllegalArgumentException("invalid NDIR query");
    }
    private static boolean storage(int a,int s){
        return a==1?between(s,0,7):a==2?between(s,0,15):a==3||a==4?between(s,32,47):between(s,64,95);
    }
    private static long full(int a){return a==2||a==5?-1L:0xffffffffL;}
    private static boolean masks(long mask,long zero,long full){return mask!=0&&(mask&zero)==0&&((mask|zero)&~full)==0;}
    private static void zeros(int[] f,int from){for(int i=from;i<f.length;i++)require(f[i]==0);}
    private static void noWords(long[] q,int from){for(int i=from;i<q.length;i++)require(q[i]==0);}
    private static void noBytes(byte[] b,int from){for(int i=from;i<b.length;i++)require(b[i]==0);}
    private static void expr(int[] f,long[] q,byte[] b){
        int id=f[0],k=f[1],w=f[2],x=f[3],y=f[4],z=f[5],arg=f[6],src=f[7];
        require(between(k,1,11)&&between(w,0,512)&&between(src,0,1));
        if(src==0)require(q[0]==0);
        require(q[2]==0);if(k!=10)require(q[1]==0);
        int refs=(k==5||k==11)?2:k==8?3:(k==6||k==7||k==9||k==10)?1:0;
        int[] ids={x,y,z};for(int i=0;i<3;i++)require(i<refs?range(ids[i],id):ids[i]==NONE);
        switch(k){
            case 1:require(between(arg,0,7));break;
            case 2:
                require(w>0&&arg==(w+7)/8);
                if(w%8!=0)require(((b[arg-1]&255)>>(w%8))==0);
                noBytes(b,arg);return;
            case 3:require(w==0&&between(arg,0,1));break;
            case 4:require(arg==0);break;
            case 5:require(between(arg,1,8)&&(arg>=7?w==0:w>0));break;
            case 6:require(w>0&&between(arg,0,511)&&arg+w<=512);break;
            case 7:case 9:require(w>0&&between(arg,1,2));break;
            case 8:require(arg==0);break;
            case 10:require(w>0&&between(arg,1,5)&&q[1]>=0&&q[1]<=65535);break;
            case 11:require(w>1&&arg==0);break;
            default:throw new IllegalStateException("invalid expression");
        }
        noBytes(b,0);
    }
    static Page parse(byte[] packet,int requested,int arch,long pc,int mode,int owner,int start,int limit){
        query(mode,owner,start,limit);
        require(between(requested,1,MAX_INPUT)&&between(arch,1,5)&&packet!=null&&packet.length>=HEADER&&packet.length<=MAX_OUTPUT);
        ByteBuffer b=ByteBuffer.wrap(packet).order(ByteOrder.LITTLE_ENDIAN);
        require(b.get()=='N'&&b.get()=='D'&&b.get()=='I'&&b.get()=='R'&&b.get()==1&&b.get()==arch);
        int stop=b.get()&255;
        require(between(stop,0,2)&&b.get()==mode&&b.getLong()==pc);
        int[] h=new int[12];for(int i=0;i<h.length;i++)h[i]=b.getInt();
        int consumed=h[1],rows=h[2],blocks=h[3],defs=h[4],total=h[7],count=h[8];
        require(h[0]==requested&&between(consumed,0,requested)&&(stop==0)==(consumed==requested)
            &&between(rows,0,consumed)&&between(blocks,0,rows)&&(rows==0)==(blocks==0)&&between(defs,0,MAX_DEFS));
        require(h[5]==owner&&h[6]==start&&between(total,0,MAX_DEFS)&&start<=total
            &&count==Math.min(limit,total-start)&&h[9]==(start+count<total?start+count:NONE)
            &&between(h[10],0,1)&&h[11]==0&&packet.length==HEADER+count*RECORD);
        if(mode==1)require(total==rows);
        if(mode==2||mode==8)require(total==defs);
        if(mode==3)require(range(owner,defs)&&total>0&&total<=blocks+1);
        if(between(mode,4,7))require(range(owner,rows)&&total<=(mode==6?32:8));
        List<Record> records=new ArrayList<>(count);
        long full=full(arch);
        for(int i=0;i<count;i++){
            int[] f=new int[8];long[] q=new long[3];byte[] data=new byte[64];
            for(int j=0;j<8;j++)f[j]=b.getInt();for(int j=0;j<3;j++)q[j]=b.getLong();b.get(data);
            require(f[0]==start+i);
            switch(mode){
                case 1:
                    require(range(f[1],blocks)&&between(f[2],1,3)&&(f[3]==NONE||range(f[3],defs))
                        &&between(f[4],0,8)&&between(f[5],0,8)&&between(f[6],0,1)&&f[7]==0);
                    require((f[2]==1)==(f[3]!=NONE)&& (f[6]==0||f[2]==3)&& (f[2]!=1||f[4]>0));
                    require(q[1]>0&&q[1]<=15&&q[2]==0);
                    require(Long.compareUnsigned(q[0]-pc,Integer.toUnsignedLong(consumed))<0&&q[1]<=consumed-(q[0]-pc));
                    break;
                case 2:
                    require(storage(arch,f[1])&&between(f[2],1,3)&&f[7]==0);
                    if(f[2]==1){require(range(f[3],blocks)&&f[4]==NONE&&f[5]==NONE&&between(f[6],1,blocks+1));noWords(q,0);}
                    else if(f[2]==2){require(range(f[3],rows)&&range(f[4],8)&&(f[5]==NONE||range(f[5],defs))&&f[6]==0&&masks(q[0],q[1],full)&&q[2]==0);
                        require((f[5]==NONE)==((q[0]|q[1])==full));}
                    else{require(range(f[3],rows)&&f[4]==NONE&&f[5]==NONE&&f[6]==0);noWords(q,0);}
                    break;
                case 3:
                    require(f[1]==0?f[2]==NONE&&f[3]==NONE: f[1]==1&&range(f[2],blocks)&&range(f[3],defs));
                    zeros(f,4);noWords(q,0);break;
                case 4:
                    require(storage(arch,f[1])&&range(f[2],defs)&&masks(q[0],q[1],full)&&q[2]==0);
                    zeros(f,3);break;
                case 5:case 6:expr(f,q,data);break;
                case 7:
                    require(range(f[1],32)&&between(f[2],0,9)&&between(f[3],0,1));
                    zeros(f,4);if(f[3]==0)require(q[0]==0);noWords(q,1);break;
                case 8:
                    require(storage(arch,f[1])&&(q[0]&~full)==0&&(q[1]&~q[0])==0&&q[2]==0);
                    zeros(f,2);break;
                default:throw new IllegalStateException("invalid mode");
            }
            if(mode!=5&&mode!=6)noBytes(data,0);
            records.add(new Record(f,q,data));
        }
        require(!b.hasRemaining());
        return new Page(arch,stop,mode,pc,h,records);
    }
}
