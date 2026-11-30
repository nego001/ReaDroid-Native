package com.readroid.app;
import java.util.*;

/** Bounded local candidate graph. No runtime reachability or execution claims. */
final class NativeControlFlowBridge {
    static final int MAX_INPUT=4096,MAX_OUTPUT=32+MAX_INPUT*24+MAX_INPUT*3*16;
    private NativeControlFlowBridge(){}
    static native int abiVersion();
    private static native byte[] nativeDecode(byte[] input,int arch,long pc);
    static final class Edge {
        final int from,kind,destination,predicate,value;final long payload;
        private Edge(int f,int k,int d,int p,int v,long a){from=f;kind=k;destination=d;predicate=p;value=v;payload=a;}
    }
    static final class Block {
        final long address;final int offset,length,firstRow,rowCount,end,predicate,value,firstEdge,edgeCount;
        private Block(long a,int o,int l,int f,int n,int e,int p,int v,int fe,int ec){address=a;offset=o;length=l;firstRow=f;rowCount=n;end=e;predicate=p;value=v;firstEdge=fe;edgeCount=ec;}
    }
    static final class Graph {
        final int architecture,requested,consumed,stop;final long pc;
        final List<Block> blocks;final List<Edge> edges;
        private Graph(int a,long p,int r,int c,int s,List<Block> b,List<Edge> e){
            architecture=a;pc=p;requested=r;consumed=c;stop=s;blocks=Collections.unmodifiableList(b);edges=Collections.unmodifiableList(e);
        }
        List<Edge> outgoing(int i){
            Block b=blocks.get(i);return edges.subList(b.firstEdge,b.firstEdge+b.edgeCount);
        }
    }
    static Graph decode(byte[] input,int arch,long pc){
        if(input==null||input.length==0||input.length>MAX_INPUT||arch<1||arch>5)throw new IllegalArgumentException("invalid graph request");
        byte[] snapshot=input.clone();
        if(abiVersion()!=1)throw new IllegalStateException("unsupported graph ABI");
        NativeInstructionBridge.Page m=NativeInstructionBridge.decode(snapshot,arch,pc);
        NativeOperandBridge.Page o=NativeOperandBridge.decode(snapshot,arch,pc);
        return parse(nativeDecode(snapshot,arch,pc),snapshot.length,pc,m,o);
    }
    private static void require(boolean b){if(!b)throw new IllegalStateException("invalid NDCF response");}
    private static int u8(byte[] b,int p){return b[p]&255;}
    private static int u16(byte[] b,int p){return u8(b,p)|(u8(b,p+1)<<8);}
    private static long u32(byte[] b,int p){return (long)u16(b,p)|((long)u16(b,p+2)<<16);}
    private static long u64(byte[] b,int p){return u32(b,p)|(u32(b,p+4)<<32);}
    private static boolean predicate(int arch,int p,int v){
        return arch==4?p==3&&v==0:p==0&&v==0||p==1&&v<=15||arch==5&&p==2&&v==0;
    }
    private static boolean terminal(int arch,int family,int end){
        if(arch<=2){
            return family==119?(end==3||end==4):family==2?end==5:family==3?end==6:end<=1;
        }
        if(arch==5){
            if(family==0)return end==7;
            if(family>=18&&family<=22)return end==3||end==4;
            if(family==23)return end==5;
            return end<=1;
        }
        if(family==0||arch==4&&family==2)return end==7;
        if(arch==3&&(family==10||family==11)||arch==4&&(family==13||family==14))return end==3||end==4;
        return end<=1||end==3||end==7;
    }
    static Graph parse(byte[] wire,int requested,long pc,NativeInstructionBridge.Page meta,NativeOperandBridge.Page operands){
        require(meta!=null&&operands!=null&&requested>0&&requested<=MAX_INPUT);
        NativeOperandBridge.verify(operands,meta);
        int arch=meta.architecture,consumed=meta.consumed,stop=meta.stop;
        require(wire!=null&&wire.length>=32&&wire.length<=MAX_OUTPUT);
        require(wire[0]=='N'&&wire[1]=='D'&&wire[2]=='C'&&wire[3]=='F'&&wire[4]==1&&u8(wire,5)==arch&&u8(wire,6)==stop&&wire[7]==0);
        require(u64(wire,8)==pc&&u32(wire,16)==requested&&u32(wire,20)==consumed&&consumed<=requested&&(stop==0)==(consumed==requested));
        long n=u32(wire,24),e=u32(wire,28);
        require(n<=meta.rows.size()&&e<=n*3&&e>=n&&32+n*24+e*16==wire.length);
        List<Block> blocks=new ArrayList<>();List<Edge> edges=new ArrayList<>();
        int off=0,row=0,edge=0,p=32;
        Map<Long,Integer> leaders=new HashMap<>();Set<Long> boundaries=new HashSet<>();
        for(NativeInstructionBridge.Row r:meta.rows)boundaries.add(r.address);
        for(int i=0;i<n;i++,p+=24){
            long a=u64(wire,p);int o=u16(wire,p+8),l=u16(wire,p+10),f=u16(wire,p+12),c=u16(wire,p+14);
            int end=u8(wire,p+16),pred=u8(wire,p+17),v=u8(wire,p+18),fe=u16(wire,p+20),ec=u16(wire,p+22);
            require(a==pc+off&&o==off&&l>0&&l<=consumed-off&&f==row&&c>0&&c<=meta.rows.size()-row&&fe==edge&&ec>=1&&ec<=3&&ec<=e-edge);
            require(end<=7&&end!=2&&predicate(arch,pred,v)&&wire[p+19]==0);
            require(end!=0||i+1<n);require(end!=1||i+1==n);
            require(end!=7||c==1);
            int actual=0;
            for(int j=0;j<c;j++){
                NativeInstructionBridge.Row m=meta.rows.get(row+j);
                require(m.address==a+actual&&terminal(arch,m.family,j+1==c?end:0));actual+=m.bytes().length;
            }
            require(actual==l&&leaders.put(a,i)==null);
            blocks.add(new Block(a,o,l,f,c,end,pred,v,fe,ec));
            off+=l;row+=c;edge+=ec;
        }
        require(off==consumed&&row==meta.rows.size()&&edge==e);
        for(int i=0;i<blocks.size();i++){
            Block b=blocks.get(i);
            int expected=b.end<=1||b.end==7?1:b.end==4?2+(b.predicate==0?0:1):1+(b.predicate==0?0:1);
            require(expected==b.edgeCount);
            NativeOperandBridge.Row tail=operands.rows.get(b.firstRow+b.rowCount-1);
            NativeOperandBridge.Operand direct=null;
            for(NativeOperandBridge.Operand operand:tail.operands)if(operand.tag==6)direct=operand;
            for(int j=0;j<b.edgeCount;j++,p+=16){
                int from=u16(wire,p),k=u8(wire,p+2),d=u8(wire,p+3),pred=u8(wire,p+4),v=u8(wire,p+5);long payload=u64(wire,p+8);
                int expectedKind=b.end<=1?0:b.end==3?(j==0?1:4):b.end==4?(j==0?2:j==1?3:4):j==0?b.end:4;
                require(from==i&&k==expectedKind&&d<=9&&pred==b.predicate&&v==b.value&&u16(wire,p+6)==0);
                if(d==0)require(payload>=0&&payload<blocks.size());
                else if(d>=4)require(payload==0);
                if(k==0||k==3||k==4){
                    int next=b.offset+b.length;
                    if(next==requested)require(d==9);
                    else if(next==consumed)require(d==2&&payload==pc+next);
                    else require(d==0&&payload==i+1);
                }else if(k==1||k==2){
                    require(d<=5);
                    long targetAddress=d==0?blocks.get((int)payload).address:payload;
                    if(d>=1&&d<=3){
                        long relative=targetAddress-pc;
                        boolean within=Long.compareUnsigned(targetAddress,pc)>=0&&Long.compareUnsigned(relative,requested)<0;
                        if(d==1)require(within&&relative<consumed&&!boundaries.contains(targetAddress));
                        if(d==2)require(within&&relative>=consumed);
                        if(d==3)require(!within);
                    }
                    if(direct!=null){
                        byte[] q=direct.payload();
                        if(q[0]==1)require(d==5);
                        else require(d<=3&&targetAddress==u64(q,1));
                    }
                }else require(d==k+1);
                edges.add(new Edge(from,k,d,pred,v,payload));
            }
        }
        require(p==wire.length);
        return new Graph(arch,pc,requested,consumed,stop,blocks,edges);
    }
}
