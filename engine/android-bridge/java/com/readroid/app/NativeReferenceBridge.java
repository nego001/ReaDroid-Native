package com.readroid.app;
import java.util.*;

/** Immutable bounded reference pages. Validation is structural and cross-protocol,
 * not a proof of complete disassembly or authenticity of native output. */
final class NativeReferenceBridge {
    static final int MAX_INPUT=4096,MAX_PAGE=128,MAX_OUTPUT=64+32*MAX_PAGE,MAX_REFS=4096*9;
    private NativeReferenceBridge(){}
    static native int abiVersion();
    private static native byte[] nativePage(byte[] input,int arch,long pc,int mode,int segment,long key,int start,int limit);
    static final class Reference {
        final int id,row,offset,length,operand,kind,targetKind,segment,location,predicate,value;
        final long address,target;
        private Reference(int i,int r,int o,long a,int l,int op,int k,int t,int s,int loc,int p,int v,long dest){
            id=i;row=r;offset=o;address=a;length=l;operand=op;kind=k;targetKind=t;segment=s;location=loc;predicate=p;value=v;target=dest;
        }
    }
    static final class Page {
        final int architecture,requested,consumed,stop,allReferences,unknownRows,unprojectedRows,start,total;
        final long pc,key;final int mode,segment;
        final OptionalInt next;final List<Reference> references;
        private Page(int a,long p,int rq,int c,int s,int all,int u,int np,int st,int t,int m,int seg,long k,OptionalInt n,List<Reference> refs){
            architecture=a;pc=p;requested=rq;consumed=c;stop=s;allReferences=all;unknownRows=u;unprojectedRows=np;start=st;total=t;mode=m;segment=seg;key=k;next=n;references=Collections.unmodifiableList(refs);
        }
    }
    static final class Session {
        private final byte[] snapshot;private final NativeInstructionBridge.Page meta;private final NativeOperandBridge.Page operands;
        final int architecture;final long pc;
        private Session(byte[] b,int a,long p){
            snapshot=b;architecture=a;pc=p;
            meta=NativeInstructionBridge.decode(b,a,p);operands=NativeOperandBridge.decode(b,a,p);
            NativeOperandBridge.verify(operands,meta);
        }
        void verifyView(InteractiveDisassemblyModel.View view){
            require(view!=null&&view.architecture==architecture&&view.start==pc&&view.consumed==meta.consumed&&view.stop.ordinal()==meta.stop&&view.remaining==snapshot.length-meta.consumed&&view.lines.size()==meta.rows.size());
            for(int i=0;i<view.lines.size();i++){
                InteractiveDisassemblyModel.Line line=view.lines.get(i);
                NativeInstructionBridge.Row m=meta.rows.get(i);NativeOperandBridge.Row o=operands.rows.get(i);
                require(line.address==m.address&&line.offset==o.offset&&line.length==o.length&&line.familyId==m.family&&line.coverage.ordinal()==o.state);
                byte[] raw=m.bytes();StringBuilder hex=new StringBuilder(raw.length*3);
                final String digits="0123456789ABCDEF";
                for(byte v:raw){if(hex.length()>0)hex.append(' ');hex.append(digits.charAt((v&255)>>>4)).append(digits.charAt(v&15));}
                require(line.bytesText.equals(hex.toString()));
            }
        }
        Page page(int mode,int segment,long key,int start,int limit){
            query(mode,segment,key,start,limit);
            if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
            Page p=parse(nativePage(snapshot,architecture,pc,mode,segment,key,start,limit),snapshot.length,pc,meta,operands,mode,segment,key,start,limit);
            if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
            return p;
        }
    }
    static Session open(byte[] input,int arch,long pc){
        if(input==null||input.length==0||input.length>MAX_INPUT||arch<1||arch>5)throw new IllegalArgumentException("invalid NDXR window");
        if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
        if(abiVersion()!=1)throw new IllegalStateException("unsupported NDXR ABI");
        Session session=new Session(input.clone(),arch,pc);
        if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
        return session;
    }
    private static void query(int m,int s,long key,int start,int limit){
        if(m<1||m>6||(m==4?s<1||s>6:s!=0)||(m==2&&(key<0||key>=MAX_INPUT))||(m>=5&&key!=0)||start<0||start>MAX_REFS||limit<1||limit>MAX_PAGE)
            throw new IllegalArgumentException("invalid NDXR query");
    }
    private static void require(boolean b){if(!b)throw new IllegalStateException("invalid NDXR response");}
    private static int u8(byte[] b,int p){return b[p]&255;}
    private static int u16(byte[] b,int p){return u8(b,p)|(u8(b,p+1)<<8);}
    private static long u32(byte[] b,int p){return (long)u16(b,p)|((long)u16(b,p+2)<<16);}
    private static long u64(byte[] b,int p){return u32(b,p)|(u32(b,p+4)<<32);}
    private static boolean predicate(int arch,int p,int v){return arch==4?p==3&&v==0:p==0&&v==0||p==1&&v<=15||arch==5&&p==2&&v==0;}
    private static boolean directFamily(int a,int f){return a<=2?f==119:a==3?f==10:a==4?f==13:f>=18&&f<=21;}
    private static void targetOperand(byte[] q,int t,int seg,long dest){
        require(seg==0&&(q[0]==0?t==1&&dest==u64(q,1):t==3&&dest==0));
    }
    static Page parse(byte[] wire,int requested,long pc,NativeInstructionBridge.Page meta,NativeOperandBridge.Page operands,int mode,int segment,long key,int start,int limit){
        query(mode,segment,key,start,limit);NativeOperandBridge.verify(operands,meta);
        int a=meta.architecture,c=meta.consumed;
        require(wire!=null&&wire.length>=64&&wire.length<=MAX_OUTPUT);
        require(wire[0]=='N'&&wire[1]=='D'&&wire[2]=='X'&&wire[3]=='R'&&wire[4]==1&&u8(wire,5)==a&&u8(wire,6)==meta.stop&&u8(wire,7)<=1);
        require(u64(wire,8)==pc&&u32(wire,16)==requested&&u32(wire,20)==c&&requested>=1&&requested<=MAX_INPUT&&c<=requested&&(meta.stop==0)==(c==requested));
        long all=u32(wire,24),unknown=u32(wire,28),np=u32(wire,32),total=u32(wire,40),count=u32(wire,44),next=u32(wire,48);
        require(all<=meta.rows.size()*9L&&total<=all&&u32(wire,36)==start&&start<=total&&count==Math.min(limit,total-start)&&wire.length==64+count*32);
        require((wire[7]==1)==(start+count<total)&&next==(wire[7]==1?start+count:0));
        require(u8(wire,52)==mode&&u8(wire,53)==segment&&u16(wire,54)==0&&u64(wire,56)==key);
        int uc=0,nc=0;Set<Long> boundaries=new HashSet<>();
        for(NativeOperandBridge.Row row:operands.rows){boundaries.add(row.address);if(row.state==1)uc++;if(row.state==2)nc++;}
        require(unknown==uc&&np==nc);
        List<Reference> refs=new ArrayList<>();long lastId=-1;
        int lastRow=-1,lastOp=-2;
        for(int at=64;at<wire.length;at+=32){
            long id=u32(wire,at);int row=u16(wire,at+4),off=u16(wire,at+6);long address=u64(wire,at+8);
            int len=u8(wire,at+16),op=u8(wire,at+17),kind=u8(wire,at+18),t=u8(wire,at+19),seg=u8(wire,at+20),loc=u8(wire,at+21),p=u8(wire,at+22),v=u8(wire,at+23);long dest=u64(wire,at+24);
            require(id>lastId&&id<all&&row<operands.rows.size()&&row>=lastRow);
            NativeOperandBridge.Row source=operands.rows.get(row);
            require(address==source.address&&address==pc+off&&off==source.offset&&len==source.length&&kind>=1&&kind<=5&&t>=1&&t<=4&&predicate(a,p,v));
            require(t==2?seg>=1&&seg<=6:seg==0);require(t<=2||dest==0);
            int ordinal=op==255?-1:op;require(row!=lastRow||ordinal>lastOp);
            if(t==1){
                long relative=dest-pc;boolean within=Long.compareUnsigned(dest,pc)>=0&&Long.compareUnsigned(relative,requested)<0;
                require(loc==(!within?4:relative>=c?3:boundaries.contains(dest)?1:2));
            }else require(loc==5);
            int family=meta.rows.get(row).family;
            if(kind<=2){
                require(op==255&&t!=2);
                NativeOperandBridge.Operand direct=null;
                for(NativeOperandBridge.Operand o:source.operands)if(o.tag==6)direct=o;
                if(direct!=null){require(directFamily(a,family));targetOperand(direct.payload(),t,seg,dest);}
                else require(a>=3&&t==4&&family!=0);
            }else{
                require(source.state==0&&op<source.operands.size());
                NativeOperandBridge.Operand o=source.operands.get(op);byte[] q=o.payload();
                if(kind==3){require(a==5&&family==14&&o.tag==6);targetOperand(q,t,seg,dest);}
                else if(kind==4){require(o.tag==14);targetOperand(q,t,seg,dest);}
                else {
                    require((o.tag==5||o.tag==16)&&(q[0]==2||q[0]==3)&&u8(q,2)==255);
                    int s=u8(q,o.tag==5?23:24),targetCode=u8(q,12);
                    require(targetCode==2?t==3&&seg==0&&dest==0:targetCode==1&&t==(s==0?1:2)&&seg==s&&dest==u64(q,13));
                }
            }
            require(mode==1?address==key:mode==2?row==key:mode==3?t==1&&dest==key:mode==4?t==2&&seg==segment&&dest==key:mode==5?t==4:t==3);
            refs.add(new Reference((int)id,row,off,address,len,op,kind,t,seg,loc,p,v,dest));lastId=id;lastRow=row;lastOp=ordinal;
        }
        return new Page(a,pc,requested,c,meta.stop,(int)all,uc,nc,start,(int)total,mode,segment,key,wire[7]==1?OptionalInt.of((int)next):OptionalInt.empty(),refs);
    }
}
