package com.readroid.app;
import java.util.*;

/** Read-only bounded local candidate metadata. Structural validation is not
 * proof of function identity, complete discovery, or runtime reachability. */
final class NativeFunctionBridge {
    static final int MAX_INPUT=4096,MAX_SEEDS=128,MAX_PAGE=128,MAX_OUTPUT=72+48*128,MAX_MEMBERSHIPS=65536;
    private NativeFunctionBridge(){}
    static native int abiVersion();
    private static native byte[] nativePage(byte[] input,int arch,long pc,long[] seeds,int mode,int owner,int start,int limit);
    static final class Record {
        private final int[] fields;final long address,payload;
        private Record(int[] f,long a,long p){fields=f;address=a;payload=p;}
        int field(int i){return fields[i];}
    }
    static final class Page {
        final int architecture,stop,mode,requested,consumed,functions,blocks,sites,components,rejected,owner,start,total,seedCount,memberships;
        final long pc;final OptionalInt next;final List<Record> records;
        private Page(int a,int s,int m,long pc,int[] h,List<Record> r){
            architecture=a;stop=s;mode=m;this.pc=pc;requested=h[0];consumed=h[1];functions=h[2];blocks=h[3];sites=h[4];components=h[5];rejected=h[6];owner=h[7];start=h[8];total=h[9];next=h[11]==0?OptionalInt.empty():OptionalInt.of(h[11]);seedCount=h[12];memberships=h[13];records=Collections.unmodifiableList(r);
        }
    }
    static final class Session {
        private final byte[] snapshot;private final long[] seeds;
        private final NativeInstructionBridge.Page meta;private final NativeOperandBridge.Page operands;
        final int architecture;final long pc;
        private Session(byte[] b,int a,long p,long[] s){
            snapshot=b;architecture=a;pc=p;seeds=s;
            meta=NativeInstructionBridge.decode(b,a,p);operands=NativeOperandBridge.decode(b,a,p);NativeOperandBridge.verify(operands,meta);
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
            Page p=parse(nativePage(snapshot,architecture,pc,seeds,mode,owner,start,limit),snapshot.length,pc,seeds,meta,operands,mode,owner,start,limit);
            cancel();return p;
        }
    }
    static Session open(byte[] input,int arch,long pc,long[] seeds){
        if(input==null||input.length<1||input.length>MAX_INPUT||arch<1||arch>5||seeds==null||seeds.length>MAX_SEEDS)throw new IllegalArgumentException("invalid NDFN session");
        cancel();if(abiVersion()!=1)throw new IllegalStateException("unsupported NDFN ABI");
        Session s=new Session(input.clone(),arch,pc,seeds.clone());cancel();return s;
    }
    private static void cancel(){if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();}
    private static void query(int m,int o,int s,int n){
        if(m<1||m>10||o<0||o>4096||((m==1||m==3||m==7)&&o!=0)||s<0||s>196608||n<1||n>128)throw new IllegalArgumentException("invalid NDFN query");
    }
    private static void require(boolean b){if(!b)throw new IllegalStateException("invalid NDFN response");}
    private static int u8(byte[] b,int p){return b[p]&255;}
    private static long u32(byte[] b,int p){return (long)u8(b,p)|((long)u8(b,p+1)<<8)|((long)u8(b,p+2)<<16)|((long)u8(b,p+3)<<24);}
    private static long u64(byte[] b,int p){return u32(b,p)|(u32(b,p+4)<<32);}
    private static boolean predicate(int arch,int p,int v){return arch==4?p==3&&v==0:p==0&&v==0||p==1&&v<=15||arch==5&&p==2&&v==0;}
    private static boolean within(int id,int n){return id>=0&&id<n;}
    private static boolean zeros(int[] v,int from){for(int i=from;i<v.length;i++)if(v[i]!=0)return false;return true;}
    private static void evidence(int k,int source,int p,int v,int arch,int rows,int seeds){
        require(k==1?within(source,seeds)&&p==0&&v==0:k==2&&within(source,rows)&&predicate(arch,p,v));
    }
    // Independent check of the link bit/opcode for the frozen supported families.
    private static boolean callRow(int arch,NativeInstructionBridge.Row r){
        byte[] b=r.bytes();int family=r.family;
        if(arch<=2)return family==119&&b.length>=5&&u8(b,b.length-5)==0xe8;
        if(arch==3)return b.length==4&&(family==10&&(u32(b,0)&0x01000000L)!=0||family==11&&(u32(b,0)&0x0ffffff0L)==0x012fff30L);
        if(arch==4)return family==13&&b.length==4&&(u8(b,3)&0xd0)==0xd0||family==14&&b.length==2&&(u8(b,0)&0x80)!=0;
        return b.length==4&&(family==18&&(u32(b,0)&0xfc000000L)==0x94000000L||family==22&&(u32(b,0)&0xfffffc1fL)==0xd63f0000L);
    }
    private static void callEvidence(int arch,int row,int pred,int value,NativeInstructionBridge.Page meta){
        NativeInstructionBridge.Row r=meta.rows.get(row);require(callRow(arch,r));
        int cond=arch==3?u8(r.bytes(),3)>>>4:14;
        require(arch==4?pred==3&&value==0:cond==14?pred==0&&value==0:pred==1&&value==cond);
    }
    private static void callTarget(NativeOperandBridge.Row row,int reason,int type,long dest){
        NativeOperandBridge.Operand direct=null;
        for(NativeOperandBridge.Operand o:row.operands)if(o.tag==6){require(direct==null);direct=o;}
        if(direct==null){require(reason==5&&type==2&&dest==0);return;}
        byte[] q=direct.payload();
        if(reason==0){require(q[0]==0&&type==0);return;} // destination ID is catalog-local.
        require(q[0]==0?type==1&&dest==u64(q,1):reason==6&&type==3&&dest==0);
    }
    private static void rejection(int r,int t,long dest,long pc,int requested,int consumed,Map<Long,Integer> rowAt){
        require(r>=1&&r<=6);
        if(r==5||r==6){require(t==(r==5?2:3)&&dest==0);return;}
        require(t==1);
        long rel=dest-pc;boolean in=Long.compareUnsigned(dest,pc)>=0&&Long.compareUnsigned(rel,requested)<0;
        require(r==1?!in:r==2?in&&rel>=consumed:r==3?in&&rel<consumed&&!rowAt.containsKey(dest):in&&rowAt.containsKey(dest));
    }
    static Page parse(byte[] wire,int requested,long pc,long[] seeds,NativeInstructionBridge.Page meta,NativeOperandBridge.Page operands,int mode,int owner,int start,int limit){
        query(mode,owner,start,limit);NativeOperandBridge.verify(operands,meta);
        int arch=meta.architecture,rows=meta.rows.size(),consumed=meta.consumed;
        require(wire!=null&&wire.length>=72&&wire.length<=MAX_OUTPUT&&wire[0]=='N'&&wire[1]=='D'&&wire[2]=='F'&&wire[3]=='N'&&wire[4]==1&&u8(wire,5)==arch&&u8(wire,6)==meta.stop&&u8(wire,7)==mode&&u64(wire,8)==pc);
        int[] h=new int[14];for(int i=0;i<h.length;i++){long v=u32(wire,16+i*4);require(v<=196608);h[i]=(int)v;}
        int fn=h[2],blocks=h[3],sites=h[4],components=h[5],rejected=h[6],total=h[9],count=h[10],next=h[11];
        require(requested>0&&requested<=MAX_INPUT&&h[0]==requested&&h[1]==consumed&&consumed<=requested&&h[7]==owner&&h[8]==start&&h[12]==seeds.length);
        require(fn<=blocks&&blocks<=rows&&sites<=rows&&components<=fn&&(fn==0)==(components==0)&&rejected<=rows+seeds.length&&h[13]>=fn&&h[13]<=MAX_MEMBERSHIPS&&h[13]<=(long)fn*blocks);
        int bound=0;
        switch(mode){
            case 1:require(total==fn);bound=fn;break;
            case 2:require(within(owner,fn));bound=blocks;break;
            case 3:require(total==sites);bound=sites;break;
            case 4:require(within(owner,sites));bound=fn;break;
            case 5:require(within(owner,fn));bound=sites+seeds.length;break;
            case 6:require(within(owner,fn));bound=3*blocks;break;
            case 7:require(total==rejected);bound=rejected;break;
            case 8:require(within(owner,fn));bound=sites;break;
            case 9:require(within(owner,components));bound=fn;break;
            case 10:require(within(owner,blocks));bound=fn;break;
        }
        require(total<=bound&&start<=total&&count==Math.min(limit,total-start)&&next==(start+count<total?start+count:0)&&wire.length==72+48*count);
        Map<Long,Integer> rowAt=new HashMap<>();for(int i=0;i<rows;i++)rowAt.put(meta.rows.get(i).address,i);
        int actualSites=0;for(NativeInstructionBridge.Row row:meta.rows)if(callRow(arch,row))actualSites++;
        require(sites==actualSites);
        List<Record> result=new ArrayList<>();int last=-1,lastSecondary=-1;
        for(int i=0;i<count;i++){
            int at=72+48*i;int[] v=new int[8];
            for(int j=0;j<8;j++){long n=u32(wire,at+j*4);require(n<=196608);v[j]=(int)n;}
            long a=u64(wire,at+32),p=u64(wire,at+40);
            switch(mode){
                case 1:
                    require(v[0]==start+i&&within(v[1],blocks)&&within(v[2],rows)&&v[2]>last&&v[3]==operands.rows.get(v[2]).offset&&a==meta.rows.get(v[2]).address&&v[4]>0&&v[4]<=blocks&&v[5]>=v[4]&&v[5]<=rows&&v[6]>=v[5]&&v[6]<=consumed&&within(v[7],components)&&(p&~3L)==0);
                    last=v[2];break;
                case 2:
                    require(within(v[0],blocks)&&v[0]>last&&within(v[1],rows)&&v[2]>0&&v[2]<=rows-v[1]&&v[3]==operands.rows.get(v[1]).offset&&a==meta.rows.get(v[1]).address&&v[4]>0&&v[5]>0&&v[5]<=fn&&zeros(v,6)&&p==0);
                    NativeOperandBridge.Row end=operands.rows.get(v[1]+v[2]-1);require(v[4]==end.offset+end.length-v[3]);last=v[0];break;
                case 3:
                    require(v[0]==start+i&&within(v[1],rows)&&v[1]>last&&within(v[2],blocks)&&v[3]<=fn&&a==meta.rows.get(v[1]).address&&predicate(arch,v[5],v[6]));
                    callEvidence(arch,v[1],v[5],v[6],meta);callTarget(operands.rows.get(v[1]),v[4],v[7],p);
                    if(v[4]==0)require(v[7]==0&&p>=0&&p<fn);else rejection(v[4],v[7],p,pc,requested,consumed,rowAt);
                    last=v[1];break;
                case 4:case 9:case 10:
                    require(within(v[0],fn)&&v[0]>last&&zeros(v,1)&&a==0&&p==0);last=v[0];break;
                case 5:
                    evidence(v[0],v[1],v[2],v[3],arch,rows,seeds.length);
                    if(v[0]==2)callEvidence(arch,v[1],v[2],v[3],meta);
                    require((v[0]>last||v[0]==last&&v[1]>lastSecondary)&&zeros(v,4)&&a==0&&p==0);
                    last=v[0];lastSecondary=v[1];break;
                case 6:
                    require(within(v[0],blocks)&&v[0]>=last&&v[1]<=7&&v[1]!=2&&predicate(arch,v[2],v[3])&&v[4]>=1&&v[4]<=11&&zeros(v,5)&&p==0);
                    if(v[4]<=2)require(a>=0&&a<(v[4]==1?fn:blocks));else if(v[4]>=6)require(a==0);
                    last=v[0];break;
                case 7:
                    require(v[0]==start+i&&v[7]==0&&p==0);evidence(v[1],v[2],v[3],v[4],arch,rows,seeds.length);
                    rejection(v[5],v[6],a,pc,requested,consumed,rowAt);
                    if(v[1]==1)require(v[6]==1&&a==seeds[v[2]]);
                    else{callEvidence(arch,v[2],v[3],v[4],meta);callTarget(operands.rows.get(v[2]),v[5],v[6],a);}break;
                case 8:
                    require(v[0]==owner&&within(v[1],fn)&&within(v[2],sites)&&(v[1]>last||v[1]==last&&v[2]>lastSecondary)&&zeros(v,3)&&a==0&&p==0);
                    last=v[1];lastSecondary=v[2];break;
            }
            result.add(new Record(v,a,p));
        }
        return new Page(arch,meta.stop,mode,pc,h,result);
    }
}
