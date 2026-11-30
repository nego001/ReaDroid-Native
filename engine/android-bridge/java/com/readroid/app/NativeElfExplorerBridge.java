package com.readroid.app;
import java.util.*;
/** Host-only ELF catalog and instruction window decoder. Snapshot owned by session. */
final class NativeElfExplorerBridge {
    static final int MAX_INPUT=8*1024*1024, MAX_OUTPUT=2*1024*1024;
    private NativeElfExplorerBridge(){}
    static native int abiVersion();
    private static native byte[] nativeCatalog(byte[] snapshot);
    private static native byte[] nativeWindow(byte[] snapshot,int section,long relative,int length,int state);
    static final class Region {
        final int section; final long fileOffset,address,size;
        private Region(int s,long f,long a,long n){section=s;fileOffset=f;address=a;size=n;}
    }
    static final class Rejected {
        final int section,reason;
        private Rejected(int s,int r){section=s;reason=r;}
    }
    static final class Catalog {
        final int architecture;
        final List<Region> regions;
        final List<Rejected> rejected;
        private Catalog(int a,List<Region> r,List<Rejected> x){
            architecture=a;regions=Collections.unmodifiableList(r);rejected=Collections.unmodifiableList(x);
        }
    }
    static final class Window {
        final Region region;
        final long relative,fileOffset,remaining;
        final OptionalLong next;
        final InteractiveDisassemblyModel.View view;
        private Window(Region r,long offset,long file,long rem,OptionalLong n,InteractiveDisassemblyModel.View v){
            region=r;relative=offset;fileOffset=file;remaining=rem;next=n;view=v;
        }
    }
    static final class Session {
        private final byte[] snapshot;
        final Catalog catalog;
        private Session(byte[] input){
            if(input==null||input.length==0||input.length>MAX_INPUT)throw new IllegalArgumentException("invalid ELF size");
            snapshot=input.clone();
            if(abiVersion()!=1)throw new IllegalStateException("unsupported ELF ABI");
            catalog=parseCatalog(nativeCatalog(snapshot),snapshot.length);
        }
        Window window(int section,long relative,int length,int state){
            Region r=null;
            for(Region v:catalog.regions)if(v.section==section)r=v;
            int arch=architecture(catalog.architecture,state);
            if(r==null||relative<0||length<=0||length>4096||relative>r.size-length)
                throw new IllegalArgumentException("invalid ELF range");
            return parseWindow(nativeWindow(snapshot,section,relative,length,state),snapshot,r,relative,length,arch);
        }
    }
    static Session open(byte[] input){return new Session(input);}
    private static int architecture(int declared,int state){
        if(declared==6&&(state==1||state==2))return state==1?3:4;
        if(declared!=6&&state==0)return declared;
        throw new IllegalArgumentException("explicit ELF ARM state required or conflicting state");
    }
    private static void require(boolean b){if(!b)throw new IllegalStateException("invalid ELF explorer wire");}
    private static int u8(byte[] b,int p){return b[p]&255;}
    private static long u32(byte[] b,int p){return (long)u8(b,p)|((long)u8(b,p+1)<<8)|((long)u8(b,p+2)<<16)|((long)u8(b,p+3)<<24);}
    private static long u64(byte[] b,int p){return u32(b,p)|(u32(b,p+4)<<32);}
    private static boolean magic(byte[] b,String m,int min){
        if(b==null||b.length<min||b.length>MAX_OUTPUT)return false;
        for(int i=0;i<4;i++)if(b[i]!=m.charAt(i))return false;
        return b[4]==1;
    }
    private static boolean overlap(long a,long an,long b,long bn){
        return Long.compareUnsigned(a,b+bn)<0&&Long.compareUnsigned(b,a+an)<0;
    }
    static Catalog parseCatalog(byte[] b,int size){
        require(size>0&&size<=MAX_INPUT&&magic(b,"NDEL",20)&&b[6]==0&&b[7]==0&&u32(b,8)==size);
        int a=u8(b,5);require(a==1||a==2||a==5||a==6);
        long n=u32(b,12),x=u32(b,16);
        require(n+x<=4095&&20+28*n+8*x==b.length);
        List<Region> regions=new ArrayList<>();List<Rejected> rejected=new ArrayList<>();
        Set<Integer> seen=new HashSet<>();int p=20,last=0;
        for(int i=0;i<n;i++,p+=28){
            long s=u32(b,p),f=u64(b,p+4),v=u64(b,p+12),len=u64(b,p+20);
            require(s>last&&s<=4095&&f>=0&&len>0&&len<=size&&f<=size-len&&Long.compareUnsigned(v+len,v)>0);
            require(a==2||a==5||Long.compareUnsigned(v+len,0x100000000L)<=0);
            for(Region r:regions)require(!overlap(f,len,r.fileOffset,r.size)&&!overlap(v,len,r.address,r.size));
            last=(int)s;seen.add(last);regions.add(new Region(last,f,v,len));
        }
        last=0;
        for(int i=0;i<x;i++,p+=8){
            long s=u32(b,p);int reason=u8(b,p+4);
            require(s>last&&s<=4095&&reason>=1&&reason<=4&&b[p+5]==0&&b[p+6]==0&&b[p+7]==0&&seen.add((int)s));
            last=(int)s;rejected.add(new Rejected(last,reason));
        }
        return new Catalog(a,regions,rejected);
    }
    static Window parseWindow(byte[] b,byte[] snapshot,Region r,long relative,int length,int arch){
        require(snapshot!=null&&r!=null&&relative>=0&&length>0&&length<=4096&&relative<=r.size-length);
        require(magic(b,"NDEW",76)&&u8(b,5)==arch&&u32(b,8)==r.section&&u64(b,12)==relative);
        long f=u64(b,20),a=u64(b,28),rem=u64(b,36),next=u64(b,44);
        int stop=u8(b,6),hasNext=u8(b,7);
        long requested=u32(b,52),used=u32(b,56),rows=u32(b,60),rawLen=u32(b,64),ml=u32(b,68),ol=u32(b,72);
        require(f==r.fileOffset+relative&&a==r.address+relative&&f>=0&&f<=snapshot.length-length);
        require(requested==length&&rawLen==length&&used<=length&&rows<=used&&stop<=2&&hasNext<=1);
        require(rem==r.size-relative-used&&(stop==0)==(used==length));
        boolean expectedNext=stop==0&&rem>0;
        require((hasNext==1)==expectedNext&&next==(expectedNext?relative+length:0));
        require(ml>=16&&ml<=NativeInstructionBridge.MAX_OUTPUT&&ol>=16&&ol<=NativeOperandBridge.MAX_OUTPUT&&76+rawLen+ml+ol==b.length);
        int end=76+length,mid=end+(int)ml;
        byte[] raw=Arrays.copyOfRange(b,76,end);
        for(int i=0;i<length;i++)require(raw[i]==snapshot[(int)f+i]);
        InteractiveDisassemblyModel.View view=InteractiveDisassemblyModel.fromWire(raw,arch,a,Arrays.copyOfRange(b,end,mid),Arrays.copyOfRange(b,mid,b.length));
        require(view.stop.ordinal()==stop&&view.consumed==used&&view.lines.size()==rows);
        return new Window(r,relative,f,rem,expectedNext?OptionalLong.of(next):OptionalLong.empty(),view);
    }
}
