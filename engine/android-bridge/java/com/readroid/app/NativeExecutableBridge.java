package com.readroid.app;
import java.util.*;
/** Host-only PE catalog and instruction window decoder. Snapshot owned by session. */
final class NativeExecutableBridge {
    static final int ELF=1, PE=2;
    static final int MAX_INPUT=8*1024*1024, MAX_OUTPUT=2*1024*1024;
    private NativeExecutableBridge(){}
    static native int abiVersion();
    private static native byte[] nativeCatalog(byte[] snapshot);
    private static native byte[] nativeWindow(byte[] snapshot,int format,int section,long relative,int length,int state);
    static final class Region {
        final int format,section; final long rva,fileOffset,address,size;
        private final byte[] name;
        private Region(int format,int s,byte[] name,long rva,long f,long a,long n){this.format=format;section=s;this.name=name.clone();this.rva=rva;fileOffset=f;address=a;size=n;}
        byte[] name(){return name.clone();}
        OptionalLong relativeVirtualAddress(){return format==PE?OptionalLong.of(rva):OptionalLong.empty();}
    }
    static final class Rejected {
        final int section,reason;
        private Rejected(int s,int r){section=s;reason=r;}
    }
    static final class Catalog {
        final int format,architecture;
        final List<Region> regions;
        final List<Rejected> rejected;
        private Catalog(int format,int a,List<Region> r,List<Rejected> x){
            this.format=format;architecture=a;regions=Collections.unmodifiableList(r);rejected=Collections.unmodifiableList(x);
        }
    }
    static final class Window {
        final Region region;
        final long relative,rva,fileOffset,remaining;
        final OptionalLong next;
        final InteractiveDisassemblyModel.View view;
        OptionalLong relativeVirtualAddress(){return region.format==PE?OptionalLong.of(rva):OptionalLong.empty();}
        private Window(Region r,long offset,long file,long rem,OptionalLong n,InteractiveDisassemblyModel.View v){
            region=r;relative=offset;rva=r.format==PE?r.rva+offset:0;fileOffset=file;remaining=rem;next=n;view=v;
        }
    }
    static final class Session {
        private final byte[] snapshot;
        final Catalog catalog;
        private Session(byte[] input,boolean owned){
            if(input==null||input.length==0||input.length>MAX_INPUT)throw new IllegalArgumentException("invalid executable size");
            snapshot=owned?input:input.clone();
            if(abiVersion()!=1)throw new IllegalStateException("unsupported executable ABI");
            catalog=parseCatalog(nativeCatalog(snapshot),snapshot.length);
            require(catalog.format==sourceFormat(snapshot));
        }
        NativeIrBridge.Session ir(Window window){
            if(window==null||!catalog.regions.contains(window.region))throw new IllegalArgumentException("foreign window");
            int length=window.view.consumed+window.view.remaining;
            if(length<1||length>4096||window.fileOffset<0||window.fileOffset>snapshot.length-length)
                throw new IllegalArgumentException("invalid IR extent");
            byte[] raw=Arrays.copyOfRange(snapshot,(int)window.fileOffset,(int)window.fileOffset+length);
            NativeIrBridge.Session result=NativeIrBridge.open(raw,window.view.architecture,window.view.start);
            result.verifyView(window.view);return result;
        }
        NativeDataFlowBridge.Session dataFlow(Window window){
            if(window==null||!catalog.regions.contains(window.region))throw new IllegalArgumentException("foreign window");
            int length=window.view.consumed+window.view.remaining;
            if(length<1||length>4096||window.fileOffset<0||window.fileOffset>snapshot.length-length)
                throw new IllegalArgumentException("invalid data-flow extent");
            byte[] raw=Arrays.copyOfRange(snapshot,(int)window.fileOffset,(int)window.fileOffset+length);
            NativeDataFlowBridge.Session result=NativeDataFlowBridge.open(raw,window.view.architecture,window.view.start);
            result.verifyView(window.view);return result;
        }
        NativeFunctionBridge.Session functions(Window window,long[] seeds){
            if(window==null||!catalog.regions.contains(window.region))throw new IllegalArgumentException("foreign window");
            int length=window.view.consumed+window.view.remaining;
            if(length<1||length>4096||window.fileOffset<0||window.fileOffset>snapshot.length-length)
                throw new IllegalArgumentException("invalid function extent");
            byte[] raw=Arrays.copyOfRange(snapshot,(int)window.fileOffset,(int)window.fileOffset+length);
            NativeFunctionBridge.Session result=NativeFunctionBridge.open(raw,window.view.architecture,window.view.start,seeds);
            result.verifyView(window.view);return result;
        }
        NativeReferenceBridge.Session references(Window window){
            if(window==null||!catalog.regions.contains(window.region))throw new IllegalArgumentException("foreign window");
            int length=window.view.consumed+window.view.remaining;
            if(length<1||length>4096||window.fileOffset<0||window.fileOffset>snapshot.length-length)
                throw new IllegalArgumentException("invalid reference extent");
            NativeReferenceBridge.Session refs=NativeReferenceBridge.open(Arrays.copyOfRange(snapshot,(int)window.fileOffset,(int)window.fileOffset+length),window.view.architecture,window.view.start);
            refs.verifyView(window.view);return refs;
        }
        NativeControlFlowBridge.Graph graph(Window window){
            if(window==null||!catalog.regions.contains(window.region))throw new IllegalArgumentException("foreign window");
            int length=window.view.consumed+window.view.remaining;
            if(length<1||length>4096||window.fileOffset<0||window.fileOffset>snapshot.length-length)
                throw new IllegalArgumentException("invalid graph extent");
            byte[] raw=Arrays.copyOfRange(snapshot,(int)window.fileOffset,(int)window.fileOffset+length);
            NativeControlFlowBridge.Graph graph=NativeControlFlowBridge.decode(raw,window.view.architecture,window.view.start);
            require(graph.consumed==window.view.consumed&&graph.stop==window.view.stop.ordinal());
            for(NativeControlFlowBridge.Block block:graph.blocks){
                require(block.firstRow<window.view.lines.size()&&block.rowCount<=window.view.lines.size()-block.firstRow);
                InteractiveDisassemblyModel.Line first=window.view.lines.get(block.firstRow),last=window.view.lines.get(block.firstRow+block.rowCount-1);
                require(first.address==block.address&&first.offset==block.offset&&last.offset+last.length-block.offset==block.length);
            }
            return graph;
        }
        Window window(int format,int section,long relative,int length,int state){
            if(format!=catalog.format)throw new IllegalArgumentException("format mismatch");
            Region r=null;
            for(Region v:catalog.regions)if(v.section==section)r=v;
            int arch=architecture(catalog.architecture,state);
            if(r==null||relative<0||length<=0||length>4096||relative>r.size-length)
                throw new IllegalArgumentException("invalid executable range");
            return parseWindow(nativeWindow(snapshot,format,section,relative,length,state),snapshot,r,relative,length,arch);
        }
    }
    static Session open(byte[] input){return new Session(input,false);}
    // Internal transfer: caller must relinquish the array, never retain or mutate it.
    static Session openOwned(byte[] input){return new Session(input,true);}
    private static int sourceFormat(byte[] b){
        if(b.length>=4&&b[0]==0x7f&&b[1]=='E'&&b[2]=='L'&&b[3]=='F')return ELF;
        if(b.length>=2&&b[0]=='M'&&b[1]=='Z')return PE;
        throw new IllegalArgumentException("unknown executable format");
    }
    private static int architecture(int declared,int state){
        if(declared==6&&(state==1||state==2))return state==1?3:4;
        if(declared!=6&&(state==0||(declared==4&&state==2)))return declared;
        throw new IllegalArgumentException("explicit executable ARM state required or conflicting state");
    }
    private static void require(boolean b){if(!b)throw new IllegalStateException("invalid universal executable wire");}
    private static int u8(byte[] b,int p){return b[p]&255;}
    private static long u32(byte[] b,int p){return (long)u8(b,p)|((long)u8(b,p+1)<<8)|((long)u8(b,p+2)<<16)|((long)u8(b,p+3)<<24);}
    private static long u64(byte[] b,int p){return u32(b,p)|(u32(b,p+4)<<32);}
    private static boolean magic(byte[] b,String m,int min){
        if(b==null||b.length<min||b.length>MAX_OUTPUT)return false;
        for(int i=0;i<4;i++)if(b[i]!=m.charAt(i))return false;
        return b[4]==1;
    }
    private static void disjoint(List<Region> regions,boolean virtual){
        List<Region> sorted=new ArrayList<>(regions);
        sorted.sort((a,b)->Long.compareUnsigned(virtual?a.address:a.fileOffset,virtual?b.address:b.fileOffset));
        long end=0;boolean first=true;
        for(Region r:sorted){
            long start=virtual?r.address:r.fileOffset;
            if(!first)require(Long.compareUnsigned(start,end)>=0);
            end=start+r.size;first=false;
        }
    }
    static Catalog parseCatalog(byte[] b,int size){
        require(size>0&&size<=MAX_INPUT&&magic(b,"NDUC",20)&&b[7]==0&&u32(b,8)==size);
        int format=u8(b,5),a=u8(b,6);require(format==ELF||format==PE);
        require(a==1||a==2||a==5||a==6||(format==PE&&a==4));
        long n=u32(b,12),x=u32(b,16);
        require(n+x<=(format==ELF?4095:96)&&20+40*n+8*x==b.length);
        List<Region> regions=new ArrayList<>();List<Rejected> rejected=new ArrayList<>();
        Set<Integer> seen=new HashSet<>();int p=20,last=format==ELF?0:-1;long base=0;boolean baseSet=false;
        for(int i=0;i<n;i++,p+=40){
            long s=u32(b,p),rva=u32(b,p+12),f=u64(b,p+16),v=u64(b,p+24),len=u64(b,p+32);
            require(s>last&&s<(format==ELF?4096:96)&&f>=0&&len>0&&len<=size&&f<=size-len&&Long.compareUnsigned(v+len,v)>0);
            require(a==2||a==5||Long.compareUnsigned(v+len,0x100000000L)<=0);
            if(format==ELF){require(rva==0);for(int k=4;k<12;k++)require(b[p+k]==0);}
            else{
                require(rva+len<=0x100000000L&&Long.compareUnsigned(v,rva)>=0);
                long candidate=v-rva;
                if(baseSet)require(base==candidate);else{base=candidate;baseSet=true;}
            }
            // Shared PE image base makes RVA overlap equivalent to VA overlap.
            last=(int)s;seen.add(last);regions.add(new Region(format,last,Arrays.copyOfRange(b,p+4,p+12),rva,f,v,len));
        }
        disjoint(regions,false);disjoint(regions,true);
        last=format==ELF?0:-1;
        for(int i=0;i<x;i++,p+=8){
            long s=u32(b,p);int reason=u8(b,p+4);
            require(s>last&&s<(format==ELF?4096:96)&&reason>=1&&reason<=(format==ELF?4:2)&&b[p+5]==0&&b[p+6]==0&&b[p+7]==0&&seen.add((int)s));
            last=(int)s;rejected.add(new Rejected(last,reason));
        }
        return new Catalog(format,a,regions,rejected);
    }
    static Window parseWindow(byte[] b,byte[] snapshot,Region r,long relative,int length,int arch){
        require(snapshot!=null&&r!=null&&relative>=0&&length>0&&length<=4096&&relative<=r.size-length);
        require(magic(b,"NDUW",84)&&u8(b,5)==r.format&&u8(b,6)==arch&&b[9]==0&&b[10]==0&&b[11]==0&&u32(b,12)==r.section&&u32(b,16)==(r.format==PE?r.rva+relative:0)&&u64(b,20)==relative);
        long f=u64(b,28),a=u64(b,36),rem=u64(b,44),next=u64(b,52);
        int stop=u8(b,7),hasNext=u8(b,8);
        long requested=u32(b,60),used=u32(b,64),rows=u32(b,68),rawLen=u32(b,72),ml=u32(b,76),ol=u32(b,80);
        require(f==r.fileOffset+relative&&a==r.address+relative&&f>=0&&f<=snapshot.length-length);
        require(requested==length&&rawLen==length&&used<=length&&rows<=used&&stop<=2&&hasNext<=1);
        require(rem==r.size-relative-used&&(stop==0)==(used==length));
        boolean expectedNext=stop==0&&rem>0;
        require((hasNext==1)==expectedNext&&next==(expectedNext?relative+length:0));
        require(ml>=16&&ml<=NativeInstructionBridge.MAX_OUTPUT&&ol>=16&&ol<=NativeOperandBridge.MAX_OUTPUT&&84+rawLen+ml+ol==b.length);
        int end=84+length,mid=end+(int)ml;
        byte[] raw=Arrays.copyOfRange(b,84,end);
        for(int i=0;i<length;i++)require(raw[i]==snapshot[(int)f+i]);
        InteractiveDisassemblyModel.View view=InteractiveDisassemblyModel.fromWire(raw,arch,a,Arrays.copyOfRange(b,end,mid),Arrays.copyOfRange(b,mid,b.length));
        require(view.stop.ordinal()==stop&&view.consumed==used&&view.lines.size()==rows);
        return new Window(r,relative,f,rem,expectedNext?OptionalLong.of(next):OptionalLong.empty(),view);
    }
}
