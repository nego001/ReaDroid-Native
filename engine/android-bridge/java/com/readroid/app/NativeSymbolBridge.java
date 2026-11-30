package com.readroid.app;
import java.util.*;

/** Symbol candidates are declared locations, not verified instruction boundaries. */
final class NativeSymbolBridge {
    static final int MAX_OUTPUT=64*1024,MAX_PAGE=128,MAX_COFF_CURSOR=4096;
    private NativeSymbolBridge(){}
    static native int abiVersion();
    private static native byte[] nativeCatalog(byte[] snapshot);
    private static native byte[] nativePage(byte[] snapshot,int format,int table,long start,int limit);
    static final class Table {
        final int section;final boolean dynamic;
        private Table(int s,boolean d){section=s;dynamic=d;}
    }
    static final class Entry {
        final long index,rawValue,relative,fileOffset,address,rva;
        final int status,nameKind,section;
        final OptionalLong declaredSize;
        private final byte[] name;
        private Entry(long i,long raw,int st,int nk,byte[] n,int s,long rv,long rel,long f,long a,OptionalLong size){
            index=i;rawValue=raw;status=st;nameKind=nk;name=n.clone();section=s;rva=rv;relative=rel;fileOffset=f;address=a;declaredSize=size;
        }
        boolean candidate(){return status==0;}
        byte[] name(){return name.clone();}
    }
    static final class Page {
        final List<Entry> entries;final long start,total;final OptionalLong next;
        private Page(List<Entry> e,long s,long t,OptionalLong n){entries=Collections.unmodifiableList(e);start=s;total=t;next=n;}
    }
    static final class Session {
        private final byte[] snapshot;
        final NativeExecutableBridge.Catalog executable;
        private final NativeExecutableBridge.Session decoder;
        final List<Table> tables;
        private Session(byte[] input,boolean owned){
            if(input==null||input.length==0||input.length>NativeExecutableBridge.MAX_INPUT)throw new IllegalArgumentException("invalid symbol snapshot");
            snapshot=owned?input:input.clone();
            if(abiVersion()!=1)throw new IllegalStateException("unsupported symbol ABI");
            decoder=NativeExecutableBridge.openOwned(snapshot);executable=decoder.catalog;
            tables=parseCatalog(nativeCatalog(snapshot),snapshot.length,executable);
        }
        ExecutablePagination openCandidate(int table,long start,int limit,int selected){
            Page verified=page(table,start,limit);
            if(selected<0||selected>=verified.entries.size())throw new IllegalArgumentException("invalid symbol selection");
            Entry e=verified.entries.get(selected);
            if(!e.candidate())throw new IllegalArgumentException("symbol is not a candidate");
            NativeExecutableBridge.Region region=null;
            for(NativeExecutableBridge.Region r:executable.regions)if(r.section==e.section)region=r;
            if(region==null)throw new IllegalStateException("missing region");
            long extent=region.size-e.relative;
            if(e.declaredSize.isPresent())extent=Math.min(extent,e.declaredSize.getAsLong());
            int a=executable.architecture,align=a==3||a==5?4:a==4?2:1;
            int length=(int)Math.min(extent,4096);length-=length%align;
            if(length==0)throw new IllegalArgumentException("no aligned symbol window");
            return ExecutablePagination.open(decoder,executable.format,e.section,e.relative,length,0);
        }
        Page page(int table,long start,int limit){
            if(start<0||limit<1||limit>MAX_PAGE||(executable.format==2&&start>MAX_COFF_CURSOR)||tables.stream().noneMatch(t->t.section==table))
                throw new IllegalArgumentException("invalid symbol page");
            return parsePage(nativePage(snapshot,executable.format,table,start,limit),executable,table,start,limit);
        }
    }
    static Session open(byte[] input){return new Session(input,false);}
    static Session openOwned(byte[] input){return new Session(input,true);}
    private static void require(boolean b){if(!b)throw new IllegalStateException("invalid symbol wire");}
    private static int u8(byte[] b,int p){return b[p]&255;}
    private static long u32(byte[] b,int p){return (long)u8(b,p)|((long)u8(b,p+1)<<8)|((long)u8(b,p+2)<<16)|((long)u8(b,p+3)<<24);}
    private static long u64(byte[] b,int p){return u32(b,p)|(u32(b,p+4)<<32);}
    private static boolean magic(byte[] b,String m,int min){
        if(b==null||b.length<min||b.length>MAX_OUTPUT)return false;
        for(int i=0;i<4;i++)if(b[i]!=m.charAt(i))return false;
        return b[4]==1;
    }
    static List<Table> parseCatalog(byte[] b,int inputSize,NativeExecutableBridge.Catalog c){
        require(c!=null&&inputSize>0&&inputSize<=NativeExecutableBridge.MAX_INPUT&&magic(b,"NDSC",16)&&u8(b,5)==c.format&&u8(b,6)==c.architecture&&b[7]==0&&u32(b,8)==inputSize);
        long count=u32(b,12);
        require(count<=4095&&16+count*8==b.length&&(c.format!=2||count==1));
        List<Table> out=new ArrayList<>();int last=-1;
        for(int p=16;p<b.length;p+=8){
            long section=u32(b,p);int dynamic=u8(b,p+4);
            require(section>last&&section<4096&&dynamic<=1&&b[p+5]==0&&b[p+6]==0&&b[p+7]==0);
            require(c.format==1?section>0:section==0&&dynamic==0);
            last=(int)section;out.add(new Table(last,dynamic==1));
        }
        return Collections.unmodifiableList(out);
    }
    static Page parsePage(byte[] b,NativeExecutableBridge.Catalog c,int table,long start,int limit){
        require(c!=null&&start>=0&&limit>0&&limit<=MAX_PAGE&&magic(b,"NDSP",40)&&u8(b,5)==c.format&&u8(b,6)<=1&&b[7]==0&&u32(b,8)==table&&u64(b,16)==start);
        boolean elf=c.format==1,hasNext=b[6]==1;
        long count=u32(b,12),total=u64(b,24),next=u64(b,32);
        require(total>=start&&total<=NativeExecutableBridge.MAX_INPUT&&count<=limit&&count<=total-start);
        require(elf?table>0&&table<4096:table==0&&start<=MAX_COFF_CURSOR);
        require(hasNext?next>start&&next<total&&count==limit:next==0);
        if(elf){require(count==Math.min((long)limit,total-start));require(hasNext==(start+count<total));if(hasNext)require(next==start+count);}
        else require(count>0||start==total);
        int p=40;long last=start-1;List<Entry> out=new ArrayList<>();
        for(int i=0;i<count;i++){
            require(b.length-p>=64);
            long index=u64(b,p),raw=u64(b,p+8);int status=u8(b,p+16),kind=u8(b,p+17),present=u8(b,p+18);
            long len=u32(b,p+20),section=u32(b,p+24),rva=u32(b,p+28),relative=u64(b,p+32),file=u64(b,p+40),address=u64(b,p+48),size=u64(b,p+56);
            require(index>last&&index<total&&(i!=0||index==start)&&(!elf||index==start+i));
            require(elf||raw<=0xffffffffL&&raw>=0);
            require(status<=7&&kind<=2&&present<=1&&b[p+19]==0&&len<=256&&len<=b.length-p-64&&(kind==1||len==0));
            if(status==0){
                NativeExecutableBridge.Region region=null;
                for(NativeExecutableBridge.Region r:c.regions)if(r.section==section)region=r;
                require(region!=null&&relative>=0&&relative<region.size&&file==region.fileOffset+relative&&address==region.address+relative);
                require(elf?rva==0&&raw==address:rva==region.rva+relative&&raw==relative&&present==0);
                require(present==0?size==0:size>0&&size<=region.size-relative);
                int a=c.architecture;require(a!=6);
                int align=a==3||a==5?4:a==4?2:1;require(address%align==0);
            }else require(present==0&&section==0&&rva==0&&relative==0&&file==0&&address==0&&size==0);
            byte[] name=Arrays.copyOfRange(b,p+64,p+64+(int)len);
            out.add(new Entry(index,raw,status,kind,name,(int)section,rva,relative,file,address,present==1?OptionalLong.of(size):OptionalLong.empty()));
            last=index;p+=64+(int)len;
        }
        require(p==b.length&&(!hasNext||next>last));
        return new Page(out,start,total,hasNext?OptionalLong.of(next):OptionalLong.empty());
    }
}
