package com.readroid.app;
import java.util.*;
import java.nio.*;
import java.lang.reflect.Method;
public final class NativeSymbolContract {
    private static void check(boolean b){if(!b)throw new AssertionError("symbol contract");}
    private static void malformed(Runnable f){try{f.run();throw new AssertionError("malformed accepted");}catch(IllegalStateException expected){}}
    private static void invalid(Runnable f){try{f.run();throw new AssertionError("invalid accepted");}catch(IllegalArgumentException expected){}}
    private static byte[] fixture(Class<?> c)throws Exception{
        Method m=c.getDeclaredMethod("fixture");m.setAccessible(true);return (byte[])m.invoke(null);
    }
    static byte[] elf()throws Exception{
        byte[] a=fixture(NativeElfExplorerContract.class);
        ByteBuffer b=ByteBuffer.wrap(a).order(ByteOrder.LITTLE_ENDIAN);
        b.putShort(60,(short)6);
        int s=432;b.putInt(s+4,3);b.putLong(s+24,768);b.putLong(s+32,16);b.putLong(s+48,1);
        s=496;b.putInt(s+4,2);b.putLong(s+24,800);b.putLong(s+32,72);b.putInt(s+40,4);b.putInt(s+44,1);b.putLong(s+48,8);b.putLong(s+56,24);
        byte[] names={0,'a','l','p','h','a',0,'b','e','t','a',0,0,0,0,0};
        System.arraycopy(names,0,a,768,names.length);
        s=824;b.putInt(s,1);b.put(s+4,(byte)0x12);b.putShort(s+6,(short)1);b.putLong(s+8,0x1004);b.putLong(s+16,4);
        s=848;b.putInt(s,7);b.put(s+4,(byte)0x12);b.putShort(s+6,(short)1);b.putLong(s+8,0x101f);b.putLong(s+16,2);
        return a;
    }
    static byte[] pe()throws Exception{
        byte[] a=Arrays.copyOf(fixture(NativePeExplorerContract.class),1200);
        ByteBuffer b=ByteBuffer.wrap(a).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(140,1024);b.putInt(144,3);
        System.arraycopy(new byte[]{'a','l','p','h','a'},0,a,1024,5);
        b.putInt(1032,17);b.putShort(1036,(short)1);b.putShort(1038,(short)0x20);a[1040]=2;a[1041]=1;
        Arrays.fill(a,1042,1060,(byte)0xff);
        System.arraycopy(new byte[]{'b','e','t','a'},0,a,1060,4);
        b.putInt(1068,512);b.putShort(1072,(short)1);b.putShort(1074,(short)0x20);a[1076]=2;
        b.putInt(1078,4);return a;
    }
    public static void main(String[] args)throws Exception{
        System.load(args[0]);check(NativeSymbolBridge.abiVersion()==1);
        Method cat=NativeSymbolBridge.class.getDeclaredMethod("nativeCatalog",byte[].class);cat.setAccessible(true);
        Method page=NativeSymbolBridge.class.getDeclaredMethod("nativePage",byte[].class,int.class,int.class,long.class,int.class);page.setAccessible(true);
        for(int format=1;format<=2;format++){
            boolean elf=format==1;final int f=format,table=elf?5:0;long start=elf?1:0;
            byte[] raw=elf?elf():pe();byte[] original=raw.clone();
            NativeSymbolBridge.Session session=NativeSymbolBridge.open(raw);
            check(session.tables.size()==1&&session.tables.get(0).section==table);
            raw[elf?769:1024]=0;
            NativeSymbolBridge.Page p=session.page(table,start,1);
            check(p.entries.size()==1&&p.next.getAsLong()==2);
            NativeSymbolBridge.Entry e=p.entries.get(0);
            check(e.candidate()&&e.index==start&&e.section==(elf?1:0)&&e.relative==(elf?4:17)&&e.fileOffset==(elf?516:529)&&e.address==(elf?0x1004L:0x140001011L));
            check(e.rva==(elf?0:0x1011)&&e.declaredSize.isPresent()==elf);
            check(Arrays.equals(e.name(),new byte[]{'a','l','p','h','a'}));
            byte[] name=e.name();name[0]=0;check(e.name()[0]=='a');
            NativeSymbolBridge.Page end=session.page(table,2,1);check(!end.next.isPresent()&&end.entries.get(0).status==(elf?5:4));
            if(!elf)invalid(()->session.page(0,1,1));
            try{p.entries.clear();throw new AssertionError("mutable page");}catch(UnsupportedOperationException expected){}
            byte[] catalog=(byte[])cat.invoke(null,(Object)original);
            for(int i=0;i<catalog.length;i++){byte[] shortPacket=Arrays.copyOf(catalog,i);malformed(()->NativeSymbolBridge.parseCatalog(shortPacket,original.length,session.executable));}
            byte[] packet=(byte[])page.invoke(null,original,f,table,start,1);
            for(int i=0;i<packet.length;i++){byte[] shortPacket=Arrays.copyOf(packet,i);malformed(()->NativeSymbolBridge.parsePage(shortPacket,session.executable,table,start,1));}
            for(int i:new int[]{0,4,5,6,7,8,12,16,32,40,48,56,59,60,64,68,72,80,88}){
                byte[] bad=packet.clone();bad[i]^=1;
                malformed(()->NativeSymbolBridge.parsePage(bad,session.executable,table,start,1));
            }
            byte[] invalidSize=packet.clone();ByteBuffer.wrap(invalidSize).order(ByteOrder.LITTLE_ENDIAN).putLong(96,Long.MAX_VALUE);
            malformed(()->NativeSymbolBridge.parsePage(invalidSize,session.executable,table,start,1));
            // A plausible alternate ELF extent is structurally valid, not authenticated metadata.
            if(elf){byte[] plausible=packet.clone();ByteBuffer.wrap(plausible).order(ByteOrder.LITTLE_ENDIAN).putLong(96,5);
                check(NativeSymbolBridge.parsePage(plausible,session.executable,table,start,1).entries.get(0).declaredSize.getAsLong()==5);}
        }
        System.out.println("NDSC_NDSP_HOST_JNI_PASS both_formats immutable_names mapped_coordinates strict_parser coff_cursor");
    }
}
