package com.readroid.app;
import java.util.*;
import java.lang.reflect.Method;
public final class NativeExecutableContract {
    private static void check(boolean b){if(!b)throw new AssertionError("universal executable contract");}
    private static void invalid(Runnable f){try{f.run();throw new AssertionError("invalid accepted");}catch(IllegalArgumentException expected){}}
    private static void malformed(Runnable f){try{f.run();throw new AssertionError("malformed accepted");}catch(IllegalStateException expected){}}
    private static byte[] fixture(Class<?> type)throws Exception{
        Method m=type.getDeclaredMethod("fixture");m.setAccessible(true);return (byte[])m.invoke(null);
    }
    public static void main(String[] args)throws Exception{
        System.load(args[0]);check(NativeExecutableBridge.abiVersion()==1);
        Method cat=NativeExecutableBridge.class.getDeclaredMethod("nativeCatalog",byte[].class);cat.setAccessible(true);
        Method win=NativeExecutableBridge.class.getDeclaredMethod("nativeWindow",byte[].class,int.class,int.class,long.class,int.class,int.class);win.setAccessible(true);
        for(int format=1;format<=2;format++){
            final int f=format;boolean elf=f==1;int section=elf?1:0;
            byte[] raw=fixture(elf?NativeElfExplorerContract.class:NativePeExplorerContract.class);
            byte[] original=raw.clone();
            NativeExecutableBridge.Session s=NativeExecutableBridge.open(raw);
            check(s.catalog.format==f&&s.catalog.architecture==2&&s.catalog.regions.size()==1&&s.catalog.rejected.size()==1);
            NativeExecutableBridge.Region r=s.catalog.regions.get(0);
            check(r.format==f&&r.section==section&&r.fileOffset==512&&r.size==(elf?32:512));
            check(r.relativeVirtualAddress().isPresent()==!elf);
            if(!elf){check(r.relativeVirtualAddress().getAsLong()==0x1000);byte[] name=r.name();name[0]=0;check(r.name()[0]=='.');}
            raw[516]=0;
            NativeExecutableBridge.Window w=s.window(f,section,4,8,0);
            check(w.fileOffset==516&&w.view.start==(elf?0x1004L:0x140001004L)&&w.view.lines.size()==8&&w.next.getAsLong()==12);
            check(w.relativeVirtualAddress().isPresent()==!elf);
            if(!elf)check(w.relativeVirtualAddress().getAsLong()==0x1004);
            check(w.view.lines.get(0).family.equals("Nop"));
            invalid(()->s.window(3-f,section,4,8,0));invalid(()->s.window(f,section,r.size-1,2,0));
            check(!s.window(f,section,r.size-4,4,0).next.isPresent());
            byte[] partial=original.clone();partial[513]=0x0f;
            NativeExecutableBridge.Window p=NativeExecutableBridge.open(partial).window(f,section,0,2,0);
            check(p.view.stop==DisassemblyViewerModel.Stop.TRUNCATED&&p.view.consumed==1&&!p.next.isPresent());
            byte[] c=(byte[])cat.invoke(null,(Object)original);
            for(int i=0;i<c.length;i++){byte[] truncated=Arrays.copyOf(c,i);malformed(()->NativeExecutableBridge.parseCatalog(truncated,original.length));}
            byte[] bad=c.clone();bad[5]=0;malformed(()->NativeExecutableBridge.parseCatalog(bad,original.length));
            if(elf){byte[] badRva=c.clone();badRva[32]=1;malformed(()->NativeExecutableBridge.parseCatalog(badRva,original.length));}
            byte[] packet=(byte[])win.invoke(null,original,f,section,4L,8,0);
            for(int i:new int[]{0,4,5,6,7,8,9,10,11,12,16,20,28,36,44,52,60,64,68,72,76,80,84}){
                byte[] tampered=packet.clone();tampered[i]^=1;
                malformed(()->NativeExecutableBridge.parseWindow(tampered,original,r,4,8,2));
            }
            Class<?> legacy=elf?NativeElfExplorerBridge.class:NativePeExplorerBridge.class;
            Method old=legacy.getDeclaredMethod("nativeWindow",byte[].class,int.class,long.class,int.class,int.class);old.setAccessible(true);
            byte[] oldPacket=(byte[])old.invoke(null,original,section,4L,8,0);
            check(Arrays.equals(Arrays.copyOfRange(packet,84,packet.length),Arrays.copyOfRange(oldPacket,elf?76:80,oldPacket.length)));
            try{s.catalog.regions.clear();throw new AssertionError("mutable catalog");}catch(UnsupportedOperationException expected){}
        }
        invalid(()->NativeExecutableBridge.open(new byte[]{1,2,3,4}));
        System.out.println("NDUC_NDUW_HOST_JNI_PASS both_formats typed_coordinates immutable_snapshot legacy_parity strict_parser partial_stop");
    }
}
