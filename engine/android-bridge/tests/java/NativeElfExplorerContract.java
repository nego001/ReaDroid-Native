package com.readroid.app;
import java.nio.*;
import java.util.*;
public final class NativeElfExplorerContract {
    private static void check(boolean b){if(!b)throw new AssertionError("ELF explorer contract");}
    private static byte[] fixture(){
        byte[] a=new byte[1024];ByteBuffer b=ByteBuffer.wrap(a).order(ByteOrder.LITTLE_ENDIAN);
        b.put(0,(byte)0x7f);b.put(1,(byte)'E');b.put(2,(byte)'L');b.put(3,(byte)'F');b.put(4,(byte)2);b.put(5,(byte)1);b.put(6,(byte)1);
        b.putShort(16,(short)3);b.putShort(18,(short)62);b.putInt(20,1);b.putLong(24,0x1000);b.putLong(32,64);b.putLong(40,176);
        b.putShort(52,(short)64);b.putShort(54,(short)56);b.putShort(56,(short)2);b.putShort(58,(short)64);b.putShort(60,(short)4);
        b.putInt(64,1);b.putInt(68,5);b.putLong(72,512);b.putLong(80,0x1000);b.putLong(96,128);b.putLong(104,192);b.putLong(112,512);
        int s=240;b.putInt(s+4,1);b.putLong(s+8,6);b.putLong(s+16,0x1000);b.putLong(s+24,512);b.putLong(s+32,32);b.putLong(s+48,4);
        s=304;b.putInt(s+4,1);b.putLong(s+8,2);b.putLong(s+16,0x1020);b.putLong(s+24,544);b.putLong(s+32,32);b.putLong(s+48,4);
        s=368;b.putInt(s+4,8);b.putLong(s+8,6);b.putLong(s+16,0x1080);b.putLong(s+24,640);b.putLong(s+32,32);b.putLong(s+48,4);
        Arrays.fill(a,512,544,(byte)0x90);return a;
    }
    private static void invalid(Runnable f){try{f.run();throw new AssertionError("accepted invalid request");}catch(IllegalArgumentException expected){}}
    private static void malformed(Runnable f){try{f.run();throw new AssertionError("accepted malformed wire");}catch(IllegalStateException expected){}}
    public static void main(String[] args)throws Exception{
        System.load(args[0]);check(NativeElfExplorerBridge.abiVersion()==1);
        byte[] b=fixture();NativeElfExplorerBridge.Session s=NativeElfExplorerBridge.open(b);
        check(s.catalog.architecture==2&&s.catalog.regions.size()==1&&s.catalog.rejected.size()==1);
        NativeElfExplorerBridge.Region r=s.catalog.regions.get(0);
        check(r.section==1&&r.fileOffset==512&&r.address==0x1000&&r.size==32);
        check(s.catalog.rejected.get(0).section==3&&s.catalog.rejected.get(0).reason==1);
        b[516]=0;
        NativeElfExplorerBridge.Window w=s.window(1,4,8,0);
        check(w.fileOffset==516&&w.view.start==0x1004&&w.view.lines.size()==8&&w.remaining==20&&w.next.getAsLong()==12);
        check(w.view.lines.get(0).family.equals("Nop"));
        check(!s.window(1,24,8,0).next.isPresent());
        invalid(()->s.window(2,0,1,0));invalid(()->s.window(1,31,2,0));invalid(()->s.window(1,0,1,1));invalid(()->NativeElfExplorerBridge.open(new byte[0]));
        try{s.catalog.regions.clear();throw new AssertionError("mutable catalog");}catch(UnsupportedOperationException expected){}
        byte[] partial=fixture();partial[513]=0x0f;
        NativeElfExplorerBridge.Window p=NativeElfExplorerBridge.open(partial).window(1,0,2,0);
        check(p.view.stop==DisassemblyViewerModel.Stop.TRUNCATED&&p.view.consumed==1&&p.remaining==31&&!p.next.isPresent());
        java.lang.reflect.Method cat=NativeElfExplorerBridge.class.getDeclaredMethod("nativeCatalog",byte[].class);cat.setAccessible(true);
        byte[] c=(byte[])cat.invoke(null,(Object)fixture());
        for(int i=0;i<c.length;i++){byte[] shortWire=Arrays.copyOf(c,i);malformed(()->NativeElfExplorerBridge.parseCatalog(shortWire,1024));}
        byte[] bad=c.clone();bad[7]=1;malformed(()->NativeElfExplorerBridge.parseCatalog(bad,1024));
        java.lang.reflect.Method win=NativeElfExplorerBridge.class.getDeclaredMethod("nativeWindow",byte[].class,int.class,long.class,int.class,int.class);win.setAccessible(true);
        byte[] raw=fixture();byte[] packet=(byte[])win.invoke(null,raw,1,4L,8,0);
        for(int i:new int[]{0,4,5,6,7,8,12,20,28,36,44,52,56,60,64,68,72,76}){
            byte[] badWindow=packet.clone();badWindow[i]^=1;
            malformed(()->NativeElfExplorerBridge.parseWindow(badWindow,raw,r,4,8,2));
        }
        System.out.println("NDEL_NDEW_HOST_JNI_PASS immutable_snapshot catalog window virtual_coordinates strict_parser partial_stop");
    }
}
