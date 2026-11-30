package com.readroid.app;
import java.nio.*;
import java.util.*;
public final class NativePeExplorerContract {
    private static void check(boolean b){if(!b)throw new AssertionError("PE explorer contract");}
    private static byte[] fixture(){
        byte[] a=new byte[1024];ByteBuffer b=ByteBuffer.wrap(a).order(ByteOrder.LITTLE_ENDIAN);
        a[0]='M';a[1]='Z';b.putInt(60,128);b.putInt(128,0x4550);
        b.putShort(132,(short)0x8664);b.putShort(134,(short)2);b.putShort(148,(short)128);b.putShort(150,(short)2);
        int o=152;b.putShort(o,(short)0x20b);b.putInt(o+16,0x1000);b.putLong(o+24,0x140000000L);
        b.putInt(o+32,4096);b.putInt(o+36,512);b.putInt(o+56,0x3000);b.putInt(o+60,512);
        int s=280;System.arraycopy(new byte[]{'.','t','e','x','t'},0,a,s,5);
        b.putInt(s+8,600);b.putInt(s+12,0x1000);b.putInt(s+16,512);b.putInt(s+20,512);b.putInt(s+36,0x60000020);
        s+=40;b.putInt(s+8,100);b.putInt(s+12,0x2000);b.putInt(s+36,0x60000020);
        Arrays.fill(a,512,1024,(byte)0x90);return a;
    }
    private static void invalid(Runnable f){try{f.run();throw new AssertionError("accepted invalid request");}catch(IllegalArgumentException expected){}}
    private static void malformed(Runnable f){try{f.run();throw new AssertionError("accepted malformed wire");}catch(IllegalStateException expected){}}
    public static void main(String[] args)throws Exception{
        System.load(args[0]);check(NativePeExplorerBridge.abiVersion()==1);
        byte[] b=fixture();NativePeExplorerBridge.Session s=NativePeExplorerBridge.open(b);
        check(s.catalog.architecture==2&&s.catalog.regions.size()==1&&s.catalog.rejected.size()==1);
        NativePeExplorerBridge.Region r=s.catalog.regions.get(0);
        check(r.section==0&&r.rva==0x1000&&r.fileOffset==512&&r.address==0x140001000L&&r.size==512);
        check(s.catalog.rejected.get(0).section==1&&s.catalog.rejected.get(0).reason==2);
        byte[] name=r.name();name[0]=0;check(r.name()[0]=='.');
        b[516]=0;
        NativePeExplorerBridge.Window w=s.window(0,4,8,0);
        check(w.rva==0x1004&&w.fileOffset==516&&w.view.start==0x140001004L&&w.view.lines.size()==8&&w.remaining==500&&w.next.getAsLong()==12);
        check(w.view.lines.get(0).family.equals("Nop"));
        check(!s.window(0,508,4,0).next.isPresent());
        invalid(()->s.window(1,0,1,0));invalid(()->s.window(0,511,2,0));invalid(()->s.window(0,0,1,1));invalid(()->NativePeExplorerBridge.open(new byte[0]));
        try{s.catalog.regions.clear();throw new AssertionError("mutable catalog");}catch(UnsupportedOperationException expected){}
        byte[] partial=fixture();partial[513]=0x0f;
        NativePeExplorerBridge.Window p=NativePeExplorerBridge.open(partial).window(0,0,2,0);
        check(p.view.stop==DisassemblyViewerModel.Stop.TRUNCATED&&p.view.consumed==1&&p.remaining==511&&!p.next.isPresent());
        java.lang.reflect.Method cat=NativePeExplorerBridge.class.getDeclaredMethod("nativeCatalog",byte[].class);cat.setAccessible(true);
        byte[] c=(byte[])cat.invoke(null,(Object)fixture());
        for(int i=0;i<c.length;i++){byte[] shortWire=Arrays.copyOf(c,i);malformed(()->NativePeExplorerBridge.parseCatalog(shortWire,1024));}
        byte[] bad=c.clone();bad[7]=1;malformed(()->NativePeExplorerBridge.parseCatalog(bad,1024));
        java.lang.reflect.Method win=NativePeExplorerBridge.class.getDeclaredMethod("nativeWindow",byte[].class,int.class,long.class,int.class,int.class);win.setAccessible(true);
        byte[] raw=fixture();byte[] packet=(byte[])win.invoke(null,raw,0,4L,8,0);
        for(int i:new int[]{0,4,5,6,7,8,12,16,24,32,40,48,56,60,64,68,72,76,80}){
            byte[] badWindow=packet.clone();badWindow[i]^=1;
            malformed(()->NativePeExplorerBridge.parseWindow(badWindow,raw,r,4,8,2));
        }
        System.out.println("NDPL_NDPW_HOST_JNI_PASS immutable_snapshot raw_name zero_based_section rva preferred_va strict_parser partial_stop");
    }
}
