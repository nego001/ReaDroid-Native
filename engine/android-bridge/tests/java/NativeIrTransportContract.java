package com.readroid.app;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
public final class NativeIrTransportContract {
    private static void check(boolean b){if(!b)throw new AssertionError("NDIR transport");}
    private static void bad(Runnable r){try{r.run();throw new AssertionError("invalid query accepted");}catch(IllegalArgumentException expected){}}
    private static ByteBuffer page(byte[] bytes,int arch,long pc,int mode,int owner,int start,int limit){
        byte[] p=NativeIrBridge.nativePage(bytes,arch,pc,mode,owner,start,limit);
        check(p!=null&&p.length>=64&&p.length<=15424);
        ByteBuffer b=ByteBuffer.wrap(p).order(ByteOrder.LITTLE_ENDIAN);
        check(p[0]=='N'&&p[1]=='D'&&p[2]=='I'&&p[3]=='R'&&p[4]==1&&p[5]==arch&&p[7]==mode);
        check(b.getLong(8)==pc&&b.getInt(16)==bytes.length&&b.getInt(36)==owner&&b.getInt(40)==start);
        int count=b.getInt(48);check(count>=0&&count<=limit&&p.length==64+120*count);
        return b;
    }
    public static void main(String[] args){
        System.load(args[0]);check(NativeIrBridge.abiVersion()==1);
        byte[] raw={(byte)0xb8,42,0,0,0,0x48,(byte)0x89,(byte)0xc1};
        for(int mode=1;mode<=8;mode++)check(page(raw,2,0x1000,mode,0,0,128).getInt(24)==2);
        ByteBuffer p=page(raw,2,0x1000,1,0,0,1);check(p.getInt(52)==1);
        int id=p.getInt(76);
        ByteBuffer facts=page(raw,2,0x1000,8,0,id,1);
        check(facts.getLong(96)==-1L&&facts.getLong(104)==42);
        check(page(raw,2,0x1000,1,0,1,1).getInt(52)==-1);
        check(page(raw,2,0x1000,1,0,2,1).getInt(48)==0);
        check(page(raw,2,0x1000,5,0,0,1).get(120)==42);
        bad(()->NativeIrBridge.nativePage(null,2,0,1,0,0,1));
        bad(()->NativeIrBridge.nativePage(new byte[4097],2,0,1,0,0,1));
        bad(()->NativeIrBridge.nativePage(raw,2,0,257,0,0,1));
        bad(()->NativeIrBridge.nativePage(raw,2,0,1,1,0,1));
        bad(()->NativeIrBridge.nativePage(raw,2,0,1,0,-1,1));
        bad(()->NativeIrBridge.nativePage(raw,2,0,1,0,0,129));
        bad(()->NativeIrBridge.nativePage(raw,2,0,5,2,0,1));
        byte[] many=new byte[4096];Arrays.fill(many,(byte)0x90);
        check(page(many,2,0,1,0,0,128).capacity()==15424);
        for(int a=1;a<=5;a++){
            byte[] bytes=a<=2?new byte[]{(byte)0x90}:a==3?new byte[]{0,(byte)0xf0,0x20,(byte)0xe3}:a==4?new byte[]{0,(byte)0xbf}:new byte[]{0x1f,0x20,3,(byte)0xd5};
            check(page(bytes,a,0,1,0,0,1).getInt(24)==1);
        }
        System.out.println("NDIR_HOST_TRANSPORT_PASS eight_modes five_architectures pagination invalid_queries max_page");
    }
}
