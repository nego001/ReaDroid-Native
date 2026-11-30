package com.readroid.app;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public final class NativeDisassemblyInstrumentedTest {
    private static final class Fake implements NativeDisassemblyBackend.Driver {
        int init,decode;boolean available;
        public boolean initialize(){init++;return available;}
        public InteractiveDisassemblyModel.View decode(byte[] b,int a,long pc){decode++;throw new AssertionError("unexpected decode");}
    }
    @Test public void disabledAndInvalidNeverInitialize(){
        Fake f=new Fake();NativeDisassemblyBackend.Selector s=new NativeDisassemblyBackend.Selector(f);
        assertEquals(NativeDisassemblyBackend.Status.DISABLED,s.decode(new byte[]{(byte)0x90},2,0,false).status);
        assertEquals(NativeDisassemblyBackend.Status.INVALID_REQUEST,s.decode(new byte[0],2,0,true).status);
        assertEquals(NativeDisassemblyBackend.Status.INVALID_REQUEST,s.decode(new byte[]{0},2,-1,true).status);
        assertEquals(0,f.init);assertEquals(0,f.decode);
    }
    @Test public void failedInitializationLatches(){
        Fake f=new Fake();NativeDisassemblyBackend.Selector s=new NativeDisassemblyBackend.Selector(f);
        for(int i=0;i<2;i++)assertEquals(NativeDisassemblyBackend.Status.UNAVAILABLE,s.decode(new byte[]{(byte)0x90},2,0,true).status);
        assertEquals(1,f.init);assertEquals(0,f.decode);
    }
    @Test public void boundedApkPrefixIsReadOnly() throws Exception {
        java.io.File apk=java.io.File.createTempFile("ndop_prefix_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try {
            byte[] input=new byte[4097];java.util.Arrays.fill(input,(byte)0x90);
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                z.putNextEntry(new java.util.zip.ZipEntry("assets/native.bin"));z.write(input);z.closeEntry();
            }
            String before=ApkIntegrity.sha256(apk);
            ApkHexPreview.Prefix prefix=ApkHexPreview.readPrefix(apk,"assets/native.bin");
            assertEquals(4097L,prefix.size);assertEquals(4096,prefix.bytes().length);
            byte[] copy=prefix.bytes();copy[0]=0;assertEquals((byte)0x90,prefix.bytes()[0]);
            assertEquals(before,ApkIntegrity.sha256(apk));
            assertEquals(4096,ApkHexPreview.read(apk,"assets/native.bin").shown);
            try{ApkHexPreview.readPrefix(apk,"../native.bin");fail("invalid entry path accepted");}catch(java.io.IOException expected){}
        } finally {apk.delete();}
    }
    @Test public void projectRebindDismissesActualDisassemblyDialog() throws Exception {
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        java.io.File apk=java.io.File.createTempFile("ndop_ui_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try {
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                z.putNextEntry(new java.util.zip.ZipEntry("assets/test.bin"));z.write(new byte[]{(byte)0x90,(byte)0xc3});z.closeEntry();
            }
            String before=ApkIntegrity.sha256(apk);
            java.lang.reflect.Field dialogField=ExplorerView.class.getDeclaredField("disassemblyDialog");
            dialogField.setAccessible(true);
            java.lang.reflect.Method preview=ExplorerView.class.getDeclaredMethod("previewDisassembly",ExplorerView.EditSession.class,String.class,int.class);
            preview.setAccessible(true);
            java.util.concurrent.atomic.AtomicReference<ExplorerView> explorer=new java.util.concurrent.atomic.AtomicReference<>();
            java.util.concurrent.atomic.AtomicReference<android.app.AlertDialog> dialog=new java.util.concurrent.atomic.AtomicReference<>();
            try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
                scenario.onActivity(activity->{
                    try{
                        ExplorerView e=new ExplorerView(activity,new android.widget.LinearLayout(activity));
                        e.setFiles(new org.json.JSONArray(),apk);explorer.set(e);
                        preview.invoke(e,e.captureEditSession(),"assets/test.bin",2);
                    }catch(Exception failure){throw new AssertionError(failure);}
                });
                long deadline=android.os.SystemClock.elapsedRealtime()+10000;
                while(dialog.get()==null&&android.os.SystemClock.elapsedRealtime()<deadline){
                    scenario.onActivity(activity->{try{
                        android.app.AlertDialog d=(android.app.AlertDialog)dialogField.get(explorer.get());
                        if(d!=null&&d.isShowing())dialog.set(d);
                    }catch(Exception failure){throw new AssertionError(failure);}});
                    if(dialog.get()==null)android.os.SystemClock.sleep(50);
                }
                assertNotNull("actual disassembly dialog did not open",dialog.get());
                scenario.onActivity(activity->{
                    explorer.get().setFiles(new org.json.JSONArray(),null);
                    assertFalse("stale project dialog still visible",dialog.get().isShowing());
                    try{assertNull(dialogField.get(explorer.get()));}catch(Exception failure){throw new AssertionError(failure);}
                });
            }
            assertEquals(before,ApkIntegrity.sha256(apk));
            System.out.println("NDOP_ANDROID_PROJECT_REBIND_PASS");
        }finally{apk.delete();}
    }
    @Test public void elfSnapshotCatalogAndWindowOnAndroid() throws Exception {
        byte[] raw=new byte[1024];
        java.nio.ByteBuffer b=java.nio.ByteBuffer.wrap(raw).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        raw[0]=0x7f;raw[1]='E';raw[2]='L';raw[3]='F';raw[4]=2;raw[5]=1;raw[6]=1;
        b.putShort(16,(short)3);b.putShort(18,(short)62);b.putInt(20,1);
        b.putLong(24,0x1000);b.putLong(32,64);b.putLong(40,176);
        b.putShort(52,(short)64);b.putShort(54,(short)56);b.putShort(56,(short)2);
        b.putShort(58,(short)64);b.putShort(60,(short)2);
        b.putInt(64,1);b.putInt(68,5);b.putLong(72,512);b.putLong(80,0x1000);
        b.putLong(96,128);b.putLong(104,192);b.putLong(112,512);
        int section=240;b.putInt(section+4,1);b.putLong(section+8,6);b.putLong(section+16,0x1000);
        b.putLong(section+24,512);b.putLong(section+32,32);b.putLong(section+48,4);
        java.util.Arrays.fill(raw,512,544,(byte)0x90);
        java.io.File apk=java.io.File.createTempFile("elf_android_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try{
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                z.putNextEntry(new java.util.zip.ZipEntry("lib/x86_64/libfixture.so"));z.write(raw);z.closeEntry();
            }
            String before=ApkIntegrity.sha256(apk);
            byte[] snapshot=ApkElfSnapshot.read(apk,"lib/x86_64/libfixture.so");
            assertArrayEquals(raw,snapshot);
            if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED){
                try{NativeElfBackend.open(snapshot);fail("disabled backend loaded");}catch(IllegalStateException expected){}
            }else{
                NativeElfExplorerBridge.Session session=NativeElfBackend.open(snapshot);
                assertEquals(2,session.catalog.architecture);assertEquals(1,session.catalog.regions.size());
                NativeElfExplorerBridge.Window w=session.window(1,4,8,0);
                assertEquals(516L,w.fileOffset);assertEquals(0x1004L,w.view.start);
                assertEquals(8,w.view.lines.size());assertEquals(12L,w.next.getAsLong());
                assertEquals("Nop",w.view.lines.get(0).family);
            }
            assertEquals(before,ApkIntegrity.sha256(apk));
        }finally{apk.delete();}
    }
    @Test public void realBackendWithExplicitVariantExpectation(){
        String arg=InstrumentationRegistry.getArguments().getString("nativeDisassemblyExpected");
        assertNotNull(arg);boolean enabled=Boolean.parseBoolean(arg);
        assertEquals(enabled,BuildConfig.NATIVE_DISASSEMBLY_ENABLED);
        byte[] bytes={(byte)0x90,0x48,(byte)0x83,(byte)0xc0,(byte)0xff,(byte)0xc3,0x0f};
        byte[] before=bytes.clone();
        NativeDisassemblyBackend.Result result=NativeDisassemblyBackend.decode(bytes,2,0x1000);
        assertArrayEquals(before,bytes);
        assertEquals(enabled?NativeDisassemblyBackend.Status.AVAILABLE:NativeDisassemblyBackend.Status.DISABLED,result.status);
        if(!enabled){assertNull(result.view);return;}
        assertNotNull(result.view);assertEquals(3,result.view.lines.size());
        assertEquals(6,result.view.consumed);assertEquals(1,result.view.remaining);
        assertEquals("rax",result.view.lines.get(1).operands.get(0));
        assertEquals(1,InstructionSearchModel.search(result.view,InstructionSearchModel.Mode.OPERAND,"rax").indices.get(0).intValue());
        for(int arch=1;arch<=5;arch++){
            byte[] input=arch<=2?new byte[]{(byte)0x90}:arch==3?new byte[]{0,(byte)0xf0,0x20,(byte)0xe3}:arch==4?new byte[]{0,(byte)0xbf}:new byte[]{0x1f,0x20,3,(byte)0xd5};
            NativeDisassemblyBackend.Result v=NativeDisassemblyBackend.decode(input,arch,0);
            assertEquals(NativeDisassemblyBackend.Status.AVAILABLE,v.status);
            assertEquals("Nop",v.view.lines.get(0).family);
        }
        System.out.println("NDOP_ANDROID_REAL_BACKEND_PASS");
    }
}
