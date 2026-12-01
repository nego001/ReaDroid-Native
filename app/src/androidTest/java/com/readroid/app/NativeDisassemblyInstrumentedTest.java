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
    private static byte[] elfFixture(){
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
        return raw;
    }
    @Test public void elfSnapshotCatalogAndWindowOnAndroid() throws Exception {
        byte[] raw=elfFixture();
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

    private static <T extends android.view.View> T find(android.view.View v,Class<T> type,java.util.function.Predicate<T> match){
        if(type.isInstance(v)&&match.test(type.cast(v)))return type.cast(v);
        if(v instanceof android.view.ViewGroup){
            android.view.ViewGroup g=(android.view.ViewGroup)v;
            for(int i=0;i<g.getChildCount();i++){T child=find(g.getChildAt(i),type,match);if(child!=null)return child;}
        }
        return null;
    }
    private static android.app.AlertDialog awaitDialog(androidx.test.core.app.ActivityScenario<MainActivity> scenario,
            java.util.concurrent.atomic.AtomicReference<ExplorerView> explorer,java.lang.reflect.Field field,android.app.AlertDialog exclude){
        java.util.concurrent.atomic.AtomicReference<android.app.AlertDialog> found=new java.util.concurrent.atomic.AtomicReference<>();
        long deadline=android.os.SystemClock.elapsedRealtime()+10000;
        while(found.get()==null&&android.os.SystemClock.elapsedRealtime()<deadline){
            scenario.onActivity(a->{try{
                android.app.AlertDialog d=(android.app.AlertDialog)field.get(explorer.get());
                if(d!=null&&d!=exclude&&d.isShowing())found.set(d);
            }catch(Exception e){throw new AssertionError(e);}});
            if(found.get()==null)android.os.SystemClock.sleep(50);
        }
        assertNotNull("Executable dialog did not open",found.get());
        return found.get();
    }
    @Test public void elfVisualFlowRejectsInvalidWindowAndClosesOnRebind() throws Exception{
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        java.io.File apk=java.io.File.createTempFile("elf_ui_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try{
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                z.putNextEntry(new java.util.zip.ZipEntry("lib/x86_64/libfixture.so"));z.write(elfFixture());z.closeEntry();
            }
            String before=ApkIntegrity.sha256(apk);
            java.lang.reflect.Field field=ExplorerView.class.getDeclaredField("disassemblyDialog");field.setAccessible(true);
            java.lang.reflect.Method preview=ExplorerView.class.getDeclaredMethod("previewElfCatalog",ExplorerView.EditSession.class,String.class);preview.setAccessible(true);
            java.util.concurrent.atomic.AtomicReference<ExplorerView> explorer=new java.util.concurrent.atomic.AtomicReference<>();
            try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
                scenario.onActivity(a->{try{
                    ExplorerView e=new ExplorerView(a,new android.widget.LinearLayout(a));e.setFiles(new org.json.JSONArray(),apk);explorer.set(e);
                    preview.invoke(e,e.captureEditSession(),"lib/x86_64/libfixture.so");
                }catch(Exception e){throw new AssertionError(e);}});
                android.app.AlertDialog catalog=awaitDialog(scenario,explorer,field,null);
                scenario.onActivity(a->{
                    android.view.View root=catalog.getWindow().getDecorView();
                    android.widget.EditText offset=find(root,android.widget.EditText.class,v->String.valueOf(v.getHint()).startsWith("Offset relativo"));
                    android.widget.EditText length=find(root,android.widget.EditText.class,v->String.valueOf(v.getHint()).startsWith("Bytes"));
                    assertNotNull(offset);assertNotNull(length);
                    offset.setText("31");length.setText("2");
                    catalog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick();
                    assertTrue(catalog.isShowing());assertNotNull(length.getError());
                    offset.setText("4");length.setText("8");
                    catalog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick();
                });
                android.app.AlertDialog decoded=awaitDialog(scenario,explorer,field,catalog);
                scenario.onActivity(a->{
                    android.view.View root=decoded.getWindow().getDecorView();
                    assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("VA: 0x1004")));
                    android.widget.ListView list=find(root,android.widget.ListView.class,v->v.getAdapter()!=null&&v.getAdapter().getCount()==8);
                    assertNotNull(list);
                    android.widget.Spinner mode=find(root,android.widget.Spinner.class,v->v.getCount()==6);
                    android.widget.EditText query=find(root,android.widget.EditText.class,v->"Pesquisar na página".contentEquals(v.getHint()));
                    android.widget.Button search=find(root,android.widget.Button.class,v->"Buscar".contentEquals(v.getText()));
                    assertNotNull(mode);assertNotNull(query);assertNotNull(search);
                    mode.setSelection(0);query.setText("1005");search.performClick();
                    assertEquals(1,list.getAdapter().getCount());
                    explorer.get().setFiles(new org.json.JSONArray(),null);
                    assertFalse(decoded.isShowing());
                    try{assertNull(field.get(explorer.get()));}catch(Exception e){throw new AssertionError(e);}
                });
            }
            assertEquals(before,ApkIntegrity.sha256(apk));
            System.out.println("NDEL_ANDROID_UI_FLOW_PASS");
        }finally{apk.delete();}
    }
    private static byte[] peFixture(){
        byte[] raw=new byte[1024];
        java.nio.ByteBuffer b=java.nio.ByteBuffer.wrap(raw).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        raw[0]='M';raw[1]='Z';b.putInt(60,128);b.putInt(128,0x4550);
        b.putShort(132,(short)0x8664);b.putShort(134,(short)2);b.putShort(148,(short)128);b.putShort(150,(short)2);
        int o=152;b.putShort(o,(short)0x20b);b.putInt(o+16,0x1000);b.putLong(o+24,0x140000000L);
        b.putInt(o+32,4096);b.putInt(o+36,512);b.putInt(o+56,0x3000);b.putInt(o+60,512);
        int s=280;System.arraycopy(new byte[]{'.','t','e','x','t'},0,raw,s,5);
        b.putInt(s+8,600);b.putInt(s+12,0x1000);b.putInt(s+16,512);b.putInt(s+20,512);b.putInt(s+36,0x60000020);
        s+=40;b.putInt(s+8,100);b.putInt(s+12,0x2000);b.putInt(s+36,0x60000020);
        java.util.Arrays.fill(raw,512,1024,(byte)0x90);
        return raw;
    }
    @Test public void peSnapshotCatalogAndWindowOnAndroid() throws Exception {
        byte[] raw=peFixture();
        java.io.File apk=java.io.File.createTempFile("pe_android_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try{
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                z.putNextEntry(new java.util.zip.ZipEntry("assets/fixture.dll"));z.write(raw);z.closeEntry();
            }
            String before=ApkIntegrity.sha256(apk);
            byte[] snapshot=ApkPeSnapshot.read(apk,"assets/fixture.dll");assertArrayEquals(raw,snapshot);
            if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED){
                try{NativePeBackend.open(snapshot);fail("disabled PE backend loaded");}catch(IllegalStateException expected){}
            }else{
                NativePeExplorerBridge.Session session=NativePeBackend.open(snapshot);
                assertEquals(2,session.catalog.architecture);assertEquals(1,session.catalog.regions.size());
                assertEquals(".text",PeExplorerDialog.sectionName(session.catalog.regions.get(0).name()));
                NativePeExplorerBridge.Window w=session.window(0,4,8,0);
                assertEquals(0x1004L,w.rva);assertEquals(516L,w.fileOffset);assertEquals(0x140001004L,w.view.start);
                assertEquals(8,w.view.lines.size());assertEquals(12L,w.next.getAsLong());
                assertEquals("Nop",w.view.lines.get(0).family);
            }
            assertEquals(before,ApkIntegrity.sha256(apk));
        }finally{apk.delete();}
    }
    @Test public void peVisualFlowRejectsInvalidWindowAndClosesOnRebind() throws Exception{
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        java.io.File apk=java.io.File.createTempFile("pe_ui_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try{
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                z.putNextEntry(new java.util.zip.ZipEntry("assets/fixture.dll"));z.write(peFixture());z.closeEntry();
            }
            String before=ApkIntegrity.sha256(apk);
            java.lang.reflect.Field field=ExplorerView.class.getDeclaredField("disassemblyDialog");field.setAccessible(true);
            java.lang.reflect.Method preview=ExplorerView.class.getDeclaredMethod("previewPeCatalog",ExplorerView.EditSession.class,String.class);preview.setAccessible(true);
            java.util.concurrent.atomic.AtomicReference<ExplorerView> explorer=new java.util.concurrent.atomic.AtomicReference<>();
            try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
                scenario.onActivity(a->{try{
                    ExplorerView e=new ExplorerView(a,new android.widget.LinearLayout(a));e.setFiles(new org.json.JSONArray(),apk);explorer.set(e);
                    preview.invoke(e,e.captureEditSession(),"assets/fixture.dll");
                }catch(Exception e){throw new AssertionError(e);}});
                android.app.AlertDialog catalog=awaitDialog(scenario,explorer,field,null);
                scenario.onActivity(a->{
                    android.view.View root=catalog.getWindow().getDecorView();
                    android.widget.EditText offset=find(root,android.widget.EditText.class,v->String.valueOf(v.getHint()).startsWith("Offset relativo"));
                    android.widget.EditText length=find(root,android.widget.EditText.class,v->String.valueOf(v.getHint()).startsWith("Bytes"));
                    assertNotNull(offset);assertNotNull(length);
                    offset.setText("511");length.setText("2");
                    catalog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick();
                    assertTrue(catalog.isShowing());assertNotNull(length.getError());
                    offset.setText("4");length.setText("8");
                    catalog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick();
                });
                android.app.AlertDialog decoded=awaitDialog(scenario,explorer,field,catalog);
                scenario.onActivity(a->{
                    android.view.View root=decoded.getWindow().getDecorView();
                    assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("VA preferencial: 0x140001004")));
                    assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("RVA: 0x1004")));
                    assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("Offset no arquivo: 0x204")));
                    android.widget.ListView list=find(root,android.widget.ListView.class,v->v.getAdapter()!=null&&v.getAdapter().getCount()==8);
                    assertNotNull(list);
                    android.widget.Spinner mode=find(root,android.widget.Spinner.class,v->v.getCount()==6);
                    android.widget.EditText query=find(root,android.widget.EditText.class,v->"Pesquisar na página".contentEquals(v.getHint()));
                    android.widget.Button search=find(root,android.widget.Button.class,v->"Buscar".contentEquals(v.getText()));
                    assertNotNull(mode);assertNotNull(query);assertNotNull(search);
                    mode.setSelection(0);query.setText("140001005");search.performClick();
                    assertEquals(1,list.getAdapter().getCount());
                    explorer.get().setFiles(new org.json.JSONArray(),null);
                    assertFalse(decoded.isShowing());
                    try{assertNull(field.get(explorer.get()));}catch(Exception e){throw new AssertionError(e);}
                });
            }
            assertEquals(before,ApkIntegrity.sha256(apk));
            System.out.println("NDPL_ANDROID_UI_FLOW_PASS");
        }finally{apk.delete();}
    }
    @Test public void peSnapshotRejectsWrongFormatAndOversize() throws Exception {
        java.io.File apk=java.io.File.createTempFile("pe_bounds_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try{
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                z.putNextEntry(new java.util.zip.ZipEntry("assets/wrong.dll"));z.write(elfFixture());z.closeEntry();
                z.putNextEntry(new java.util.zip.ZipEntry("assets/huge.dll"));
                byte[] block=new byte[65536];for(int i=0;i<128;i++)z.write(block);z.write(0);z.closeEntry();
                z.putNextEntry(new java.util.zip.ZipEntry("assets/valid.dll"));z.write(peFixture());z.closeEntry();
            }
            String before=ApkIntegrity.sha256(apk);
            for(String path:new String[]{"assets/wrong.dll","assets/huge.dll","../valid.dll","assets/missing.dll"}){
                try{ApkPeSnapshot.read(apk,path);fail("invalid PE snapshot accepted: "+path);}catch(java.io.IOException expected){}
            }
            assertArrayEquals(peFixture(),ApkPeSnapshot.read(apk,"assets/valid.dll"));
            assertEquals("a??",PeExplorerDialog.sectionName(new byte[]{'a',10,(byte)255,0,'b'}));
            assertEquals("(sem nome)",PeExplorerDialog.sectionName(new byte[8]));
            assertEquals(before,ApkIntegrity.sha256(apk));
        }finally{apk.delete();}
    }
    @Test public void executableSnapshotRejectsDuplicateZipNames() throws Exception {
        java.io.File apk=java.io.File.createTempFile("pe_duplicate_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try{
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                for(String name:new String[]{"assets/a.dll","assets/b.dll"}){
                    z.putNextEntry(new java.util.zip.ZipEntry(name));z.write(peFixture());z.closeEntry();
                }
            }
            byte[] raw=java.nio.file.Files.readAllBytes(apk.toPath());
            byte[] name="assets/b.dll".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            int changed=0;
            // Rewrite only the synthetic fixture's local and central filenames.
            for(int i=0;i<=raw.length-name.length;i++){
                boolean equal=true;for(int j=0;j<name.length;j++)if(raw[i+j]!=name[j]){equal=false;break;}
                if(equal){raw[i+7]='a';changed++;i+=name.length-1;}
            }
            assertEquals(2,changed);java.nio.file.Files.write(apk.toPath(),raw);
            String before=ApkIntegrity.sha256(apk);
            try{ApkPeSnapshot.read(apk,"assets/a.dll");fail("duplicate entry accepted");}catch(java.io.IOException expected){}
            assertEquals(before,ApkIntegrity.sha256(apk));
        }finally{apk.delete();}
    }
    @Test public void universalExecutableDetectsContentWithoutExtension() throws Exception {
        java.io.File apk=java.io.File.createTempFile("universal_android_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try{
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                z.putNextEntry(new java.util.zip.ZipEntry("assets/first.bin"));z.write(elfFixture());z.closeEntry();
                z.putNextEntry(new java.util.zip.ZipEntry("assets/second.bin"));z.write(peFixture());z.closeEntry();
                z.putNextEntry(new java.util.zip.ZipEntry("assets/invalid.bin"));z.write(new byte[64]);z.closeEntry();
            }
            String before=ApkIntegrity.sha256(apk);
            for(int format=1;format<=2;format++){
                boolean elf=format==1;
                byte[] raw=ApkElfSnapshot.readVerified(apk,elf?"assets/first.bin":"assets/second.bin",52);
                assertArrayEquals(elf?elfFixture():peFixture(),raw);
                if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED){
                    try{NativeExecutableBackend.open(raw);fail("disabled universal backend loaded");}catch(IllegalStateException expected){}
                    continue;
                }
                NativeExecutableBridge.Session session=NativeExecutableBackend.open(raw);
                assertEquals(format,session.catalog.format);assertEquals(2,session.catalog.architecture);
                assertEquals(1,session.catalog.regions.size());
                NativeExecutableBridge.Window w=session.window(format,elf?1:0,4,8,0);
                assertEquals(516L,w.fileOffset);assertEquals(elf?0x1004L:0x140001004L,w.view.start);
                assertEquals(!elf,w.relativeVirtualAddress().isPresent());assertEquals(8,w.view.lines.size());
                try{session.window(3-format,elf?1:0,4,8,0);fail("wrong format accepted");}catch(IllegalArgumentException expected){}
            }
            if(BuildConfig.NATIVE_DISASSEMBLY_ENABLED){
                try{NativeExecutableBackend.open(ApkElfSnapshot.readVerified(apk,"assets/invalid.bin",52));fail("unknown format accepted");}catch(IllegalArgumentException expected){}
            }
            assertEquals(before,ApkIntegrity.sha256(apk));
        }finally{apk.delete();}
    }
    @Test public void universalUiFlowAndProjectRebind() throws Exception{
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        java.io.File apk=java.io.File.createTempFile("universal_ui_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try{
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                z.putNextEntry(new java.util.zip.ZipEntry("assets/first.bin"));z.write(elfFixture());z.closeEntry();
                z.putNextEntry(new java.util.zip.ZipEntry("assets/second.bin"));z.write(peFixture());z.closeEntry();
            }
            String before=ApkIntegrity.sha256(apk);
            java.lang.reflect.Field field=ExplorerView.class.getDeclaredField("disassemblyDialog");field.setAccessible(true);
            java.lang.reflect.Method preview=ExplorerView.class.getDeclaredMethod("previewExecutableCatalog",ExplorerView.EditSession.class,String.class);preview.setAccessible(true);
            java.util.concurrent.atomic.AtomicReference<ExplorerView> explorer=new java.util.concurrent.atomic.AtomicReference<>();
            try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
                for(int format=1;format<=2;format++){
                    final boolean elf=format==1;
                    scenario.onActivity(a->{try{
                        ExplorerView e=new ExplorerView(a,new android.widget.LinearLayout(a));e.setFiles(new org.json.JSONArray(),apk);explorer.set(e);
                        preview.invoke(e,e.captureEditSession(),elf?"assets/first.bin":"assets/second.bin");
                    }catch(Exception e){throw new AssertionError(e);}});
                    android.app.AlertDialog catalog=awaitDialog(scenario,explorer,field,null);
                    scenario.onActivity(a->{
                        android.view.View root=catalog.getWindow().getDecorView();
                        assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains(elf?"Arquitetura ELF:":"Arquitetura PE:")));
                        android.widget.EditText offset=find(root,android.widget.EditText.class,v->String.valueOf(v.getHint()).startsWith("Offset relativo"));
                        android.widget.EditText length=find(root,android.widget.EditText.class,v->String.valueOf(v.getHint()).startsWith("Bytes"));
                        assertNotNull(offset);assertNotNull(length);
                        offset.setText(elf?"31":"511");length.setText("2");
                        catalog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick();
                        assertTrue(catalog.isShowing());assertNotNull(length.getError());
                        offset.setText("4");length.setText("8");
                        catalog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick();
                    });
                    android.app.AlertDialog decoded=awaitDialog(scenario,explorer,field,catalog);
                    scenario.onActivity(a->{
                        android.view.View root=decoded.getWindow().getDecorView();
                        assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains(elf?"VA: 0x1004":"VA preferencial: 0x140001004")));
                        android.widget.TextView rva=find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("RVA: 0x1004"));
                        if(elf)assertNull(rva);else assertNotNull(rva);
                        android.widget.ListView list=find(root,android.widget.ListView.class,v->v.getAdapter()!=null&&v.getAdapter().getCount()==8);
                        assertNotNull(list);
                        android.widget.Spinner mode=find(root,android.widget.Spinner.class,v->v.getCount()==6);
                        android.widget.EditText query=find(root,android.widget.EditText.class,v->"Pesquisar na página".contentEquals(v.getHint()));
                        android.widget.Button search=find(root,android.widget.Button.class,v->"Buscar".contentEquals(v.getText()));
                        assertNotNull(mode);assertNotNull(query);assertNotNull(search);
                        mode.setSelection(0);query.setText(elf?"1005":"140001005");search.performClick();
                        assertEquals(1,list.getAdapter().getCount());
                        explorer.get().setFiles(new org.json.JSONArray(),null);assertFalse(decoded.isShowing());
                        try{assertNull(field.get(explorer.get()));}catch(Exception e){throw new AssertionError(e);}
                    });
                }
            }
            assertEquals(before,ApkIntegrity.sha256(apk));
            System.out.println("NDUC_ANDROID_UI_FLOW_PASS both_formats");
        }finally{apk.delete();}
    }
    @Test public void universalOwnedSnapshotPerformanceSample() throws Exception{
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        java.io.File apk=java.io.File.createTempFile("universal_perf_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try{
            assertEquals(2*1024*1024,ApkElfSnapshot.snapshotLimit(16L*1024*1024));
            assertEquals(8*1024*1024,ApkElfSnapshot.snapshotLimit(64L*1024*1024));
            assertEquals(8*1024*1024,ApkElfSnapshot.snapshotLimit(256L*1024*1024));
            int budget=ApkElfSnapshot.snapshotLimit();
            byte[] fixture=peFixture();assertTrue(budget>=fixture.length);
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                byte[] block=new byte[65536];
                z.putNextEntry(new java.util.zip.ZipEntry("assets/large.bin"));z.write(fixture);
                int rest=budget-fixture.length;
                while(rest>0){int n=Math.min(rest,block.length);z.write(block,0,n);rest-=n;}z.closeEntry();
                if(budget<8*1024*1024){
                    z.putNextEntry(new java.util.zip.ZipEntry("assets/over-budget.bin"));z.write(fixture);
                    rest=8*1024*1024-fixture.length;
                    while(rest>0){int n=Math.min(rest,block.length);z.write(block,0,n);rest-=n;}z.closeEntry();
                }
            }
            String before=ApkIntegrity.sha256(apk);
            if(budget<8*1024*1024){
                try{NativeExecutableBackend.openEntry(apk,"assets/over-budget.bin");fail("over-budget snapshot accepted");}
                catch(java.io.IOException expected){assertTrue(expected.getMessage().contains("orçamento de memória"));}
            }
            long[] open=new long[5],decode=new long[5];
            android.os.Debug.MemoryInfo memoryBefore=new android.os.Debug.MemoryInfo();android.os.Debug.getMemoryInfo(memoryBefore);
            for(int i=0;i<6;i++){
                long start=android.os.SystemClock.elapsedRealtimeNanos();
                NativeExecutableBridge.Session s=NativeExecutableBackend.openEntry(apk,"assets/large.bin");
                long mid=android.os.SystemClock.elapsedRealtimeNanos();
                NativeExecutableBridge.Window w=s.window(2,0,0,512,0);
                long end=android.os.SystemClock.elapsedRealtimeNanos();
                assertEquals(512,w.view.lines.size());assertFalse(w.next.isPresent());
                if(i>0){open[i-1]=mid-start;decode[i-1]=end-mid;}
            }
            android.os.Debug.MemoryInfo memoryAfter=new android.os.Debug.MemoryInfo();android.os.Debug.getMemoryInfo(memoryAfter);
            java.util.Arrays.sort(open);java.util.Arrays.sort(decode);
            assertEquals(before,ApkIntegrity.sha256(apk));
            android.util.Log.i("NegroDroidPerf","NDUC_ANDROID_PERF_SAMPLE api="+android.os.Build.VERSION.SDK_INT
                +" snapshot_bytes="+budget+" heap_max_bytes="+Runtime.getRuntime().maxMemory()+" samples=5 warmup=1 catalog_median_ns="+open[2]+" decode_median_ns="+decode[2]
                +" process_pss_before_kib="+memoryBefore.getTotalPss()+" process_pss_after_kib="+memoryAfter.getTotalPss());
        }finally{apk.delete();}
    }
    @Test public void universalPaginationUiNavigatesAndStopsAtPartialBoundary() throws Exception{
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        java.io.File apk=java.io.File.createTempFile("pagination_ui_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try{
            byte[] partial=peFixture();partial[519]=0x0f;
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                z.putNextEntry(new java.util.zip.ZipEntry("assets/elf.bin"));z.write(elfFixture());z.closeEntry();
                z.putNextEntry(new java.util.zip.ZipEntry("assets/pe.bin"));z.write(partial);z.closeEntry();
            }
            String before=ApkIntegrity.sha256(apk);
            java.lang.reflect.Field field=ExplorerView.class.getDeclaredField("disassemblyDialog");field.setAccessible(true);
            java.lang.reflect.Method preview=ExplorerView.class.getDeclaredMethod("previewExecutableCatalog",ExplorerView.EditSession.class,String.class);preview.setAccessible(true);
            java.util.concurrent.atomic.AtomicReference<ExplorerView> explorer=new java.util.concurrent.atomic.AtomicReference<>();
            try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
                for(int format=1;format<=2;format++){
                    final boolean elf=format==1;
                    scenario.onActivity(a->{try{
                        ExplorerView e=new ExplorerView(a,new android.widget.LinearLayout(a));e.setFiles(new org.json.JSONArray(),apk);explorer.set(e);
                        preview.invoke(e,e.captureEditSession(),elf?"assets/elf.bin":"assets/pe.bin");
                    }catch(Exception e){throw new AssertionError(e);}});
                    android.app.AlertDialog catalog=awaitDialog(scenario,explorer,field,null);
                    scenario.onActivity(a->{
                        android.view.View root=catalog.getWindow().getDecorView();
                        android.widget.EditText offset=find(root,android.widget.EditText.class,v->String.valueOf(v.getHint()).startsWith("Offset relativo"));
                        android.widget.EditText length=find(root,android.widget.EditText.class,v->String.valueOf(v.getHint()).startsWith("Bytes"));
                        assertNotNull(offset);assertNotNull(length);offset.setText("0");length.setText("4");
                        catalog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick();
                    });
                    android.app.AlertDialog first=awaitDialog(scenario,explorer,field,catalog);
                    scenario.onActivity(a->{
                        android.view.View root=first.getWindow().getDecorView();
                        android.widget.Button previous=find(root,android.widget.Button.class,v->"Janela anterior".contentEquals(v.getText()));
                        android.widget.Button next=find(root,android.widget.Button.class,v->"Próxima janela".contentEquals(v.getText()));
                        assertNotNull(previous);assertNotNull(next);assertFalse(previous.isEnabled());assertTrue(next.isEnabled());
                        next.performClick();
                    });
                    android.app.AlertDialog second=awaitDialog(scenario,explorer,field,first);
                    scenario.onActivity(a->{
                        android.view.View root=second.getWindow().getDecorView();
                        assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("Janela: offset relativo 4")));
                        android.widget.Button previous=find(root,android.widget.Button.class,v->"Janela anterior".contentEquals(v.getText()));
                        android.widget.Button next=find(root,android.widget.Button.class,v->"Próxima janela".contentEquals(v.getText()));
                        assertNotNull(previous);assertNotNull(next);assertTrue(previous.isEnabled());assertEquals(elf,next.isEnabled());
                        previous.performClick();
                    });
                    android.app.AlertDialog restored=awaitDialog(scenario,explorer,field,second);
                    scenario.onActivity(a->{
                        android.view.View root=restored.getWindow().getDecorView();
                        assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("Janela: offset relativo 0")));
                        android.widget.Button next=find(root,android.widget.Button.class,v->"Próxima janela".contentEquals(v.getText()));
                        assertNotNull(next);next.performClick();
                        // Close while the worker is active; delivery must not reopen this dialog.
                        restored.dismiss();
                        explorer.get().setFiles(new org.json.JSONArray(),null);
                    });
                    long deadline=android.os.SystemClock.elapsedRealtime()+10000;
                    java.lang.reflect.Field busyField=ExplorerView.class.getDeclaredField("DISASSEMBLY_BUSY");busyField.setAccessible(true);
                    java.util.concurrent.atomic.AtomicBoolean busy=(java.util.concurrent.atomic.AtomicBoolean)busyField.get(null);
                    while(busy.get()&&android.os.SystemClock.elapsedRealtime()<deadline)android.os.SystemClock.sleep(50);
                    assertFalse(busy.get());
                    scenario.onActivity(a->{try{assertNull(field.get(explorer.get()));}catch(Exception e){throw new AssertionError(e);}});
                }
            }
            assertEquals(before,ApkIntegrity.sha256(apk));
            System.out.println("NDUC_ANDROID_PAGINATION_UI_PASS both_formats partial_stop previous rebind");
        }finally{apk.delete();}
    }
    @Test public void crossWindowSearchUiOpensExactMatch() throws Exception{
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        java.io.File apk=java.io.File.createTempFile("cross_search_ui_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try{
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                z.putNextEntry(new java.util.zip.ZipEntry("assets/fixture.bin"));z.write(elfFixture());z.closeEntry();
            }
            String before=ApkIntegrity.sha256(apk);
            java.lang.reflect.Field field=ExplorerView.class.getDeclaredField("disassemblyDialog");field.setAccessible(true);
            java.lang.reflect.Method preview=ExplorerView.class.getDeclaredMethod("previewExecutableCatalog",ExplorerView.EditSession.class,String.class);preview.setAccessible(true);
            java.util.concurrent.atomic.AtomicReference<ExplorerView> explorer=new java.util.concurrent.atomic.AtomicReference<>();
            try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
                scenario.onActivity(a->{try{
                    ExplorerView e=new ExplorerView(a,new android.widget.LinearLayout(a));e.setFiles(new org.json.JSONArray(),apk);explorer.set(e);
                    preview.invoke(e,e.captureEditSession(),"assets/fixture.bin");
                }catch(Exception e){throw new AssertionError(e);}});
                android.app.AlertDialog catalog=awaitDialog(scenario,explorer,field,null);
                scenario.onActivity(a->{
                    android.view.View root=catalog.getWindow().getDecorView();
                    android.widget.EditText length=find(root,android.widget.EditText.class,v->String.valueOf(v.getHint()).startsWith("Bytes"));
                    assertNotNull(length);length.setText("8");
                    catalog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick();
                });
                android.app.AlertDialog first=awaitDialog(scenario,explorer,field,catalog);
                scenario.onActivity(a->{
                    android.view.View root=first.getWindow().getDecorView();
                    android.widget.Spinner mode=find(root,android.widget.Spinner.class,v->v.getCount()==6);
                    android.widget.EditText query=find(root,android.widget.EditText.class,v->"Pesquisar na página".contentEquals(v.getHint()));
                    android.widget.Button search=find(root,android.widget.Button.class,v->"Buscar entre janelas".contentEquals(v.getText()));
                    assertNotNull(mode);assertNotNull(query);assertNotNull(search);
                    mode.setSelection(1);query.setText("17");search.performClick();
                });
                android.app.AlertDialog results=awaitDialog(scenario,explorer,field,first);
                scenario.onActivity(a->{
                    android.view.View root=results.getWindow().getDecorView();
                    assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("1 resultados")));
                    assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("Fim da seção")));
                    android.widget.ListView list=find(root,android.widget.ListView.class,v->v.getAdapter()!=null&&v.getAdapter().getCount()==1);
                    assertNotNull(list);list.performItemClick(list.getAdapter().getView(0,null,list),0,0);
                });
                android.app.AlertDialog target=awaitDialog(scenario,explorer,field,results);
                scenario.onActivity(a->{
                    android.view.View root=target.getWindow().getDecorView();
                    assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("Janela: offset relativo 16")));
                    assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("0000000000001011 • Nop •")));
                    explorer.get().setFiles(new org.json.JSONArray(),null);assertFalse(target.isShowing());
                });
            }
            assertEquals(before,ApkIntegrity.sha256(apk));
            System.out.println("NDUC_ANDROID_CROSS_WINDOW_SEARCH_UI_PASS");
        }finally{apk.delete();}
    }
    private static byte[] elfSymbolFixture(){
        byte[] raw=elfFixture();java.nio.ByteBuffer b=java.nio.ByteBuffer.wrap(raw).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        b.putShort(60,(short)4);
        int s=304;b.putInt(s+4,3);b.putLong(s+24,768);b.putLong(s+32,16);b.putLong(s+48,1);
        s=368;b.putInt(s+4,2);b.putLong(s+24,800);b.putLong(s+32,72);b.putInt(s+40,2);b.putInt(s+44,1);b.putLong(s+48,8);b.putLong(s+56,24);
        byte[] names={0,'a','l','p','h','a',0,'b','e','t','a',0,0,0,0,0};
        System.arraycopy(names,0,raw,768,names.length);
        s=824;b.putInt(s,1);b.put(s+4,(byte)0x12);b.putShort(s+6,(short)1);b.putLong(s+8,0x1004);b.putLong(s+16,4);
        s=848;b.putInt(s,7);b.put(s+4,(byte)0x12);b.putShort(s+6,(short)1);b.putLong(s+8,0x101f);b.putLong(s+16,2);
        return raw;
    }
    private static byte[] peSymbolFixture(){
        byte[] raw=java.util.Arrays.copyOf(peFixture(),1200);java.nio.ByteBuffer b=java.nio.ByteBuffer.wrap(raw).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        b.putInt(140,1024);b.putInt(144,3);
        System.arraycopy(new byte[]{'a','l','p','h','a'},0,raw,1024,5);
        b.putInt(1032,17);b.putShort(1036,(short)1);b.putShort(1038,(short)0x20);raw[1040]=2;raw[1041]=1;
        java.util.Arrays.fill(raw,1042,1060,(byte)0xff);
        System.arraycopy(new byte[]{'b','e','t','a'},0,raw,1060,4);
        b.putInt(1068,512);b.putShort(1072,(short)1);b.putShort(1074,(short)0x20);raw[1076]=2;b.putInt(1078,4);return raw;
    }
    @Test public void declaredSymbolExplorerBothFormats() throws Exception{
        java.io.File apk=java.io.File.createTempFile("symbol_ui_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try{
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                z.putNextEntry(new java.util.zip.ZipEntry("assets/elf.bin"));z.write(elfSymbolFixture());z.closeEntry();
                z.putNextEntry(new java.util.zip.ZipEntry("assets/pe.bin"));z.write(peSymbolFixture());z.closeEntry();
            }
            String before=ApkIntegrity.sha256(apk);
            if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED){
                try{NativeSymbolBackend.openEntry(apk,"assets/elf.bin");fail("symbol backend enabled");}catch(IllegalStateException expected){}
                return;
            }
            for(int f=1;f<=2;f++){
                boolean elf=f==1;NativeSymbolBridge.Session s=NativeSymbolBackend.openEntry(apk,elf?"assets/elf.bin":"assets/pe.bin");
                int table=elf?3:0;NativeSymbolBridge.Page p=s.page(table,0,64);
                assertEquals(elf?3:2,p.entries.size());
                NativeSymbolBridge.Entry e=p.entries.get(elf?1:0);assertTrue(e.candidate());assertEquals("alpha",SymbolExplorerDialog.name(e));
                assertEquals(elf?0x1004L:0x140001011L,e.address);
                assertFalse(p.entries.get(p.entries.size()-1).candidate());
                assertEquals(e.address,s.openCandidate(table,0,64,elf?1:0).current().view.start);
                try{s.openCandidate(table,0,64,p.entries.size()-1);fail("rejected candidate opened");}catch(IllegalArgumentException expected){}
            }
            java.lang.reflect.Field field=ExplorerView.class.getDeclaredField("disassemblyDialog");field.setAccessible(true);
            java.lang.reflect.Method preview=ExplorerView.class.getDeclaredMethod("previewSymbolCatalog",ExplorerView.EditSession.class,String.class);preview.setAccessible(true);
            java.util.concurrent.atomic.AtomicReference<ExplorerView> explorer=new java.util.concurrent.atomic.AtomicReference<>();
            try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
                scenario.onActivity(a->{try{
                    ExplorerView e=new ExplorerView(a,new android.widget.LinearLayout(a));e.setFiles(new org.json.JSONArray(),apk);explorer.set(e);
                    preview.invoke(e,e.captureEditSession(),"assets/elf.bin");
                }catch(Exception e){throw new AssertionError(e);}});
                android.app.AlertDialog catalog=awaitDialog(scenario,explorer,field,null);
                scenario.onActivity(a->catalog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick());
                android.app.AlertDialog page=awaitDialog(scenario,explorer,field,catalog);
                scenario.onActivity(a->{
                    android.view.View root=page.getWindow().getDecorView();
                    android.widget.ListView list=find(root,android.widget.ListView.class,v->v.getAdapter()!=null&&v.getAdapter().getCount()==3);
                    assertNotNull(list);android.widget.Button open=page.getButton(android.app.AlertDialog.BUTTON_POSITIVE);
                    assertFalse(open.isEnabled());
                    list.performItemClick(list.getAdapter().getView(2,null,list),2,2);assertFalse(open.isEnabled());
                    list.performItemClick(list.getAdapter().getView(1,null,list),1,1);assertTrue(open.isEnabled());open.performClick();
                });
                android.app.AlertDialog decoded=awaitDialog(scenario,explorer,field,page);
                scenario.onActivity(a->{
                    assertNotNull(find(decoded.getWindow().getDecorView(),android.widget.TextView.class,v->String.valueOf(v.getText()).contains("VA: 0x1004")));
                    explorer.get().setFiles(new org.json.JSONArray(),null);assertFalse(decoded.isShowing());
                });
            }
            assertEquals(before,ApkIntegrity.sha256(apk));
            System.out.println("NDSC_ANDROID_SYMBOL_UI_PASS both_formats rejected_candidate rebind");
        }finally{apk.delete();}
    }
    @Test public void controlFlowGraphFromVerifiedWindow() throws Exception{
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        java.io.File apk=java.io.File.createTempFile("graph_ui_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try{
            byte[] raw=elfFixture();byte[] loop={(byte)0x90,(byte)0x90,0x75,(byte)0xfd,(byte)0x90,(byte)0xc3};
            System.arraycopy(loop,0,raw,512,loop.length);
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                z.putNextEntry(new java.util.zip.ZipEntry("assets/graph.bin"));z.write(raw);z.closeEntry();
            }
            String before=ApkIntegrity.sha256(apk);
            NativeExecutableBridge.Session executable=NativeExecutableBackend.openEntry(apk,"assets/graph.bin");
            ExecutablePagination pagination=ExecutablePagination.open(executable,1,1,0,6,0);
            NativeControlFlowBridge.Graph g=pagination.graph();
            assertEquals(3,g.blocks.size());assertEquals(4,g.edges.size());assertEquals(1,g.outgoing(1).get(0).payload);
            assertEquals(0,pagination.current().relative);assertEquals(1,pagination.historySize());
            try{NativeExecutableBackend.openEntry(apk,"assets/graph.bin").graph(pagination.current());fail("foreign graph window");}catch(IllegalArgumentException expected){}
            java.lang.reflect.Field field=ExplorerView.class.getDeclaredField("disassemblyDialog");field.setAccessible(true);
            java.lang.reflect.Method preview=ExplorerView.class.getDeclaredMethod("previewExecutableCatalog",ExplorerView.EditSession.class,String.class);preview.setAccessible(true);
            java.util.concurrent.atomic.AtomicReference<ExplorerView> explorer=new java.util.concurrent.atomic.AtomicReference<>();
            try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
                scenario.onActivity(a->{try{
                    ExplorerView e=new ExplorerView(a,new android.widget.LinearLayout(a));e.setFiles(new org.json.JSONArray(),apk);explorer.set(e);
                    preview.invoke(e,e.captureEditSession(),"assets/graph.bin");
                }catch(Exception e){throw new AssertionError(e);}});
                android.app.AlertDialog catalog=awaitDialog(scenario,explorer,field,null);
                scenario.onActivity(a->{
                    android.widget.EditText length=find(catalog.getWindow().getDecorView(),android.widget.EditText.class,v->String.valueOf(v.getHint()).startsWith("Bytes"));
                    assertNotNull(length);length.setText("6");catalog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick();
                });
                android.app.AlertDialog instructions=awaitDialog(scenario,explorer,field,catalog);
                scenario.onActivity(a->{
                    android.widget.Button graph=find(instructions.getWindow().getDecorView(),android.widget.Button.class,v->"Grafo de fluxo".contentEquals(v.getText()));
                    assertNotNull(graph);graph.performClick();
                });
                android.app.AlertDialog graph=awaitDialog(scenario,explorer,field,instructions);
                scenario.onActivity(a->{
                    android.view.View root=graph.getWindow().getDecorView();
                    ControlFlowGraphDialog.Diagram diagram=find(root,ControlFlowGraphDialog.Diagram.class,v->true);
                    assertNotNull(diagram);
                    diagram.zoomBy(100,0,0);assertEquals(3f,diagram.zoomLevel(),0.001f);
                    diagram.zoomBy(.001f,0,0);assertEquals(.5f,diagram.zoomLevel(),0.001f);
                    diagram.resetViewport();assertEquals(1f,diagram.zoomLevel(),0.001f);
                    float density=a.getResources().getDisplayMetrics().density;
                    assertEquals(0,diagram.hit(30*density,20*density));
                    assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("3 blocos • 4 conexões")));
                    android.widget.ListView list=find(root,android.widget.ListView.class,v->v.getAdapter()!=null&&v.getAdapter().getCount()==3);
                    assertNotNull(list);
                    android.widget.TextView row=(android.widget.TextView)list.getAdapter().getView(1,null,list);
                    assertTrue(row.getText().toString().contains("Salto → Bloco #1"));
                    list.performItemClick(list.getAdapter().getView(1,null,list),1,1);
                    assertEquals(1,diagram.selectedBlock());
                    android.widget.Spinner edges=find(root,android.widget.Spinner.class,v->v.getCount()==2);
                    android.widget.Button follow=find(root,android.widget.Button.class,v->"Seguir conexão interna".contentEquals(v.getText()));
                    android.widget.Button inspect=find(root,android.widget.Button.class,v->"Abrir instrução do bloco".contentEquals(v.getText()));
                    assertNotNull(edges);assertNotNull(follow);assertNotNull(inspect);
                    edges.setSelection(1);follow.performClick();assertEquals(2,diagram.selectedBlock());
                    inspect.performClick();
                });
                android.app.AlertDialog restored=awaitDialog(scenario,explorer,field,graph);
                scenario.onActivity(a->{
                    assertNotNull(find(restored.getWindow().getDecorView(),android.widget.TextView.class,v->String.valueOf(v.getText()).contains("Janela: offset relativo 0")));
                    assertNotNull(find(restored.getWindow().getDecorView(),android.widget.TextView.class,v->String.valueOf(v.getText()).contains("0000000000001004 • Nop •")));
                    explorer.get().setFiles(new org.json.JSONArray(),null);assertFalse(restored.isShowing());
                });
            }
            assertEquals(before,ApkIntegrity.sha256(apk));
            System.out.println("NDCF_ANDROID_GRAPH_UI_PASS exact_window loop preserved_pagination rebind");
            System.out.println("NDCF_ANDROID_GRAPH_NAVIGATION_PASS zoom_bounds exact_block internal_edge selected_instruction");
        }finally{apk.delete();}
    }
    @Test public void controlFlowLargeGraphViewport() throws Exception{
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        System.loadLibrary("negrodroid_disassembly");
        byte[] raw=new byte[4096];java.util.Arrays.fill(raw,(byte)0xc3);
        NativeControlFlowBridge.Graph graph=NativeControlFlowBridge.decode(raw,2,0);
        assertEquals(4096,graph.blocks.size());
        byte[] branches=new byte[3501];java.nio.ByteBuffer bb=java.nio.ByteBuffer.wrap(branches).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        for(int i=0;i<700;i++){bb.put((byte)0xe9);bb.putInt(3500-(i+1)*5);}bb.put((byte)0xc3);
        NativeControlFlowBridge.Graph dense=NativeControlFlowBridge.decode(branches,2,0);
        try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
            scenario.onActivity(a->{
                int w=NegrescoTheme.dp(a,320),h=NegrescoTheme.dp(a,180);
                android.graphics.Bitmap bitmap=android.graphics.Bitmap.createBitmap(w,h,android.graphics.Bitmap.Config.ARGB_8888);
                try{
                    android.graphics.Canvas canvas=new android.graphics.Canvas(bitmap);
                    ControlFlowGraphDialog.Diagram diagram=new ControlFlowGraphDialog.Diagram(a,graph);
                    diagram.measure(android.view.View.MeasureSpec.makeMeasureSpec(w,android.view.View.MeasureSpec.EXACTLY),android.view.View.MeasureSpec.makeMeasureSpec(h,android.view.View.MeasureSpec.EXACTLY));
                    diagram.layout(0,0,w,h);diagram.draw(canvas);
                    assertEquals(3,diagram.drawnNodes());assertEquals(0,diagram.drawnEdges());
                    diagram.selectBlock(4095,true);diagram.draw(canvas);
                    assertEquals(4095,diagram.selectedBlock());assertTrue(diagram.drawnNodes()<=4);
                    float density=a.getResources().getDisplayMetrics().density;
                    assertEquals(4095,diagram.hit(30*density,130*density));
                    ControlFlowGraphDialog.Diagram crossing=new ControlFlowGraphDialog.Diagram(a,dense);
                    crossing.measure(android.view.View.MeasureSpec.makeMeasureSpec(w,android.view.View.MeasureSpec.EXACTLY),android.view.View.MeasureSpec.makeMeasureSpec(h,android.view.View.MeasureSpec.EXACTLY));
                    crossing.layout(0,0,w,h);crossing.selectBlock(700,true);crossing.draw(canvas);
                    assertEquals(192,crossing.drawnEdges());assertEquals(508,crossing.hiddenEdges());
                    assertTrue(crossing.drawnNodes()<=4);
                }finally{bitmap.recycle();}
            });
        }
        System.out.println("NDCF_ANDROID_VIEWPORT_PASS nodes=4096 drawn_edges=192 hidden_edges=508");
    }
    @Test public void controlFlowAuditEmptyPartialAndRenderCost() throws Exception{
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        System.loadLibrary("negrodroid_disassembly");
        byte[] empty={0x0f},partial={(byte)0x90,0x0f};
        NativeControlFlowBridge.Graph emptyGraph=NativeControlFlowBridge.decode(empty,2,0);
        NativeControlFlowBridge.Graph partialGraph=NativeControlFlowBridge.decode(partial,2,0);
        InteractiveDisassemblyModel.View emptyPage=InteractiveDisassemblyModel.decode(empty,2,0);
        InteractiveDisassemblyModel.View partialPage=InteractiveDisassemblyModel.decode(partial,2,0);
        assertTrue(emptyGraph.blocks.isEmpty());assertEquals(2,partialGraph.edges.get(0).destination);
        byte[] large=new byte[4096];java.util.Arrays.fill(large,(byte)0xc3);
        NativeControlFlowBridge.Graph full=NativeControlFlowBridge.decode(large,2,0);
        try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
            scenario.onActivity(a->{
                assertNull(ControlFlowGraphDialog.show(a,emptyGraph,emptyPage,0,()->false,(d,row)->fail("stale callback")));
                try{ControlFlowGraphDialog.show(a,emptyGraph,partialPage,0,()->true,(d,row)->{});fail("mismatched graph");}catch(IllegalArgumentException expected){}
                android.app.AlertDialog d=ControlFlowGraphDialog.show(a,emptyGraph,emptyPage,0,()->true,(owner,row)->{});
                assertNotNull(d);assertNotNull(find(d.getWindow().getDecorView(),android.widget.TextView.class,v->String.valueOf(v.getText()).contains("Nenhum bloco decodificado")));
                android.widget.Button inspect=find(d.getWindow().getDecorView(),android.widget.Button.class,v->"Abrir instrução do bloco".contentEquals(v.getText()));
                assertNotNull(inspect);assertFalse(inspect.isEnabled());d.dismiss();
                d=ControlFlowGraphDialog.show(a,partialGraph,partialPage,0,()->true,(owner,row)->{});
                android.widget.Button follow=find(d.getWindow().getDecorView(),android.widget.Button.class,v->"Seguir conexão interna".contentEquals(v.getText()));
                assertNotNull(follow);assertFalse(follow.isEnabled());d.dismiss();
                int w=NegrescoTheme.dp(a,320),h=NegrescoTheme.dp(a,180);
                android.graphics.Bitmap bitmap=android.graphics.Bitmap.createBitmap(w,h,android.graphics.Bitmap.Config.ARGB_8888);
                try{
                    android.graphics.Canvas canvas=new android.graphics.Canvas(bitmap);
                    ControlFlowGraphDialog.Diagram diagram=new ControlFlowGraphDialog.Diagram(a,full);
                    diagram.measure(android.view.View.MeasureSpec.makeMeasureSpec(w,android.view.View.MeasureSpec.EXACTLY),android.view.View.MeasureSpec.makeMeasureSpec(h,android.view.View.MeasureSpec.EXACTLY));
                    diagram.layout(0,0,w,h);
                    diagram.zoomBy(2,Float.NaN,0);assertEquals(1f,diagram.zoomLevel(),0);
                    assertEquals(-1,diagram.hit(Float.NaN,20));assertEquals(-1,diagram.hit(-1,20));
                    long[] samples=new long[30];
                    for(int i=0;i<35;i++){
                        diagram.selectBlock((i*117)%4096,true);
                        long start=System.nanoTime();diagram.draw(canvas);long elapsed=System.nanoTime()-start;
                        assertTrue(diagram.drawnNodes()<=4);if(i>=5)samples[i-5]=elapsed;
                    }
                    java.util.Arrays.sort(samples);
                    System.out.println("NDCF_ANDROID_SOFTWARE_DRAW_SAMPLE nodes=4096 samples=30 median_ns="+samples[15]+" p95_ns="+samples[28]+" bitmap_only=true");
                }finally{bitmap.recycle();}
            });
        }
        System.out.println("NDCF_ANDROID_AUDIT_PASS empty_partial stale mismatch viewport");
    }
    @Test public void referenceExplorerVerifiedWindow() throws Exception{
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        java.io.File apk=java.io.File.createTempFile("reference_ui_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try{
            byte[] raw=elfFixture();byte[] loop={(byte)0x90,(byte)0x90,0x75,(byte)0xfd,(byte)0x90,(byte)0xc3};
            System.arraycopy(loop,0,raw,512,loop.length);
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                z.putNextEntry(new java.util.zip.ZipEntry("assets/reference.bin"));z.write(raw);z.closeEntry();
            }
            String before=ApkIntegrity.sha256(apk);
            NativeExecutableBridge.Session executable=NativeExecutableBackend.openEntry(apk,"assets/reference.bin");
            ExecutablePagination pagination=ExecutablePagination.open(executable,1,1,0,6,0);
            NativeReferenceBridge.Page page=pagination.references().page(3,0,0x1001,0,64);
            assertEquals(1,page.total);assertEquals(2,page.references.get(0).row);
            assertEquals(1,pagination.historySize());assertEquals(0,pagination.current().relative);
            try{NativeExecutableBackend.openEntry(apk,"assets/reference.bin").references(pagination.current());fail("foreign window");}catch(IllegalArgumentException expected){}
            java.lang.reflect.Field field=ExplorerView.class.getDeclaredField("disassemblyDialog");field.setAccessible(true);
            java.lang.reflect.Method preview=ExplorerView.class.getDeclaredMethod("previewExecutableCatalog",ExplorerView.EditSession.class,String.class);preview.setAccessible(true);
            java.util.concurrent.atomic.AtomicReference<ExplorerView> explorer=new java.util.concurrent.atomic.AtomicReference<>();
            try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
                scenario.onActivity(a->{try{
                    ExplorerView e=new ExplorerView(a,new android.widget.LinearLayout(a));e.setFiles(new org.json.JSONArray(),apk);explorer.set(e);
                    preview.invoke(e,e.captureEditSession(),"assets/reference.bin");
                }catch(Exception e){throw new AssertionError(e);}});
                android.app.AlertDialog catalog=awaitDialog(scenario,explorer,field,null);
                scenario.onActivity(a->{
                    android.widget.EditText length=find(catalog.getWindow().getDecorView(),android.widget.EditText.class,v->String.valueOf(v.getHint()).startsWith("Bytes"));
                    assertNotNull(length);length.setText("6");catalog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick();
                });
                android.app.AlertDialog instructions=awaitDialog(scenario,explorer,field,catalog);
                scenario.onActivity(a->{
                    android.widget.Button button=find(instructions.getWindow().getDecorView(),android.widget.Button.class,v->"Referências cruzadas".contentEquals(v.getText()));
                    assertNotNull(button);button.performClick();
                });
                android.app.AlertDialog refs=awaitDialog(scenario,explorer,field,instructions);
                scenario.onActivity(a->{
                    android.view.View root=refs.getWindow().getDecorView();
                    assertNotNull(find(root,android.widget.TextView.class,v->"Nenhuma referência encontrada.".contentEquals(v.getText())));
                    android.widget.Spinner mode=find(root,android.widget.Spinner.class,v->v.getCount()==6&&v.getItemAtPosition(0).equals("Endereço de origem"));
                    android.widget.EditText key=find(root,android.widget.EditText.class,v->true);
                    android.widget.Button search=find(root,android.widget.Button.class,v->"Consultar referências".contentEquals(v.getText()));
                    assertNotNull(mode);assertNotNull(key);assertNotNull(search);
                    mode.setSelection(2);key.setText("1001");search.performClick();
                });
                android.app.AlertDialog results=awaitDialog(scenario,explorer,field,refs);
                scenario.onActivity(a->{
                    android.view.View root=results.getWindow().getDecorView();
                    assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("1 resultados")));
                    android.widget.Button origin=find(root,android.widget.Button.class,v->"Abrir origem".contentEquals(v.getText()));
                    android.widget.Button target=find(root,android.widget.Button.class,v->"Abrir destino".contentEquals(v.getText()));
                    assertNotNull(origin);assertNotNull(target);assertTrue(origin.isEnabled());assertTrue(target.isEnabled());origin.performClick();
                });
                android.app.AlertDialog restored=awaitDialog(scenario,explorer,field,results);
                scenario.onActivity(a->{
                    assertNotNull(find(restored.getWindow().getDecorView(),android.widget.TextView.class,v->String.valueOf(v.getText()).contains("0000000000001002 • Branch •")));
                    assertNotNull(find(restored.getWindow().getDecorView(),android.widget.TextView.class,v->String.valueOf(v.getText()).contains("histórico 1/128")));
                    explorer.get().setFiles(new org.json.JSONArray(),null);assertFalse(restored.isShowing());
                });
            }
            assertEquals(before,ApkIntegrity.sha256(apk));
            System.out.println("NDXR_ANDROID_REFERENCE_UI_PASS exact_window origin_navigation unchanged_apk rebind");
        }finally{apk.delete();}
    }
    @Test public void referenceAuditDataTargetsAndPaging() throws Exception{
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        System.loadLibrary("negrodroid_disassembly");
        byte[] literal={0x00,0x00,0x00,0x58}; // A64 literal load to current PC.
        NativeReferenceBridge.Session refs=NativeReferenceBridge.open(literal,5,0x1000);
        InteractiveDisassemblyModel.View view=InteractiveDisassemblyModel.decode(literal,5,0x1000);
        refs.verifyView(view);
        NativeReferenceBridge.Page page=refs.page(3,0,0x1000,0,64);
        assertEquals(1,page.total);assertEquals(4,page.references.get(0).kind);
        byte[] dense=new byte[3501];java.nio.ByteBuffer bb=java.nio.ByteBuffer.wrap(dense).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        for(int i=0;i<700;i++){bb.put((byte)0xe9);bb.putInt(3500-(i+1)*5);}bb.put((byte)0xc3);
        NativeReferenceBridge.Session many=NativeReferenceBridge.open(dense,2,0);
        InteractiveDisassemblyModel.View denseView=InteractiveDisassemblyModel.decode(dense,2,0);
        NativeReferenceBridge.Page second=many.page(3,0,3500,64,64);
        assertEquals(700,second.total);assertEquals(64,second.references.get(0).id);assertEquals(128,second.next.getAsInt());
        try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
            scenario.onActivity(a->{
                assertNull(ReferenceExplorerDialog.show(a,view,page,0,()->false,(d,m,s,k,n)->fail("stale query"),(d,row)->fail("stale navigate")));
                android.app.AlertDialog d=ReferenceExplorerDialog.show(a,view,page,0,()->true,(owner,m,s,k,n)->fail("unexpected query"),(owner,row)->fail("data target navigation"));
                android.widget.Button target=find(d.getWindow().getDecorView(),android.widget.Button.class,v->"Abrir destino".contentEquals(v.getText()));
                assertNotNull(target);assertFalse(target.isEnabled());d.dismiss();
                java.util.concurrent.atomic.AtomicInteger cursor=new java.util.concurrent.atomic.AtomicInteger(-1);
                android.app.AlertDialog paged=ReferenceExplorerDialog.show(a,denseView,second,0,()->true,(owner,m,s,k,n)->{
                    assertEquals(3,m);assertEquals(3500,k);cursor.set(n);
                },(owner,row)->fail("unexpected navigate"));
                android.widget.Button prev=find(paged.getWindow().getDecorView(),android.widget.Button.class,v->"Página anterior".contentEquals(v.getText()));
                android.widget.Button next=find(paged.getWindow().getDecorView(),android.widget.Button.class,v->"Próxima página".contentEquals(v.getText()));
                assertNotNull(prev);assertNotNull(next);prev.performClick();assertEquals(0,cursor.get());next.performClick();assertEquals(128,cursor.get());
                paged.dismiss();next.performClick();assertEquals(128,cursor.get());
                assertEquals(-1L,ReferenceExplorerDialog.hex("FFFFFFFFFFFFFFFF"));
                try{ReferenceExplorerDialog.key(2,"4096");fail("invalid row");}catch(IllegalArgumentException expected){}
            });
        }
        System.out.println("NDXR_ANDROID_AUDIT_PASS data_navigation_blocked paging stale_owner unsigned");
    }
    @Test public void irSemanticLinksUseExactScope() throws Exception{
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        System.loadLibrary("negrodroid_disassembly");
        byte[] raw={(byte)0xb8,42,0,0,0,0x48,(byte)0x89,(byte)0xc1};
        NativeIrBridge.Session ir=NativeIrBridge.open(raw,2,0x1000);
        InteractiveDisassemblyModel.View view=InteractiveDisassemblyModel.decode(raw,2,0x1000);
        NativeIrBridge.Page page=ir.page(5,1,0,64);
        try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
            scenario.onActivity(a->{
                java.util.concurrent.atomic.AtomicInteger count=new java.util.concurrent.atomic.AtomicInteger();
                java.util.concurrent.atomic.AtomicBoolean active=new java.util.concurrent.atomic.AtomicBoolean(true);
                android.app.AlertDialog dialog=IrExplorerDialog.show(a,view,page,1,active::get,
                    (owner,mode,id,start)->{assertEquals(4,mode);assertEquals(1,id);assertEquals(0,start);count.incrementAndGet();},
                    (owner,row)->fail("unexpected disassembly navigation"));
                assertNotNull(dialog);
                android.widget.Button link=find(dialog.getWindow().getDecorView(),android.widget.Button.class,v->"Dependências da instrução #1".contentEquals(v.getText()));
                assertNotNull(link);link.performClick();assertEquals(1,count.get());
                active.set(false);link.performClick();assertEquals(1,count.get());dialog.dismiss();
            });
        }
        System.out.println("NDIR_ANDROID_SEMANTIC_LINK_PASS scoped_target stale_guard");
    }
    @Test public void irExplorerNativeWindowAndDialog() throws Exception{
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        System.loadLibrary("negrodroid_disassembly");
        byte[] raw={(byte)0xb8,42,0,0,0,0x48,(byte)0x89,(byte)0xc1};
        NativeIrBridge.Session ir=NativeIrBridge.open(raw,2,0x1000);
        InteractiveDisassemblyModel.View view=InteractiveDisassemblyModel.decode(raw,2,0x1000);
        ir.verifyView(view);
        for(int mode=1;mode<=8;mode++)assertEquals(2,ir.page(mode,0,0,64).rows);
        NativeIrBridge.Page rows=ir.page(1,0,0,1);
        int def=rows.records.get(0).field(3);
        assertEquals(42L,ir.page(8,0,def,1).records.get(0).word(1));
        NativeIrBridge.Page nodes=ir.page(5,0,0,64);
        assertTrue(IrExplorerDialog.label(nodes,nodes.records.get(0),view).contains("0x0000002A"));
        byte[] changed=raw.clone();changed[1]=43;
        try{ir.verifyView(InteractiveDisassemblyModel.decode(changed,2,0x1000));fail("foreign view");}catch(IllegalStateException expected){}
        try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
            scenario.onActivity(a->{
                java.util.concurrent.atomic.AtomicBoolean active=new java.util.concurrent.atomic.AtomicBoolean(true);
                java.util.concurrent.atomic.AtomicInteger calls=new java.util.concurrent.atomic.AtomicInteger();
                android.app.AlertDialog dialog=IrExplorerDialog.show(a,view,nodes,0,active::get,
                    (owner,mode,id,start)->{assertEquals(5,mode);assertEquals(0,id);assertEquals(0,start);calls.incrementAndGet();},
                    (owner,row)->assertEquals(0,row));
                assertNotNull(dialog);
                android.widget.Button query=find(dialog.getWindow().getDecorView(),android.widget.Button.class,v->"Consultar IR".contentEquals(v.getText()));
                assertNotNull(query);query.performClick();assertEquals(1,calls.get());
                IrExplorerDialog.showNotice(dialog,"Consulta limitada");
                android.view.View notice=dialog.getWindow().getDecorView().findViewWithTag("ndir-notice");
                assertNotNull(notice);assertEquals(android.view.View.VISIBLE,notice.getVisibility());
                active.set(false);query.performClick();assertEquals(1,calls.get());
                dialog.dismiss();
                assertNull(IrExplorerDialog.show(a,view,nodes,0,active::get,(o,m,i,s)->fail("stale query"),(o,i)->fail("stale navigation")));
            });
        }
        System.out.println("NDIR_ANDROID_EXPLORER_PASS eight_modes verified_window real_dialog stale_guard");
    }
    @Test public void dataFlowBudgetNoticeIsOwnedByDialog() throws Exception{
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        System.loadLibrary("negrodroid_disassembly");
        byte[] dense=new byte[2000];for(int i=0;i<dense.length;i+=2){dense[i]=1;dense[i+1]=0x30;}
        NativeDataFlowBridge.Session df=NativeDataFlowBridge.open(dense,4,0);
        InteractiveDisassemblyModel.View view=InteractiveDisassemblyModel.decode(dense,4,0);
        NativeDataFlowBridge.Page accesses=df.page(2,999,0,64);
        try{df.page(3,999,0,64);fail("budget");}catch(NativeDataFlowBridge.BudgetExceeded expected){}
        assertEquals(15,df.page(6,999,0,64).total);
        try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
            scenario.onActivity(a->{
                java.util.concurrent.atomic.AtomicInteger queryMode=new java.util.concurrent.atomic.AtomicInteger(-1);
                android.app.AlertDialog dialog=DataFlowExplorerDialog.show(a,view,accesses,999,()->true,
                    (owner,mode,id,start)->{queryMode.set(mode);assertEquals(999,id);assertEquals(0,start);},(owner,row)->fail("unexpected navigation"));
                assertNotNull(dialog);
                DataFlowExplorerDialog.showBudgetNotice(dialog);
                android.view.View notice=dialog.getWindow().getDecorView().findViewWithTag("nddf-query-notice");
                assertNotNull(notice);assertEquals(android.view.View.VISIBLE,notice.getVisibility());
                android.widget.Button search=find(dialog.getWindow().getDecorView(),android.widget.Button.class,v->"Consultar fluxo".contentEquals(v.getText()));
                assertNotNull(search);search.performClick();
                assertEquals(2,queryMode.get());assertEquals(android.view.View.GONE,notice.getVisibility());
                dialog.dismiss();DataFlowExplorerDialog.showBudgetNotice(dialog);
                assertFalse(dialog.isShowing());
            });
        }
        System.out.println("NDDF_ANDROID_BUDGET_AUDIT_PASS typed_limit independent_queries inline_notice dismissed_owner");
    }
    @Test public void dataFlowExplorerVerifiedNavigation() throws Exception{
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        java.io.File apk=java.io.File.createTempFile("data_flow_ui_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try{
            byte[] raw=elfFixture();byte[] code={(byte)0x89,(byte)0xd8,0x48,(byte)0x89,(byte)0xc1,(byte)0xc3};
            System.arraycopy(code,0,raw,512,code.length);
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                z.putNextEntry(new java.util.zip.ZipEntry("assets/flow.bin"));z.write(raw);z.closeEntry();
            }
            String before=ApkIntegrity.sha256(apk);
            NativeExecutableBridge.Session executable=NativeExecutableBackend.openEntry(apk,"assets/flow.bin");
            ExecutablePagination pagination=ExecutablePagination.open(executable,1,1,0,6,0);
            NativeDataFlowBridge.Session df=pagination.dataFlow();
            assertEquals(1,df.page(4,1,0,64).total);
            assertEquals(-1L,df.page(4,1,0,64).records.get(0).value(0));
            assertEquals(1,pagination.historySize());
            try{NativeExecutableBackend.openEntry(apk,"assets/flow.bin").dataFlow(pagination.current());fail("foreign window");}catch(IllegalArgumentException expected){}
            java.lang.reflect.Field field=ExplorerView.class.getDeclaredField("disassemblyDialog");field.setAccessible(true);
            java.lang.reflect.Method preview=ExplorerView.class.getDeclaredMethod("previewExecutableCatalog",ExplorerView.EditSession.class,String.class);preview.setAccessible(true);
            java.util.concurrent.atomic.AtomicReference<ExplorerView> explorer=new java.util.concurrent.atomic.AtomicReference<>();
            try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
                scenario.onActivity(a->{try{
                    ExplorerView e=new ExplorerView(a,new android.widget.LinearLayout(a));e.setFiles(new org.json.JSONArray(),apk);explorer.set(e);
                    preview.invoke(e,e.captureEditSession(),"assets/flow.bin");
                }catch(Exception e){throw new AssertionError(e);}});
                android.app.AlertDialog catalog=awaitDialog(scenario,explorer,field,null);
                scenario.onActivity(a->{
                    android.widget.EditText length=find(catalog.getWindow().getDecorView(),android.widget.EditText.class,v->String.valueOf(v.getHint()).startsWith("Bytes"));
                    assertNotNull(length);length.setText("6");catalog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick();
                });
                android.app.AlertDialog instructions=awaitDialog(scenario,explorer,field,catalog);
                scenario.onActivity(a->{
                    android.view.View root=instructions.getWindow().getDecorView();
                    android.widget.ListView list=find(root,android.widget.ListView.class,v->v.getAdapter()!=null&&v.getAdapter().getCount()==3);
                    assertNotNull(list);list.performItemClick(list.getAdapter().getView(1,null,list),1,1);
                    android.widget.Button button=find(root,android.widget.Button.class,v->"Explorar fluxo de dados".contentEquals(v.getText()));
                    assertNotNull(button);button.performClick();
                });
                android.app.AlertDialog flow=awaitDialog(scenario,explorer,field,instructions);
                scenario.onActivity(a->{
                    android.view.View root=flow.getWindow().getDecorView();
                    assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("Acessos aos registradores • instrução #1")));
                    android.widget.Button defs=find(root,android.widget.Button.class,v->"Ver definições propagadas".contentEquals(v.getText()));
                    assertNotNull(defs);assertTrue(defs.isEnabled());defs.performClick();
                });
                android.app.AlertDialog definitions=awaitDialog(scenario,explorer,field,flow);
                scenario.onActivity(a->{
                    android.view.View root=definitions.getWindow().getDecorView();
                    assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("Definições propagadas • instrução #1")));
                    assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("RAX • Instrução #0")));
                    android.widget.Button open=find(root,android.widget.Button.class,v->"Abrir instrução".contentEquals(v.getText()));
                    assertNotNull(open);assertTrue(open.isEnabled());open.performClick();
                });
                android.app.AlertDialog restored=awaitDialog(scenario,explorer,field,definitions);
                scenario.onActivity(a->{
                    assertNotNull(find(restored.getWindow().getDecorView(),android.widget.TextView.class,v->String.valueOf(v.getText()).contains("0000000000001000 •")));
                    assertNotNull(find(restored.getWindow().getDecorView(),android.widget.TextView.class,v->String.valueOf(v.getText()).contains("histórico 1/128")));
                    explorer.get().setFiles(new org.json.JSONArray(),null);assertFalse(restored.isShowing());
                });
            }
            assertEquals(before,ApkIntegrity.sha256(apk));
            System.out.println("NDDF_ANDROID_UI_PASS verified_origin navigation unchanged_apk rebind");
        }finally{apk.delete();}
    }
    @Test public void functionExplorerVerifiedWindow() throws Exception{
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        java.io.File apk=java.io.File.createTempFile("function_ui_",".apk",InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try{
            byte[] raw=elfFixture();byte[] code={(byte)0xe8,1,0,0,0,(byte)0xc3,(byte)0xc3};
            System.arraycopy(code,0,raw,512,code.length);
            try(java.util.zip.ZipOutputStream z=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){
                z.putNextEntry(new java.util.zip.ZipEntry("assets/function.bin"));z.write(raw);z.closeEntry();
            }
            String before=ApkIntegrity.sha256(apk);
            NativeExecutableBridge.Session executable=NativeExecutableBackend.openEntry(apk,"assets/function.bin");
            ExecutablePagination pagination=ExecutablePagination.open(executable,1,1,0,7,0);
            NativeFunctionBridge.Session fn=pagination.functions(new long[]{0x1000});
            assertEquals(2,fn.page(1,0,0,64).total);
            assertEquals(1,fn.page(8,0,0,64).total);
            assertEquals(1,pagination.historySize());
            try{NativeExecutableBackend.openEntry(apk,"assets/function.bin").functions(pagination.current(),new long[]{0x1000});fail("foreign window");}catch(IllegalArgumentException expected){}
            java.lang.reflect.Field field=ExplorerView.class.getDeclaredField("disassemblyDialog");field.setAccessible(true);
            java.lang.reflect.Method preview=ExplorerView.class.getDeclaredMethod("previewExecutableCatalog",ExplorerView.EditSession.class,String.class);preview.setAccessible(true);
            java.util.concurrent.atomic.AtomicReference<ExplorerView> explorer=new java.util.concurrent.atomic.AtomicReference<>();
            try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
                scenario.onActivity(a->{try{
                    ExplorerView e=new ExplorerView(a,new android.widget.LinearLayout(a));e.setFiles(new org.json.JSONArray(),apk);explorer.set(e);
                    preview.invoke(e,e.captureEditSession(),"assets/function.bin");
                }catch(Exception e){throw new AssertionError(e);}});
                android.app.AlertDialog catalog=awaitDialog(scenario,explorer,field,null);
                scenario.onActivity(a->{
                    android.widget.EditText length=find(catalog.getWindow().getDecorView(),android.widget.EditText.class,v->String.valueOf(v.getHint()).startsWith("Bytes"));
                    assertNotNull(length);length.setText("7");catalog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick();
                });
                android.app.AlertDialog instructions=awaitDialog(scenario,explorer,field,catalog);
                scenario.onActivity(a->{
                    android.widget.Button button=find(instructions.getWindow().getDecorView(),android.widget.Button.class,v->"Explorar funções".contentEquals(v.getText()));
                    assertNotNull(button);button.performClick();
                });
                android.app.AlertDialog functions=awaitDialog(scenario,explorer,field,instructions);
                scenario.onActivity(a->{
                    android.view.View root=functions.getWindow().getDecorView();
                    assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("2 funções candidatas")));
                    android.widget.Button members=find(root,android.widget.Button.class,v->"Ver blocos da função".contentEquals(v.getText()));
                    assertNotNull(members);assertTrue(members.isEnabled());members.performClick();
                });
                android.app.AlertDialog members=awaitDialog(scenario,explorer,field,functions);
                scenario.onActivity(a->{
                    android.view.View root=members.getWindow().getDecorView();
                    assertNotNull(find(root,android.widget.TextView.class,v->String.valueOf(v.getText()).contains("Registros 1–2 de 2")));
                    android.widget.ListView list=find(root,android.widget.ListView.class,v->v.getAdapter()!=null&&v.getAdapter().getCount()==2);
                    assertNotNull(list);list.performItemClick(list.getAdapter().getView(1,null,list),1,1);
                    android.widget.Button open=find(root,android.widget.Button.class,v->"Abrir instrução".contentEquals(v.getText()));
                    assertNotNull(open);open.performClick();
                });
                android.app.AlertDialog restored=awaitDialog(scenario,explorer,field,members);
                scenario.onActivity(a->{
                    assertNotNull(find(restored.getWindow().getDecorView(),android.widget.TextView.class,v->String.valueOf(v.getText()).contains("0000000000001005 • Return •")));
                    assertNotNull(find(restored.getWindow().getDecorView(),android.widget.TextView.class,v->String.valueOf(v.getText()).contains("histórico 1/128")));
                    explorer.get().setFiles(new org.json.JSONArray(),null);assertFalse(restored.isShowing());
                });
            }
            assertEquals(before,ApkIntegrity.sha256(apk));
            System.out.println("NDFN_ANDROID_FUNCTION_UI_PASS exact_window membership navigation unchanged_apk rebind");
        }finally{apk.delete();}
    }
    @Test public void functionAuditSharedOwnershipAndStaleActions() throws Exception{
        if(!BuildConfig.NATIVE_DISASSEMBLY_ENABLED)return;
        System.loadLibrary("negrodroid_disassembly");
        byte[] raw={(byte)0xeb,4,(byte)0xeb,2,(byte)0xc3,(byte)0x90,(byte)0xe8,1,0,0,0,(byte)0xc3,(byte)0xc3};
        InteractiveDisassemblyModel.View view=InteractiveDisassemblyModel.decode(raw,2,0);
        NativeFunctionBridge.Session fn=NativeFunctionBridge.open(raw,2,0,new long[]{0,2});
        fn.verifyView(view);
        NativeFunctionBridge.Page functions=fn.page(1,0,0,64),owners=fn.page(4,0,0,64);
        assertEquals(3,functions.total);assertEquals(2,owners.total);
        assertEquals(0,owners.records.get(0).field(0));assertEquals(1,owners.records.get(1).field(0));
        assertEquals(2,fn.page(8,0,0,64).records.get(0).field(1));
        assertEquals(2,fn.page(8,1,0,64).records.get(0).field(1));
        try(androidx.test.core.app.ActivityScenario<MainActivity> scenario=androidx.test.core.app.ActivityScenario.launch(MainActivity.class)){
            scenario.onActivity(a->{
                assertNull(FunctionExplorerDialog.show(a,view,functions,0,()->false,(d,m,id,n)->fail("stale query"),(d,row)->fail("stale navigation")));
                java.util.concurrent.atomic.AtomicInteger mode=new java.util.concurrent.atomic.AtomicInteger(-1);
                java.util.concurrent.atomic.AtomicInteger owner=new java.util.concurrent.atomic.AtomicInteger(-1);
                android.app.AlertDialog dialog=FunctionExplorerDialog.show(a,view,owners,0,()->true,(d,m,id,n)->{mode.set(m);owner.set(id);assertEquals(0,n);},(d,row)->fail("owner has no direct row"));
                android.view.View root=dialog.getWindow().getDecorView();
                android.widget.ListView list=find(root,android.widget.ListView.class,v->v.getAdapter()!=null&&v.getAdapter().getCount()==2);
                assertNotNull(list);list.performItemClick(list.getAdapter().getView(1,null,list),1,1);
                android.widget.Button calls=find(root,android.widget.Button.class,v->"Ver chamadas de saída".contentEquals(v.getText()));
                android.widget.Button evidence=find(root,android.widget.Button.class,v->"Ver evidências".contentEquals(v.getText()));
                android.widget.Button open=find(root,android.widget.Button.class,v->"Abrir instrução".contentEquals(v.getText()));
                assertNotNull(calls);assertNotNull(evidence);assertNotNull(open);assertFalse(open.isEnabled());
                calls.performClick();assertEquals(8,mode.get());assertEquals(1,owner.get());
                evidence.performClick();assertEquals(5,mode.get());assertEquals(1,owner.get());
                dialog.dismiss();calls.performClick();assertEquals(5,mode.get());
                try{FunctionExplorerDialog.owner(functions,2,"3");fail("invalid owner");}catch(IllegalArgumentException expected){}
                assertEquals(2,FunctionExplorerDialog.owner(functions,2,"2"));
            });
        }
        System.out.println("NDFN_ANDROID_FUNCTION_AUDIT_PASS shared_ownership direct_queries stale_owner");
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
