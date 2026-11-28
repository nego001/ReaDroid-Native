package com.readroid.app;

import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.test.uiautomator.By;
import androidx.test.uiautomator.UiDevice;
import androidx.test.uiautomator.UiObject2;
import androidx.test.uiautomator.Until;
import org.json.JSONArray;
import org.junit.Test;
import org.junit.runner.RunWith;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public final class ApkHexPreviewInstrumentedTest {
    private static final String PATH = "assets/sample.bin";

    private static File archive(byte[] data) throws IOException {
        File file = File.createTempFile("hex_preview_", ".apk",
            InstrumentationRegistry.getInstrumentation().getTargetContext().getCacheDir());
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(file.toPath()))) {
            zip.putNextEntry(new ZipEntry(PATH));
            zip.write(data);
            zip.closeEntry();
        } catch (IOException failure) {
            file.delete();
            throw failure;
        }
        return file;
    }

    @Test public void exactHexOffsetsAndAscii() throws Exception {
        byte[] bytes = new byte[17];
        bytes[0] = 65; bytes[1] = 32; bytes[2] = (byte) 255; bytes[16] = 90;
        File apk = archive(bytes);
        try {
            String before = ApkIntegrity.sha256(apk);
            ApkHexPreview.Result r = ApkHexPreview.read(apk, PATH);
            assertEquals(17, r.shown);
            assertEquals(17L, r.size);
            assertFalse(r.truncated);
            assertTrue(r.dump.startsWith("00000000  41 20 FF 00"));
            assertTrue(r.dump.contains("|A ..............|"));
            assertTrue(r.dump.contains("00000010  5A "));
            assertTrue(r.dump.endsWith("|Z|\n"));
            assertEquals(before, ApkIntegrity.sha256(apk));
        } finally { apk.delete(); }
    }

    @Test public void largeEntryIsBoundedAndExplicitlyPartial() throws Exception {
        File apk = archive(new byte[100000]);
        try {
            ApkHexPreview.Result r = ApkHexPreview.read(apk, PATH);
            assertTrue(r.truncated);
            assertEquals(100000L, r.size);
            assertEquals(ApkHexPreview.MAX_BYTES, r.shown);
            assertTrue(r.dump.contains("00000FF0"));
            assertFalse(r.dump.contains("00001000"));
        } finally { apk.delete(); }
    }

    @Test public void emptyEntryIsNotAnError() throws Exception {
        File apk = archive(new byte[0]);
        try {
            ApkHexPreview.Result r = ApkHexPreview.read(apk, PATH);
            assertFalse(r.truncated);
            assertEquals(0, r.shown);
            assertEquals("", r.dump);
        } finally { apk.delete(); }
    }

    @Test public void invalidOrMissingPathRejected() throws Exception {
        File apk = archive(new byte[]{1});
        try {
            for (String path : new String[]{"../sample.bin", "/assets/sample.bin", "absent.bin"}) {
                try {
                    ApkHexPreview.read(apk, path);
                    fail("Expected rejection for " + path);
                } catch (IOException expected) { assertNotNull(expected.getMessage()); }
            }
        } finally { apk.delete(); }
    }

    // Diagnostics only: same selectors, timeout and assertion contract.
    private static UiObject2 requireVisible(UiDevice device,
            androidx.test.uiautomator.BySelector selector, String stage) {
        UiObject2 node = device.wait(Until.findObject(selector), 10000);
        if (node == null) captureMissingUi(device, stage);
        assertNotNull(stage, node);
        return node;
    }

    // Shared diagnostic for disposable instrumented UI fixtures. Never wakes,
    // unlocks, retries, clicks, or changes a failed selector's result.
    static void captureMissingUi(UiDevice device, String stage) {
        final String tag = "F1UiContract";
        android.util.Log.e(tag, "Missing UI stage: " + stage);
        try {
            android.content.Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
            android.os.PowerManager power = (android.os.PowerManager) context.getSystemService(android.content.Context.POWER_SERVICE);
            android.app.KeyguardManager keyguard = (android.app.KeyguardManager) context.getSystemService(android.content.Context.KEYGUARD_SERVICE);
            android.util.Log.e(tag, "package=" + device.getCurrentPackageName()
                + "; interactive=" + (power == null ? "unknown" : power.isInteractive())
                + "; keyguardLocked=" + (keyguard == null ? "unknown" : keyguard.isKeyguardLocked()));
        } catch (Exception error) {
            android.util.Log.w(tag, "Unable to capture device state", error);
        }
        try (java.io.ByteArrayOutputStream hierarchy = new java.io.ByteArrayOutputStream()) {
            device.dumpWindowHierarchy(hierarchy);
            String xml = hierarchy.toString("UTF-8");
            int limit = Math.min(xml.length(), 16000);
            for (int i = 0; i < limit; i += 2000)
                android.util.Log.e(tag, "hierarchy[" + i + "] " + xml.substring(i, Math.min(i + 2000, limit)));
            if (xml.length() > limit) android.util.Log.e(tag, "hierarchy truncated");
        } catch (Exception error) {
            android.util.Log.w(tag, "Unable to capture hierarchy", error);
        }
    }

    @Test public void actualHexMenuDisplaysBytesWithoutChangingPlan() throws Exception {
        File apk = archive(new byte[]{65, 66, 67});
        try (ActivityScenario<MainActivity> scenario = ActivityScenario.launch(MainActivity.class)) {
            scenario.onActivity(a -> {
                try {
                    java.lang.reflect.Field field = MainActivity.class.getDeclaredField("explorerView");
                    field.setAccessible(true);
                    ExplorerView explorer = (ExplorerView) field.get(a);
                    explorer.setFiles(new JSONArray(), apk);
                    java.lang.reflect.Method menu = ExplorerView.class.getDeclaredMethod(
                        "showFileActions", String.class, String.class, String.class, long.class, boolean.class);
                    menu.setAccessible(true);
                    menu.invoke(explorer, "sample.bin", PATH, "Outros", 3L, false);
                } catch (Exception failure) { throw new AssertionError(failure); }
            });
            UiDevice device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation());
            UiObject2 action = requireVisible(device, By.text("Ver hexadecimal"), "hex action menu");
            action.click();
            requireVisible(device, By.text("Prévia hexadecimal"), "hex preview title");
            requireVisible(device, By.textContains("00000000  41 42 43"), "hex preview bytes");
            requireVisible(device, By.textContains("3 de 3 bytes"), "hex preview byte count");
            device.pressBack();
            scenario.onActivity(a -> {
                try {
                    java.lang.reflect.Field field = MainActivity.class.getDeclaredField("explorerView");
                    field.setAccessible(true);
                    assertEquals("preview must not change edit plan", 0, ((ExplorerView) field.get(a)).getEditPlan().size());
                } catch (Exception failure) { throw new AssertionError(failure); }
            });
        } finally { apk.delete(); }
    }
}
