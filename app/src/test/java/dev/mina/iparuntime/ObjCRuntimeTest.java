package dev.mina.iparuntime;

import org.junit.Test;
import java.util.ArrayList;
import java.util.Collections;
import static org.junit.Assert.*;

public class ObjCRuntimeTest {
    @Test public void readsClassicObjectiveCMethodList() {
        DyldRuntime.LoadedImage image = memoryImage();
        byte[] bytes = image.segments.get(0).bytes;
        put32(bytes, 0x100, 24);
        put32(bytes, 0x104, 1);
        put64(bytes, 0x108, 0x100200L);
        put64(bytes, 0x110, 0x100220L);
        put64(bytes, 0x118, 0x100500L);
        putCString(bytes, 0x200, "setTitle:");
        putCString(bytes, 0x220, "v@:@");

        java.util.List<ObjCRuntime.ObjCMethod> methods =
                ObjCRuntime.readMethodList(image, 0x100100L, "UIButton", false);
        assertEquals(1, methods.size());
        assertEquals("setTitle:", methods.get(0).selector);
        assertEquals("v@:@", methods.get(0).typeEncoding);
        assertEquals(0x100500L, methods.get(0).implementation);
    }

    @Test public void readsRelativeDirectSelectorMethodList() {
        DyldRuntime.LoadedImage image = memoryImage();
        byte[] bytes = image.segments.get(0).bytes;
        put32(bytes, 0x100, 0xc000000cL);
        put32(bytes, 0x104, 1);
        put32(bytes, 0x108, 0x200 - 0x108);
        put32(bytes, 0x10c, 0x220 - 0x10c);
        put32(bytes, 0x110, 0x500 - 0x110);
        putCString(bytes, 0x200, "description");
        putCString(bytes, 0x220, "@@:");

        java.util.List<ObjCRuntime.ObjCMethod> methods =
                ObjCRuntime.readMethodList(image, 0x100100L, "NSObject", false);
        assertEquals(1, methods.size());
        assertEquals("description", methods.get(0).selector);
        assertEquals(0x100500L, methods.get(0).implementation);
    }

    @Test public void invokesNativeImpThroughAarch64CpuAbi() {
        DyldRuntime.LoadedImage image = executableImage(
                new int[] {0xaa0203e0, 0xd65f03c0}); // mov x0, x2; ret
        AArch64Cpu cpu = AArch64Cpu.forImage(image, null);
        ObjCRuntime.ObjCMethod method =
                new ObjCRuntime.ObjCMethod("Echo", "echo:", "@@:@", 0x100000L, false);
        long value = ObjCRuntime.invokeNativeImp(cpu, method,
                0x1111L, 0x2222L, new long[] {0x3333L}, 10);
        assertEquals(0x3333L, value);
    }

    private static DyldRuntime.LoadedImage executableImage(int[] words) {
        DyldRuntime.Segment segment = new DyldRuntime.Segment("__TEXT", 0x100000L,
                0x1000L, 0, 0x1000L, 5, 5);
        segment.mappedAddress = 0x100000L;
        segment.bytes = new byte[0x1000];
        for (int i = 0; i < words.length; i++) {
            for (int j = 0; j < 4; j++)
                segment.bytes[i * 4 + j] = (byte) (words[i] >>> (8 * j));
        }
        ArrayList<DyldRuntime.Segment> segments = new ArrayList<>();
        segments.add(segment);
        return new DyldRuntime.LoadedImage(segments,
                Collections.<DyldRuntime.Section>emptyList(),
                Collections.<String>emptyList(), null, 0x100000L, 0, false);
    }

    private static DyldRuntime.LoadedImage memoryImage() {
        DyldRuntime.Segment segment = new DyldRuntime.Segment("__DATA", 0x100000L,
                0x1000L, 0, 0x1000L, 3, 3);
        segment.mappedAddress = 0x100000L;
        segment.bytes = new byte[0x1000];
        ArrayList<DyldRuntime.Segment> segments = new ArrayList<>();
        segments.add(segment);
        return new DyldRuntime.LoadedImage(segments,
                Collections.<DyldRuntime.Section>emptyList(),
                Collections.<String>emptyList(), null, 0x100000L, 0, false);
    }

    private static void putCString(byte[] b, int offset, String value) {
        byte[] data = value.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        System.arraycopy(data, 0, b, offset, data.length);
        b[offset + data.length] = 0;
    }
    private static void put32(byte[] b, int p, long value) {
        for (int i = 0; i < 4; i++) b[p + i] = (byte) (value >>> (8 * i));
    }
    private static void put64(byte[] b, int p, long value) {
        for (int i = 0; i < 8; i++) b[p + i] = (byte) (value >>> (8 * i));
    }
}
