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

    @Test public void allocatesNativeObjectiveCInstanceInDarwinHeap() {
        DyldRuntime.LoadedImage image = objectiveCClassImage();
        ObjCRuntime runtime = ObjCRuntime.load(image);
        DarwinRuntimeEnvironment environment =
                new DarwinRuntimeEnvironment(null,(fd,bytes)->bytes.length,77);
        AArch64Cpu cpu = AArch64Cpu.forImage(image,environment);

        long object = runtime.allocNative(cpu,environment,"Widget");
        assertTrue(object > 0);
        assertEquals(0x100200L,cpu.memory.read(object,8));
        assertEquals(0,cpu.memory.read(object+8,8));
        assertEquals("Widget",runtime.classForNativeObject(cpu,object).name);

        runtime.registerBridgeMethod("Widget","value", (receiver,args) -> 123L);
        assertEquals(123L,runtime.sendNativeObjectMessage(cpu,object,0x1234,
                "value",new long[0],10));
        runtime.deallocNative(environment,object);
    }

    @Test public void registersHostObjectiveCClassesWithSyntheticIsaValues() {
        ObjCRuntime runtime = ObjCRuntime.load(executableImage(new int[] {0xd65f03c0}));
        ObjCRuntime.ObjCClass base = runtime.registerHostClass("NSObject",null,16);
        ObjCRuntime.ObjCClass view = runtime.registerHostClass("UIView","NSObject",24);
        assertNotEquals(0,base.address);
        assertNotEquals(base.address,view.address);
        assertEquals(base.address,view.superclassAddress);
        assertSame(view,runtime.findClass("UIView"));
    }

    private static DyldRuntime.LoadedImage objectiveCClassImage() {
        DyldRuntime.Segment segment = new DyldRuntime.Segment("__DATA",0x100000L,
                0x1000L,0,0x1000L,3,3);
        segment.mappedAddress=0x100000L;
        segment.bytes=new byte[0x1000];
        put64(segment.bytes,0x100,0x100200L); // class list entry -> class_t
        put64(segment.bytes,0x200,0);          // isa/metaclass pointer
        put64(segment.bytes,0x208,0);          // superclass
        put64(segment.bytes,0x210,0);          // cache
        put64(segment.bytes,0x218,0);          // vtable
        put64(segment.bytes,0x220,0x100300L);  // data bits -> class_ro_t
        put32(segment.bytes,0x300,0);          // flags
        put32(segment.bytes,0x304,0);          // instance start
        put32(segment.bytes,0x308,32);         // instance size
        put64(segment.bytes,0x318,0x100400L);  // class name
        byte[] name="Widget".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        System.arraycopy(name,0,segment.bytes,0x400,name.length);
        segment.bytes[0x400+name.length]=0;
        return new DyldRuntime.LoadedImage(java.util.Collections.singletonList(segment),
                java.util.Collections.singletonList(new DyldRuntime.Section(
                        "__objc_classlist","__DATA",0x100100L,8)),
                Collections.<String>emptyList(),null,0x100000L,0,false);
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
