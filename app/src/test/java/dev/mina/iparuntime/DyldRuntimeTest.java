package dev.mina.iparuntime;

import org.junit.Test;
import static org.junit.Assert.*;

public class DyldRuntimeTest {
    @Test public void mapsSegmentsAndAppliesChainedRebase() {
        byte[] file = fixture(0x20L);
        DyldRuntime.LoadedImage image = DyldRuntime.load(file, 0, null);
        assertTrue(image.fixupsApplied());
        assertEquals(1, image.rebaseCount());
        assertEquals(0x100000020L, image.readPointer(0x100001000L));
    }

    @Test public void resolvesAndAppliesChainedBind() {
        byte[] file = fixture(Long.MIN_VALUE);
        DyldRuntime.LoadedImage image = DyldRuntime.load(file, 0,
                (requester, symbol) -> {
                    assertEquals("_foo", symbol.symbol);
                    assertEquals(1, symbol.libraryOrdinal);
                    return 0x700000000L;
                });
        assertEquals(1, image.bindCount());
        assertEquals(0x700000000L, image.readPointer(0x100001000L));
    }

    @Test public void appliesGeneric64VmAddressRebase() {
        DyldRuntime.LoadedImage image = DyldRuntime.load(fixture(0x100000020L, 2), 0x4000L, null);
        assertEquals(0x100004020L, image.readPointer(0x100005000L));
    }

    @Test public void appliesArm64eUserlandOffsetRebase() {
        DyldRuntime.LoadedImage image = DyldRuntime.load(fixture(0x20L, 9), 0x4000L, null);
        assertEquals(0x100004020L, image.readPointer(0x100005000L));
    }

    @Test public void rejectsAuthenticatedPointersWithoutPacSigner() {
        try {
            DyldRuntime.load(fixture(Long.MIN_VALUE, 9), 0, null);
            fail("authenticated pointers must not be written without PAC signing");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("PAC-authenticated pointer"));
        }
    }

    @Test public void rejectsSharedCachePointerWithoutCacheBase() {
        try {
            DyldRuntime.load(fixture(0x20L, 13), 0, null);
            fail("shared-cache-relative pointers must not be treated as image-relative");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("not supported"));
        }
    }

    @Test public void rejectsUnresolvedStrongImport() {
        try {
            DyldRuntime.load(fixture(Long.MIN_VALUE), 0, null);
            fail("strong imports must not be silently zeroed");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("unresolved strong import"));
        }
    }

    @Test public void appliesSlideToMappedImageAndRebaseTarget() {
        DyldRuntime.LoadedImage image = DyldRuntime.load(fixture(0x20L), 0x4000L, null);
        assertEquals(0x100004020L, image.readPointer(0x100005000L));
    }

    private static byte[] fixture(long pointer) {
        return fixture(pointer, 6);
    }

    private static byte[] fixture(long pointer, int pointerFormat) {
        byte[] b = new byte[0x500];
        put32(b, 0, 0xfeedfacfL);
        put32(b, 4, 0x0100000cL);
        put32(b, 8, 0);
        put32(b, 12, 2);
        put32(b, 16, 4);
        put32(b, 20, 232);
        put32(b, 24, 0);
        put32(b, 28, 0);

        int p = 32;
        p = segment(b, p, "__TEXT", 0x100000000L, 0x1000, 0, 0x300, 5);
        p = segment(b, p, "__DATA", 0x100001000L, 0x1000, 0x300, 0x100, 3);
        p = segment(b, p, "__LINKEDIT", 0x100002000L, 0x1000, 0x400, 0x100, 1);
        put32(b, p, 0x80000034L);
        put32(b, p + 4, 16);
        put32(b, p + 8, 0x400);
        put32(b, p + 12, 77);

        put64(b, 0x300, pointer);

        // dyld_chained_fixups_header
        put32(b, 0x400, 0);
        put32(b, 0x404, 28); // starts_offset
        put32(b, 0x408, 68); // imports_offset
        put32(b, 0x40c, 72); // symbols_offset
        put32(b, 0x410, 1);  // imports_count
        put32(b, 0x414, 1);  // DYLD_CHAINED_IMPORT
        put32(b, 0x418, 0);  // uncompressed symbols

        // dyld_chained_starts_in_image: three segment offsets
        put32(b, 0x41c, 3);
        put32(b, 0x420, 0);
        put32(b, 0x424, 16); // segment 1 starts record at blob + 44
        put32(b, 0x428, 0);

        // dyld_chained_starts_in_segment
        put32(b, 0x42c, 24);
        put16(b, 0x430, 4096);
        put16(b, 0x432, pointerFormat); // chained pointer format
        put64(b, 0x434, 0x1000);
        put32(b, 0x43c, 0);
        put16(b, 0x440, 1);
        put16(b, 0x442, 0);

        // One import: library ordinal 1, non-weak, symbol offset 0.
        put32(b, 0x444, 1);
        byte[] name = new byte[] {'_', 'f', 'o', 'o', 0};
        System.arraycopy(name, 0, b, 0x448, name.length);
        return b;
    }

    private static int segment(byte[] b, int p, String name, long vm, long vmSize,
                               long fileOff, long fileSize, int prot) {
        put32(b, p, 0x19);
        put32(b, p + 4, 72);
        putName(b, p + 8, name);
        put64(b, p + 24, vm);
        put64(b, p + 32, vmSize);
        put64(b, p + 40, fileOff);
        put64(b, p + 48, fileSize);
        put32(b, p + 56, prot);
        put32(b, p + 60, prot);
        put32(b, p + 64, 0);
        put32(b, p + 68, 0);
        return p + 72;
    }

    private static void putName(byte[] b, int p, String name) {
        byte[] v = name.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        System.arraycopy(v, 0, b, p, Math.min(16, v.length));
    }
    private static void put16(byte[] b, int p, int v) {
        b[p] = (byte) v; b[p + 1] = (byte) (v >>> 8);
    }
    private static void put32(byte[] b, int p, long v) {
        for (int i = 0; i < 4; i++) b[p + i] = (byte) (v >>> (i * 8));
    }
    private static void put64(byte[] b, int p, long v) {
        for (int i = 0; i < 8; i++) b[p + i] = (byte) (v >>> (i * 8));
    }
}
