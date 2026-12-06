package dev.mina.iparuntime;

import static org.junit.Assert.*;
import org.junit.Test;

public class DyldChainedPointerDecoderTest {
    @Test public void decodesGeneric64Rebase() {
        long raw = 0x123456789L | (0xabL << 36) | (3L << 51);
        DyldChainedPointerDecoder.Decoded d = DyldChainedPointerDecoder.decode(6,raw);
        assertTrue(d.supported);
        assertFalse(d.bind);
        assertEquals(0x123456789L,d.target);
        assertEquals(0xab,d.high8);
        assertEquals(3,d.next);
        assertEquals(4,d.stride);
        assertEquals(12,d.nextBytes());
    }

    @Test public void decodesGeneric64Bind() {
        long raw = Long.MIN_VALUE | (2L << 51) | (0x12L << 24) | 0x123L;
        DyldChainedPointerDecoder.Decoded d = DyldChainedPointerDecoder.decode(2,raw);
        assertTrue(d.bind);
        assertEquals(0x123L,d.ordinal);
        assertEquals(0x12L,d.addend);
        assertEquals(2,d.next);
    }

    @Test public void decodesArm64eUserlandAuthenticatedRebase() {
        long raw = Long.MIN_VALUE | 0x12345678L | (0xbeefL << 32)
                | (1L << 48) | (2L << 49) | (5L << 51);
        DyldChainedPointerDecoder.Decoded d = DyldChainedPointerDecoder.decode(9,raw);
        assertTrue(d.authenticated);
        assertFalse(d.bind);
        assertEquals(0x12345678L,d.target);
        assertEquals(0xbeef,d.diversity);
        assertTrue(d.addressDiversity);
        assertEquals(2,d.key);
        assertEquals(5,d.next);
        assertEquals(8,d.stride);
    }

    @Test public void decodesArm64eUserland24Bind() {
        long raw = (1L << 62) | (0x123456L) | (7L << 32) | (4L << 51);
        DyldChainedPointerDecoder.Decoded d = DyldChainedPointerDecoder.decode(12,raw);
        assertTrue(d.bind);
        assertEquals(0x123456L,d.ordinal);
        assertEquals(7L,d.addend);
        assertEquals(4,d.next);
        assertEquals(8,d.stride);
    }

    @Test public void decodes32BitCachePointer() {
        long raw = 0x1234567L | (2L << 30);
        DyldChainedPointerDecoder.Decoded d = DyldChainedPointerDecoder.decode(4,raw);
        assertTrue(d.supported);
        assertFalse(d.bind);
        assertEquals(0x1234567L,d.target);
        assertEquals(2,d.next);
        assertEquals(4,d.stride);
    }

    @Test public void decodes32BitFirmwarePointer() {
        long raw = 0x2345678L | (17L << 26);
        DyldChainedPointerDecoder.Decoded d = DyldChainedPointerDecoder.decode(5,raw);
        assertTrue(d.supported);
        assertFalse(d.bind);
        assertEquals(0x2345678L,d.target);
        assertEquals(17,d.next);
        assertEquals(4,d.stride);
    }

    @Test public void decodesArm64eSharedCacheRebase() {
        long raw = 0x12345678L | (0x5aL << 34) | (3L << 52);
        DyldChainedPointerDecoder.Decoded d = DyldChainedPointerDecoder.decode(13,raw);
        assertTrue(d.supported);
        assertFalse(d.bind);
        assertFalse(d.authenticated);
        assertEquals(0x12345678L,d.target);
        assertEquals(0x5a,d.high8);
        assertEquals(3,d.next);
        assertEquals(8,d.stride);
    }

    @Test public void decodesArm64eSharedCacheAuthenticatedRebase() {
        long raw = Long.MIN_VALUE | 0x12345678L | (0xabcdL << 34)
                | (1L << 50) | (1L << 51) | (2L << 52);
        DyldChainedPointerDecoder.Decoded d = DyldChainedPointerDecoder.decode(13,raw);
        assertTrue(d.supported);
        assertFalse(d.bind);
        assertTrue(d.authenticated);
        assertEquals(0x12345678L,d.target);
        assertEquals(0xabcd,d.diversity);
        assertTrue(d.addressDiversity);
        assertEquals(1,d.key);
        assertEquals(2,d.next);
    }

    @Test public void reportsUnsupportedPointerFormatExplicitly() {
        DyldChainedPointerDecoder.Decoded d = DyldChainedPointerDecoder.decode(99,123L);
        assertFalse(d.supported);
        assertTrue(d.describe().contains("unsupported pointer format"));
    }
}
