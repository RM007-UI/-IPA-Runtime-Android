package dev.mina.iparuntime;

import static org.junit.Assert.*;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.Test;

public class DyldImportTableTest {
    @Test public void parsesImportAndResolvesUncompressedSymbolName() {
        byte[] symbol="_OBJC_CLASS_$_UIApplication".getBytes(StandardCharsets.UTF_8);
        ByteBuffer b=ByteBuffer.allocate(32+symbol.length+1).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0);       // version
        b.putInt(28);      // starts offset
        b.putInt(28);      // imports offset
        b.putInt(32);      // symbols offset
        b.putInt(1);       // imports count
        b.putInt(1);       // DYLD_CHAINED_IMPORT
        b.putInt(0);       // uncompressed symbols
        b.putInt(2 | (1 << 8)); // library ordinal 2, weak import
        b.put(symbol).put((byte)0);

        List<DyldImportTable.Entry> entries=DyldImportTable.parse(b.array());
        assertEquals(1,entries.size());
        assertEquals(0,entries.get(0).index);
        assertEquals(2,entries.get(0).libraryOrdinal);
        assertTrue(entries.get(0).weak);
        assertEquals("_OBJC_CLASS_$_UIApplication",entries.get(0).symbol);
        assertTrue(entries.get(0).describe().contains("weak"));
    }

    @Test public void parsesSpecialNegativeLibraryOrdinal() {
        byte[] symbol="_foo".getBytes(StandardCharsets.UTF_8);
        ByteBuffer b=ByteBuffer.allocate(40+symbol.length+1).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0).putInt(28).putInt(28).putInt(40).putInt(1).putInt(3).putInt(0);
        b.putLong(0xfff1L | (0L << 16)); // signed special library ordinal -15
        b.putLong(7L);                  // addend
        b.put(symbol).put((byte)0);

        List<DyldImportTable.Entry> entries=DyldImportTable.parse(b.array());
        assertEquals(-15,entries.get(0).libraryOrdinal);
        assertEquals(7L,entries.get(0).addend);
        assertEquals("_foo",entries.get(0).symbol);
    }

    @Test public void rejectsOutOfRangeImportTable() {
        byte[] b=new byte[32];
        ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(0).putInt(28).putInt(0xffff).putInt(28).putInt(1).putInt(1).putInt(0);
        try {
            DyldImportTable.parse(b);
            fail("Expected invalid import table rejection");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("outside"));
        }
    }
}
