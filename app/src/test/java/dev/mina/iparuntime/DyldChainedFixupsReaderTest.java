package dev.mina.iparuntime;

import static org.junit.Assert.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import org.junit.Test;

public class DyldChainedFixupsReaderTest {
    private static byte[] minimalArm64FixupsBlob() {
        ByteBuffer b=ByteBuffer.allocate(60).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0);  // version
        b.putInt(28); // starts offset
        b.putInt(60); // imports offset
        b.putInt(60); // symbols offset
        b.putInt(0);  // imports count
        b.putInt(1);  // imports format
        b.putInt(0);  // symbols format
        b.putInt(1);  // starts_in_image seg_count
        b.putInt(8);  // segment starts info offset from starts_in_image
        b.putInt(24); // starts_in_segment size
        b.putShort((short)0x4000); // page size
        b.putShort((short)7);      // DYLD_CHAINED_PTR_ARM64E_OFFSET
        b.putLong(0x100000000L);   // segment offset
        b.putInt(0);               // max valid pointer
        b.putShort((short)1);      // page count
        b.putShort((short)0);      // page start
        return b.array();
    }

    @Test public void parsesStartsInImageAndPointerFormat() {
        String result=DyldChainedFixupsReader.inspect(minimalArm64FixupsBlob());
        assertTrue(result,result.contains("Chained fixups header: valid"));
        assertTrue(result,result.contains("Segments in starts table: 1"));
        assertTrue(result,result.contains("ARM64E_OFFSET"));
        assertTrue(result,result.contains("pageSize=16384"));
        assertTrue(result,result.contains("word decoder=available"));
    }

    @Test public void rejectsTruncatedFixupsBlob() {
        String result=DyldChainedFixupsReader.inspect(new byte[] {0,1,2});
        assertTrue(result,result.contains("Chained fixups rejected"));
    }
}
