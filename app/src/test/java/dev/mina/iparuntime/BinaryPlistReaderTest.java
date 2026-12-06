package dev.mina.iparuntime;

import static org.junit.Assert.*;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.Test;

public class BinaryPlistReaderTest {
    private static void writeU64(ByteArrayOutputStream out, long value) {
        for (int i=7;i>=0;i--) out.write((int)(value >>> (i*8)) & 255);
    }

    private static byte[] sampleDictionary() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write("bplist00".getBytes(StandardCharsets.US_ASCII));
        int[] offsets = new int[3];
        offsets[0] = out.size();
        out.write(0xD1); out.write(1); out.write(2); // one key/value pair
        offsets[1] = out.size();
        byte[] key = "CFBundleIdentifier".getBytes(StandardCharsets.US_ASCII);
        out.write(0x5F); out.write(0x10); out.write(key.length); // extended ASCII string length
        out.write(key);
        offsets[2] = out.size();
        byte[] value = "com.test.app".getBytes(StandardCharsets.US_ASCII);
        out.write(0x50 | value.length);
        out.write(value);
        int offsetTable = out.size();
        for (int offset : offsets) out.write(offset);
        for (int i=0;i<6;i++) out.write(0);
        out.write(1); // offset integer width
        out.write(1); // object reference width
        writeU64(out, 3);
        writeU64(out, 0);
        writeU64(out, offsetTable);
        return out.toByteArray();
    }

    @Test public void readsBinaryInfoPlistDictionary() throws Exception {
        Map<String,Object> plist = BinaryPlistReader.read(sampleDictionary());
        assertEquals("com.test.app", plist.get("CFBundleIdentifier"));
    }

    @Test public void rejectsTruncatedBinaryPlist() {
        try {
            BinaryPlistReader.read(new byte[] {'b','p','l','i','s','t','0','0'});
            fail("Expected malformed plist rejection");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("truncated"));
        }
    }
}
