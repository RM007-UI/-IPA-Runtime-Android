package dev.mina.iparuntime;

import static org.junit.Assert.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import org.junit.Test;

public class MachOInspectorTest {
    private static byte[] thinArm64WithBuildVersion() {
        ByteBuffer b = ByteBuffer.allocate(56).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0xfeedfacf);
        b.putInt(0x0100000c); // ARM64
        b.putInt(0);           // subtype
        b.putInt(2);           // MH_EXECUTE
        b.putInt(1);           // ncmds
        b.putInt(24);          // sizeofcmds
        b.putInt(0);           // flags
        b.putInt(0);           // reserved
        b.putInt(0x32);        // LC_BUILD_VERSION
        b.putInt(24);
        b.putInt(2);           // PLATFORM_IOS
        b.putInt((16 << 16) | (2 << 8));
        b.putInt((17 << 16) | (1 << 8));
        b.putInt(0);
        return b.array();
    }

    @Test public void identifiesArm64AndIosPlatform() {
        String report = MachOInspector.describe(thinArm64WithBuildVersion());
        assertNotNull(report);
        assertTrue(report, report.contains("ARM64"));
        assertTrue(report, report.contains("Mach-O 64-bit"));
        assertTrue(report, report.contains("Platform: iOS"));
        assertTrue(report, report.contains("Minimum OS: 16.2"));
        assertTrue(report, report.contains("SDK version: 17.1"));
    }

    @Test public void parsesDylibDependency() {
        byte[] name = "/System/Library/Frameworks/UIKit.framework/UIKit".getBytes(StandardCharsets.UTF_8);
        int cmdSize = (24 + name.length + 1 + 7) & ~7;
        ByteBuffer b = ByteBuffer.allocate(32 + cmdSize).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0xfeedfacf).putInt(0x0100000c).putInt(0).putInt(2);
        b.putInt(1).putInt(cmdSize).putInt(0).putInt(0);
        b.putInt(0x0c).putInt(cmdSize).putInt(24).putInt(0).putInt(0).putInt(0);
        b.put(name).put((byte)0);
        String report = MachOInspector.describe(b.array());
        assertTrue(report, report.contains("UIKit.framework/UIKit"));
    }

    @Test public void parsesFatContainerAndLittleEndianSlice() {
        byte[] slice = thinArm64WithBuildVersion();
        ByteBuffer b = ByteBuffer.allocate(32 + slice.length).order(ByteOrder.BIG_ENDIAN);
        b.putInt(0xcafebabe).putInt(1); // FAT_MAGIC, one architecture
        b.putInt(0x0100000c).putInt(0); // CPU type and subtype
        b.putInt(32).putInt(slice.length).putInt(0); // offset, size, align
        b.position(32);
        b.put(slice);
        String report = MachOInspector.describe(b.array());
        assertNotNull(report);
        assertTrue(report, report.contains("Universal/FAT Mach-O"));
        assertTrue(report, report.contains("Mach-O 64-bit"));
        assertTrue(report, report.contains("Platform: iOS"));
    }

    @Test public void parsesLittleEndianFatContainer() {
        byte[] slice = thinArm64WithBuildVersion();
        ByteBuffer b = ByteBuffer.allocate(32 + slice.length).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0xcafebabe).putInt(1); // FAT_CIGAM byte layout
        b.putInt(0x0100000c).putInt(0);
        b.putInt(32).putInt(slice.length).putInt(0);
        b.position(32);
        b.put(slice);
        String report = MachOInspector.describe(b.array());
        assertNotNull(report);
        assertTrue(report, report.contains("Universal/FAT Mach-O"));
        assertTrue(report, report.contains("ARM64"));
        assertTrue(report, report.contains("Platform: iOS"));
    }

    @Test public void extractsSegmentsEntryPointAndSignature() {
        int commandBytes = 72 + 24 + 16;
        ByteBuffer b = ByteBuffer.allocate(32 + commandBytes).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0xfeedfacf).putInt(0x0100000c).putInt(0).putInt(2);
        b.putInt(3).putInt(commandBytes).putInt(0).putInt(0);

        b.putInt(0x19).putInt(72); // LC_SEGMENT_64
        byte[] segmentName = new byte[16];
        byte[] text = "__TEXT".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(text, 0, segmentName, 0, text.length);
        b.put(segmentName);
        b.putLong(0x100000000L).putLong(0x4000L).putLong(0).putLong(0x4000L);
        b.putInt(7).putInt(5).putInt(0).putInt(0);

        b.putInt(0x80000028).putInt(24).putLong(0x1200L).putLong(0x2000L); // LC_MAIN
        b.putInt(0x1d).putInt(16).putInt(0x3000).putInt(0x100); // LC_CODE_SIGNATURE

        String report = MachOInspector.describe(b.array());
        assertTrue(report, report.contains("__TEXT"));
        assertTrue(report, report.contains("Entry point: file offset 0x1200"));
        assertTrue(report, report.contains("Code signature command: present"));
    }

    @Test public void detectsModernDyldFixupMetadata() {
        ByteBuffer b = ByteBuffer.allocate(32 + 16).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0xfeedfacf).putInt(0x0100000c).putInt(0).putInt(2);
        b.putInt(1).putInt(16).putInt(0).putInt(0);
        b.putInt(0x80000034).putInt(16).putInt(0x5000).putInt(0x200);
        String report = MachOInspector.describe(b.array());
        assertTrue(report, report.contains("dyld chained fixups"));
        assertTrue(report, report.contains("offset=0x5000"));
    }

    @Test public void locatesChainedFixupsBlob() {
        ByteBuffer b = ByteBuffer.allocate(32 + 16 + 60).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0xfeedfacf).putInt(0x0100000c).putInt(0).putInt(2);
        b.putInt(1).putInt(16).putInt(0).putInt(0);
        b.putInt(0x80000034).putInt(16).putInt(48).putInt(60);
        b.position(48);
        b.putInt(0).putInt(28).putInt(60).putInt(60).putInt(0).putInt(1).putInt(0);
        b.putInt(1).putInt(8).putInt(24).putShort((short)0x4000).putShort((short)7);
        b.putLong(0x100000000L).putInt(0).putShort((short)1).putShort((short)0);
        long[] range = MachOInspector.findChainedFixupsRange(b.array());
        assertNotNull(range);
        assertEquals(48L,range[0]);
        assertEquals(60L,range[1]);
    }

    @Test public void rejectsUnrecognizedMagic() {
        assertNull(MachOInspector.describe(new byte[] {1,2,3,4,5,6,7,8}));
    }

    @Test public void reportsTruncatedHeaderWithoutCrashing() {
        byte[] b = new byte[] {(byte)0xcf,(byte)0xfa,(byte)0xed,(byte)0xfe,1,2,3,4};
        String report = MachOInspector.describe(b);
        assertNotNull(report);
        assertTrue(report.contains("truncated"));
    }
}
