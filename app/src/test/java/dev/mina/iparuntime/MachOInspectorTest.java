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
