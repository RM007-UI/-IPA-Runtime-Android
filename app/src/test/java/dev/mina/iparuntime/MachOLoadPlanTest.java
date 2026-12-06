package dev.mina.iparuntime;

import static org.junit.Assert.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import org.junit.Test;

public class MachOLoadPlanTest {
    private static byte[] sample(long fileSize, long entryOffset) {
        int commands = 72 + 24;
        ByteBuffer b = ByteBuffer.allocate(32 + commands).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0xfeedfacf).putInt(0x0100000c).putInt(0).putInt(2);
        b.putInt(2).putInt(commands).putInt(0).putInt(0);
        b.putInt(0x19).putInt(72);
        byte[] name = new byte[16];
        byte[] text = "__TEXT".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(text,0,name,0,text.length);
        b.put(name);
        b.putLong(0x100000000L).putLong(0x4000L).putLong(0).putLong(fileSize);
        b.putInt(7).putInt(5).putInt(0).putInt(0);
        b.putInt(0x80000028).putInt(24).putLong(entryOffset).putLong(0x1000L);
        return b.array();
    }

    @Test public void validatesArm64SegmentMapAndEntryPoint() {
        String result = MachOLoadPlan.inspect(sample(0x2000,0x1000),0x2000);
        assertTrue(result,result.contains("Load-map validation: PASS"));
        assertTrue(result,result.contains("__TEXT"));
        assertTrue(result,result.contains("Entry point validation: PASS"));
    }

    @Test public void rejectsSegmentBeyondFileBounds() {
        String result = MachOLoadPlan.inspect(sample(0x5000,0x1000),0x2000);
        assertTrue(result,result.contains("Load plan rejected"));
        assertTrue(result,result.contains("exceeds executable file"));
    }

    @Test public void rejectsEntryPointOutsideFileBackedSegment() {
        String result = MachOLoadPlan.inspect(sample(0x2000,0x3000),0x2000);
        assertTrue(result,result.contains("entry point is outside"));
    }
}
