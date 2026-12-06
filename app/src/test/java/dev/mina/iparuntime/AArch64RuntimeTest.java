package dev.mina.iparuntime;

import org.junit.Test;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import static org.junit.Assert.*;

public class AArch64RuntimeTest {
    @Test public void cpuBranchesBetweenMainAndDylibAddressSpaces() {
        DyldRuntime.LoadedImage main = image("__TEXT", 0x1000,
                words(0x94000400, 0xd280001e, 0xd65f03c0)); // bl 0x2000; set LR=0; ret
        DyldRuntime.LoadedImage dylib = image("__TEXT", 0x2000,
                words(0xd2800540, 0xd65f03c0)); // movz x0,#42; ret

        AArch64Cpu cpu = AArch64Cpu.forImages(Arrays.asList(main, dylib), null);
        AArch64Cpu.RunResult result = cpu.run(0x1000, 20);
        assertTrue(result.halted);
        assertEquals(42, result.x0);
    }

    private static DyldRuntime.LoadedImage image(String name, long address, byte[] code) {
        DyldRuntime.Segment segment = new DyldRuntime.Segment(name, address,
                0x1000, 0, 0x1000, 5, 5);
        segment.mappedAddress = address;
        segment.bytes = new byte[0x1000];
        System.arraycopy(code, 0, segment.bytes, 0, code.length);
        ArrayList<DyldRuntime.Segment> segments = new ArrayList<>();
        segments.add(segment);
        return new DyldRuntime.LoadedImage(segments,
                Collections.<DyldRuntime.Section>emptyList(),
                Collections.<String>emptyList(), null, address, 0, false);
    }

    private static byte[] words(int... values) {
        byte[] bytes = new byte[values.length * 4];
        for (int i=0;i<values.length;i++) {
            for (int j=0;j<4;j++) bytes[i*4+j]=(byte)(values[i] >>> (8*j));
        }
        return bytes;
    }
}
