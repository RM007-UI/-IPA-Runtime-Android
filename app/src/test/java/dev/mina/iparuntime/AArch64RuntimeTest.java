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

    @Test public void linksLoadsAndInvokesAnExportedMainFunction() {
        byte[] mainBinary = minimalExportingMachO();
        DyldLinker linker = new DyldLinker(installName -> null, installName -> 0L);
        AArch64Runtime runtime = new AArch64Runtime(linker, null);
        runtime.loadMain("Demo.app/Demo", mainBinary);
        assertEquals(42, runtime.invokeExport("_entry", new long[0], 10));
    }

    private static byte[] minimalExportingMachO() {
        byte[] b = new byte[0x300];
        put32(b,0,0xfeedfacfL); put32(b,4,0x0100000cL);
        put32(b,8,0); put32(b,12,2); put32(b,16,2); put32(b,20,88);
        // __TEXT segment
        put32(b,32,0x19); put32(b,36,72);
        putName(b,40,"__TEXT");
        put64(b,56,0x100000000L); put64(b,64,0x1000);
        put64(b,72,0); put64(b,80,0x200);
        put32(b,88,5); put32(b,92,5); put32(b,96,0); put32(b,100,0);
        // LC_DYLD_EXPORTS_TRIE
        put32(b,104,0x80000033L); put32(b,108,16);
        put32(b,112,0x200); put32(b,116,15);
        // _entry -> image offset 0x100
        byte[] trie = new byte[] {0,1,'_','e','n','t','r','y',0,10,3,0,(byte)0x80,2,0};
        System.arraycopy(trie,0,b,0x200,trie.length);
        // movz x0,#42 ; ret
        byte[] code = new byte[] {(byte)0x40,0x05,(byte)0x80,(byte)0xd2,
                (byte)0xc0,0x03,(byte)0x5f,(byte)0xd6};
        System.arraycopy(code,0,b,0x100,code.length);
        return b;
    }

    private static void put32(byte[] b,int p,long value) {
        for(int i=0;i<4;i++) b[p+i]=(byte)(value >>> (i*8));
    }
    private static void put64(byte[] b,int p,long value) {
        for(int i=0;i<8;i++) b[p+i]=(byte)(value >>> (i*8));
    }
    private static void putName(byte[] b,int p,String name) {
        byte[] v=name.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        System.arraycopy(v,0,b,p,Math.min(16,v.length));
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
