package dev.mina.iparuntime;

import static org.junit.Assert.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import org.junit.Test;

public class DyldChainedFixupWalkerTest {
    private static byte[] sampleImage(int chainStart, long pointerWord, int pointerFormat) {
        ByteBuffer b=ByteBuffer.allocate(12288).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0xfeedfacf).putInt(0x0100000c).putInt(0).putInt(2);
        b.putInt(2).putInt(88).putInt(0).putInt(0);

        // LC_SEGMENT_64 __DATA
        b.putInt(0x19).putInt(72);
        byte[] name=new byte[16];
        byte[] data="__DATA".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        System.arraycopy(data,0,name,0,data.length);
        b.put(name);
        b.putLong(0x100000000L).putLong(0x1000L).putLong(0x1000L).putLong(0x1000L);
        b.putInt(3).putInt(3).putInt(0).putInt(0);

        // LC_DYLD_CHAINED_FIXUPS at offset 128
        b.putInt(0x80000034).putInt(16).putInt(128).putInt(60);
        b.position(128);
        b.putInt(0).putInt(28).putInt(60).putInt(60).putInt(0).putInt(1).putInt(0);
        b.putInt(1).putInt(8);
        b.putInt(24).putShort((short)0x1000).putShort((short)pointerFormat);
        b.putLong(0).putInt(0).putShort((short)1).putShort((short)chainStart);
        b.position(0x1000 + chainStart);
        b.putLong(pointerWord);
        return b.array();
    }

    @Test public void walksOneArm64PointerChainAndClassifiesRebase() {
        byte[] image=sampleImage(0x100,0x1234L,2);
        String result=DyldChainedFixupWalker.inspect(image);
        assertTrue(result,result.contains("Chained pointer walk: completed"));
        assertTrue(result,result.contains("Pointer words decoded: 1"));
        assertTrue(result,result.contains("Rebase entries: 1"));
        assertTrue(result,result.contains("target=0x1234"));
        assertTrue(result,result.contains("No pointer was changed"));
    }

    @Test public void walks32BitCacheChainWithFourBytePointerWords() {
        byte[] image=sampleImage(0x100,0x1234567L,4);
        String result=DyldChainedFixupWalker.inspect(image);
        assertTrue(result,result.contains("Chained pointer walk: completed"));
        assertTrue(result,result.contains("Pointer words decoded: 1"));
        assertTrue(result,result.contains("Rebase entries: 1"));
        assertTrue(result,result.contains("target=0x1234567"));
    }

    @Test public void resolvesBindOrdinalToImportedSymbolName() {
        byte[] symbol="_OBJC_CLASS_$_UIApplication".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        int blobSize=64+symbol.length+1;
        ByteBuffer b=ByteBuffer.allocate(12288).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0xfeedfacf).putInt(0x0100000c).putInt(0).putInt(2);
        b.putInt(2).putInt(88).putInt(0).putInt(0);
        b.putInt(0x19).putInt(72);
        byte[] name=new byte[16];
        byte[] data="__DATA".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        System.arraycopy(data,0,name,0,data.length);
        b.put(name);
        b.putLong(0x100000000L).putLong(0x1000L).putLong(0x1000L).putLong(0x1000L);
        b.putInt(3).putInt(3).putInt(0).putInt(0);
        b.putInt(0x80000034).putInt(16).putInt(128).putInt(blobSize);

        b.position(128);
        b.putInt(0).putInt(28).putInt(60).putInt(64).putInt(1).putInt(1).putInt(0);
        b.putInt(1).putInt(8);
        b.putInt(24).putShort((short)0x1000).putShort((short)2);
        b.putLong(0).putInt(0).putShort((short)1).putShort((short)0x100);
        b.putInt(2); // library ordinal 2, strong import, symbol offset 0
        b.put(symbol).put((byte)0);

        b.position(0x1100);
        b.putLong(Long.MIN_VALUE); // PTR_64 bind, import ordinal zero
        String result=DyldChainedFixupWalker.inspect(b.array());
        assertTrue(result,result.contains("Bind entries: 1"));
        assertTrue(result,result.contains("_OBJC_CLASS_$_UIApplication"));
        assertTrue(result,result.contains("library ordinal 2"));
    }

    @Test public void rejectsPointerWordThatCrossesPageBoundary() {
        byte[] image=sampleImage(0x0ffc,0x1234L,2);
        String result=DyldChainedFixupWalker.inspect(image);
        assertTrue(result,result.contains("chain start outside page"));
    }

    @Test public void reportsNoFixupCommandForPlainArm64MachO() {
        ByteBuffer b=ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0xfeedfacf).putInt(0x0100000c).putInt(0).putInt(2);
        b.putInt(0).putInt(0).putInt(0).putInt(0);
        String result=DyldChainedFixupWalker.inspect(b.array());
        assertTrue(result,result.contains("no ARM64 chained-fixups command"));
    }
}
