package dev.mina.iparuntime;

import org.junit.Test;
import java.nio.charset.StandardCharsets;
import static org.junit.Assert.*;

public class DyldLinkerTest {
    @Test public void loadsDependencyAndResolvesChainedBindToExport() {
        byte[] library = libraryWithFooExport();
        byte[] main = mainWithFooImport();

        DyldLinker linker = new DyldLinker(
                installName -> "/usr/lib/libFoo.dylib".equals(installName) ? library : null,
                installName -> 0L);
        DyldRuntime.LoadedImage app = linker.loadMain("Demo.app/Demo", main);

        assertEquals(2, linker.loadedInstallNames().size());
        assertNotNull(linker.image("/usr/lib/libFoo.dylib"));
        assertEquals(0x200000100L, app.readPointer(0x100001000L));
    }

    @Test public void mapsCyclicDylibGraphBeforeApplyingEitherImagesFixups() {
        byte[] main = simpleBinaryWithDependency(2, 0x100000000L, "/libA.dylib");
        byte[] libA = libraryWithChainedBind("/libB.dylib", "_foo", "_bar", 0x200000000L);
        byte[] libB = libraryWithChainedBind("/libA.dylib", "_bar", "_foo", 0x300000000L);

        DyldLinker linker = new DyldLinker(installName -> {
            if ("/libA.dylib".equals(installName)) return libA;
            if ("/libB.dylib".equals(installName)) return libB;
            return null;
        }, installName -> 0L);

        linker.loadMain("Demo.app/Demo", main);
        assertEquals(3, linker.loadedInstallNames().size());
        DyldRuntime.LoadedImage a = linker.image("/libA.dylib");
        DyldRuntime.LoadedImage b = linker.image("/libB.dylib");
        assertNotNull(a);
        assertNotNull(b);
        assertTrue(a.fixupsApplied());
        assertTrue(b.fixupsApplied());
        assertEquals(0x300000100L, a.readPointer(0x200001000L));
        assertEquals(0x200000100L, b.readPointer(0x300001000L));
    }

    @Test public void reportsMissingStrongDependencyRatherThanZeroBinding() {
        DyldLinker linker = new DyldLinker(installName -> null, installName -> 0L);
        try {
            linker.loadMain("Demo.app/Demo", mainWithFooImport());
            fail("missing strong import must not become a null pointer");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("symbol resolver failed")
                    || expected.getMessage().contains("dylib not found"));
        }
    }

    private static byte[] simpleBinaryWithDependency(int fileType, long base, String dependency) {
        byte[] name = dependency.getBytes(StandardCharsets.UTF_8);
        int commandSize = (24 + name.length + 1 + 7) & ~7;
        byte[] b = new byte[0x300];
        put32(b,0,0xfeedfacfL); put32(b,4,0x0100000cL);
        put32(b,8,0); put32(b,12,fileType); put32(b,16,2); put32(b,20,72 + commandSize);
        segment(b,32,"__TEXT",base,0x1000,0,0x200,5);
        int p=32+72;
        put32(b,p,0x0c); put32(b,p+4,commandSize); put32(b,p+8,24);
        System.arraycopy(name,0,b,p+24,name.length);
        b[p+24+name.length]=0;
        return b;
    }

    private static byte[] libraryWithChainedBind(String dependency, String importSymbol,
                                                  String exportSymbol, long base) {
        byte[] dependencyBytes = dependency.getBytes(StandardCharsets.UTF_8);
        int dependencyCommandSize = (24 + dependencyBytes.length + 1 + 7) & ~7;
        byte[] exportTrie = exportTrie(exportSymbol);
        byte[] importBytes = importSymbol.getBytes(StandardCharsets.UTF_8);
        int fixupsSize = 72 + importBytes.length + 1;
        byte[] b = new byte[0x800];
        put32(b,0,0xfeedfacfL); put32(b,4,0x0100000cL);
        put32(b,8,0); put32(b,12,6);
        put32(b,16,6);
        put32(b,20,216 + dependencyCommandSize + 32);

        int p=32;
        p=segment(b,p,"__TEXT",base,0x1000,0,0x200,5);
        p=segment(b,p,"__DATA",base+0x1000,0x1000,0x300,0x100,3);
        p=segment(b,p,"__LINKEDIT",base+0x2000,0x1000,0x400,0x300,1);

        put32(b,p,0x0c); put32(b,p+4,dependencyCommandSize); put32(b,p+8,24);
        System.arraycopy(dependencyBytes,0,b,p+24,dependencyBytes.length);
        b[p+24+dependencyBytes.length]=0;
        p+=dependencyCommandSize;

        put32(b,p,0x80000033L); put32(b,p+4,16);
        put32(b,p+8,0x500); put32(b,p+12,exportTrie.length);
        p+=16;

        put32(b,p,0x80000034L); put32(b,p+4,16);
        put32(b,p+8,0x400); put32(b,p+12,fixupsSize);

        // One 64-bit chained bind at the first word of __DATA.
        put64(b,0x300,Long.MIN_VALUE);

        // dyld_chained_fixups_header
        put32(b,0x400,0); put32(b,0x404,28); put32(b,0x408,68);
        put32(b,0x40c,72); put32(b,0x410,1); put32(b,0x414,1); put32(b,0x418,0);
        // starts_in_image: __TEXT, __DATA, __LINKEDIT
        put32(b,0x41c,3); put32(b,0x420,0); put32(b,0x424,16); put32(b,0x428,0);
        // starts_in_segment for __DATA
        put32(b,0x42c,24); put16(b,0x430,4096); put16(b,0x432,6);
        put64(b,0x434,0x1000); put32(b,0x43c,0); put16(b,0x440,1); put16(b,0x442,0);
        put32(b,0x444,1); // dylib ordinal 1, symbol pool offset 0
        System.arraycopy(importBytes,0,b,0x448,importBytes.length);
        b[0x448+importBytes.length]=0;
        System.arraycopy(exportTrie,0,b,0x500,exportTrie.length);
        return b;
    }

    private static byte[] exportTrie(String symbol) {
        byte[] name = symbol.getBytes(StandardCharsets.UTF_8);
        int childOffset=4+name.length;
        byte[] trie=new byte[childOffset+5];
        trie[0]=0; trie[1]=1;
        System.arraycopy(name,0,trie,2,name.length);
        trie[2+name.length]=0;
        trie[3+name.length]=(byte)childOffset;
        trie[childOffset]=3; // terminal size
        trie[childOffset+1]=0; // regular export
        trie[childOffset+2]=(byte)0x80;
        trie[childOffset+3]=0x02; // address 0x100
        trie[childOffset+4]=0; // no children
        return trie;
    }

    private static byte[] mainWithFooImport() {
        byte[] b = new byte[0x500];
        put32(b,0,0xfeedfacfL); put32(b,4,0x0100000cL);
        put32(b,8,0); put32(b,12,2); put32(b,16,5); put32(b,20,280);
        int p=32;
        p=segment(b,p,"__TEXT",0x100000000L,0x1000,0,0x300,5);
        p=segment(b,p,"__DATA",0x100001000L,0x1000,0x300,0x100,3);
        p=segment(b,p,"__LINKEDIT",0x100002000L,0x1000,0x400,0x100,1);
        put32(b,p,0x80000034L); put32(b,p+4,16); put32(b,p+8,0x400); put32(b,p+12,77);
        p+=16;
        put32(b,p,0x0c); put32(b,p+4,48); put32(b,p+8,24);
        byte[] lib="/usr/lib/libFoo.dylib".getBytes(StandardCharsets.UTF_8);
        System.arraycopy(lib,0,b,p+24,lib.length);
        b[p+24+lib.length]=0;

        put64(b,0x300,Long.MIN_VALUE); // PTR_64_OFFSET bind, import ordinal 0

        // dyld_chained_fixups_header
        put32(b,0x400,0); put32(b,0x404,28); put32(b,0x408,68);
        put32(b,0x40c,72); put32(b,0x410,1); put32(b,0x414,1); put32(b,0x418,0);
        // starts_in_image with starts record for segment index 1 (__DATA)
        put32(b,0x41c,3); put32(b,0x420,0); put32(b,0x424,16); put32(b,0x428,0);
        put32(b,0x42c,24); put16(b,0x430,4096); put16(b,0x432,6);
        put64(b,0x434,0x1000); put32(b,0x43c,0); put16(b,0x440,1); put16(b,0x442,0);
        put32(b,0x444,1); // library ordinal 1, symbol name offset 0
        byte[] symbol="_foo".getBytes(StandardCharsets.UTF_8);
        System.arraycopy(symbol,0,b,0x448,symbol.length);
        b[0x44c]=0;
        return b;
    }

    private static byte[] libraryWithFooExport() {
        byte[] b = new byte[0x300];
        put32(b,0,0xfeedfacfL); put32(b,4,0x0100000cL);
        put32(b,8,0); put32(b,12,6); put32(b,16,3); put32(b,20,160);
        int p=32;
        p=segment(b,p,"__TEXT",0x200000000L,0x1000,0,0x200,5);
        p=segment(b,p,"__LINKEDIT",0x200001000L,0x1000,0x200,0x100,1);
        put32(b,p,0x80000033L); put32(b,p+4,16); put32(b,p+8,0x200); put32(b,p+12,13);
        byte[] trie=new byte[] {0,1,'_','f','o','o',0,8,3,0,(byte)0x80,2,0};
        System.arraycopy(trie,0,b,0x200,trie.length);
        return b;
    }

    private static int segment(byte[] b,int p,String name,long vm,long vmSize,long fileOff,long fileSize,int prot) {
        put32(b,p,0x19); put32(b,p+4,72); putName(b,p+8,name);
        put64(b,p+24,vm); put64(b,p+32,vmSize); put64(b,p+40,fileOff); put64(b,p+48,fileSize);
        put32(b,p+56,prot); put32(b,p+60,prot); put32(b,p+64,0); put32(b,p+68,0);
        return p+72;
    }
    private static void putName(byte[] b,int p,String name) {
        byte[] bytes=name.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(bytes,0,b,p,Math.min(16,bytes.length));
    }
    private static void put16(byte[] b,int p,int value) {
        b[p]=(byte)value; b[p+1]=(byte)(value>>>8);
    }
    private static void put32(byte[] b,int p,long value) {
        for(int i=0;i<4;i++) b[p+i]=(byte)(value >>> (i*8));
    }
    private static void put64(byte[] b,int p,long value) {
        for(int i=0;i<8;i++) b[p+i]=(byte)(value >>> (i*8));
    }
}
