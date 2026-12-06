package dev.mina.iparuntime;

import org.junit.Test;
import java.util.Collections;
import static org.junit.Assert.*;

public class DarwinLibSystemTest {
    @Test public void dyldLoadsSyntheticLibSystemAndExecutesMallocMemsetStrlenFreeStubs() {
        DarwinRuntimeEnvironment environment =
                new DarwinRuntimeEnvironment(null,(fd,bytes)->bytes.length,123);
        byte[] app = appWithLibSystemDependency();
        DyldLinker linker = new DyldLinker(environment,name->0L);
        linker.loadMain("Demo.app/Demo",app);

        DyldRuntime.LoadedImage libSystem = linker.image(DarwinLibSystem.INSTALL_NAME);
        assertNotNull(libSystem);
        assertTrue(libSystem.lookupExport("_malloc") != 0);
        assertTrue(libSystem.lookupExport("_memset") != 0);
        assertTrue(libSystem.lookupExport("_strlen") != 0);

        AArch64Cpu cpu = AArch64Cpu.forImages(linker.loadedImages(),environment);
        cpu.setRegister(0,32);
        long pointer = cpu.run(libSystem.lookupExport("_malloc"),20).x0;
        assertTrue(pointer > 0);

        cpu.setRegister(0,pointer);
        cpu.setRegister(1,0x41);
        cpu.setRegister(2,8);
        assertEquals(pointer,cpu.run(libSystem.lookupExport("_memset"),20).x0);
        cpu.memory.write(pointer+8,1,0);

        cpu.setRegister(0,pointer);
        assertEquals(8,cpu.run(libSystem.lookupExport("_strlen"),20).x0);

        cpu.setRegister(0,pointer);
        cpu.run(libSystem.lookupExport("_free"),20);
        assertFalse(environment.aborted());
    }

    @Test public void memcpyAndMemmoveCopyWithinMappedProcessMemory() {
        DarwinRuntimeEnvironment environment =
                new DarwinRuntimeEnvironment(null,(fd,bytes)->bytes.length,123);
        DyldRuntime.LoadedImage libSystem = DyldRuntime.load(DarwinLibSystem.createMachO(),0,null);
        AArch64Cpu cpu = AArch64Cpu.forImages(Collections.singletonList(libSystem),environment);
        long malloc = libSystem.lookupExport("_malloc");
        long source = cpu.run(malloc,20).x0;
        cpu.setRegister(0,16);
        long destination = cpu.run(malloc,20).x0;

        for(int i=0;i<8;i++) cpu.memory.write(source+i,1,'a'+i);
        cpu.setRegister(0,destination);
        cpu.setRegister(1,source);
        cpu.setRegister(2,8);
        cpu.run(libSystem.lookupExport("_memcpy"),20);
        for(int i=0;i<8;i++) assertEquals('a'+i,cpu.memory.read(destination+i,1));

        // Overlapping forward move must be copied backwards.
        cpu.setRegister(0,source+2);
        cpu.setRegister(1,source);
        cpu.setRegister(2,8);
        cpu.run(libSystem.lookupExport("_memmove"),30);
        for(int i=0;i<8;i++) assertEquals('a'+i,cpu.memory.read(source+2+i,1));
    }

    private static byte[] appWithLibSystemDependency() {
        byte[] name=DarwinLibSystem.INSTALL_NAME.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        int dylibCommandSize=(24+name.length+1+7)&~7;
        byte[] b=new byte[0x300];
        put32(b,0,0xfeedfacfL); put32(b,4,0x0100000cL);
        put32(b,8,0); put32(b,12,2); put32(b,16,2); put32(b,20,72+dylibCommandSize);
        put32(b,32,0x19); put32(b,36,72);
        putName(b,40,"__TEXT");
        put64(b,56,0x100000000L); put64(b,64,0x1000);
        put64(b,72,0); put64(b,80,0x200);
        put32(b,88,5); put32(b,92,5); put32(b,96,0); put32(b,100,0);
        int p=104;
        put32(b,p,0x0c); put32(b,p+4,dylibCommandSize); put32(b,p+8,24);
        System.arraycopy(name,0,b,p+24,name.length);
        b[p+24+name.length]=0;
        return b;
    }

    private static void putName(byte[] b,int p,String name) {
        byte[] data=name.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        System.arraycopy(data,0,b,p,Math.min(16,data.length));
    }
    private static void put32(byte[] b,int p,long value) {
        for(int i=0;i<4;i++) b[p+i]=(byte)(value >>> (8*i));
    }
    private static void put64(byte[] b,int p,long value) {
        for(int i=0;i<8;i++) b[p+i]=(byte)(value >>> (8*i));
    }
}
