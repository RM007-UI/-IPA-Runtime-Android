package dev.mina.iparuntime;

import org.junit.Test;
import static org.junit.Assert.*;

public class Arm64InterpreterTest {
    private static final class Ram implements Arm64Interpreter.Memory {
        final byte[] b = new byte[4096];
        public int read8(long a) { return (int) read(a, 1); }
        public int read16(long a) { return (int) read(a, 2); }
        public int read32(long a) { return (int) read(a, 4); }
        public long read64(long a) { return read(a, 8); }
        public void write8(long a, int v) { write(a, v & 255L, 1); }
        public void write16(long a, int v) { write(a, v & 65535L, 2); }
        public void write32(long a, int v) { write(a, v & 0xffffffffL, 4); }
        public void write64(long a, long v) { write(a, v, 8); }
        void put(int p, int v) { write(p, v & 0xffffffffL, 4); }
        long read(long a, int n) {
            if (a < 0 || a + n > b.length) throw new IllegalArgumentException("unmapped");
            long v=0; for(int i=0;i<n;i++) v |= (b[(int)a+i]&255L) << (8*i); return v;
        }
        void write(long a,long v,int n) {
            if (a < 0 || a+n > b.length) throw new IllegalArgumentException("unmapped");
            for(int i=0;i<n;i++) b[(int)a+i]=(byte)(v >>> (8*i));
        }
    }

    @Test public void executesMovzAddAndRet() {
        Ram m=new Ram();
        m.put(0, 0xD2800540); // MOVZ X0, #42
        m.put(4, 0x91001400); // ADD X0, X0, #5
        m.put(8, 0xD65F03C0); // RET X30 (zero => stop)
        Arm64Interpreter cpu=new Arm64Interpreter(m,0,null);
        Arm64Interpreter.Result result=cpu.run(10);
        assertTrue(result.returned);
        assertEquals(47,cpu.register(0));
        assertEquals(3,result.steps);
    }

    @Test public void executesBranchAndLink() {
        Ram m=new Ram();
        m.put(0, 0x94000002); // BL +8
        m.put(4, 0xD65F03C0); // RET
        m.put(8, 0xD28000A1); // MOVZ X1, #5
        m.put(12,0xD65F03C0); // RET X30
        Arm64Interpreter cpu=new Arm64Interpreter(m,0,null);
        cpu.setRegister(30,4);
        cpu.run(10);
        assertEquals(5,cpu.register(1));
    }

    @Test public void loadsAndStoresUnsignedImmediate64BitValues() {
        Ram m=new Ram();
        m.put(0,0xF9000020); // STR X0, [X1]
        m.put(4,0xF9400022); // LDR X2, [X1]
        m.put(8,0xD65F03C0); // RET
        Arm64Interpreter cpu=new Arm64Interpreter(m,0,null);
        cpu.setRegister(0,0x123456789ABCDEFL);
        cpu.setRegister(1,512);
        cpu.run(10);
        assertEquals(0x123456789ABCDEFL,m.read64(512));
        assertEquals(0x123456789ABCDEFL,cpu.register(2));
    }

    @Test public void enforcesInstructionBudget() {
        Ram m=new Ram();
        m.put(0,0x14000000); // B . (self-loop)
        Arm64Interpreter cpu=new Arm64Interpreter(m,0,null);
        try { cpu.run(3); fail("expected budget failure"); }
        catch (IllegalStateException expected) { assertTrue(expected.getMessage().contains("budget")); }
    }

    @Test public void rejectsUnknownInstruction() {
        Ram m=new Ram();
        m.put(0,0xffffffff);
        try { new Arm64Interpreter(m,0,null).run(1); fail("expected unsupported opcode"); }
        catch (UnsupportedOperationException expected) { assertTrue(expected.getMessage().contains("opcode")); }
    }
}
