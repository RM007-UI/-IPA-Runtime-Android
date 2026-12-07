package dev.mina.iparuntime;

import org.junit.Test;
import java.util.Arrays;
import static org.junit.Assert.*;

public class AArch64CpuTest {
    @Test public void executesMoveAddStoreLoadAndReturn() {
        byte[] code = words(
                0xd2800140, // movz x0, #10
                0xd2800281, // movz x1, #20
                0x8b010002, // add x2, x0, x1
                0xd2822003, // movz x3, #0x1100
                0xf9000062, // str x2, [x3]
                0xf9400064, // ldr x4, [x3]
                0xd65f03c0  // ret x30 (top-level sentinel)
        );
        TestMemory memory = new TestMemory(0x1000, 0x1000);
        memory.put(0x1000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        AArch64Cpu.RunResult result = cpu.run(0x1000, 30);
        assertTrue(result.halted);
        assertEquals(30, cpu.register(2));
        assertEquals(30, cpu.register(4));
        assertEquals(30, memory.read(0x1100, 8));
        assertEquals(7, result.instructions);
    }

    @Test public void loadsIntegerAndVectorConstantsWithPcRelativeLiteralInstructions() {
        byte[] code = words(
                0x18000080, // ldr w0, 0x1010
                0x580000a1, // ldr x1, 0x1018
                0x9c0000c2, // ldr q2, 0x1020
                0xd65f03c0  // ret
        );
        TestMemory memory = new TestMemory(0x1000, 0x1000);
        memory.put(0x1000, code);
        memory.write(0x1010, 4, 0x89abcdefL);
        memory.write(0x1018, 8, 0x123456789abcdef0L);
        memory.write128(0x1020, new AArch64Cpu.Vector128(
                0x0123456789abcdefL, 0xfedcba9876543210L));

        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.run(0x1000, 10);

        assertEquals(0x89abcdefL, cpu.register(0));
        assertEquals(0x123456789abcdef0L, cpu.register(1));
        assertEquals(0x0123456789abcdefL, cpu.vectorLow(2));
        assertEquals(0xfedcba9876543210L, cpu.vectorHigh(2));
    }

    @Test public void executesConditionalLoopAndUpdatesFlags() {
        byte[] code = words(
                0xd2800060, // movz x0, #3
                0xf1000400, // subs x0, x0, #1
                0xb5ffffe0, // cbnz x0, .-4
                0xd2800541, // movz x1, #42
                0xd65f03c0  // ret
        );
        TestMemory memory = new TestMemory(0x2000, 0x1000);
        memory.put(0x2000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.run(0x2000, 20);
        assertEquals(0, cpu.register(0));
        assertEquals(42, cpu.register(1));
        assertTrue(cpu.zeroFlag());
        assertEquals(9, cpu.instructionCount());
    }

    @Test public void executesBlAndReturnsThroughX30() {
        byte[] code = words(
                0x94000004, // bl 0x1010
                0xd28000e1, // movz x1, #7
                0xd280001e, // movz x30, #0 (top-level return sentinel)
                0xd65f03c0, // ret
                0xd2800540, // movz x0, #42
                0xd65f03c0  // ret to caller
        );
        TestMemory memory = new TestMemory(0x1000, 0x1000);
        memory.put(0x1000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.run(0x1000, 20);
        assertEquals(42, cpu.register(0));
        assertEquals(7, cpu.register(1));
        assertEquals(0, cpu.register(30));
    }

    @Test public void decodesMoveWideAnd32BitZeroExtension() {
        byte[] code = words(
                0xd2a24680, // movz x0, #0x1234, lsl #16
                0xf2cacf00, // movk x0, #0x5678, lsl #32
                0x52800021, // movz w1, #1
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x3000, 0x1000);
        memory.put(0x3000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.run(0x3000, 20);
        assertEquals(0x567812340000L, cpu.register(0));
        assertEquals(1, cpu.register(1));
    }

    @Test public void executesLogicalImmediateMask() {
        byte[] code = words(
                0xd2824681, // movz x1, #0x1234
                0x92401c20, // and x0, x1, #0xff
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x5000, 0x1000);
        memory.put(0x5000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.run(0x5000, 10);
        assertEquals(0x34, cpu.register(0));
    }

    @Test public void executesUnscaledNegativeOffsetLoadAndStore() {
        byte[] code = words(
                0xd2800540, // movz x0, #42
                0xd2822101, // movz x1, #0x1108
                0xf81f8020, // stur x0, [x1, #-8]
                0xf85f8022, // ldur x2, [x1, #-8]
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x1000, 0x1000);
        memory.put(0x1000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.run(0x1000, 20);
        assertEquals(42, cpu.register(2));
        assertEquals(42, memory.read(0x1100, 8));
    }

    @Test public void executesRegisterOffsetLoadAndStore() {
        byte[] code = words(
                0xd2800540, // movz x0, #42
                0xd2822001, // movz x1, #0x1100
                0xd2800042, // movz x2, #2
                0xf8227820, // str x0, [x1, x2, lsl #3]
                0xf8627823, // ldr x3, [x1, x2, lsl #3]
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x1000, 0x1000);
        memory.put(0x1000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.run(0x1000, 20);
        assertEquals(42, cpu.register(3));
        assertEquals(42, memory.read(0x1110, 8));
    }

    @Test public void executesUnsignedDivideAndReadsNzcv() {
        byte[] code = words(
                0xd2800c81, // movz x1, #100
                0xd2800082, // movz x2, #4
                0x9ac20820, // udiv x0, x1, x2
                0xd53b4203, // mrs x3, nzcv
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x6000, 0x1000);
        memory.put(0x6000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.run(0x6000, 20);
        assertEquals(25, cpu.register(0));
        assertEquals(0, cpu.register(3) & 0xf0000000L);
    }

    @Test public void takesConditionalBranchUsingNzcvFlags() {
        byte[] code = words(
                0xd2800020, // movz x0, #1
                0xf100041f, // subs xzr, x0, #1
                0x54000040, // b.eq +8
                0xd2800021, // movz x1, #1 (skipped)
                0xd2800041, // movz x1, #2
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x7000, 0x1000);
        memory.put(0x7000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.run(0x7000, 20);
        assertEquals(2, cpu.register(1));
        assertTrue(cpu.zeroFlag());
        assertTrue(cpu.carryFlag());
    }

    @Test public void handlesSvcThroughExplicitHostCallBridge() {
        byte[] code = words(
                0xd28000e1, // movz x1, #7
                0xd4002461, // svc #0x123
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x8000, 0x1000);
        memory.put(0x8000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, (activeCpu, immediate) ->
                immediate + activeCpu.register(1));
        cpu.run(0x8000, 10);
        assertEquals(0x12a, cpu.register(0));
    }

    @Test public void readsAndWritesNzcvSystemRegister() {
        byte[] code = words(
                0xd2800021, // movz x1, #1
                0xf1000421, // subs x1, x1, #1
                0xd53b4202, // mrs x2, nzcv
                0xd51b4202, // msr nzcv, x2
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x9000, 0x1000);
        memory.put(0x9000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.run(0x9000, 10);
        assertEquals(0x60000000L, cpu.register(2) & 0xf0000000L);
        assertTrue(cpu.zeroFlag());
        assertTrue(cpu.carryFlag());
    }

    @Test public void addsSixteenByteVectorLanes() {
        byte[] code = words(
                0x4e228420, // add v0.16b, v1.16b, v2.16b
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0xa000, 0x1000);
        memory.put(0xa000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.setVectorRegister(1, 0x0807060504030201L, 0x100f0e0d0c0b0a09L);
        cpu.setVectorRegister(2, 0x0101010101010101L, 0x0101010101010101L);
        cpu.run(0xa000, 10);
        assertEquals(0x0908070605040302L, cpu.vectorLow(0));
        assertEquals(0x11100f0e0d0c0b0aL, cpu.vectorHigh(0));
    }

    @Test public void subtractsSixteenByteVectorLanes() {
        byte[] code = words(
                0x6e228420, // sub v0.16b, v1.16b, v2.16b
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0xd000, 0x1000);
        memory.put(0xd000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.setVectorRegister(1, 0x0807060504030201L, 0x100f0e0d0c0b0a09L);
        cpu.setVectorRegister(2, 0x0101010101010101L, 0x0101010101010101L);
        cpu.run(0xd000, 10);
        assertEquals(0x0706050403020100L, cpu.vectorLow(0));
        assertEquals(0x0f0e0d0c0b0a0908L, cpu.vectorHigh(0));
    }

    @Test public void multipliesSixteenByteVectorLanesModuloLaneWidth() {
        byte[] code = words(
                0x4e229c20, // mul v0.16b, v1.16b, v2.16b
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0xe000, 0x1000);
        memory.put(0xe000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.setVectorRegister(1, 0x0807060504030201L, 0x100f0e0d0c0b0a09L);
        cpu.setVectorRegister(2, 0x0202020202020202L, 0x0202020202020202L);
        cpu.run(0xe000, 10);
        assertEquals(0x100e0c0a08060402L, cpu.vectorLow(0));
        assertEquals(0x262422201e1c1a18L, cpu.vectorHigh(0));
    }

    @Test public void comparesSixteenByteVectorLanesForEquality() {
        byte[] code = words(
                0x6e228c20, // cmeq v0.16b, v1.16b, v2.16b
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0xf000, 0x1000);
        memory.put(0xf000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.setVectorRegister(1, 0x0807060504030201L, 0x100f0e0d0c0b0a09L);
        cpu.setVectorRegister(2, 0x0007000500030001L, 0x000f000d000b0009L);
        cpu.run(0xf000, 10);
        assertEquals(0x00ff00ff00ff00ffL, cpu.vectorLow(0));
        assertEquals(0x00ff00ff00ff00ffL, cpu.vectorHigh(0));
    }

    @Test public void executesVectorUnaryNegNotAndAbs() {
        byte[] code = words(
                0x6e20b820, // neg v0.16b, v1.16b
                0x6e205842, // not v2.16b, v2.16b
                0x4e20b864, // abs v4.16b, v3.16b
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x12000, 0x1000);
        memory.put(0x12000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.setVectorRegister(1, 0x0807060504030201L, 0x100f0e0d0c0b0a09L);
        cpu.setVectorRegister(2, 0x00000000000000ffL, 0x0000000000000001L);
        cpu.setVectorRegister(3, 0x807f01ff02030405L, 0x0102030405060708L);
        cpu.run(0x12000, 10);
        assertEquals(0xf8f9fafbfcfdfeffL, cpu.vectorLow(0));
        assertEquals(0xf0f1f2f3f4f5f6f7L, cpu.vectorHigh(0));
        assertEquals(0xffffffffffffff00L, cpu.vectorLow(2));
        assertEquals(0xfffffffffffffffeL, cpu.vectorHigh(2));
        assertEquals(0x807f010102030405L, cpu.vectorLow(4));
        assertEquals(0x0102030405060708L, cpu.vectorHigh(4));
    }

    @Test public void executesVectorImmediateShifts() {
        byte[] code = words(
                0x4f095420, // shl v0.16b, v1.16b, #1
                0x4f0f0442, // sshr v2.16b, v2.16b, #1
                0x6f0f0464, // ushr v4.16b, v3.16b, #1
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x13000, 0x1000);
        memory.put(0x13000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.setVectorRegister(1, 0x80ff7f0140200301L, 0x0102030405060708L);
        cpu.setVectorRegister(2, 0x80ff7f0140200301L, 0x0102030405060708L);
        cpu.setVectorRegister(3, 0x80ff7f0140200301L, 0x0102030405060708L);
        cpu.run(0x13000, 10);
        assertEquals(0x00fefe0280400602L, cpu.vectorLow(0));
        assertEquals(0x020406080a0c0e10L, cpu.vectorHigh(0));
        assertEquals(0xc0ff3f0020100100L, cpu.vectorLow(2));
        assertEquals(0x0001010202030304L, cpu.vectorHigh(2));
        assertEquals(0x407f3f0020100100L, cpu.vectorLow(4));
        assertEquals(0x0001010202030304L, cpu.vectorHigh(4));
    }

    @Test public void executesExtAndRev64VectorPermutations() {
        byte[] code = words(
                0x6e022020, // ext v0.16b, v1.16b, v2.16b, #4
                0x4e200863, // rev64 v3.16b, v3.16b
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x14000, 0x1000);
        memory.put(0x14000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.setVectorRegister(1, 0x0706050403020100L, 0x0f0e0d0c0b0a0908L);
        cpu.setVectorRegister(2, 0x1716151413121110L, 0x1f1e1d1c1b1a1918L);
        cpu.setVectorRegister(3, 0x0706050403020100L, 0x0f0e0d0c0b0a0908L);
        cpu.run(0x14000, 10);
        assertEquals(0x0b0a090807060504L, cpu.vectorLow(0));
        assertEquals(0x131211100f0e0d0cL, cpu.vectorHigh(0));
        assertEquals(0x0001020304050607L, cpu.vectorLow(3));
        assertEquals(0x08090a0b0c0d0e0fL, cpu.vectorHigh(3));
    }

    @Test public void executesZip1Uzp1AndTrn1() {
        byte[] code = words(
                0x4e023820, // zip1 v0.16b, v1.16b, v2.16b
                0x4e021863, // uzp1 v3.16b, v3.16b, v2.16b
                0x4e0228a4, // trn1 v4.16b, v5.16b, v2.16b
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x15000, 0x1000);
        memory.put(0x15000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.setVectorRegister(1, 0x0706050403020100L, 0x0f0e0d0c0b0a0908L);
        cpu.setVectorRegister(2, 0x1716151413121110L, 0x1f1e1d1c1b1a1918L);
        cpu.setVectorRegister(3, 0x0706050403020100L, 0x0f0e0d0c0b0a0908L);
        cpu.setVectorRegister(5, 0x0706050403020100L, 0x0f0e0d0c0b0a0908L);
        cpu.run(0x15000, 10);
        assertEquals(0x1303120211011000L, cpu.vectorLow(0));
        assertEquals(0x1707160615051404L, cpu.vectorHigh(0));
        assertEquals(0x0e0c0a0806040200L, cpu.vectorLow(3));
        assertEquals(0x1e1c1a1816141210L, cpu.vectorHigh(3));
        assertEquals(0x1606140412021000L, cpu.vectorLow(4));
        assertEquals(0x1e0e1c0c1a0a1808L, cpu.vectorHigh(4));
    }

    @Test public void duplicatesGeneralRegisterIntoAllVectorLanes() {
        byte[] code = words(
                0x4e010c20, // dup v0.16b, w1
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x16000, 0x1000);
        memory.put(0x16000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.setRegister(1, 0x1234abcd);
        cpu.run(0x16000, 10);
        assertEquals(0xcdcdcdcdcdcdcdcDL, cpu.vectorLow(0));
        assertEquals(0xcdcdcdcdcdcdcdcDL, cpu.vectorHigh(0));
    }

    @Test public void executesSingleRegisterLd1AndSt1() {
        byte[] code = words(
                0x4c407020, // ld1 {v0.16b}, [x1]
                0x4c007020, // st1 {v0.16b}, [x1]
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x17000, 0x1000);
        memory.put(0x17000, code);
        memory.write128(0x17100, new AArch64Cpu.Vector128(
                0x0123456789abcdefL, 0xfedcba9876543210L));
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.setRegister(1, 0x17100);
        cpu.run(0x17000, 10);
        assertEquals(0x0123456789abcdefL, cpu.vectorLow(0));
        assertEquals(0xfedcba9876543210L, cpu.vectorHigh(0));
        assertEquals(0x0123456789abcdefL, memory.read(0x17100, 8));
        assertEquals(0xfedcba9876543210L, memory.read(0x17108, 8));
    }

    @Test public void loadsAndStoresQRegister() {
        byte[] code = words(
                0x3dc00001, // ldr q1, [x0]
                0x3d800401, // str q1, [x0, #16]
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x1000, 0x1000);
        memory.put(0x1000, code);
        AArch64Cpu.Vector128 data = new AArch64Cpu.Vector128(
                0x0123456789abcdefL, 0xfedcba9876543210L);
        memory.write128(0x1100, data);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.setRegister(0, 0x1100);
        cpu.run(0x1000, 10);
        AArch64Cpu.Vector128 stored = memory.read128(0x1110);
        assertEquals(data.low, stored.low);
        assertEquals(data.high, stored.high);
    }

    @Test public void executesScalarDoublePrecisionAdd() {
        byte[] code = words(
                0x1e622820, // fadd d0, d1, d2
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0xb000, 0x1000);
        memory.put(0xb000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.setVectorRegister(1, Double.doubleToRawLongBits(1.5), 0);
        cpu.setVectorRegister(2, Double.doubleToRawLongBits(2.25), 0);
        cpu.run(0xb000, 10);
        assertEquals(3.75, Double.longBitsToDouble(cpu.vectorLow(0)), 0.0000001);
    }

    @Test public void executesScalarSinglePrecisionAdd() {
        byte[] code = words(
                0x1e222820, // fadd s0, s1, s2
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0xc000, 0x1000);
        memory.put(0xc000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.setVectorRegister(1, Float.floatToRawIntBits(1.25f), 0);
        cpu.setVectorRegister(2, Float.floatToRawIntBits(2.5f), 0);
        cpu.run(0xc000, 10);
        assertEquals(3.75f, Float.intBitsToFloat((int) cpu.vectorLow(0)), 0.00001f);
    }

    @Test public void loadsAndStoresScalarDoubleRegisters() {
        byte[] code = words(
                0xfd400020, // ldr d0, [x1]
                0xfd000420, // str d0, [x1, #8]
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x1000, 0x1000);
        memory.put(0x1000, code);
        long bits = Double.doubleToRawLongBits(6.125);
        memory.write(0x1100, 8, bits);
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        cpu.setRegister(1, 0x1100);
        cpu.run(0x1000, 10);
        assertEquals(bits, cpu.vectorLow(0));
        assertEquals(bits, memory.read(0x1108, 8));
    }

    @Test public void darwinWriteSendsOnlyToCapturedOutputSink() {
        java.io.ByteArrayOutputStream captured = new java.io.ByteArrayOutputStream();
        DarwinSyscallBridge bridge = new DarwinSyscallBridge((fd, bytes) -> {
            assertEquals(1, fd);
            captured.write(bytes);
            return bytes.length;
        }, 321);

        byte[] code = words(
                0xd2800020, // movz x0, #1 (stdout)
                0xd2822001, // movz x1, #0x1100
                0xd28000a2, // movz x2, #5
                0xd2800090, // movz x16, #4 (write)
                0xd4001001, // svc #0x80
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x1000, 0x1000);
        memory.put(0x1000, code);
        memory.put(0x1100, "hello".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        AArch64Cpu cpu = new AArch64Cpu(memory, bridge);
        cpu.run(0x1000, 20);

        assertEquals(5, cpu.register(0));
        assertEquals("hello", new String(captured.toByteArray(), java.nio.charset.StandardCharsets.UTF_8));
        assertFalse(cpu.carryFlag());
    }

    @Test public void darwinGetPidReturnsConfiguredProcessId() {
        DarwinSyscallBridge bridge = new DarwinSyscallBridge((fd, bytes) -> bytes.length, 4321);
        byte[] code = words(
                0xd2800290, // movz x16, #20 (getpid)
                0xd4001001, // svc #0x80
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x1000, 0x1000);
        memory.put(0x1000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, bridge);
        cpu.run(0x1000, 10);
        assertEquals(4321, cpu.register(0));
        assertFalse(cpu.carryFlag());
    }

    @Test public void darwinExitHaltsInterpreter() {
        DarwinSyscallBridge bridge = new DarwinSyscallBridge((fd, bytes) -> bytes.length, 1);
        byte[] code = words(
                0xd28000e0, // movz x0, #7 (exit status)
                0xd2800030, // movz x16, #1 (exit)
                0xd4001001, // svc #0x80
                0xd2800c60, // movz x0, #99 (must not run)
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x1000, 0x1000);
        memory.put(0x1000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, bridge);
        AArch64Cpu.RunResult result = cpu.run(0x1000, 10);
        assertTrue(result.halted);
        assertEquals(7, result.x0);
        assertTrue(bridge.hasExited());
        assertEquals(7, bridge.exitStatus());
        assertEquals(3, result.instructions);
    }

    @Test public void darwinMmapCreatesReadWriteAnonymousPageAndMprotectCanMakeItExecutable() {
        DarwinSyscallBridge bridge = new DarwinSyscallBridge((fd, bytes) -> bytes.length, 1);
        DyldRuntime.LoadedImage image = cpuTestImage();
        AArch64Cpu cpu = AArch64Cpu.forImage(image, bridge);

        cpu.setRegister(0, 0); // addr hint
        cpu.setRegister(1, 4096);
        cpu.setRegister(2, DarwinSyscallBridge.PROT_READ | DarwinSyscallBridge.PROT_WRITE);
        cpu.setRegister(3, DarwinSyscallBridge.MAP_PRIVATE | DarwinSyscallBridge.MAP_ANON);
        cpu.setRegister(4, -1);
        cpu.setRegister(5, 0);
        cpu.setRegister(16, DarwinSyscallBridge.SYS_MMAP);
        long address = bridge.handleSvc(cpu, DarwinSyscallBridge.DARWIN_SVC);
        assertFalse(cpu.carryFlag());
        assertTrue(address > 0);
        cpu.memory.write(address, 4, 0xd65f03c0L);
        assertEquals(0xd65f03c0L, cpu.memory.read(address, 4));
        try {
            cpu.memory.fetch32(address);
            fail("RW anonymous page must not be executable");
        } catch (IllegalStateException expected) {
            assertTrue(expected.getMessage().contains("non-executable"));
        }

        cpu.setRegister(0, address);
        cpu.setRegister(1, 4096);
        cpu.setRegister(2, DarwinSyscallBridge.PROT_READ | DarwinSyscallBridge.PROT_EXEC);
        cpu.setRegister(16, DarwinSyscallBridge.SYS_MPROTECT);
        assertEquals(0, bridge.handleSvc(cpu, DarwinSyscallBridge.DARWIN_SVC));
        assertEquals(0xd65f03c0, cpu.memory.fetch32(address));

        cpu.setRegister(0, address);
        cpu.setRegister(1, 4096);
        cpu.setRegister(16, DarwinSyscallBridge.SYS_MUNMAP);
        assertEquals(0, bridge.handleSvc(cpu, DarwinSyscallBridge.DARWIN_SVC));
        try {
            cpu.memory.read(address, 4);
            fail("unmapped page must no longer be readable");
        } catch (IllegalStateException expected) {
            assertTrue(expected.getMessage().contains("outside mapped"));
        }
    }

    @Test public void darwinMmapRejectsWritableExecutablePages() {
        DarwinSyscallBridge bridge = new DarwinSyscallBridge((fd, bytes) -> bytes.length, 1);
        AArch64Cpu cpu = AArch64Cpu.forImage(cpuTestImage(), bridge);
        cpu.setRegister(0, 0);
        cpu.setRegister(1, 4096);
        cpu.setRegister(2, 7);
        cpu.setRegister(3, DarwinSyscallBridge.MAP_PRIVATE | DarwinSyscallBridge.MAP_ANON);
        cpu.setRegister(4, -1);
        cpu.setRegister(5, 0);
        cpu.setRegister(16, DarwinSyscallBridge.SYS_MMAP);
        assertEquals(DarwinSyscallBridge.EINVAL, bridge.handleSvc(cpu, DarwinSyscallBridge.DARWIN_SVC));
        assertTrue(cpu.carryFlag());
    }

    private static DyldRuntime.LoadedImage cpuTestImage() {
        DyldRuntime.Segment text = new DyldRuntime.Segment("__TEXT", 0x1000,
                0x1000, 0, 0x1000, 5, 5);
        text.mappedAddress = 0x1000;
        text.bytes = new byte[0x1000];
        return new DyldRuntime.LoadedImage(
                java.util.Collections.singletonList(text),
                java.util.Collections.<DyldRuntime.Section>emptyList(),
                java.util.Collections.<String>emptyList(), null, 0x1000, 0, false);
    }

    @Test public void darwinWriteRejectsInvalidFileDescriptorAndSetsCarry() {
        DarwinSyscallBridge bridge = new DarwinSyscallBridge((fd, bytes) -> bytes.length, 1);
        byte[] code = words(
                0xd2800060, // movz x0, #3 (unsupported descriptor)
                0xd2800090, // movz x16, #4
                0xd4001001, // svc #0x80
                0xd65f03c0
        );
        TestMemory memory = new TestMemory(0x1000, 0x1000);
        memory.put(0x1000, code);
        AArch64Cpu cpu = new AArch64Cpu(memory, bridge);
        cpu.run(0x1000, 10);
        assertEquals(DarwinSyscallBridge.EBADF, cpu.register(0));
        assertTrue(cpu.carryFlag());
    }

    @Test public void trapsUnsupportedInstructionInsteadOfSkippingIt() {
        TestMemory memory = new TestMemory(0x4000, 0x1000);
        memory.put(0x4000, words(0xffffffff));
        AArch64Cpu cpu = new AArch64Cpu(memory, null);
        try {
            cpu.run(0x4000, 2);
            fail("unsupported instruction should trap");
        } catch (IllegalStateException expected) {
            assertTrue(expected.getMessage().contains("unsupported AArch64 opcode"));
        }
    }

    @Test public void enforcesImageExecuteAndWritePermissions() {
        DyldRuntime.Segment text = new DyldRuntime.Segment("__TEXT", 0x1000, 0x1000, 0, 0x1000, 5, 5);
        text.mappedAddress = 0x1000;
        text.bytes = words(0xd65f03c0);
        DyldRuntime.Segment data = new DyldRuntime.Segment("__DATA_CONST", 0x2000, 0x1000, 0, 0x1000, 1, 1);
        data.mappedAddress = 0x2000;
        data.bytes = new byte[0x1000];
        DyldRuntime.LoadedImage image = new DyldRuntime.LoadedImage(
                Arrays.asList(text, data), java.util.Collections.<DyldRuntime.Section>emptyList(),
                java.util.Collections.<String>emptyList(), null, 0x1000, 0, false);
        AArch64Cpu cpu = AArch64Cpu.forImage(image, null);
        try {
            cpu.memory.write(0x2000, 8, 1);
            fail("read-only segment should reject writes");
        } catch (IllegalStateException expected) {
            assertTrue(expected.getMessage().contains("non-writable"));
        }
        try {
            cpu.memory.fetch32(0x2000);
            fail("non-executable segment should reject instruction fetch");
        } catch (IllegalStateException expected) {
            assertTrue(expected.getMessage().contains("non-executable"));
        }
    }

    private static byte[] words(int... values) {
        byte[] bytes = new byte[values.length * 4];
        for (int i = 0; i < values.length; i++) {
            for (int j = 0; j < 4; j++) bytes[i * 4 + j] = (byte) (values[i] >>> (8 * j));
        }
        return bytes;
    }

    private static final class TestMemory implements AArch64Cpu.Memory {
        private final long base;
        private final byte[] bytes;
        TestMemory(long base, int size) { this.base = base; bytes = new byte[size]; }
        void put(long address, byte[] input) {
            System.arraycopy(input, 0, bytes, (int) (address - base), input.length);
        }
        @Override public long read(long address, int width) {
            long off = address - base;
            if (off < 0 || off > bytes.length || width > bytes.length - off)
                throw new IllegalStateException("memory read out of range");
            long value = 0;
            for (int i=0;i<width;i++) value |= (bytes[(int)off+i]&255L) << (8*i);
            return value;
        }
        @Override public void write(long address, int width, long value) {
            long off = address - base;
            if (off < 0 || off > bytes.length || width > bytes.length - off)
                throw new IllegalStateException("memory write out of range");
            for (int i=0;i<width;i++) bytes[(int)off+i]=(byte)(value >>> (8*i));
        }
        @Override public AArch64Cpu.Vector128 read128(long address) {
            return new AArch64Cpu.Vector128(read(address, 8), read(address + 8, 8));
        }
        @Override public void write128(long address, AArch64Cpu.Vector128 value) {
            write(address, 8, value.low);
            write(address + 8, 8, value.high);
        }
        @Override public int fetch32(long address) { return (int)read(address,4); }
    }
}
