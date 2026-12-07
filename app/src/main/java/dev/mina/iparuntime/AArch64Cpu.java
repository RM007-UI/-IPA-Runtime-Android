package dev.mina.iparuntime;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Small, bounded AArch64 interpreter for test programs and future iOS runtime
 * work. It executes a documented subset of A64 instructions; unsupported
 * opcodes trap instead of being guessed or silently skipped.
 *
 * This is an interpreter, not a JIT. It does not by itself provide Darwin
 * syscalls, dyld shared-cache services, PAC, or Apple's framework APIs.
 */
final class AArch64Cpu {
    private static final long DEFAULT_STACK_BASE = 0x00007fff00000000L;
    private static final int DEFAULT_STACK_SIZE = 1024 * 1024;
    private static final long DEFAULT_MAX_STEPS = 10_000_000L;

    interface Memory {
        long read(long address, int width);
        void write(long address, int width, long value);
        Vector128 read128(long address);
        void write128(long address, Vector128 value);
        int fetch32(long address);
    }

    interface VirtualMemory extends Memory {
        long mapAnonymous(long addressHint, long size, int protection);
        boolean unmapAnonymous(long address, long size);
        boolean protectAnonymous(long address, long size, int protection);
    }

    interface HostCalls {
        long handleSvc(AArch64Cpu cpu, int immediate);
    }

    static final class Vector128 {
        final long low, high;
        Vector128(long low, long high) { this.low = low; this.high = high; }
    }

    static final class RunResult {
        final long instructions;
        final long pc;
        final long x0;
        final boolean halted;

        RunResult(long instructions, long pc, long x0, boolean halted) {
            this.instructions = instructions;
            this.pc = pc;
            this.x0 = x0;
            this.halted = halted;
        }
    }

    final Memory memory;
    private final HostCalls hostCalls;
    private final long[] x = new long[31];
    private final long[] vectorLow = new long[32];
    private final long[] vectorHigh = new long[32];
    private long sp;
    private long pc;
    private long instructions;
    private boolean n, z, c, v;
    private boolean halted;

    AArch64Cpu(Memory memory, HostCalls hostCalls) {
        if (memory == null) throw new IllegalArgumentException("CPU memory is required");
        this.memory = memory;
        this.hostCalls = hostCalls;
    }

    static AArch64Cpu forImage(DyldRuntime.LoadedImage image, HostCalls hostCalls) {
        return forImage(image, hostCalls, DEFAULT_STACK_SIZE);
    }

    static AArch64Cpu forImage(DyldRuntime.LoadedImage image, HostCalls hostCalls, int stackSize) {
        if (image == null) throw new IllegalArgumentException("loaded image is required");
        return forImages(Collections.singletonList(image), hostCalls, stackSize);
    }

    static AArch64Cpu forImages(List<DyldRuntime.LoadedImage> images, HostCalls hostCalls) {
        return forImages(images, hostCalls, DEFAULT_STACK_SIZE);
    }

    static AArch64Cpu forImages(List<DyldRuntime.LoadedImage> images,
                                HostCalls hostCalls, int stackSize) {
        if (images == null || images.isEmpty() || images.size() > 512)
            throw new IllegalArgumentException("one to 512 loaded images are required");
        for (DyldRuntime.LoadedImage image : images) {
            if (image == null) throw new IllegalArgumentException("loaded image list contains null");
        }
        if (stackSize < 64 * 1024 || stackSize > 64 * 1024 * 1024)
            throw new IllegalArgumentException("stack size must be between 64 KiB and 64 MiB");
        int aligned = (stackSize + 4095) & ~4095;
        ImageMemory memory = new ImageMemory(images, DEFAULT_STACK_BASE, aligned);
        AArch64Cpu cpu = new AArch64Cpu(memory, hostCalls);
        cpu.sp = memory.stackTop();
        return cpu;
    }

    long register(int index) {
        checkRegister(index);
        return x[index];
    }

    void setRegister(int index, long value) {
        checkRegister(index);
        x[index] = value;
    }

    long vectorLow(int index) { checkVector(index); return vectorLow[index]; }
    long vectorHigh(int index) { checkVector(index); return vectorHigh[index]; }
    void setVectorRegister(int index, long low, long high) {
        checkVector(index);
        vectorLow[index] = low;
        vectorHigh[index] = high;
    }

    long stackPointer() { return sp; }
    void setStackPointer(long value) {
        if ((value & 15L) != 0) throw new IllegalArgumentException("AArch64 SP must be 16-byte aligned");
        sp = value;
    }
    long programCounter() { return pc; }
    void setProgramCounter(long value) {
        if ((value & 3L) != 0) throw new IllegalArgumentException("AArch64 PC must be 4-byte aligned");
        pc = value;
        halted = false;
    }
    long instructionCount() { return instructions; }
    boolean isHalted() { return halted; }
    void haltFromHostCall() { halted = true; }
    void setCarryFlag(boolean value) { c = value; }
    long mapAnonymous(long addressHint, long size, int protection) {
        if (!(memory instanceof VirtualMemory))
            throw new IllegalStateException("current memory backend does not support anonymous mappings");
        return ((VirtualMemory) memory).mapAnonymous(addressHint, size, protection);
    }
    boolean unmapAnonymous(long address, long size) {
        return memory instanceof VirtualMemory
                && ((VirtualMemory) memory).unmapAnonymous(address, size);
    }
    boolean protectAnonymous(long address, long size, int protection) {
        return memory instanceof VirtualMemory
                && ((VirtualMemory) memory).protectAnonymous(address, size, protection);
    }
    boolean negativeFlag() { return n; }
    boolean zeroFlag() { return z; }
    boolean carryFlag() { return c; }
    boolean overflowFlag() { return v; }

    RunResult run(long entryPoint, long maxInstructions) {
        if (maxInstructions <= 0 || maxInstructions > DEFAULT_MAX_STEPS)
            throw new IllegalArgumentException("instruction budget must be between 1 and 10,000,000");
        setProgramCounter(entryPoint);
        instructions = 0;
        while (!halted && instructions < maxInstructions) step();
        if (!halted) {
            throw new IllegalStateException("AArch64 instruction budget exhausted at 0x"
                    + Long.toHexString(pc));
        }
        return new RunResult(instructions, pc, x[0], true);
    }

    RunResult run(long entryPoint) {
        return run(entryPoint, DEFAULT_MAX_STEPS);
    }

    boolean step() {
        if (halted) return false;
        if ((pc & 3L) != 0) throw fault("unaligned instruction address");
        long instructionAddress = pc;
        int instruction = memory.fetch32(instructionAddress);
        pc = addAddress(pc, 4);
        instructions++;

        if (instruction == 0xd503201f) return true; // NOP
        if (executeBranchRegister(instruction, instructionAddress)) return !halted;
        if (executeBranchImmediate(instruction, instructionAddress)) return !halted;
        if (executeAdr(instruction, instructionAddress)) return true;
        if (executeLoadLiteral(instruction, instructionAddress)) return true;
        if (executeMoveWide(instruction)) return true;
        if (executeAddSubImmediate(instruction)) return true;
        if (executeAddSubShifted(instruction)) return true;
        if (executeLogicalImmediate(instruction)) return true;
        if (executeLogicalShifted(instruction)) return true;
        if (executeConditionalSelect(instruction)) return true;
        if (executeScalarFpMove(instruction)) return true;
        if (executeScalarFpArithmetic(instruction)) return true;
        if (executeScalarFpLoadStore(instruction)) return true;
        if (executeMultiplyAdd(instruction)) return true;
        if (executeDivide(instruction)) return true;
        if (executeVectorInteger(instruction)) return true;
        if (executeVectorLoadStore(instruction)) return true;
        if (executeSystemRegister(instruction)) return true;
        if (executeLoadStoreUnsigned(instruction)) return true;
        if (executeLoadStoreUnscaled(instruction)) return true;
        if (executeLoadStoreRegisterOffset(instruction)) return true;
        if (executeLoadStorePair(instruction)) return true;
        if (executeBarrierOrBti(instruction)) return true;
        if (executeSvc(instruction)) return true;

        throw fault("unsupported AArch64 opcode 0x" + Integer.toHexString(instruction));
    }

    private boolean executeLoadLiteral(int insn, long instructionAddress) {
        if ((insn & 0x3b000000) != 0x18000000) return false;
        boolean vector = ((insn >>> 26) & 1) != 0;
        int opc = (insn >>> 30) & 3;
        int rt = insn & 31;
        long offset = signExtend((insn >>> 5) & 0x7ffffL, 19) << 2;
        long address = addAddress(instructionAddress, offset);

        if (vector) {
            switch (opc) {
                case 0: // LDR S literal
                    vectorLow[rt] = memory.read(address, 4) & 0xffffffffL;
                    vectorHigh[rt] = 0;
                    return true;
                case 1: // LDR D literal
                    vectorLow[rt] = memory.read(address, 8);
                    vectorHigh[rt] = 0;
                    return true;
                case 2: { // LDR Q literal
                    Vector128 value = memory.read128(address);
                    vectorLow[rt] = value.low;
                    vectorHigh[rt] = value.high;
                    return true;
                }
                default:
                    throw fault("reserved SIMD literal-load encoding");
            }
        }

        switch (opc) {
            case 0: // LDR W literal
                writeReg(rt, memory.read(address, 4), 32, false);
                return true;
            case 1: // LDR X literal
                writeReg(rt, memory.read(address, 8), 64, false);
                return true;
            case 2: // LDRSW literal
                writeReg(rt, signExtend(memory.read(address, 4), 32), 64, false);
                return true;
            case 3: // PRFM literal is a non-faulting performance hint in this model
                return true;
            default:
                throw fault("unsupported literal-load operation");
        }
    }

    private boolean executeMoveWide(int insn) {
        int kind = insn & 0x7f800000;
        if (kind != 0x12800000 && kind != 0x52800000 && kind != 0x72800000) return false;
        boolean is64 = (insn & 0x80000000) != 0;
        int width = is64 ? 64 : 32;
        int hw = (insn >>> 21) & 3;
        if ((!is64 && hw > 1) || hw * 16 >= width)
            throw fault("invalid MOV wide halfword");
        int rd = insn & 31;
        long immediate = (insn >>> 5) & 0xffffL;
        int shift = hw * 16;
        long mask = widthMask(width);
        long value;
        if (kind == 0x12800000) { // MOVN
            value = (~(immediate << shift)) & mask;
        } else if (kind == 0x52800000) { // MOVZ
            value = (immediate << shift) & mask;
        } else { // MOVK
            long old = readReg(rd, width, false);
            long halfMask = 0xffffL << shift;
            value = (old & ~halfMask) | (immediate << shift);
            value &= mask;
        }
        writeReg(rd, value, width, false);
        return true;
    }

    private boolean executeAddSubImmediate(int insn) {
        if ((insn & 0x1f000000) != 0x11000000) return false;
        int width = (insn >>> 31) != 0 ? 64 : 32;
        boolean subtract = ((insn >>> 30) & 1) != 0;
        boolean setFlags = ((insn >>> 29) & 1) != 0;
        int rn = (insn >>> 5) & 31;
        int rd = insn & 31;
        long immediate = (insn >>> 10) & 0xfffL;
        if (((insn >>> 22) & 1) != 0) immediate <<= 12;
        long left = readReg(rn, width, true);
        long right = immediate & widthMask(width);
        long result = subtract ? left - right : left + right;
        result &= widthMask(width);
        if (setFlags) setAddSubFlags(left, right, result, width, subtract);
        writeReg(rd, result, width, !setFlags);
        return true;
    }

    private boolean executeAddSubShifted(int insn) {
        if ((insn & 0x1f200000) != 0x0b000000) return false;
        int width = (insn >>> 31) != 0 ? 64 : 32;
        boolean subtract = ((insn >>> 30) & 1) != 0;
        boolean setFlags = ((insn >>> 29) & 1) != 0;
        int rm = (insn >>> 16) & 31;
        int shiftType = (insn >>> 22) & 3;
        int shift = (insn >>> 10) & 0x3f;
        int rn = (insn >>> 5) & 31;
        int rd = insn & 31;
        if (shiftType == 3 || (width == 32 && shift >= 32) || shift >= width)
            throw fault("reserved ADD/SUB shifted-register encoding");
        long left = readReg(rn, width, false);
        long right = shiftValue(readReg(rm, width, false), shift, shiftType, width);
        long result = subtract ? left - right : left + right;
        result &= widthMask(width);
        if (setFlags) setAddSubFlags(left, right, result, width, subtract);
        writeReg(rd, result, width, false);
        return true;
    }

    private boolean executeLogicalImmediate(int insn) {
        if ((insn & 0x1f800000) != 0x12000000) return false;
        int width = (insn >>> 31) != 0 ? 64 : 32;
        int nBit = (insn >>> 22) & 1;
        if (width == 32 && nBit != 0) throw fault("invalid 32-bit logical immediate N bit");
        int immr = (insn >>> 16) & 0x3f;
        int imms = (insn >>> 10) & 0x3f;
        long immediate = decodeBitmaskImmediate(nBit, immr, imms, width);
        int opc = (insn >>> 29) & 3;
        int rn = (insn >>> 5) & 31;
        int rd = insn & 31;
        long left = readReg(rn, width, false);
        long result;
        switch (opc) {
            case 0: result = left & immediate; break; // AND
            case 1: result = left | immediate; break; // ORR
            case 2: result = left ^ immediate; break; // EOR
            case 3:
                result = left & immediate;             // ANDS
                n = (result & signBit(width)) != 0;
                z = (result & widthMask(width)) == 0;
                c = false;
                v = false;
                break;
            default: throw fault("invalid logical immediate operation");
        }
        writeReg(rd, result & widthMask(width), width, false);
        return true;
    }

    private static long decodeBitmaskImmediate(int n, int immr, int imms, int width) {
        int combined = (n << 6) | ((~imms) & 0x3f);
        int len = highestSetBit(combined);
        if (len < 1) throw new IllegalArgumentException("reserved logical bitmask immediate");
        int levels = (1 << len) - 1;
        int s = imms & levels;
        int r = immr & levels;
        if (s == levels) throw new IllegalArgumentException("reserved all-ones logical bitmask immediate");
        int elementSize = 1 << len;
        long elementMask = elementSize == 64 ? -1L : (1L << elementSize) - 1L;
        long element = s == 63 ? -1L : (1L << (s + 1)) - 1L;
        element &= elementMask;
        if (r != 0) element = ((element >>> r) | (element << (elementSize - r))) & elementMask;
        long result = 0;
        for (int bit = 0; bit < width; bit += elementSize) {
            result |= element << bit;
        }
        return result & widthMask(width);
    }

    private static int highestSetBit(int value) {
        if (value <= 0) return -1;
        return 31 - Integer.numberOfLeadingZeros(value);
    }

    private boolean executeLogicalShifted(int insn) {
        if ((insn & 0x1f000000) != 0x0a000000) return false;
        int width = (insn >>> 31) != 0 ? 64 : 32;
        int opc = (insn >>> 29) & 3;
        boolean invert = ((insn >>> 21) & 1) != 0;
        int rm = (insn >>> 16) & 31;
        int shiftType = (insn >>> 22) & 3;
        int shift = (insn >>> 10) & 0x3f;
        int rn = (insn >>> 5) & 31;
        int rd = insn & 31;
        if ((width == 32 && shift >= 32) || shift >= width)
            throw fault("invalid logical shift amount");
        long left = readReg(rn, width, false);
        long right = shiftValue(readReg(rm, width, false), shift, shiftType, width);
        if (invert) right = (~right) & widthMask(width);
        long result;
        switch (opc) {
            case 0: result = left & right; break;
            case 1: result = left | right; break;
            case 2: result = left ^ right; break;
            case 3: result = left & right; break; // ANDS/BICS
            default: throw fault("invalid logical operation");
        }
        result &= widthMask(width);
        if (opc == 3) {
            n = (result & signBit(width)) != 0;
            z = result == 0;
            c = false;
            v = false;
        }
        writeReg(rd, result, width, false);
        return true;
    }

    private boolean executeAdr(int insn, long instructionAddress) {
        int mask = insn & 0x9f000000;
        if (mask != 0x10000000 && mask != 0x90000000) return false;
        long immlo = (insn >>> 29) & 3L;
        long immhi = (insn >>> 5) & 0x7ffffL;
        long immediate = signExtend((immhi << 2) | immlo, 21);
        long base = mask == 0x90000000 ? instructionAddress & ~0xfffL : instructionAddress;
        if (mask == 0x90000000) immediate <<= 12;
        writeReg(insn & 31, addAddress(base, immediate), 64, false);
        return true;
    }

    private boolean executeBranchImmediate(int insn, long currentPc) {
        if ((insn & 0x7c000000) == 0x14000000) {
            long offset = signExtend(insn & 0x03ffffffL, 26) << 2;
            if ((insn & 0x80000000) != 0) x[30] = addAddress(currentPc, 4); // BL
            pc = addAddress(currentPc, offset);
            return true;
        }

        if ((insn & 0xff000010) == 0x54000000) { // B.cond
            int condition = insn & 15;
            if (conditionPassed(condition)) {
                long offset = signExtend((insn >>> 5) & 0x7ffffL, 19) << 2;
                pc = addAddress(currentPc, offset);
            }
            return true;
        }

        if ((insn & 0x7e000000) == 0x34000000) { // CBZ/CBNZ
            int width = (insn >>> 31) != 0 ? 64 : 32;
            boolean nonZero = ((insn >>> 24) & 1) != 0;
            long value = readReg(insn & 31, width, false);
            boolean shouldBranch = nonZero ? value != 0 : value == 0;
            if (shouldBranch) {
                long offset = signExtend((insn >>> 5) & 0x7ffffL, 19) << 2;
                pc = addAddress(currentPc, offset);
            }
            return true;
        }

        if ((insn & 0x7e000000) == 0x36000000) { // TBZ/TBNZ
            int bit = (((insn >>> 31) & 1) << 5) | ((insn >>> 19) & 31);
            int width = bit >= 32 ? 64 : 32;
            long value = readReg(insn & 31, width, false);
            boolean bitSet = ((value >>> bit) & 1L) != 0;
            boolean nonZero = ((insn >>> 24) & 1) != 0;
            if (bitSet == nonZero) {
                long offset = signExtend((insn >>> 5) & 0x3fffL, 14) << 2;
                pc = addAddress(currentPc, offset);
            }
            return true;
        }
        return false;
    }

    private boolean executeBranchRegister(int insn, long currentPc) {
        int operation = insn & 0xfffffc1f;
        if (operation != 0xd61f0000 && operation != 0xd63f0000 && operation != 0xd65f0000)
            return false;
        int rn = (insn >>> 5) & 31;
        long target = readReg(rn, 64, false);
        if (operation == 0xd63f0000) x[30] = addAddress(currentPc, 4); // BLR
        if (operation == 0xd65f0000 && target == 0) {
            halted = true; // zero return address is the interpreter's top-level return sentinel
        } else {
            if ((target & 3L) != 0) throw fault("branch target is not 4-byte aligned");
            pc = target;
        }
        return true;
    }

    private boolean executeConditionalSelect(int insn) {
        if ((insn & 0x1fe00000) != 0x1a800000) return false;
        int width = (insn >>> 31) != 0 ? 64 : 32;
        int rm = (insn >>> 16) & 31;
        int condition = (insn >>> 12) & 15;
        int op = (insn >>> 30) & 1;
        int o2 = (insn >>> 10) & 1;
        int rn = (insn >>> 5) & 31;
        int rd = insn & 31;
        long result;
        if (conditionPassed(condition)) {
            result = readReg(rn, width, false);
        } else {
            long other = readReg(rm, width, false);
            if (op == 0) result = o2 == 0 ? other : other + 1;
            else result = o2 == 0 ? ~other : -other;
        }
        writeReg(rd, result & widthMask(width), width, false);
        return true;
    }

    private boolean executeScalarFpMove(int insn) {
        int operation = insn & 0xfffffc00;
        int rn = (insn >>> 5) & 31;
        int rd = insn & 31;
        if (operation == 0x1e270000) { // FMOV Sd, Wn
            vectorLow[rd] = readReg(rn, 32, false) & 0xffffffffL;
            vectorHigh[rd] = 0;
            return true;
        }
        if (operation == 0x1e260000) { // FMOV Wd, Sn
            writeReg(rd, vectorLow[rn] & 0xffffffffL, 32, false);
            return true;
        }
        if (operation == 0x9e670000) { // FMOV Dd, Xn
            vectorLow[rd] = readReg(rn, 64, false);
            vectorHigh[rd] = 0;
            return true;
        }
        if (operation == 0x9e660000) { // FMOV Xd, Dn
            writeReg(rd, vectorLow[rn], 64, false);
            return true;
        }
        return false;
    }

    private boolean executeScalarFpArithmetic(int insn) {
        int operation = insn & 0x5f20fc00;
        if (operation != 0x1e202800 && operation != 0x1e203800
                && operation != 0x1e200800 && operation != 0x1e201800)
            return false;
        boolean isDouble = ((insn >>> 22) & 1) != 0;
        int rm = (insn >>> 16) & 31;
        int rn = (insn >>> 5) & 31;
        int rd = insn & 31;
        if (isDouble) {
            double left = Double.longBitsToDouble(vectorLow[rn]);
            double right = Double.longBitsToDouble(vectorLow[rm]);
            double result;
            if (operation == 0x1e202800) result = left + right;
            else if (operation == 0x1e203800) result = left - right;
            else if (operation == 0x1e200800) result = left * right;
            else result = left / right;
            vectorLow[rd] = Double.doubleToRawLongBits(result);
        } else {
            float left = Float.intBitsToFloat((int) vectorLow[rn]);
            float right = Float.intBitsToFloat((int) vectorLow[rm]);
            float result;
            if (operation == 0x1e202800) result = left + right;
            else if (operation == 0x1e203800) result = left - right;
            else if (operation == 0x1e200800) result = left * right;
            else result = left / right;
            vectorLow[rd] = Float.floatToRawIntBits(result) & 0xffffffffL;
        }
        vectorHigh[rd] = 0;
        return true;
    }

    private boolean executeScalarFpLoadStore(int insn) {
        int operation = insn & 0xffc00000;
        boolean isSingle;
        boolean load;
        if (operation == 0xbd000000) { isSingle = true; load = false; }
        else if (operation == 0xbd400000) { isSingle = true; load = true; }
        else if (operation == 0xfd000000) { isSingle = false; load = false; }
        else if (operation == 0xfd400000) { isSingle = false; load = true; }
        else return false;

        int width = isSingle ? 4 : 8;
        int rn = (insn >>> 5) & 31;
        int vt = insn & 31;
        long offset = ((insn >>> 10) & 0xfffL) * width;
        long address = addAddress(readReg(rn, 64, true), offset);
        if (load) {
            vectorLow[vt] = memory.read(address, width) & (isSingle ? 0xffffffffL : -1L);
            vectorHigh[vt] = 0;
        } else {
            memory.write(address, width, vectorLow[vt]);
        }
        return true;
    }

    private boolean executeMultiplyAdd(int insn) {
        if ((insn & 0x1f000000) != 0x1b000000) return false;
        int width = (insn >>> 31) != 0 ? 64 : 32;
        int rm = (insn >>> 16) & 31;
        int ra = (insn >>> 10) & 31;
        int rn = (insn >>> 5) & 31;
        int rd = insn & 31;
        boolean subtract = ((insn >>> 15) & 1) != 0;
        long product = readReg(rn, width, false) * readReg(rm, width, false);
        long accumulator = readReg(ra, width, false);
        long result = subtract ? accumulator - product : accumulator + product;
        writeReg(rd, result & widthMask(width), width, false);
        return true;
    }

    private boolean executeDivide(int insn) {
        int operation = insn & 0x7fe0fc00;
        boolean signed;
        if (operation == 0x1ac00800) signed = false;       // UDIV
        else if (operation == 0x1ac00c00) signed = true;  // SDIV
        else return false;
        int width = (insn >>> 31) != 0 ? 64 : 32;
        int rm = (insn >>> 16) & 31;
        int rn = (insn >>> 5) & 31;
        int rd = insn & 31;
        long numerator = readReg(rn, width, false);
        long denominator = readReg(rm, width, false);
        long result;
        if (denominator == 0) {
            result = 0;
        } else if (signed) {
            long left = width == 32 ? (int) numerator : numerator;
            long right = width == 32 ? (int) denominator : denominator;
            result = left == Long.MIN_VALUE && right == -1 ? left : left / right;
        } else {
            result = width == 32
                    ? Long.divideUnsigned(numerator & 0xffffffffL, denominator & 0xffffffffL)
                    : Long.divideUnsigned(numerator, denominator);
        }
        writeReg(rd, result, width, false);
        return true;
    }

    private boolean executeSystemRegister(int insn) {
        if ((insn & 0xffffffe0) == 0xd53b4200) { // MRS Xt, NZCV
            long flags = (n ? 1L << 31 : 0) | (z ? 1L << 30 : 0)
                    | (c ? 1L << 29 : 0) | (v ? 1L << 28 : 0);
            writeReg(insn & 31, flags, 64, false);
            return true;
        }
        if ((insn & 0xffffffe0) == 0xd51b4200) { // MSR NZCV, Xt
            long flags = readReg(insn & 31, 64, false);
            n = (flags & (1L << 31)) != 0;
            z = (flags & (1L << 30)) != 0;
            c = (flags & (1L << 29)) != 0;
            v = (flags & (1L << 28)) != 0;
            return true;
        }
        return false;
    }

    private boolean executeLoadStoreUnscaled(int insn) {
        if ((insn & 0x04000000) != 0 || (insn & 0x3b200000) != 0x38000000) return false;
        int bytes = 1 << ((insn >>> 30) & 3);
        int opc = (insn >>> 22) & 3;
        int mode = (insn >>> 10) & 3;
        if (mode == 2) throw fault("unprivileged load/store is not implemented");
        int rn = (insn >>> 5) & 31;
        int rt = insn & 31;
        long immediate = signExtend((insn >>> 12) & 0x1ff, 9);
        long base = readReg(rn, 64, true);
        long address = mode == 1 ? base : addAddress(base, immediate);
        transferMemory(rt, address, bytes, opc);
        if (mode == 1 || mode == 3) writeReg(rn, addAddress(base, immediate), 64, true);
        return true;
    }

    private boolean executeLoadStoreRegisterOffset(int insn) {
        if ((insn & 0x04000000) != 0 || (insn & 0x3b200c00) != 0x38200800) return false;
        int bytes = 1 << ((insn >>> 30) & 3);
        int opc = (insn >>> 22) & 3;
        int rm = (insn >>> 16) & 31;
        int option = (insn >>> 13) & 7;
        boolean scaled = ((insn >>> 12) & 1) != 0;
        int rn = (insn >>> 5) & 31;
        int rt = insn & 31;
        long index;
        switch (option) {
            case 2: index = readReg(rm, 32, false); break; // UXTW
            case 3: index = readReg(rm, 64, false); break; // UXTX/LSL
            case 6: index = signExtend(readReg(rm, 32, false), 32); break; // SXTW
            case 7: index = readReg(rm, 64, false); break; // SXTX
            default: throw fault("unsupported register-offset extension");
        }
        if (scaled) index <<= Integer.numberOfTrailingZeros(bytes);
        long address = addAddress(readReg(rn, 64, true), index);
        transferMemory(rt, address, bytes, opc);
        return true;
    }

    private void transferMemory(int rt, long address, int bytes, int opc) {
        if (opc == 0) {
            memory.write(address, bytes, readReg(rt, bytes == 8 ? 64 : 32, false));
        } else if (opc == 1) {
            writeReg(rt, memory.read(address, bytes), bytes == 8 ? 64 : 32, false);
        } else if (opc == 2 || opc == 3) {
            if (bytes == 8) throw fault("invalid signed 64-bit load encoding");
            long signed = signExtend(memory.read(address, bytes), bytes * 8);
            writeReg(rt, signed, opc == 2 ? 64 : 32, false);
        } else {
            throw fault("unsupported load/store operation");
        }
    }

    private boolean executeLoadStoreUnsigned(int insn) {
        if ((insn & 0x04000000) != 0 || (insn & 0x3b000000) != 0x39000000) return false;
        int sizeCode = (insn >>> 30) & 3;
        int bytes = 1 << sizeCode;
        int opc = (insn >>> 22) & 3;
        int rn = (insn >>> 5) & 31;
        int rt = insn & 31;
        long offset = ((insn >>> 10) & 0xfffL) * bytes;
        long base = readReg(rn, 64, true);
        long address = addAddress(base, offset);
        if (opc == 0) {
            memory.write(address, bytes, readReg(rt, bytes == 8 ? 64 : 32, false));
        } else if (opc == 1) {
            long value = memory.read(address, bytes);
            writeReg(rt, value, bytes == 8 ? 64 : 32, false);
        } else if (opc == 2 || opc == 3) {
            if (bytes == 8) throw fault("invalid signed 64-bit load encoding");
            long raw = memory.read(address, bytes);
            long signed = signExtend(raw, bytes * 8);
            writeReg(rt, signed, opc == 2 ? 64 : 32, false);
        } else {
            throw fault("unsupported load/store operation");
        }
        return true;
    }

    private boolean executeLoadStorePair(int insn) {
        if ((insn & 0x3a000000) != 0x28000000 || (insn & 0x04000000) != 0)
            return false; // GPR pair instructions only, not SIMD
        int opc = (insn >>> 30) & 3;
        int width;
        if (opc == 0) width = 32;
        else if (opc == 2) width = 64;
        else throw fault("unsupported LDP/STP element width");
        int bytes = width / 8;
        boolean load = ((insn >>> 22) & 1) != 0;
        int mode = (insn >>> 23) & 3;
        if (mode == 0) throw fault("non-temporal pair mode is not implemented");
        long immediate = signExtend((insn >>> 15) & 0x7f, 7) * bytes;
        int rt2 = (insn >>> 10) & 31;
        int rn = (insn >>> 5) & 31;
        int rt = insn & 31;
        long base = readReg(rn, 64, true);
        long address = mode == 1 ? base : addAddress(base, immediate); // post-index uses old base
        if (load) {
            writeReg(rt, memory.read(address, bytes), width, false);
            writeReg(rt2, memory.read(addAddress(address, bytes), bytes), width, false);
        } else {
            memory.write(address, bytes, readReg(rt, width, false));
            memory.write(addAddress(address, bytes), bytes, readReg(rt2, width, false));
        }
        if (mode == 1 || mode == 3) {
            long updated = addAddress(base, immediate);
            writeReg(rn, updated, 64, true);
        }
        return true;
    }

    private boolean executeBarrierOrBti(int insn) {
        // These ordering hints are inert in this single-threaded interpreter.
        if (insn == 0xd5033f9f || insn == 0xd5033fbf || insn == 0xd5033fdf
                || insn == 0xd503245f || insn == 0xd503249f || insn == 0xd50324df) {
            return true; // DSB, DMB, ISB, BTI c/j/jc
        }
        return false;
    }

    private boolean executeVectorLoadStore(int insn) {
        // Single-register LD1/ST1 without post-index writeback.
        if ((insn & 0xbf20fc00) == 0x0c007000 && ((insn >>> 16) & 31) == 0) {
            boolean load = (insn & (1 << 22)) != 0;
            boolean q = (insn & (1 << 30)) != 0;
            int rn = (insn >>> 5) & 31;
            int vt = insn & 31;
            long address = readReg(rn, 64, true);
            if (load) {
                vectorLow[vt] = memory.read(address, 8);
                vectorHigh[vt] = q ? memory.read(addAddress(address, 8), 8) : 0;
            } else {
                memory.write(address, 8, vectorLow[vt]);
                if (q) memory.write(addAddress(address, 8), 8, vectorHigh[vt]);
            }
            return true;
        }

        int operation = insn & 0xffc00000;
        boolean load;
        if (operation == 0x3dc00000) load = true;       // LDR Q
        else if (operation == 0x3d800000) load = false; // STR Q
        else return false;
        int rn = (insn >>> 5) & 31;
        int vt = insn & 31;
        long offset = ((insn >>> 10) & 0xfffL) * 16L;
        long address = addAddress(readReg(rn, 64, true), offset);
        if (load) {
            Vector128 value = memory.read128(address);
            vectorLow[vt] = value.low;
            vectorHigh[vt] = value.high;
        } else {
            memory.write128(address, new Vector128(vectorLow[vt], vectorHigh[vt]));
        }
        return true;
    }

    private boolean executeVectorInteger(int insn) {
        int operation = insn & 0xbf20fc00;
        boolean add = operation == 0x0e208400;
        boolean sub = operation == 0x2e208400;
        boolean mul = operation == 0x0e209c00;
        boolean cmeq = operation == 0x2e208c00;
        boolean and = operation == 0x0e201c00;
        boolean orr = operation == 0x0ea01c00;
        boolean eor = operation == 0x2e201c00;
        boolean neg = operation == 0x2e20b800;
        boolean not = operation == 0x2e205800;
        boolean abs = operation == 0x0e20b800;
        boolean shl = operation == 0x0f005400;
        boolean sshr = operation == 0x0f000400;
        boolean ushr = operation == 0x2f000400;
        boolean ext = operation == 0x2e002000;
        boolean rev64 = operation == 0x0e200800;
        boolean zip1 = operation == 0x0e003800;
        boolean uzp1 = operation == 0x0e001800;
        boolean trn1 = operation == 0x0e002800;
        boolean dupGpr = operation == 0x0e000c00;
        if (!add && !sub && !mul && !cmeq && !and && !orr && !eor
                && !neg && !not && !abs && !shl && !sshr && !ushr
                && !ext && !rev64 && !zip1 && !uzp1 && !trn1 && !dupGpr) return false;

        boolean q = ((insn >>> 30) & 1) != 0;
        int width = q ? 128 : 64;
        int vectorBytes = width / 8;
        int sizeCode = (insn >>> 22) & 3;
        int laneBits = 8 << sizeCode;
        int shiftAmount = 0;

        if (shl || sshr || ushr) {
            int imm7 = (insn >>> 16) & 0x7f;
            int topBit = 31 - Integer.numberOfLeadingZeros(imm7);
            if (topBit < 3 || topBit > 6) throw fault("invalid AdvSIMD shift immediate");
            laneBits = 1 << topBit;
            shiftAmount = shl ? imm7 - laneBits : 2 * laneBits - imm7;
            if (shiftAmount < 0 || shiftAmount > laneBits)
                throw fault("AdvSIMD shift amount is outside lane width");
        }
        if (laneBits > width) throw fault("SIMD lane width exceeds vector width");
        if (mul && laneBits == 64) throw fault("MUL vector does not define 64-bit lanes");
        if (cmeq && laneBits == 64 && !q)
            throw fault("CMEQ 64-bit scalar arrangement is not a vector arrangement");

        int rn = (insn >>> 5) & 31;
        int rm = (insn >>> 16) & 31;
        int rd = insn & 31;
        long outLow = 0, outHigh = 0;

        if (and || orr || eor || not) {
            long leftLow = vectorLow[rn];
            long low = not ? ~leftLow : and ? leftLow & vectorLow[rm]
                    : orr ? leftLow | vectorLow[rm] : leftLow ^ vectorLow[rm];
            outLow = low;
            if (q) {
                long leftHigh = vectorHigh[rn];
                outHigh = not ? ~leftHigh : and ? leftHigh & vectorHigh[rm]
                        : orr ? leftHigh | vectorHigh[rm] : leftHigh ^ vectorHigh[rm];
            }
        } else if (dupGpr) {
            long scalar = readReg(rn, laneBits == 64 ? 64 : 32, false);
            int laneCount = width / laneBits;
            for (int lane = 0; lane < laneCount; lane++) {
                long[] pair = writeLane(outLow, outHigh, lane, laneBits, scalar);
                outLow = pair[0];
                outHigh = pair[1];
            }
        } else if (ext) {
            int byteOffset = (insn >>> 11) & 15;
            if (byteOffset >= vectorBytes) throw fault("EXT byte offset exceeds vector width");
            for (int i = 0; i < vectorBytes; i++) {
                int source = byteOffset + i;
                int value = source < vectorBytes
                        ? readVectorByte(rn, source) : readVectorByte(rm, source - vectorBytes);
                long[] pair = writeLane(outLow, outHigh, i, 8, value);
                outLow = pair[0];
                outHigh = pair[1];
            }
        } else if (rev64) {
            int laneCount = width / laneBits;
            int lanesPerChunk = 64 / laneBits;
            if (lanesPerChunk < 1) throw fault("REV64 lane width exceeds 64 bits");
            for (int lane = 0; lane < laneCount; lane++) {
                int first = (lane / lanesPerChunk) * lanesPerChunk;
                int sourceLane = first + (lanesPerChunk - 1 - (lane - first));
                long[] pair = writeLane(outLow, outHigh, lane, laneBits,
                        readLane(rn, sourceLane, laneBits));
                outLow = pair[0];
                outHigh = pair[1];
            }
        } else if (zip1 || uzp1 || trn1) {
            int laneCount = width / laneBits;
            if (laneCount < 2 || (laneCount & 1) != 0)
                throw fault("vector permutation requires at least two lanes");
            int half = laneCount / 2;
            if (zip1) {
                for (int i = 0; i < half; i++) {
                    long[] a = writeLane(outLow, outHigh, 2 * i, laneBits, readLane(rn, i, laneBits));
                    outLow = a[0]; outHigh = a[1];
                    long[] b = writeLane(outLow, outHigh, 2 * i + 1, laneBits, readLane(rm, i, laneBits));
                    outLow = b[0]; outHigh = b[1];
                }
            } else if (uzp1) {
                for (int i = 0; i < half; i++) {
                    long[] a = writeLane(outLow, outHigh, i, laneBits, readLane(rn, 2 * i, laneBits));
                    outLow = a[0]; outHigh = a[1];
                    long[] b = writeLane(outLow, outHigh, half + i, laneBits, readLane(rm, 2 * i, laneBits));
                    outLow = b[0]; outHigh = b[1];
                }
            } else {
                for (int i = 0; i < half; i++) {
                    long[] a = writeLane(outLow, outHigh, 2 * i, laneBits, readLane(rn, 2 * i, laneBits));
                    outLow = a[0]; outHigh = a[1];
                    long[] b = writeLane(outLow, outHigh, 2 * i + 1, laneBits, readLane(rm, 2 * i, laneBits));
                    outLow = b[0]; outHigh = b[1];
                }
            }
        } else {
            int laneCount = width / laneBits;
            for (int lane = 0; lane < laneCount; lane++) {
                long left = readLane(rn, lane, laneBits);
                long right = readLane(rm, lane, laneBits);
                long value;
                if (add) value = left + right;
                else if (sub) value = left - right;
                else if (mul) value = left * right;
                else if (cmeq) value = left == right ? laneMask(laneBits) : 0;
                else if (neg) value = -left;
                else if (abs) {
                    long signed = signExtend(left, laneBits);
                    value = signed < 0 ? -signed : signed;
                } else if (shl) value = shiftAmount == laneBits ? 0 : left << shiftAmount;
                else if (sshr) {
                    long signed = signExtend(left, laneBits);
                    value = shiftAmount == laneBits ? (signed < 0 ? laneMask(laneBits) : 0)
                            : signed >> shiftAmount;
                } else if (ushr) value = shiftAmount == laneBits ? 0 : left >>> shiftAmount;
                else throw fault("unsupported AdvSIMD operation");
                if (laneBits < 64) value &= laneMask(laneBits);
                long[] pair = writeLane(outLow, outHigh, lane, laneBits, value);
                outLow = pair[0];
                outHigh = pair[1];
            }
        }

        vectorLow[rd] = outLow;
        vectorHigh[rd] = q ? outHigh : 0;
        return true;
    }

    private long laneMask(int laneBits) {
        return laneBits == 64 ? -1L : (1L << laneBits) - 1L;
    }

    private long[] writeLane(long low, long high, int lane, int laneBits, long value) {
        int bitOffset = lane * laneBits;
        int shift = bitOffset & 63;
        if (laneBits < 64) value &= laneMask(laneBits);
        if (bitOffset < 64) low |= value << shift;
        else high |= value << shift;
        return new long[] {low, high};
    }

    private int readVectorByte(int register, int index) {
        long source = index < 8 ? vectorLow[register] : vectorHigh[register];
        return (int) ((source >>> ((index & 7) * 8)) & 0xff);
    }

    private long readLane(int register, int lane, int laneBits) {
        int bitOffset = lane * laneBits;
        long source = bitOffset < 64 ? vectorLow[register] : vectorHigh[register];
        int shift = bitOffset & 63;
        long value = source >>> shift;
        return laneBits == 64 ? value : value & laneMask(laneBits);
    }

    private boolean executeSvc(int insn) {
        if ((insn & 0xffe0001f) != 0xd4000001) return false;
        int immediate = (insn >>> 5) & 0xffff;
        if (hostCalls == null) throw fault("SVC requires a registered Darwin/host-call bridge");
        x[0] = hostCalls.handleSvc(this, immediate);
        return true;
    }

    private long readReg(int index, int width, boolean spAllowed) {
        if (index == 31) return spAllowed ? sp & widthMask(width) : 0;
        return x[index] & widthMask(width);
    }

    private void writeReg(int index, long value, int width, boolean spAllowed) {
        value &= widthMask(width);
        if (index == 31) {
            if (spAllowed) sp = value;
            return; // XZR/WZR discards writes
        }
        x[index] = value;
    }

    private void setAddSubFlags(long left, long right, long result, int width, boolean subtract) {
        long mask = widthMask(width);
        long sign = signBit(width);
        left &= mask;
        right &= mask;
        result &= mask;
        n = (result & sign) != 0;
        z = result == 0;
        if (subtract) {
            c = Long.compareUnsigned(left, right) >= 0;
            v = ((left ^ right) & (left ^ result) & sign) != 0;
        } else {
            c = Long.compareUnsigned(result, left) < 0;
            v = ((~(left ^ right)) & (left ^ result) & sign) != 0;
        }
    }

    private boolean conditionPassed(int condition) {
        switch (condition & 15) {
            case 0: return z;                  // EQ
            case 1: return !z;                 // NE
            case 2: return c;                  // CS/HS
            case 3: return !c;                 // CC/LO
            case 4: return n;                  // MI
            case 5: return !n;                 // PL
            case 6: return v;                  // VS
            case 7: return !v;                 // VC
            case 8: return c && !z;             // HI
            case 9: return !c || z;             // LS
            case 10: return n == v;             // GE
            case 11: return n != v;             // LT
            case 12: return !z && n == v;       // GT
            case 13: return z || n != v;        // LE
            case 14: return true;               // AL
            default: return true;               // NV behaves as AL for A64
        }
    }

    private static long shiftValue(long value, int amount, int type, int width) {
        long mask = widthMask(width);
        value &= mask;
        if (amount == 0) return value;
        switch (type) {
            case 0: return (value << amount) & mask; // LSL
            case 1: return value >>> amount;         // LSR
            case 2: return signExtend(value, width) >> amount; // ASR
            case 3:
                int rotate = amount % width;
                return ((value >>> rotate) | (value << (width - rotate))) & mask;
            default: throw new IllegalArgumentException("invalid shift type");
        }
    }

    private static long widthMask(int width) {
        return width == 32 ? 0xffffffffL : -1L;
    }

    private static long signBit(int width) {
        return width == 32 ? 0x80000000L : Long.MIN_VALUE;
    }

    private static long signExtend(long value, int bits) {
        int shift = 64 - bits;
        return (value << shift) >> shift;
    }

    private static long addAddress(long left, long right) {
        try {
            return Math.addExact(left, right);
        } catch (ArithmeticException ex) {
            throw new IllegalStateException("AArch64 address arithmetic overflow", ex);
        }
    }

    private IllegalStateException fault(String message) {
        return new IllegalStateException(message + " at PC=0x" + Long.toHexString(pc - 4));
    }

    private static void checkVector(int index) {
        if (index < 0 || index >= 32) throw new IllegalArgumentException("vector register index must be v0-v31");
    }

    private static void checkRegister(int index) {
        if (index < 0 || index >= 31) throw new IllegalArgumentException("register index must be x0-x30");
    }

    private static final class ImageMemory implements VirtualMemory {
        private static final long PAGE_SIZE = 4096L;
        private static final long ANON_BASE = 0x0000700000000000L;
        private static final long MAX_SINGLE_ANON = 16L * 1024L * 1024L;
        private static final long MAX_TOTAL_ANON = 64L * 1024L * 1024L;

        private final List<DyldRuntime.LoadedImage> images;
        private final long stackBase;
        private final byte[] stack;
        private final List<AnonRegion> anonymous = new ArrayList<>();
        private long nextAnonAddress = ANON_BASE;
        private long anonymousBytes;

        ImageMemory(List<DyldRuntime.LoadedImage> images, long stackBase, int stackSize) {
            this.images = Collections.unmodifiableList(new ArrayList<>(images));
            this.stackBase = stackBase;
            this.stack = new byte[stackSize];
        }

        @Override public long mapAnonymous(long addressHint, long requestedSize, int protection) {
            validateProtection(protection);
            if (requestedSize <= 0 || requestedSize > MAX_SINGLE_ANON)
                throw new IllegalArgumentException("anonymous map size must be between 1 byte and 16 MiB");
            long size = alignPage(requestedSize);
            if (size > MAX_TOTAL_ANON - anonymousBytes)
                throw new IllegalArgumentException("anonymous mappings exceed 64 MiB total");
            long base = addressHint == 0 ? alignPage(nextAnonAddress) : addressHint;
            if ((base & (PAGE_SIZE - 1)) != 0 || base <= 0 || base > Long.MAX_VALUE - size)
                throw new IllegalArgumentException("invalid anonymous mapping address");
            if (overlapsExisting(base, size))
                throw new IllegalArgumentException("anonymous mapping overlaps existing memory");
            if (size > Integer.MAX_VALUE)
                throw new IllegalArgumentException("anonymous mapping is too large for this backend");
            AnonRegion region = new AnonRegion(base, size, protection);
            anonymous.add(region);
            anonymousBytes += size;
            if (addressHint == 0) nextAnonAddress = base + size + PAGE_SIZE;
            return base;
        }

        @Override public boolean unmapAnonymous(long address, long requestedSize) {
            if ((address & (PAGE_SIZE - 1)) != 0 || requestedSize <= 0) return false;
            long size;
            try { size = alignPage(requestedSize); }
            catch (RuntimeException ex) { return false; }
            for (int i = 0; i < anonymous.size(); i++) {
                AnonRegion region = anonymous.get(i);
                if (region.base == address && region.size == size) {
                    anonymous.remove(i);
                    anonymousBytes -= region.size;
                    return true;
                }
            }
            return false;
        }

        @Override public boolean protectAnonymous(long address, long requestedSize, int protection) {
            try { validateProtection(protection); }
            catch (RuntimeException ex) { return false; }
            if ((address & (PAGE_SIZE - 1)) != 0 || requestedSize <= 0) return false;
            long size;
            try { size = alignPage(requestedSize); }
            catch (RuntimeException ex) { return false; }
            for (AnonRegion region : anonymous) {
                if (region.base == address && region.size == size) {
                    region.protection = protection;
                    return true;
                }
            }
            return false;
        }

        private boolean overlapsExisting(long base, long size) {
            long end = base + size;
            long stackEnd = stackBase + stack.length;
            if (base < stackEnd && stackBase < end) return true;
            for (DyldRuntime.LoadedImage image : images) {
                for (DyldRuntime.Segment segment : image.segments) {
                    if (segment.bytes == null) continue;
                    long segEnd = segment.mappedAddress + segment.bytes.length;
                    if (base < segEnd && segment.mappedAddress < end) return true;
                }
            }
            for (AnonRegion region : anonymous) {
                long regionEnd = region.base + region.size;
                if (base < regionEnd && region.base < end) return true;
            }
            return false;
        }

        private static long alignPage(long size) {
            if (size <= 0 || size > Long.MAX_VALUE - (PAGE_SIZE - 1))
                throw new IllegalArgumentException("invalid mapping size");
            return (size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
        }

        private static void validateProtection(int protection) {
            if ((protection & ~7) != 0 || (protection & 6) == 6)
                throw new IllegalArgumentException("protection must be valid and may not be writable+executable");
        }

        long stackTop() { return stackBase + stack.length - 16; }

        @Override public long read(long address, int width) {
            checkWidth(width);
            long value = 0;
            for (int i = 0; i < width; i++) value |= (long) readByte(address + i) << (8 * i);
            return value;
        }

        @Override public void write(long address, int width, long value) {
            checkWidth(width);
            Area area = area(address, width);
            if ((area.protection & 2) == 0)
                throw new IllegalStateException("write to non-writable memory at 0x" + Long.toHexString(address));
            for (int i = 0; i < width; i++) writeByte(area, i, (byte) (value >>> (8 * i)));
        }

        @Override public Vector128 read128(long address) {
            Area area = area(address, 16);
            if ((area.protection & 1) == 0)
                throw new IllegalStateException("read from unreadable memory at 0x" + Long.toHexString(address));
            return new Vector128(readLong(area.bytes, area.offset), readLong(area.bytes, area.offset + 8));
        }

        @Override public void write128(long address, Vector128 value) {
            Area area = area(address, 16);
            if ((area.protection & 2) == 0)
                throw new IllegalStateException("write to non-writable memory at 0x" + Long.toHexString(address));
            writeLong(area.bytes, area.offset, value.low);
            writeLong(area.bytes, area.offset + 8, value.high);
        }

        @Override public int fetch32(long address) {
            Area area = area(address, 4);
            if ((area.protection & 4) == 0)
                throw new IllegalStateException("instruction fetch from non-executable memory at 0x" + Long.toHexString(address));
            return (int) read(address, 4);
        }

        private static long readLong(byte[] bytes, int offset) {
            long value = 0;
            for (int i = 7; i >= 0; i--) value = (value << 8) | (bytes[offset + i] & 255L);
            return value;
        }

        private static void writeLong(byte[] bytes, int offset, long value) {
            for (int i = 0; i < 8; i++) bytes[offset + i] = (byte) (value >>> (i * 8));
        }

        private int readByte(long address) {
            Area area = area(address, 1);
            if ((area.protection & 1) == 0)
                throw new IllegalStateException("read from unreadable memory at 0x" + Long.toHexString(address));
            return area.bytes[area.offset] & 255;
        }

        private void writeByte(Area area, int index, byte value) {
            area.bytes[area.offset + index] = value;
        }

        private Area area(long address, int width) {
            if (address >= stackBase && address <= stackBase + stack.length
                    && width <= stackBase + stack.length - address) {
                return new Area(stack, (int) (address - stackBase), 3, null);
            }
            for (AnonRegion region : anonymous) {
                long offset = address - region.base;
                if (offset >= 0 && offset <= region.bytes.length && width <= region.bytes.length - offset)
                    return new Area(region.bytes, (int) offset, region.protection, null);
            }
            for (DyldRuntime.LoadedImage image : images) {
                for (DyldRuntime.Segment segment : image.segments) {
                    if (segment.bytes == null) continue;
                    long offset = address - segment.mappedAddress;
                    if (offset >= 0 && offset <= segment.bytes.length && width <= segment.bytes.length - offset)
                        return new Area(segment.bytes, (int) offset, segment.initProt, segment);
                }
            }
            throw new IllegalStateException("memory access outside mapped image/stack/anonymous regions: 0x"
                    + Long.toHexString(address));
        }

        private static void checkWidth(int width) {
            if (width != 1 && width != 2 && width != 4 && width != 8)
                throw new IllegalArgumentException("memory width must be 1, 2, 4 or 8 bytes");
        }

        private static final class AnonRegion {
            final long base, size;
            final byte[] bytes;
            int protection;
            AnonRegion(long base, long size, int protection) {
                this.base = base;
                this.size = size;
                this.bytes = new byte[(int) size];
                this.protection = protection;
            }
        }

        private static final class Area {
            final byte[] bytes;
            final int offset;
            final int protection;
            final DyldRuntime.Segment segment;
            Area(byte[] bytes, int offset, int protection, DyldRuntime.Segment segment) {
                this.bytes = bytes;
                this.offset = offset;
                this.protection = protection;
                this.segment = segment;
            }
        }
    }
}
