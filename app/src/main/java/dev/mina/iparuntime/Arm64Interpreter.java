package dev.mina.iparuntime;

/**
 * Small, bounded AArch64 interpreter prototype.
 *
 * This is deliberately not a complete ARMv8-A CPU. It implements a small
 * integer/control-flow subset needed for bring-up and rejects unknown opcodes.
 * Memory permissions and mapping are delegated to the Memory implementation.
 */
final class Arm64Interpreter {
    static final long DEFAULT_STEP_LIMIT = 1_000_000L;

    interface Memory {
        int read8(long address);
        int read16(long address);
        int read32(long address);
        long read64(long address);
        void write8(long address, int value);
        void write16(long address, int value);
        void write32(long address, int value);
        void write64(long address, long value);
        default int fetch32(long address) { return read32(address); }
    }

    interface HostCall {
        /** Return true when the host handled the branch target. */
        boolean invoke(long target, Arm64Interpreter cpu);
    }

    static final class Result {
        final long pc;
        final long steps;
        final boolean returned;
        Result(long pc, long steps, boolean returned) {
            this.pc = pc; this.steps = steps; this.returned = returned;
        }
    }

    private final Memory memory;
    private final long[] x = new long[31];
    private long sp, pc, steps;
    private boolean n, z, c, v;
    private final HostCall hostCall;

    Arm64Interpreter(Memory memory, long entryPoint, HostCall hostCall) {
        if (memory == null) throw new IllegalArgumentException("memory is required");
        if ((entryPoint & 3L) != 0) throw new IllegalArgumentException("AArch64 entry point must be 4-byte aligned");
        this.memory = memory;
        this.pc = entryPoint;
        this.hostCall = hostCall;
    }

    long register(int index) {
        if (index < 0 || index > 31) throw new IllegalArgumentException("register index out of range");
        return index == 31 ? 0 : x[index];
    }
    void setRegister(int index, long value) {
        if (index < 0 || index > 31) throw new IllegalArgumentException("register index out of range");
        if (index != 31) x[index] = value;
    }
    long stackPointer() { return sp; }
    void setStackPointer(long value) { sp = value; }
    long programCounter() { return pc; }
    long steps() { return steps; }

    Result run(long stepLimit) {
        if (stepLimit < 1 || stepLimit > 100_000_000L)
            throw new IllegalArgumentException("step limit must be between 1 and 100000000");
        long startSteps = steps;
        while (steps - startSteps < stepLimit) {
            int instruction = memory.fetch32(pc);
            long current = pc;
            pc += 4;
            steps++;
            if (execute(instruction, current)) return new Result(pc, steps, true);
        }
        throw new IllegalStateException("AArch64 instruction budget exhausted at 0x" + Long.toHexString(pc));
    }

    private boolean execute(int insn, long at) {
        if (insn == 0xD503201F) return false; // NOP

        // RET Xn
        if ((insn & 0xFFFFFC1F) == 0xD65F0000) {
            long target = readReg((insn >>> 5) & 31, true);
            if (target == 0) return true;
            if (hostCall != null && hostCall.invoke(target, this)) return false;
            pc = target;
            return false;
        }
        // BR / BLR Xn
        if ((insn & 0xFFFFFC1F) == 0xD61F0000 || (insn & 0xFFFFFC1F) == 0xD63F0000) {
            boolean link = (insn & 0x00200000) != 0;
            int rn = (insn >>> 5) & 31;
            long target = readReg(rn, false);
            if (link) x[30] = pc;
            if (hostCall != null && hostCall.invoke(target, this)) return false;
            pc = target;
            return false;
        }

        // B / BL immediate
        if ((insn & 0x7C000000) == 0x14000000) {
            long displacement = signExtend(insn & 0x03FFFFFFL, 26) << 2;
            if ((insn & 0x80000000) != 0) x[30] = pc;
            pc = at + displacement;
            return false;
        }

        // B.cond
        if ((insn & 0xFF000010) == 0x54000000) {
            int condition = insn & 15;
            if (conditionHolds(condition)) pc = at + (signExtend((insn >>> 5) & 0x7FFFFL, 19) << 2);
            return false;
        }

        // CBZ / CBNZ Wt/Xt
        if ((insn & 0x7E000000) == 0x34000000) {
            boolean sf = (insn & 0x80000000) != 0;
            boolean nonzero = (insn & 0x01000000) != 0;
            int rt = insn & 31;
            long value = readReg(rt, sf);
            if ((value == 0) != nonzero)
                pc = at + (signExtend((insn >>> 5) & 0x7FFFFL, 19) << 2);
            return false;
        }

        // ADR / ADRP
        if ((insn & 0x9F000000) == 0x10000000 || (insn & 0x9F000000) == 0x90000000) {
            boolean page = (insn & 0x80000000) != 0;
            long imm = ((long)((insn >>> 5) & 0x7FFFF) << 2) | ((insn >>> 29) & 3);
            imm = signExtend(imm, 21);
            long base = page ? (at & ~0xFFFL) : at;
            x[insn & 31] = page ? base + (imm << 12) : base + imm;
            return false;
        }

        // ADD/SUB (immediate), 32- and 64-bit forms
        if ((insn & 0x1F000000) == 0x11000000) {
            boolean sf = (insn & 0x80000000) != 0;
            boolean subtract = (insn & 0x40000000) != 0;
            boolean setFlags = (insn & 0x20000000) != 0;
            boolean useSp = ((insn >>> 5) & 31) == 31;
            int rd = insn & 31, rn = (insn >>> 5) & 31;
            long immediate = (insn >>> 10) & 0xFFF;
            if ((insn & (1 << 22)) != 0) immediate <<= 12;
            long left = readReg(rn, sf);
            long result = subtract ? left - immediate : left + immediate;
            if (!sf) result &= 0xFFFFFFFFL;
            if (setFlags) updateAddSubFlags(left, immediate, result, sf, subtract);
            if (rd == 31 && !setFlags) sp = result;
            else if (rd != 31) x[rd] = result;
            return false;
        }

        // MOVZ / MOVK (wide immediate)
        if ((insn & 0x1F800000) == 0x12800000) {
            boolean sf = (insn & 0x80000000) != 0;
            boolean keep = (insn & 0x60000000) == 0x60000000;
            int rd = insn & 31;
            int shift = ((insn >>> 21) & 3) * 16;
            long imm = ((long)((insn >>> 5) & 0xFFFF)) << shift;
            long value;
            if (keep) {
                long mask = 0xFFFFL << shift;
                value = (readReg(rd, sf) & ~mask) | imm;
            } else value = imm;
            if (!sf) value &= 0xFFFFFFFFL;
            if (rd != 31) x[rd] = value;
            return false;
        }

        // Unsigned-immediate integer LDR/STR (B/H/W/X)
        if ((insn & 0x3B000000) == 0x39000000) {
            int size = 1 << ((insn >>> 30) & 3);
            int opc = (insn >>> 22) & 3;
            if (opc > 1) throw unsupported(insn, at, "SIMD/PRFM load-store form");
            int rn = (insn >>> 5) & 31, rt = insn & 31;
            long address = readReg(rn, true) + (((insn >>> 10) & 0xFFF) * size);
            boolean load = opc == 1;
            if (size == 8) {
                if (load) writeReg(rt, memory.read64(address));
                else memory.write64(address, readReg(rt, true));
            } else if (size == 4) {
                if (load) writeReg(rt, memory.read32(address) & 0xFFFFFFFFL);
                else memory.write32(address, (int) readReg(rt, false));
            } else if (size == 2 || size == 1) {
                if (load) {
                    int value = size == 1 ? memory.read8(address) : memory.read16(address);
                    writeReg(rt, value);
                } else {
                    if (size == 1) memory.write8(address, (int) readReg(rt, false));
                    else memory.write16(address, (int) readReg(rt, false));
                }
            }
            return false;
        }

        throw unsupported(insn, at, "unknown or unimplemented opcode");
    }

    private long readReg(int index, boolean allowSp) {
        if (index == 31) return allowSp ? sp : 0;
        return x[index];
    }
    private void writeReg(int index, long value) {
        if (index != 31) x[index] = value;
    }
    private void updateAddSubFlags(long a, long b, long result, boolean sf, boolean subtract) {
        int bits = sf ? 64 : 32;
        long mask = sf ? -1L : 0xFFFFFFFFL;
        long aa = a & mask, bb = b & mask, rr = result & mask;
        n = ((rr >>> (bits - 1)) & 1) != 0;
        z = rr == 0;
        if (subtract) {
            c = Long.compareUnsigned(aa, bb) >= 0;
            v = (((aa ^ bb) & (aa ^ rr)) >>> (bits - 1) & 1) != 0;
        } else {
            c = Long.compareUnsigned(rr, aa) < 0;
            v = (((~(aa ^ bb)) & (aa ^ rr)) >>> (bits - 1) & 1) != 0;
        }
    }
    private boolean conditionHolds(int cond) {
        switch (cond) {
            case 0: return z;
            case 1: return !z;
            case 2: return c;
            case 3: return !c;
            case 4: return n;
            case 5: return !n;
            case 6: return v;
            case 7: return !v;
            case 8: return c && !z;
            case 9: return !c || z;
            case 10: return n == v;
            case 11: return n != v;
            case 12: return !z && n == v;
            case 13: return z || n != v;
            case 14: return true;
            default: return false;
        }
    }
    private static long signExtend(long value, int bits) {
        return (value << (64 - bits)) >> (64 - bits);
    }
    private static UnsupportedOperationException unsupported(int insn, long at, String reason) {
        return new UnsupportedOperationException(reason + " 0x" + Integer.toHexString(insn)
                + " at 0x" + Long.toHexString(at));
    }
}
