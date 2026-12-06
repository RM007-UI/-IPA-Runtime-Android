package dev.mina.iparuntime;

/**
 * Minimal Darwin arm64 SVC bridge.
 *
 * Darwin arm64 uses SVC #0x80 with the syscall number in x16 and parameters in
 * x0-x7. This intentionally supports only write(4), getpid(20), and exit(1).
 * It does not expose host files, sockets, or arbitrary host system calls.
 */
final class DarwinSyscallBridge implements AArch64Cpu.HostCalls {
    static final int DARWIN_SVC = 0x80;
    static final long SYS_EXIT = 1;
    static final long SYS_WRITE = 4;
    static final long SYS_GETPID = 20;
    static final long SYS_MUNMAP = 73;
    static final long SYS_MPROTECT = 74;
    static final long SYS_MMAP = 197;

    static final int MAP_PRIVATE = 0x0002;
    static final int MAP_ANON = 0x1000;
    static final int PROT_READ = 0x01;
    static final int PROT_WRITE = 0x02;
    static final int PROT_EXEC = 0x04;

    static final int EPERM = 1;
    static final int EBADF = 9;
    static final int EFAULT = 14;
    static final int EINVAL = 22;
    static final int EIO = 5;
    static final int ENOMEM = 12;
    static final int ENOSYS = 78;

    private static final int MAX_WRITE_BYTES = 64 * 1024;

    interface OutputSink {
        /** Return the number of bytes accepted, in the range [0, bytes.length]. */
        int write(int fileDescriptor, byte[] bytes) throws Exception;
    }

    private final OutputSink output;
    private final long processId;
    private long exitStatus;
    private boolean exited;

    DarwinSyscallBridge(OutputSink output, long processId) {
        if (output == null) throw new IllegalArgumentException("output sink is required");
        if (processId <= 0) throw new IllegalArgumentException("process id must be positive");
        this.output = output;
        this.processId = processId;
    }

    @Override public long handleSvc(AArch64Cpu cpu, int immediate) {
        if (cpu == null) throw new IllegalArgumentException("CPU is required");
        cpu.setCarryFlag(false);
        if (immediate != DARWIN_SVC) return fail(cpu, ENOSYS);

        long syscall = cpu.register(16);
        switch ((int) syscall) {
            case (int) SYS_WRITE:
                return write(cpu);
            case (int) SYS_GETPID:
                return processId;
            case (int) SYS_MMAP:
                return mmap(cpu);
            case (int) SYS_MUNMAP:
                return munmap(cpu);
            case (int) SYS_MPROTECT:
                return mprotect(cpu);
            case (int) SYS_EXIT:
                exitStatus = cpu.register(0);
                exited = true;
                cpu.haltFromHostCall();
                return exitStatus;
            default:
                return fail(cpu, ENOSYS);
        }
    }

    long exitStatus() { return exitStatus; }
    boolean hasExited() { return exited; }

    private long mmap(AArch64Cpu cpu) {
        long addressHint = cpu.register(0);
        long size = cpu.register(1);
        long protection = cpu.register(2);
        long flags = cpu.register(3);
        long fd = cpu.register(4);
        long offset = cpu.register(5);
        // Only anonymous/private mappings at an allocator-chosen address are exposed.
        if (addressHint != 0 || flags != (MAP_PRIVATE | MAP_ANON) || fd != -1 || offset != 0
                || protection < 0 || protection > 7 || (protection & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC))
            return fail(cpu, EINVAL);
        try {
            return cpu.mapAnonymous(0, size, (int) protection);
        } catch (IllegalArgumentException ex) {
            return fail(cpu, EINVAL);
        } catch (IllegalStateException ex) {
            return fail(cpu, ENOMEM);
        } catch (OutOfMemoryError error) {
            return fail(cpu, ENOMEM);
        }
    }

    private long munmap(AArch64Cpu cpu) {
        long address = cpu.register(0);
        long size = cpu.register(1);
        if (!cpu.unmapAnonymous(address, size)) return fail(cpu, EINVAL);
        return 0;
    }

    private long mprotect(AArch64Cpu cpu) {
        long address = cpu.register(0);
        long size = cpu.register(1);
        long protection = cpu.register(2);
        if (protection < 0 || protection > 7
                || (protection & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC))
            return fail(cpu, EINVAL);
        if (!cpu.protectAnonymous(address, size, (int) protection)) return fail(cpu, EINVAL);
        return 0;
    }

    private long write(AArch64Cpu cpu) {
        long fdValue = cpu.register(0);
        long address = cpu.register(1);
        long count = cpu.register(2);
        if (fdValue != 1 && fdValue != 2) return fail(cpu, EBADF);
        if (count < 0 || count > MAX_WRITE_BYTES) return fail(cpu, EINVAL);
        if (count == 0) return 0;

        byte[] bytes = new byte[(int) count];
        try {
            for (int i = 0; i < bytes.length; i++) {
                long current = Math.addExact(address, (long) i);
                bytes[i] = (byte) cpu.memory.read(current, 1);
            }
        } catch (RuntimeException ex) {
            return fail(cpu, EFAULT);
        }

        try {
            int accepted = output.write((int) fdValue, bytes);
            if (accepted < 0 || accepted > bytes.length) return fail(cpu, EIO);
            return accepted;
        } catch (Exception ex) {
            return fail(cpu, EIO);
        }
    }

    private static long fail(AArch64Cpu cpu, int errno) {
        cpu.setCarryFlag(true);
        return errno;
    }
}
