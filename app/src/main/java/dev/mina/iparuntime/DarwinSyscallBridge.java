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

    static final int EPERM = 1;
    static final int EBADF = 9;
    static final int EFAULT = 14;
    static final int EINVAL = 22;
    static final int EIO = 5;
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
