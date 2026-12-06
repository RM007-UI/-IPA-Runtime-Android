package dev.mina.iparuntime;

import java.util.Arrays;

/**
 * A small host environment for the synthetic libSystem shim plus the limited
 * Darwin SVC bridge. It is intentionally not a complete Apple libSystem.
 */
final class DarwinRuntimeEnvironment implements DyldLinker.LibraryProvider, AArch64Cpu.HostCalls {
    private static final int SVC_LIBSYSTEM = DarwinLibSystem.SVC_HOST_FUNCTION;
    private static final int MAX_COPY = 16 * 1024 * 1024;
    private static final int MAX_STRING = 1024 * 1024;

    private final DyldLinker.LibraryProvider fallback;
    private final byte[] libSystem;
    private final DarwinSyscallBridge syscalls;
    private final DarwinHeap heap = new DarwinHeap();
    private boolean aborted;

    DarwinRuntimeEnvironment(DyldLinker.LibraryProvider fallback,
                             DarwinSyscallBridge.OutputSink output, long processId) {
        this.fallback = fallback;
        this.libSystem = DarwinLibSystem.createMachO();
        this.syscalls = new DarwinSyscallBridge(output,processId);
    }

    @Override public byte[] load(String installName) throws Exception {
        if (isSystemLibrary(installName)) return libSystem.clone();
        return fallback == null ? null : fallback.load(installName);
    }

    @Override public long handleSvc(AArch64Cpu cpu,int immediate) {
        if (immediate == DarwinSyscallBridge.DARWIN_SVC)
            return syscalls.handleSvc(cpu,immediate);
        if (immediate != SVC_LIBSYSTEM) {
            cpu.setCarryFlag(true);
            return DarwinSyscallBridge.ENOSYS;
        }
        cpu.setCarryFlag(false);
        long a0=cpu.register(0), a1=cpu.register(1), a2=cpu.register(2);
        switch ((int)cpu.register(16)) {
            case DarwinLibSystem.FN_MALLOC:
                return heap.malloc(cpu,a0);
            case DarwinLibSystem.FN_FREE:
                heap.free(a0);
                return 0;
            case DarwinLibSystem.FN_MEMCPY:
                copy(cpu,a0,a1,a2,false);
                return a0;
            case DarwinLibSystem.FN_MEMMOVE:
                copy(cpu,a0,a1,a2,true);
                return a0;
            case DarwinLibSystem.FN_MEMSET:
                fill(cpu,a0,a1,a2);
                return a0;
            case DarwinLibSystem.FN_STRLEN:
                return strlen(cpu,a0);
            case DarwinLibSystem.FN_STRCMP:
                return strcmp(cpu,a0,a1);
            case DarwinLibSystem.FN_CALLOC:
                return calloc(cpu,a0,a1);
            case DarwinLibSystem.FN_REALLOC:
                return heap.realloc(cpu,a0,a1);
            case DarwinLibSystem.FN_ABORT:
            case DarwinLibSystem.FN_STACK_CHECK_FAIL:
                aborted=true;
                cpu.haltFromHostCall();
                return 0;
            default:
                cpu.setCarryFlag(true);
                return DarwinSyscallBridge.ENOSYS;
        }
    }

    boolean aborted() { return aborted; }

    long malloc(AArch64Cpu cpu,long size) { return heap.malloc(cpu,size); }
    void free(long address) { heap.free(address); }
    long allocationSize(long address) { return heap.allocationSize(address); }
    void zeroMemory(AArch64Cpu cpu,long address,long size) { fill(cpu,address,0,size); }

    private long calloc(AArch64Cpu cpu,long count,long size) {
        if (count < 0 || size < 0 || (count != 0 && size > MAX_COPY / count)) return 0;
        long total=count*size;
        long address=heap.malloc(cpu,total);
        if (address != 0 && total > 0) fill(cpu,address,0,total);
        return address;
    }

    private static void copy(AArch64Cpu cpu,long destination,long source,long length,boolean move) {
        checkLength(length);
        if (length == 0 || destination == source) return;
        if (move && destination > source && destination - source < length) {
            for (long i=length;i>0;i--)
                cpu.memory.write(destination+i-1,1,cpu.memory.read(source+i-1,1));
        } else {
            for (long i=0;i<length;i++)
                cpu.memory.write(destination+i,1,cpu.memory.read(source+i,1));
        }
    }

    private static void fill(AArch64Cpu cpu,long destination,long value,long length) {
        checkLength(length);
        int byteValue=(int)(value & 255);
        for (long i=0;i<length;i++) cpu.memory.write(destination+i,1,byteValue);
    }

    private static long strlen(AArch64Cpu cpu,long address) {
        for (int i=0;i<MAX_STRING;i++) {
            if (cpu.memory.read(address+i,1)==0) return i;
        }
        throw new IllegalStateException("strlen exceeds 1 MiB string limit");
    }

    private static long strcmp(AArch64Cpu cpu,long left,long right) {
        for (int i=0;i<MAX_STRING;i++) {
            int a=(int)cpu.memory.read(left+i,1);
            int b=(int)cpu.memory.read(right+i,1);
            if (a != b) return a-b;
            if (a == 0) return 0;
        }
        throw new IllegalStateException("strcmp exceeds 1 MiB string limit");
    }

    private static void checkLength(long length) {
        if (length < 0 || length > MAX_COPY)
            throw new IllegalArgumentException("C memory operation exceeds 16 MiB limit");
    }

    private static boolean isSystemLibrary(String name) {
        return DarwinLibSystem.INSTALL_NAME.equals(name)
                || "/usr/lib/libSystem.dylib".equals(name);
    }
}
