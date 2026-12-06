package dev.mina.iparuntime;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** Bounded arena allocator backed by the emulated process's anonymous VM pages. */
final class DarwinHeap {
    private static final long DEFAULT_ARENA_SIZE = 1024L * 1024L;
    private static final long MAX_ARENA_SIZE = 16L * 1024L * 1024L;
    private static final long MAX_ALLOCATION = 16L * 1024L * 1024L;

    private final List<Arena> arenas = new ArrayList<>();

    long malloc(AArch64Cpu cpu, long requestedSize) {
        if (cpu == null || requestedSize < 0 || requestedSize > MAX_ALLOCATION) return 0;
        long size = align16(Math.max(16, requestedSize));
        for (Arena arena : arenas) {
            long address = arena.allocate(size);
            if (address != 0) return address;
        }
        long arenaSize = Math.max(DEFAULT_ARENA_SIZE, alignPage(size));
        if (arenaSize > MAX_ARENA_SIZE) return 0;
        try {
            long base = cpu.mapAnonymous(0, arenaSize,
                    DarwinSyscallBridge.PROT_READ | DarwinSyscallBridge.PROT_WRITE);
            Arena arena = new Arena(base, arenaSize);
            arenas.add(arena);
            return arena.allocate(size);
        } catch (RuntimeException | OutOfMemoryError ex) {
            return 0;
        }
    }

    void free(long address) {
        if (address == 0) return;
        for (Arena arena : arenas) {
            if (arena.free(address)) return;
        }
        throw new IllegalArgumentException("free received a pointer not allocated by this heap");
    }

    long allocationSize(long address) {
        for (Arena arena : arenas) {
            Long size = arena.allocations.get(address);
            if (size != null) return size;
        }
        return 0;
    }

    long realloc(AArch64Cpu cpu, long oldAddress, long newSize) {
        if (oldAddress == 0) return malloc(cpu, newSize);
        if (newSize == 0) {
            free(oldAddress);
            return 0;
        }
        long oldSize = allocationSize(oldAddress);
        if (oldSize == 0 || newSize < 0 || newSize > MAX_ALLOCATION) return 0;
        if (newSize <= oldSize) return oldAddress;
        long newAddress = malloc(cpu, newSize);
        if (newAddress == 0) return 0;
        long copy = Math.min(oldSize, newSize);
        for (long i = 0; i < copy; i++)
            cpu.memory.read(oldAddress + i, 1);
        for (long i = 0; i < copy; i++)
            cpu.memory.write(newAddress + i, 1, cpu.memory.read(oldAddress + i, 1));
        free(oldAddress);
        return newAddress;
    }

    private static long align16(long value) {
        if (value > Long.MAX_VALUE - 15) throw new IllegalArgumentException("allocation size overflow");
        return (value + 15) & ~15L;
    }

    private static long alignPage(long value) {
        return (value + 4095) & ~4095L;
    }

    private static final class Arena {
        final long base;
        final long size;
        long cursor;
        final TreeMap<Long, Long> freeBlocks = new TreeMap<>();
        final TreeMap<Long, Long> allocations = new TreeMap<>();

        Arena(long base, long size) {
            this.base = base;
            this.size = size;
        }

        long allocate(long amount) {
            for (Map.Entry<Long, Long> entry : new ArrayList<>(freeBlocks.entrySet())) {
                if (entry.getValue() < amount) continue;
                long address = entry.getKey();
                long remaining = entry.getValue() - amount;
                freeBlocks.remove(address);
                if (remaining > 0) freeBlocks.put(address + amount, remaining);
                allocations.put(address, amount);
                return address;
            }
            long start = align16(cursor);
            if (start > size || amount > size - start) return 0;
            long address = base + start;
            cursor = start + amount;
            allocations.put(address, amount);
            return address;
        }

        boolean free(long address) {
            Long amount = allocations.remove(address);
            if (amount == null) return false;
            long start = address;
            long length = amount;

            Map.Entry<Long, Long> lower = freeBlocks.lowerEntry(start);
            if (lower != null && lower.getKey() + lower.getValue() == start) {
                start = lower.getKey();
                length += lower.getValue();
                freeBlocks.remove(lower.getKey());
            }

            Map.Entry<Long, Long> higher = freeBlocks.ceilingEntry(start);
            while (higher != null && start + length == higher.getKey()) {
                length += higher.getValue();
                freeBlocks.remove(higher.getKey());
                higher = freeBlocks.ceilingEntry(start);
            }
            freeBlocks.put(start, length);
            return true;
        }
    }
}
