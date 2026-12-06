package dev.mina.iparuntime;

/** Minimal, bounds-checked Mach-O header recognizer for IPA diagnostics. */
final class MachOInspector {
    private MachOInspector() {}

    static String describe(byte[] b) {
        if (b == null || b.length < 28) return null;
        int m = u32le(b, 0);
        if (m == 0xfeedfacf || m == 0xfeedface) {
            boolean is64 = m == 0xfeedfacf;
            if (b.length < (is64 ? 32 : 28)) return "Mach-O (header truncated)";
            int cpu = u32le(b, 4);
            int subtype = u32le(b, 8);
            int fileType = u32le(b, 12);
            int commands = u32le(b, 16);
            return "Mach-O " + (is64 ? "64-bit" : "32-bit")
                    + " | " + cpuName(cpu)
                    + " | subtype " + subtype
                    + " | " + fileTypeName(fileType)
                    + " | load commands " + commands;
        }
        int be = u32be(b, 0);
        if (be == 0xcafebabe || be == 0xcafebabf) {
            boolean is64 = be == 0xcafebabf;
            if (b.length < 8) return "Universal/FAT Mach-O (header truncated)";
            long count = u32be(b, 4) & 0xffffffffL;
            int stride = is64 ? 32 : 20;
            if (count > 64 || 8L + count * stride > b.length)
                return "Universal/FAT Mach-O | " + count + " slices (table not fully present)";
            StringBuilder out = new StringBuilder("Universal/FAT Mach-O | slices: ");
            for (int i = 0; i < (int) count; i++) {
                int off = 8 + i * stride;
                if (i > 0) out.append(", ");
                out.append(cpuName(u32be(b, off)));
            }
            return out.toString();
        }
        return null;
    }

    private static int u32le(byte[] b, int p) {
        return (b[p] & 255) | ((b[p+1] & 255) << 8) | ((b[p+2] & 255) << 16) | ((b[p+3] & 255) << 24);
    }
    private static int u32be(byte[] b, int p) {
        return ((b[p] & 255) << 24) | ((b[p+1] & 255) << 16) | ((b[p+2] & 255) << 8) | (b[p+3] & 255);
    }
    private static String cpuName(int cpu) {
        switch (cpu) {
            case 0x0100000c: return "ARM64";
            case 12: return "ARM";
            case 0x01000007: return "x86_64";
            case 7: return "x86";
            default: return String.format(java.util.Locale.ROOT, "CPU 0x%08X", cpu);
        }
    }
    private static String fileTypeName(int type) {
        switch (type) {
            case 1: return "object";
            case 2: return "executable";
            case 6: return "dylib";
            case 8: return "bundle";
            default: return "filetype " + type;
        }
    }
}
