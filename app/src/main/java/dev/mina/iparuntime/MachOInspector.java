package dev.mina.iparuntime;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Bounds-checked Mach-O and FAT header/load-command inspector. Never maps or executes code. */
final class MachOInspector {
    private MachOInspector() {}

    static String describe(byte[] b) {
        if (b == null || b.length < 4) return null;
        int magicLe = u32le(b, 0);
        int magicBe = u32be(b, 0);
        if (magicLe == 0xfeedfacf || magicLe == 0xfeedface)
            return describeThin(b, 0, b.length, true);
        if (magicBe == 0xfeedfacf || magicBe == 0xfeedface)
            return describeThin(b, 0, b.length, false);
        if (magicBe == 0xcafebabe || magicBe == 0xcafebabf
                || magicLe == 0xcafebabe || magicLe == 0xcafebabf) {
            boolean fatLittleEndian = !(magicBe == 0xcafebabe || magicBe == 0xcafebabf);
            return describeFat(b, magicBe == 0xcafebabf || magicLe == 0xcafebabf,
                    fatLittleEndian);
        }
        return null;
    }

    /** Returns {sliceOffset, sliceSize} for the ARM64 slice in thin or FAT Mach-O. */
    static long[] findArm64SliceRange(byte[] b) {
        if (b == null || b.length < 8) return null;
        int le = u32le(b, 0), be = u32be(b, 0);
        if (le == 0xfeedfacf || be == 0xfeedfacf) {
            boolean little = le == 0xfeedfacf;
            if (read32(b, 4, little) != 0x0100000c || b.length < 32) return null;
            return new long[] {0, b.length};
        }
        boolean fatBig = be == 0xcafebabe || be == 0xcafebabf;
        boolean fatLittle = le == 0xcafebabe || le == 0xcafebabf;
        if (!fatBig && !fatLittle) return null;
        boolean little = fatLittle;
        boolean fat64 = (fatBig && be == 0xcafebabf) || (fatLittle && le == 0xcafebabf);
        long count = u32(b, 4, little);
        int stride = fat64 ? 32 : 20;
        if (count < 1 || count > 64 || 8L + count * stride > b.length) return null;
        for (int i = 0; i < (int)count; i++) {
            int p = 8 + i * stride;
            if (read32(b, p, little) != 0x0100000c) continue;
            long offset = fat64 ? u64(b, p + 8, little) : u32(b, p + 8, little);
            long size = fat64 ? u64(b, p + 16, little) : u32(b, p + 12, little);
            if (offset < 0 || size < 32 || offset > b.length || size > b.length - offset) return null;
            int base = (int)offset;
            int magicLe = u32le(b, base), magicBe = u32be(b, base);
            boolean sliceLittle;
            if (magicLe == 0xfeedfacf) sliceLittle = true;
            else if (magicBe == 0xfeedfacf) sliceLittle = false;
            else return null;
            if (read32(b, base + 4, sliceLittle) != 0x0100000c) return null;
            return new long[] {offset, size};
        }
        return null;
    }

    /** Returns {fileOffset, size} for LC_DYLD_CHAINED_FIXUPS, selecting ARM64 from FAT images. */
    static long[] findChainedFixupsRange(byte[] b) {
        if (b == null || b.length < 4) return null;
        int le = u32le(b, 0), be = u32be(b, 0);
        int base = 0, limit = b.length;
        boolean little;
        if (le == 0xfeedfacf) little = true;
        else if (be == 0xfeedfacf) little = false;
        else {
            boolean fatBig = be == 0xcafebabe || be == 0xcafebabf;
            boolean fatLittle = le == 0xcafebabe || le == 0xcafebabf;
            if (!fatBig && !fatLittle) return null;
            little = fatLittle;
            boolean fat64 = (fatBig && be == 0xcafebabf) || (fatLittle && le == 0xcafebabf);
            if (b.length < 8) return null;
            long count = u32(b, 4, little);
            int stride = fat64 ? 32 : 20;
            if (count < 1 || count > 64 || 8L + count * stride > b.length) return null;
            boolean found = false;
            for (int i = 0; i < (int)count; i++) {
                int p = 8 + i * stride;
                if (read32(b, p, little) != 0x0100000c) continue;
                long off = fat64 ? u64(b, p + 8, little) : u32(b, p + 8, little);
                long size = fat64 ? u64(b, p + 16, little) : u32(b, p + 12, little);
                if (off < 0 || size < 32 || off > b.length || size > b.length - off) continue;
                base = (int)off;
                limit = (int)(off + size);
                int sliceLe = u32le(b, base), sliceBe = u32be(b, base);
                if (sliceLe == 0xfeedfacf) little = true;
                else if (sliceBe == 0xfeedfacf) little = false;
                else continue;
                found = true;
                break;
            }
            if (!found) return null;
        }
        if (limit - base < 32) return null;
        int ncmds = read32(b, base + 16, little);
        long commandBytes = u32(b, base + 20, little);
        if (ncmds < 0 || ncmds > 65536 || commandBytes > limit - base - 32) return null;
        long p = (long)base + 32, end = p + commandBytes;
        for (int i=0; i<ncmds; i++) {
            if (p + 8 > end) return null;
            long cmd = u32(b, (int)p, little);
            long size = u32(b, (int)p + 4, little);
            if (size < 8 || p + size > end) return null;
            if (cmd == 0x80000034L && size >= 16) {
                long dataOffset = u32(b, (int)p + 8, little);
                long dataSize = u32(b, (int)p + 12, little);
                return new long[] {(long)base + dataOffset, dataSize};
            }
            p += size;
        }
        return null;
    }

    private static String describeThin(byte[] b, int base, int limit, boolean little) {
        if (limit - base < 28) return "Mach-O header truncated";
        int magic = read32(b, base, little);
        boolean is64 = magic == 0xfeedfacf;
        int headerSize = is64 ? 32 : 28;
        if (limit - base < headerSize) return "Mach-O header truncated";
        int cpu = read32(b, base + 4, little);
        int subtype = read32(b, base + 8, little);
        int fileType = read32(b, base + 12, little);
        long ncmds = u32(b, base + 16, little);
        long sizeofcmds = u32(b, base + 20, little);
        StringBuilder out = new StringBuilder();
        out.append("Mach-O ").append(is64 ? "64-bit" : "32-bit")
                .append(" | ").append(cpuName(cpu))
                .append(" | subtype ").append(subtype)
                .append(" | ").append(fileTypeName(fileType))
                .append(" | commands ").append(ncmds);
        long commandStart = (long) base + headerSize;
        long commandEnd = commandStart + sizeofcmds;
        if (ncmds > 65536 || commandEnd > limit || commandEnd < commandStart) {
            out.append("\nLoad commands: truncated or invalid (need ").append(sizeofcmds)
                    .append(" bytes; available ").append(Math.max(0, limit - commandStart)).append(")");
            return out.toString();
        }
        List<String> dylibs = new ArrayList<>();
        List<String> rpaths = new ArrayList<>();
        String platform = null;
        String minOS = null;
        String sdkVersion = null;
        String uuid = null;
        boolean hasDyldInfo = false;
        List<String> linkeditData = new ArrayList<>();
        List<String> segments = new ArrayList<>();
        String entryPoint = null;
        String symbolTable = null;
        boolean hasCodeSignature = false;
        boolean encrypted = false;
        long p = commandStart;
        for (int i = 0; i < (int)ncmds; i++) {
            if (p + 8 > commandEnd) { out.append("\nMalformed load command header"); break; }
            long cmd = u32(b, (int)p, little);
            long cmdsize = u32(b, (int)p + 4, little);
            if (cmdsize < 8 || p + cmdsize > commandEnd) {
                out.append("\nMalformed load command size"); break;
            }
            if (isDylibCommand(cmd) && cmdsize >= 12) {
                long nameOff = u32(b, (int)p + 8, little);
                if (nameOff >= 8 && nameOff < cmdsize) {
                    String name = cString(b, (int)(p + nameOff), (int)(p + cmdsize));
                    if (!name.isEmpty() && dylibs.size() < 100) dylibs.add(name);
                }
            } else if (cmd == 0x8000001cL && cmdsize >= 12) {
                long nameOff = u32(b, (int)p + 8, little);
                if (nameOff >= 8 && nameOff < cmdsize) {
                    String name = cString(b, (int)(p + nameOff), (int)(p + cmdsize));
                    if (!name.isEmpty() && rpaths.size() < 40) rpaths.add(name);
                }
            } else if (cmd == 0x19L && cmdsize >= 72) { // LC_SEGMENT_64
                String segment = cString(b, (int)p + 8, (int)p + 24);
                long vmAddress = u64(b, (int)p + 24, little);
                long vmSize = u64(b, (int)p + 32, little);
                long fileOffset = u64(b, (int)p + 40, little);
                long fileSize = u64(b, (int)p + 48, little);
                if (segments.size() < 64) {
                    segments.add(segment + " vm=0x" + Long.toHexString(vmAddress)
                            + "+0x" + Long.toHexString(vmSize)
                            + " file=0x" + Long.toHexString(fileOffset)
                            + "+0x" + Long.toHexString(fileSize));
                }
            } else if (cmd == 0x80000028L && cmdsize >= 24) { // LC_MAIN
                long entryOffset = u64(b, (int)p + 8, little);
                long stackSize = u64(b, (int)p + 16, little);
                entryPoint = "file offset 0x" + Long.toHexString(entryOffset)
                        + ", stack 0x" + Long.toHexString(stackSize);
            } else if (cmd == 0x02L && cmdsize >= 24) { // LC_SYMTAB
                long symbols = u32(b, (int)p + 12, little);
                long strings = u32(b, (int)p + 20, little);
                symbolTable = symbols + " symbols, string table " + strings + " bytes";
            } else if (cmd == 0x1dL && cmdsize >= 16) { // LC_CODE_SIGNATURE
                hasCodeSignature = true;
            } else if ((cmd == 0x21L || cmd == 0x2cL) && cmdsize >= 20) { // LC_ENCRYPTION_INFO(_64)
                encrypted = u32(b, (int)p + 16, little) != 0;
            } else if (cmd == 0x32L && cmdsize >= 24) { // LC_BUILD_VERSION
                platform = platformName(read32(b, (int)p + 8, little));
                minOS = decodeVersion(read32(b, (int)p + 12, little));
                sdkVersion = decodeVersion(read32(b, (int)p + 16, little));
            } else if (cmd == 0x25L && cmdsize >= 16) { // LC_VERSION_MIN_IPHONEOS
                platform = "iOS (legacy min-version command)";
                minOS = decodeVersion(read32(b, (int)p + 8, little));
                sdkVersion = decodeVersion(read32(b, (int)p + 12, little));
            } else if (cmd == 0x1bL && cmdsize >= 24) { // LC_UUID
                StringBuilder id = new StringBuilder();
                for (int k = 0; k < 16; k++) {
                    if (k == 4 || k == 6 || k == 8 || k == 10) id.append('-');
                    id.append(String.format(Locale.ROOT, "%02x", b[(int)p + 8 + k] & 255));
                }
                uuid = id.toString();
            } else if (cmd == 0x22L || cmd == 0x80000022L) { // LC_DYLD_INFO[_ONLY]
                hasDyldInfo = true;
            } else if ((cmd == 0x1dL || cmd == 0x26L || cmd == 0x29L
                    || cmd == 0x80000033L || cmd == 0x80000034L) && cmdsize >= 16) {
                String label;
                if (cmd == 0x1dL) label = "code signature";
                else if (cmd == 0x26L) label = "function starts";
                else if (cmd == 0x29L) label = "data in code";
                else if (cmd == 0x80000033L) label = "dyld exports trie";
                else label = "dyld chained fixups";
                long dataOffset = u32(b, (int)p + 8, little);
                long dataSize = u32(b, (int)p + 12, little);
                linkeditData.add(label + " offset=0x" + Long.toHexString(dataOffset)
                        + " size=0x" + Long.toHexString(dataSize));
            }
            p += cmdsize;
        }
        if (platform != null) out.append("\nPlatform: ").append(platform);
        if (minOS != null) out.append("\nMinimum OS: ").append(minOS);
        if (sdkVersion != null) out.append("\nSDK version: ").append(sdkVersion);
        if (uuid != null) out.append("\nMach-O UUID: ").append(uuid);
        out.append("\nDyld info commands: ").append(hasDyldInfo ? "present" : "not found");
        if (!linkeditData.isEmpty()) {
            out.append("\nLinkedit data:");
            for (String item : linkeditData) out.append("\n  • ").append(item);
        }
        if (!segments.isEmpty()) {
            out.append("\nSegments (").append(segments.size()).append("):");
            for (String segment : segments) out.append("\n  • ").append(segment);
        }
        if (entryPoint != null) out.append("\nEntry point: ").append(entryPoint);
        if (symbolTable != null) out.append("\nSymbol table: ").append(symbolTable);
        out.append("\nCode signature command: ").append(hasCodeSignature ? "present" : "not found");
        out.append("\nEncrypted payload flag: ").append(encrypted ? "yes" : "no");
        if (!dylibs.isEmpty()) {
            out.append("\nLinked libraries (").append(dylibs.size()).append("):");
            for (String d : dylibs) out.append("\n  • ").append(d);
        }
        if (!rpaths.isEmpty()) {
            out.append("\nRun paths:");
            for (String r : rpaths) out.append("\n  • ").append(r);
        }
        return out.toString();
    }

    private static String describeFat(byte[] b, boolean fat64, boolean littleEndian) {
        if (b.length < 8) return "Universal/FAT header truncated";
        long count = u32(b, 4, littleEndian);
        int stride = fat64 ? 32 : 20;
        if (count < 1 || count > 64 || 8L + count * stride > b.length)
            return "Universal/FAT Mach-O | invalid or truncated slice table (" + count + ")";
        StringBuilder out = new StringBuilder("Universal/FAT Mach-O | slices: ").append(count);
        for (int i = 0; i < (int)count; i++) {
            int p = 8 + i * stride;
            int cpu = read32(b, p, littleEndian);
            long offset = fat64 ? u64(b, p + 8, littleEndian) : u32(b, p + 8, littleEndian);
            long size = fat64 ? u64(b, p + 16, littleEndian) : u32(b, p + 12, littleEndian);
            out.append("\n  • ").append(cpuName(cpu)).append(" @ ").append(offset)
                    .append(" (").append(size).append(" bytes)");
            if (offset >= 0 && size >= 4 && offset <= b.length && size <= b.length - offset) {
                int slice = (int) offset;
                if (offset + 4 > b.length) {
                    out.append(" — slice header unavailable");
                } else {
                    int magicLe = u32le(b, slice);
                    int magicBe = u32be(b, slice);
                    boolean sliceLittle;
                    if (magicLe == 0xfeedfacf || magicLe == 0xfeedface) sliceLittle = true;
                    else if (magicBe == 0xfeedfacf || magicBe == 0xfeedface) sliceLittle = false;
                    else {
                        out.append(" — unrecognized slice magic");
                        continue;
                    }
                    String inner = describeThin(b, slice, (int)(offset + size), sliceLittle);
                    if (inner != null) out.append("\n    ").append(inner.replace("\n", "\n    "));
                }
            } else {
                out.append(" — slice data not in inspected prefix");
            }
        }
        return out.toString();
    }

    private static boolean isDylibCommand(long c) {
        return c == 0x0cL || c == 0x18L || c == 0x80000018L
                || c == 0x1fL || c == 0x8000001fL || c == 0x23L || c == 0x80000023L;
    }
    private static String cString(byte[] b, int start, int end) {
        int p = start;
        while (p < end && b[p] != 0) p++;
        return new String(b, start, p - start, StandardCharsets.UTF_8);
    }
    private static int u32le(byte[] b, int p) { return (int)u32(b, p, true); }
    private static int u32be(byte[] b, int p) { return (int)u32(b, p, false); }

    private static int read32(byte[] b, int p, boolean le) {
        return (int)u32(b, p, le);
    }
    private static long u32(byte[] b, int p, boolean le) {
        if (p < 0 || p + 4 > b.length) throw new IllegalArgumentException("Mach-O read out of bounds");
        if (le) return (b[p]&255L) | ((b[p+1]&255L)<<8) | ((b[p+2]&255L)<<16) | ((b[p+3]&255L)<<24);
        return ((b[p]&255L)<<24) | ((b[p+1]&255L)<<16) | ((b[p+2]&255L)<<8) | (b[p+3]&255L);
    }
    private static long u64(byte[] b, int p, boolean le) {
        if (p < 0 || p + 8 > b.length) return -1;
        long v=0;
        if (le) for(int i=7;i>=0;i--) v=(v<<8)|(b[p+i]&255L);
        else for(int i=0;i<8;i++) v=(v<<8)|(b[p+i]&255L);
        return v;
    }
    private static String cpuName(int cpu) {
        switch (cpu) {
            case 0x0100000c: return "ARM64";
            case 12: return "ARM";
            case 0x01000007: return "x86_64";
            case 7: return "x86";
            default: return String.format(Locale.ROOT, "CPU 0x%08X", cpu);
        }
    }
    private static String fileTypeName(int type) {
        switch (type) {
            case 1: return "object"; case 2: return "executable";
            case 6: return "dylib"; case 8: return "bundle";
            default: return "filetype " + type;
        }
    }
    private static String decodeVersion(int packed) {
        int major = (packed >>> 16) & 0xffff;
        int minor = (packed >>> 8) & 0xff;
        int patch = packed & 0xff;
        return patch == 0 ? major + "." + minor : major + "." + minor + "." + patch;
    }
    private static String platformName(int p) {
        switch (p) {
            case 1: return "macOS"; case 2: return "iOS"; case 3: return "tvOS";
            case 4: return "watchOS"; case 6: return "Mac Catalyst";
            case 7: return "iOS Simulator"; case 8: return "tvOS Simulator";
            case 9: return "watchOS Simulator"; case 11: return "visionOS";
            default: return "platform " + p;
        }
    }
}
