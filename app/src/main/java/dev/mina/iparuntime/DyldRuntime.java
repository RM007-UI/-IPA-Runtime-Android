package dev.mina.iparuntime;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A bounded ARM64 Mach-O image loader.
 *
 * It maps loadable segments into managed memory and applies supported chained
 * rebases/binds. It deliberately does not execute native instructions or claim
 * to provide Apple's system frameworks.
 */
final class DyldRuntime {
    private static final long LC_SEGMENT_64 = 0x19L;
    private static final long LC_LOAD_DYLIB = 0x0cL;
    private static final long LC_ID_DYLIB = 0x0dL;
    private static final long LC_LOAD_WEAK_DYLIB = 0x80000018L;
    private static final long LC_REEXPORT_DYLIB = 0x8000001fL;
    private static final long LC_LOAD_UPWARD_DYLIB = 0x80000023L;
    private static final long LC_DYLD_INFO = 0x22L;
    private static final long LC_DYLD_INFO_ONLY = 0x80000022L;
    private static final long LC_MAIN = 0x80000028L;
    private static final long LC_DYLD_EXPORTS_TRIE = 0x80000033L;
    private static final long LC_DYLD_CHAINED_FIXUPS = 0x80000034L;
    private static final long MAX_MAPPED_BYTES = 512L * 1024L * 1024L;
    private static final long MAX_SINGLE_SEGMENT = 256L * 1024L * 1024L;
    private static final long MAX_FIXUPS_BLOB = 32L * 1024L * 1024L;
    private static final long MAX_POINTERS = 2_000_000L;

    interface SymbolResolver {
        /** Return the resolved address, or zero only for an unresolved weak import. */
        long resolve(LoadedImage requestingImage, DyldImportTable.Entry symbol) throws Exception;
    }

    private DyldRuntime() {}

    static LoadedImage load(byte[] file, long slide, SymbolResolver resolver) {
        LoadedImage image = map(file, slide);
        applyFixups(image, resolver);
        return image;
    }

    /** Maps segments and parses exports without applying imports/rebases. */
    static LoadedImage map(byte[] file, long slide) {
        if (file == null || file.length < 32) throw new IllegalArgumentException("Mach-O input is truncated");
        long[] slice = MachOInspector.findArm64SliceRange(file);
        if (slice == null) throw new IllegalArgumentException("no complete ARM64 Mach-O slice");
        long sliceBaseLong = slice[0], sliceSize = slice[1];
        if (sliceBaseLong < 0 || sliceSize < 32 || sliceBaseLong > file.length
                || sliceSize > file.length - sliceBaseLong || sliceBaseLong > Integer.MAX_VALUE)
            throw new IllegalArgumentException("ARM64 slice range is invalid");
        int sliceBase = (int) sliceBaseLong;
        int sliceLimit = (int) (sliceBaseLong + sliceSize);
        if (u32(file, sliceBase, true) != 0xfeedfacfL)
            throw new IllegalArgumentException("only little-endian 64-bit ARM64 Mach-O images are supported");

        int cpuType = (int) u32(file, sliceBase + 4, true);
        if (cpuType != 0x0100000c) throw new IllegalArgumentException("selected slice is not ARM64");

        long commandCount = u32(file, sliceBase + 16, true);
        long commandBytes = u32(file, sliceBase + 20, true);
        if (commandCount > 65536 || commandBytes > sliceLimit - sliceBase - 32)
            throw new IllegalArgumentException("Mach-O load-command region is invalid");

        List<Segment> segments = new ArrayList<>();
        List<Section> sections = new ArrayList<>();
        List<String> dependencies = new ArrayList<>();
        String installName = null;
        long fixupsOffset = -1, fixupsSize = 0;
        long exportsOffset = -1, exportsSize = 0;
        long entryOffset = -1;
        boolean hasLegacyDyldInfo = false;

        long p = (long) sliceBase + 32;
        long commandEnd = p + commandBytes;
        for (int i = 0; i < (int) commandCount; i++) {
            if (p + 8 > commandEnd) throw new IllegalArgumentException("truncated load-command header");
            long cmd = u32(file, (int) p, true);
            long cmdSize = u32(file, (int) p + 4, true);
            if (cmdSize < 8 || p + cmdSize > commandEnd)
                throw new IllegalArgumentException("invalid load-command size");

            if (cmd == LC_SEGMENT_64) {
                if (cmdSize < 72) throw new IllegalArgumentException("short LC_SEGMENT_64");
                String segName = fixedCString(file, (int) p + 8, 16);
                long vmAddress = u64(file, (int) p + 24, true);
                long vmSize = u64(file, (int) p + 32, true);
                long fileOffset = u64(file, (int) p + 40, true);
                long fileSize = u64(file, (int) p + 48, true);
                int maxProt = (int) u32(file, (int) p + 56, true);
                int initProt = (int) u32(file, (int) p + 60, true);
                long sectionCount = u32(file, (int) p + 64, true);
                if (vmAddress < 0 || vmSize < 0 || fileOffset < 0 || fileSize < 0
                        || vmAddress > Long.MAX_VALUE - vmSize
                        || fileOffset > sliceSize || fileSize > sliceSize - fileOffset
                        || fileSize > vmSize)
                    throw new IllegalArgumentException("invalid file/virtual range in segment " + segName);
                if (sectionCount > 65536 || 72L + sectionCount * 80L > cmdSize)
                    throw new IllegalArgumentException("section table exceeds segment command");

                Segment segment = new Segment(segName, vmAddress, vmSize, fileOffset, fileSize,
                        maxProt, initProt);
                segments.add(segment);
                for (int s = 0; s < (int) sectionCount; s++) {
                    int sp = (int) p + 72 + s * 80;
                    String sectionName = fixedCString(file, sp, 16);
                    String sectionSegment = fixedCString(file, sp + 16, 16);
                    long address = u64(file, sp + 32, true);
                    long size = u64(file, sp + 40, true);
                    long sectionEnd = address + size;
                    long segmentEnd = vmAddress + vmSize;
                    if (address < 0 || size < 0 || sectionEnd < address
                            || address < vmAddress || sectionEnd > segmentEnd)
                        throw new IllegalArgumentException("section outside segment: " + sectionSegment + "," + sectionName);
                    sections.add(new Section(sectionName, sectionSegment, address, size));
                }
            } else if (cmd == LC_DYLD_CHAINED_FIXUPS || cmd == LC_DYLD_EXPORTS_TRIE) {
                if (cmdSize < 16) throw new IllegalArgumentException("short linkedit-data command");
                long dataOffset = u32(file, (int) p + 8, true);
                long dataSize = u32(file, (int) p + 12, true);
                if (cmd == LC_DYLD_CHAINED_FIXUPS) {
                    fixupsOffset = dataOffset;
                    fixupsSize = dataSize;
                } else {
                    exportsOffset = dataOffset;
                    exportsSize = dataSize;
                }
            } else if (cmd == LC_LOAD_DYLIB || cmd == LC_LOAD_WEAK_DYLIB
                    || cmd == LC_REEXPORT_DYLIB || cmd == LC_LOAD_UPWARD_DYLIB) {
                if (cmdSize < 24) throw new IllegalArgumentException("short dylib load command");
                long nameOffset = u32(file, (int) p + 8, true);
                if (nameOffset < 24 || nameOffset >= cmdSize)
                    throw new IllegalArgumentException("invalid dylib name offset");
                String name = boundedCString(file, (int) (p + nameOffset), (int) (p + cmdSize));
                if (!name.isEmpty() && dependencies.size() < 4096) dependencies.add(name);
            } else if (cmd == LC_ID_DYLIB) {
                if (cmdSize < 24) throw new IllegalArgumentException("short LC_ID_DYLIB");
                long nameOffset = u32(file, (int) p + 8, true);
                if (nameOffset >= 24 && nameOffset < cmdSize)
                    installName = boundedCString(file, (int) (p + nameOffset), (int) (p + cmdSize));
            } else if (cmd == LC_MAIN) {
                if (cmdSize < 24) throw new IllegalArgumentException("short LC_MAIN");
                entryOffset = u64(file, (int) p + 8, true);
            } else if (cmd == LC_DYLD_INFO || cmd == LC_DYLD_INFO_ONLY) {
                hasLegacyDyldInfo = true;
            }
            p += cmdSize;
        }

        if (segments.isEmpty()) throw new IllegalArgumentException("Mach-O contains no LC_SEGMENT_64 commands");
        long preferredBase = Long.MAX_VALUE;
        for (Segment s : segments) {
            if (s.fileSize > 0 && s.vmSize > 0 && s.vmAddress < preferredBase) preferredBase = s.vmAddress;
        }
        if (preferredBase == Long.MAX_VALUE) throw new IllegalArgumentException("no file-backed loadable segment");

        long totalMapped = 0;
        for (Segment s : segments) {
            if (s.vmSize == 0 || (s.fileSize == 0 && s.initProt == 0)) continue; // e.g. __PAGEZERO
            if (s.vmSize > MAX_SINGLE_SEGMENT || s.vmSize > Integer.MAX_VALUE)
                throw new IllegalArgumentException("segment " + s.name + " exceeds the 256 MiB mapping limit");
            totalMapped += s.vmSize;
            if (totalMapped > MAX_MAPPED_BYTES)
                throw new IllegalArgumentException("image exceeds the 512 MiB mapped-memory limit");
            s.bytes = new byte[(int) s.vmSize]; // zero-filled VM tail is BSS
            if (s.fileSize > 0) {
                int source = (int) (sliceBaseLong + s.fileOffset);
                System.arraycopy(file, source, s.bytes, 0, (int) s.fileSize);
            }
            try {
                s.mappedAddress = Math.addExact(s.vmAddress, slide);
            } catch (ArithmeticException ex) {
                throw new IllegalArgumentException("slide overflows segment address", ex);
            }
        }

        List<Segment> mapped = new ArrayList<>();
        for (Segment s : segments) if (s.bytes != null) mapped.add(s);
        mapped.sort(Comparator.comparingLong(a -> a.vmAddress));
        for (int i = 1; i < mapped.size(); i++) {
            Segment previous = mapped.get(i - 1), current = mapped.get(i);
            if (previous.vmAddress + previous.vmSize > current.vmAddress)
                throw new IllegalArgumentException("overlapping mapped segments: " + previous.name + " and " + current.name);
        }

        LoadedImage result = new LoadedImage(segments, sections, dependencies, installName,
                preferredBase, slide, hasLegacyDyldInfo);
        if (entryOffset >= 0) {
            for (Segment segment : segments) {
                if (segment.bytes == null || entryOffset < segment.fileOffset
                        || entryOffset >= segment.fileOffset + segment.fileSize) continue;
                result.entryPoint = segment.mappedAddress + (entryOffset - segment.fileOffset);
                break;
            }
            if (result.entryPoint == 0)
                result.warnings.add("LC_MAIN entryoff does not resolve into a mapped file-backed segment.");
        }

        if (exportsOffset >= 0 && exportsSize > 0) {
            byte[] trie = readLinkeditBlob(file, sliceBaseLong, sliceSize, exportsOffset, exportsSize);
            result.exports.putAll(DyldExportTrie.parse(trie));
        }

        if (fixupsOffset >= 0 && fixupsSize > 0) {
            result.pendingChainedFixups = readLinkeditBlob(file, sliceBaseLong, sliceSize, fixupsOffset, fixupsSize);
        } else if (hasLegacyDyldInfo) {
            result.warnings.add("LC_DYLD_INFO opcode streams are detected but not yet relocated.");
        }
        return result;
    }

    /** Applies pending chained fixups after every image in the dependency graph has been mapped. */
    static void applyFixups(LoadedImage image, SymbolResolver resolver) {
        if (image == null) throw new IllegalArgumentException("loaded image is required");
        if (image.fixupsApplied || image.pendingChainedFixups == null) return;
        applyChainedFixups(image, image.pendingChainedFixups, resolver);
        image.pendingChainedFixups = null;
    }

    private static byte[] readLinkeditBlob(byte[] file, long sliceBase, long sliceSize,
                                           long offset, long size) {
        if (offset < 0 || size < 1 || size > MAX_FIXUPS_BLOB
                || offset > sliceSize || size > sliceSize - offset)
            throw new IllegalArgumentException("linkedit data range is invalid or exceeds 32 MiB");
        int start = (int) (sliceBase + offset);
        return Arrays.copyOfRange(file, start, start + (int) size);
    }

    private static void applyChainedFixups(LoadedImage image, byte[] blob, SymbolResolver resolver) {
        if (blob.length < 28) throw new IllegalArgumentException("chained-fixups header is truncated");
        long startsOffset = u32(blob, 4, true);
        long importCount = u32(blob, 16, true);
        if (startsOffset < 28 || startsOffset > blob.length - 4)
            throw new IllegalArgumentException("starts-in-image offset is invalid");
        List<DyldImportTable.Entry> imports = DyldImportTable.parse(blob);
        long segmentCount = u32(blob, (int) startsOffset, true);
        if (segmentCount > image.segments.size() || segmentCount > 65536)
            throw new IllegalArgumentException("starts-in-image segment count exceeds Mach-O segments");
        require(blob, startsOffset + 4, segmentCount * 4);

        for (int segIndex = 0; segIndex < (int) segmentCount; segIndex++) {
            long relative = u32(blob, (int) startsOffset + 4 + segIndex * 4, true);
            if (relative == 0) continue;
            long info = startsOffset + relative;
            require(blob, info, 22);
            Segment segment = image.segments.get(segIndex);
            if (segment.bytes == null) throw new IllegalArgumentException("fixups target an unmapped segment " + segment.name);

            long recordSize = u32(blob, (int) info, true);
            int pageSize = u16(blob, (int) info + 4);
            int pointerFormat = u16(blob, (int) info + 6);
            long segmentOffset = u64(blob, (int) info + 8, true);
            long maxValidPointer = u32(blob, (int) info + 16, true);
            int pageCount = u16(blob, (int) info + 20);
            if (recordSize < 22 || recordSize > blob.length - info
                    || 22L + pageCount * 2L > recordSize)
                throw new IllegalArgumentException("segment-starts record is truncated");
            if ((pageSize != 4096 && pageSize != 16384) || (pageCount * (long) pageSize > segment.vmSize + pageSize))
                throw new IllegalArgumentException("invalid page table for segment " + segment.name);
            if (segmentOffset != segment.vmAddress - image.preferredBase)
                throw new IllegalArgumentException("segment_offset mismatch for " + segment.name);

            if (pointerFormat != 1 && pointerFormat != 2 && pointerFormat != 6
                    && pointerFormat != 9 && pointerFormat != 12)
                throw new IllegalArgumentException("chained pointer format " + pointerFormat
                        + " is not supported by this userland ARM64 loader");
            DyldChainedPointerDecoder.Decoded probe = DyldChainedPointerDecoder.decode(pointerFormat, 0);
            if (!probe.supported) throw new IllegalArgumentException("unsupported chained pointer format " + pointerFormat);
            int pointerWidth = 8;

            long overflowEntries = (recordSize - 22) / 2;
            for (int page = 0; page < pageCount; page++) {
                int pageStart = u16(blob, (int) info + 22 + page * 2);
                if (pageStart == 0xffff) continue;
                long pageBase = (long) page * pageSize;
                if (pageBase >= segment.vmSize) throw new IllegalArgumentException("page-start exceeds segment " + segment.name);
                if ((pageStart & 0x8000) != 0) {
                    int overflowIndex = pageStart & 0x7fff;
                    boolean last = false;
                    int guard = 0;
                    while (!last) {
                        if (overflowIndex < pageCount || overflowIndex >= overflowEntries || ++guard > 1024)
                            throw new IllegalArgumentException("multi-start index outside segment-starts record");
                        int entry = u16(blob, (int) info + 22 + overflowIndex * 2);
                        last = (entry & 0x8000) != 0;
                        walkChain(image, segment, pageBase, entry & 0x7fff, pageSize,
                                pointerFormat, maxValidPointer, imports, resolver);
                        overflowIndex++;
                    }
                } else {
                    walkChain(image, segment, pageBase, pageStart, pageSize,
                            pointerFormat, maxValidPointer, imports, resolver);
                }
            }
        }
        image.fixupsApplied = true;
        image.importCount = (int) Math.min(Integer.MAX_VALUE, importCount);
    }

    private static void walkChain(LoadedImage image, Segment segment, long pageBase,
                                  int start, int pageSize, int pointerFormat,
                                  long maxValidPointer, List<DyldImportTable.Entry> imports,
                                  SymbolResolver resolver) {
        if (start < 0 || start + 8 > pageSize) throw new IllegalArgumentException("chain start crosses page boundary");
        long cursor = start;
        int steps = 0;
        while (true) {
            if (++steps > pageSize / 8 + 1) throw new IllegalArgumentException("chain exceeded per-page step limit");
            if (cursor < 0 || cursor + 8 > pageSize || pageBase + cursor + 8 > segment.fileSize)
                throw new IllegalArgumentException("fixup pointer is outside file-backed page data");
            long address = segment.mappedAddress + pageBase + cursor;
            long raw = image.readPointer(address);
            DyldChainedPointerDecoder.Decoded d = DyldChainedPointerDecoder.decode(pointerFormat, raw);
            if (!d.supported) throw new IllegalArgumentException("unsupported chained pointer format " + pointerFormat);
            image.fixupPointerCount++;
            if (image.fixupPointerCount > MAX_POINTERS) throw new IllegalArgumentException("chained-fixup count exceeds limit");

            long value;
            if (d.bind) {
                if (d.ordinal < 0 || d.ordinal >= imports.size())
                    throw new IllegalArgumentException("bind ordinal exceeds import table");
                DyldImportTable.Entry symbol = imports.get((int) d.ordinal);
                long target;
                try {
                    target = resolver == null ? 0 : resolver.resolve(image, symbol);
                } catch (Exception ex) {
                    throw new IllegalArgumentException("symbol resolver failed for " + symbol.symbol, ex);
                }
                if (target == 0 && !symbol.weak)
                    throw new IllegalArgumentException("unresolved strong import: " + symbol.symbol);
                long pointerAddend = signExtend(d.addend, pointerFormat == 2 || pointerFormat == 6 ? 8 : 19);
                value = target + symbol.addend + pointerAddend;
                image.bindCount++;
            } else {
                if (d.authenticated)
                    throw new IllegalArgumentException("PAC-authenticated pointer needs Apple pointer authentication and cannot be materialized here");
                value = rebaseTarget(image, pointerFormat, d);
                image.rebaseCount++;
            }
            image.writePointer(address, value);

            long next = d.nextBytes();
            if (d.next == 0) break;
            if (next <= 0 || next > pageSize || cursor + next <= cursor)
                throw new IllegalArgumentException("invalid chained-pointer next delta");
            cursor += next;
        }
    }

    private static long rebaseTarget(LoadedImage image, int format,
                                     DyldChainedPointerDecoder.Decoded d) {
        long target;
        switch (format) {
            case 1: // DYLD_CHAINED_PTR_ARM64E: unauthenticated target is a vm address
            case 2: // DYLD_CHAINED_PTR_64: target is a vm address
                target = addAddress(d.target, image.slide);
                return addAddress(target, (long) d.high8 << 56);
            case 6: // DYLD_CHAINED_PTR_64_OFFSET: target is a vm offset
            case 9: // DYLD_CHAINED_PTR_ARM64E_USERLAND: target is a vm offset
            case 12: // DYLD_CHAINED_PTR_ARM64E_USERLAND24: target is a vm offset
                target = addAddress(image.preferredBase, d.target);
                target = addAddress(target, (long) d.high8 << 56);
                return addAddress(target, image.slide);
            default:
                // Shared-cache pointers need the shared-cache base; authenticated
                // pointers need PAC signing. Neither may be guessed as image-relative.
                throw new IllegalArgumentException("rebase semantics are not implemented for pointer format " + format);
        }
    }

    private static long addAddress(long left, long right) {
        try {
            return Math.addExact(left, right);
        } catch (ArithmeticException ex) {
            throw new IllegalArgumentException("relocated pointer address overflow", ex);
        }
    }

    private static long signExtend(long value, int bits) {
        long shift = 64 - bits;
        return (value << shift) >> shift;
    }

    private static int u16(byte[] b, int p) {
        require(b, p, 2);
        return (b[p] & 255) | ((b[p + 1] & 255) << 8);
    }

    private static long u32(byte[] b, int p, boolean little) {
        require(b, p, 4);
        if (little) return (b[p] & 255L) | ((b[p + 1] & 255L) << 8)
                | ((b[p + 2] & 255L) << 16) | ((b[p + 3] & 255L) << 24);
        return ((b[p] & 255L) << 24) | ((b[p + 1] & 255L) << 16)
                | ((b[p + 2] & 255L) << 8) | (b[p + 3] & 255L);
    }

    private static long u64(byte[] b, int p, boolean little) {
        require(b, p, 8);
        long result = 0;
        if (little) for (int i = 7; i >= 0; i--) result = (result << 8) | (b[p + i] & 255L);
        else for (int i = 0; i < 8; i++) result = (result << 8) | (b[p + i] & 255L);
        return result;
    }

    private static String fixedCString(byte[] b, int start, int length) {
        int end = start;
        while (end < start + length && b[end] != 0) end++;
        return new String(b, start, end - start, java.nio.charset.StandardCharsets.UTF_8);
    }

    private static String boundedCString(byte[] b, int start, int end) {
        int p = start;
        while (p < end && b[p] != 0) p++;
        return new String(b, start, p - start, java.nio.charset.StandardCharsets.UTF_8);
    }

    private static void require(byte[] b, long offset, long size) {
        if (offset < 0 || size < 0 || offset > b.length || size > b.length - offset)
            throw new IllegalArgumentException("binary range is outside buffer");
    }

    static final class LoadedImage implements Arm64Interpreter.Memory {
        final List<Segment> segments;
        final List<Section> sections;
        final List<String> dependencies;
        final String installName;
        final long preferredBase;
        final long slide;
        final boolean hasLegacyDyldInfo;
        final List<String> warnings = new ArrayList<>();
        final Map<String, DyldExportTrie.Export> exports = new LinkedHashMap<>();
        long entryPoint;
        long fixupPointerCount;
        long bindCount;
        long rebaseCount;
        int importCount;
        boolean fixupsApplied;
        byte[] pendingChainedFixups;

        LoadedImage(List<Segment> segments, List<Section> sections, List<String> dependencies,
                    String installName, long preferredBase, long slide, boolean legacy) {
            this.segments = Collections.unmodifiableList(new ArrayList<>(segments));
            this.sections = Collections.unmodifiableList(new ArrayList<>(sections));
            this.dependencies = Collections.unmodifiableList(new ArrayList<>(dependencies));
            this.installName = installName;
            this.preferredBase = preferredBase;
            this.slide = slide;
            this.hasLegacyDyldInfo = legacy;
        }

        long imageBase() { return preferredBase + slide; }

        Arm64Interpreter newInterpreter(Arm64Interpreter.HostCall hostCall) {
            if (entryPoint == 0) throw new IllegalStateException("Mach-O image has no usable LC_MAIN entry point");
            return new Arm64Interpreter(this, entryPoint, hostCall);
        }

        @Override public int fetch32(long address) {
            Segment segment = findSegment(address, 4, 4);
            return u32(segment.bytes, (int)(address - segment.mappedAddress), true) == 0
                    ? 0 : (int)u32(segment.bytes, (int)(address - segment.mappedAddress), true);
        }
        @Override public int read8(long address) {
            Segment segment = findSegment(address, 1, 1);
            return segment.bytes[(int)(address - segment.mappedAddress)] & 255;
        }
        @Override public int read16(long address) {
            Segment segment = findSegment(address, 2, 1);
            int p = (int)(address - segment.mappedAddress);
            return (segment.bytes[p] & 255) | ((segment.bytes[p + 1] & 255) << 8);
        }
        @Override public int read32(long address) {
            Segment segment = findSegment(address, 4, 1);
            return (int)u32(segment.bytes, (int)(address - segment.mappedAddress), true);
        }
        @Override public long read64(long address) {
            Segment segment = findSegment(address, 8, 1);
            return u64(segment.bytes, (int)(address - segment.mappedAddress), true);
        }
        @Override public void write8(long address, int value) {
            Segment segment = findSegment(address, 1, 2);
            segment.bytes[(int)(address - segment.mappedAddress)] = (byte)value;
        }
        @Override public void write16(long address, int value) {
            Segment segment = findSegment(address, 2, 2);
            int p = (int)(address - segment.mappedAddress);
            segment.bytes[p] = (byte)value; segment.bytes[p + 1] = (byte)(value >>> 8);
        }
        @Override public void write32(long address, int value) {
            Segment segment = findSegment(address, 4, 2);
            int p = (int)(address - segment.mappedAddress);
            for (int i=0;i<4;i++) segment.bytes[p+i]=(byte)(value >>> (i*8));
        }
        @Override public void write64(long address, long value) {
            Segment segment = findSegment(address, 8, 2);
            int p = (int)(address - segment.mappedAddress);
            for (int i=0;i<8;i++) segment.bytes[p+i]=(byte)(value >>> (i*8));
        }
        long entryPoint() { return entryPoint; }
        boolean fixupsApplied() { return fixupsApplied; }
        long bindCount() { return bindCount; }
        long rebaseCount() { return rebaseCount; }
        long fixupPointerCount() { return fixupPointerCount; }
        List<String> dependencies() { return dependencies; }
        List<Section> sections() { return sections; }
        List<String> warnings() { return Collections.unmodifiableList(warnings); }

        long lookupExport(String symbol) {
            DyldExportTrie.Export export = exports.get(symbol);
            if (export == null) return 0;
            if (export.reexport) return 0;
            if (export.absolute) return export.address;
            return preferredBase + export.address + slide;
        }

        Section findSection(String sectionName) {
            for (Section section : sections) if (sectionName.equals(section.name)) return section;
            return null;
        }

        long readPointer(long address) {
            Segment s = findSegment(address, 8);
            int offset = (int) (address - s.mappedAddress);
            return u64(s.bytes, offset, true);
        }

        int readInt32(long address) {
            Segment s = findSegment(address, 4);
            int offset = (int) (address - s.mappedAddress);
            return (int) u32(s.bytes, offset, true);
        }

        void writePointer(long address, long value) {
            Segment s = findSegment(address, 8);
            int offset = (int) (address - s.mappedAddress);
            for (int i = 0; i < 8; i++) s.bytes[offset + i] = (byte) (value >>> (i * 8));
        }

        int readByte(long address) {
            Segment s = findSegment(address, 1);
            return s.bytes[(int) (address - s.mappedAddress)] & 255;
        }

        String readCString(long address) {
            StringBuilder result = new StringBuilder();
            for (int i = 0; i < 4096; i++) {
                int b = readByte(address + i);
                if (b == 0) return result.toString();
                result.append((char) b);
            }
            throw new IllegalArgumentException("unterminated C string (4096-byte limit)");
        }

        private Segment findSegment(long address, int width) {
            return findSegment(address, width, 0);
        }

        private Segment findSegment(long address, int width, int requiredProtection) {
            for (Segment s : segments) {
                if (s.bytes == null) continue;
                long offset = address - s.mappedAddress;
                if (offset >= 0 && offset <= s.bytes.length && width <= s.bytes.length - offset) {
                    if ((s.initProt & requiredProtection) != requiredProtection)
                        throw new SecurityException("memory protection violation at 0x"
                                + Long.toHexString(address) + " in " + s.name);
                    return s;
                }
            }
            throw new IllegalArgumentException("address 0x" + Long.toHexString(address) + " is not mapped");
        }
    }

    static final class Segment {
        final String name;
        final long vmAddress, vmSize, fileOffset, fileSize;
        final int maxProt, initProt;
        long mappedAddress;
        byte[] bytes;

        Segment(String name, long vmAddress, long vmSize, long fileOffset, long fileSize,
                int maxProt, int initProt) {
            this.name = name;
            this.vmAddress = vmAddress;
            this.vmSize = vmSize;
            this.fileOffset = fileOffset;
            this.fileSize = fileSize;
            this.maxProt = maxProt;
            this.initProt = initProt;
        }
    }

    static final class Section {
        final String name, segmentName;
        final long address, size;
        Section(String name, String segmentName, long address, long size) {
            this.name = name;
            this.segmentName = segmentName;
            this.address = address;
            this.size = size;
        }
    }
}
