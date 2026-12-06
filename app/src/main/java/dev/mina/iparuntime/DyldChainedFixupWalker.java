package dev.mina.iparuntime;

import java.util.ArrayList;
import java.util.List;

/**
 * Read-only walker for chained pointer words in an ARM64 Mach-O image.
 * It classifies on-disk rebase/bind entries; it never writes relocated pointers.
 */
final class DyldChainedFixupWalker {
    private static final int MAX_SEGMENTS = 4096;
    private static final int MAX_CHAINS_PER_PAGE = 1024;
    private static final long MAX_POINTERS = 1_000_000L;

    private DyldChainedFixupWalker() {}

    static String inspect(byte[] image) {
        try {
            return inspectChecked(image);
        } catch (RuntimeException ex) {
            return "Pointer-chain walk rejected: " + ex.getMessage();
        }
    }

    private static String inspectChecked(byte[] image) {
        if (image == null || image.length < 32) throw new IllegalArgumentException("Mach-O image is truncated");
        long[] slice = MachOInspector.findArm64SliceRange(image);
        if (slice == null) throw new IllegalArgumentException("no complete ARM64 Mach-O slice");
        long[] fixups = MachOInspector.findChainedFixupsRange(image);
        if (fixups == null) return "Pointer-chain walk: no ARM64 chained-fixups command";
        long sliceBase = slice[0], sliceSize = slice[1];
        long sliceEnd = sliceBase + sliceSize;
        if (fixups[0] < sliceBase || fixups[0] > sliceEnd || fixups[1] > sliceEnd - fixups[0])
            throw new IllegalArgumentException("fixups blob exceeds selected ARM64 slice");
        if (fixups[1] < 28 || fixups[1] > 16L * 1024L * 1024L)
            throw new IllegalArgumentException("fixups blob size outside supported range");
        int blobStart = (int)fixups[0];
        byte[] blob = new byte[(int)fixups[1]];
        System.arraycopy(image, blobStart, blob, 0, blob.length);

        List<Segment> segments = readSegments(image, (int)sliceBase, (int)sliceEnd);
        List<DyldImportTable.Entry> imports = java.util.Collections.emptyList();
        String importWarning = null;
        try {
            imports = DyldImportTable.parse(blob);
        } catch (RuntimeException ex) {
            importWarning = ex.getMessage();
        }
        long startsOffset = u32(blob, 4);
        if (startsOffset < 28) throw new IllegalArgumentException("starts table overlaps fixups header");
        require(blob, startsOffset, 4);
        long segCount = u32(blob, (int)startsOffset);
        if (segCount > MAX_SEGMENTS || segCount > segments.size())
            throw new IllegalArgumentException("starts table segment count exceeds Mach-O segments");
        require(blob, startsOffset + 4, segCount * 4);

        long pointers = 0, binds = 0, rebases = 0, nonPointers = 0, chains = 0;
        int unsupported = 0;
        long pagesWalked = 0;
        List<String> samples = new ArrayList<>();

        for (int segIndex=0; segIndex<(int)segCount; segIndex++) {
            long relative = u32(blob, (int)startsOffset + 4 + segIndex*4);
            if (relative == 0) continue;
            long info = startsOffset + relative;
            require(blob, info, 22);
            long recordSize = u32(blob, (int)info);
            if (recordSize < 22 || recordSize > blob.length-info)
                throw new IllegalArgumentException("segment starts record outside fixups blob");
            Segment segment = segments.get(segIndex);
            int pageSize = u16(blob, (int)info + 4);
            int pointerFormat = u16(blob, (int)info + 6);
            int pageCount = u16(blob, (int)info + 20);
            long segmentOffset = u64(blob, (int)info + 8);
            long maxValidPointer = u32(blob, (int)info + 16);
            long pageArrayBytes = recordSize - 22;
            long pageArrayCount = pageArrayBytes / 2;
            if (pageSize < 4096 || (pageSize & (pageSize-1)) != 0)
                throw new IllegalArgumentException("invalid page size for segment " + segment.name);
            if (22L + pageCount*2L > recordSize)
                throw new IllegalArgumentException("page-start array exceeds segment record");
            if ((long)pageCount * pageSize > segment.vmSize + pageSize)
                throw new IllegalArgumentException("page table exceeds virtual segment " + segment.name);
            DyldChainedPointerDecoder.Decoded formatProbe = DyldChainedPointerDecoder.decode(pointerFormat, 0);
            if (!formatProbe.supported) {
                unsupported++;
                continue;
            }
            int pointerWidth = (pointerFormat == 3 || pointerFormat == 4 || pointerFormat == 5) ? 4 : 8;
            for (int pageIndex=0; pageIndex<pageCount; pageIndex++) {
                if (++pagesWalked > 100000L)
                    throw new IllegalArgumentException("page-chain table exceeds safety limit");
                int pageStart = u16(blob, (int)info + 22 + pageIndex*2);
                if (pageStart == 0xffff) continue;
                long pageBase = (long)pageIndex * pageSize;
                if (pageBase >= segment.vmSize || pageBase >= segment.fileSize) continue;
                if ((pageStart & 0x8000) != 0) {
                    int overflowIndex = pageStart & 0x7fff;
                    boolean last = false;
                    int multiCount = 0;
                    while (!last) {
                        if (overflowIndex >= pageArrayCount || ++multiCount > MAX_CHAINS_PER_PAGE)
                            throw new IllegalArgumentException("multi-start chain list outside segment record");
                        int entry = u16(blob, (int)info + 22 + overflowIndex*2);
                        last = (entry & 0x8000) != 0;
                        int chainStart = entry & 0x7fff;
                        long[] counts = walkChain(image, sliceBase, sliceEnd, segment, pageBase,
                                chainStart, pageSize, pointerWidth, pointerFormat, maxValidPointer, imports, samples,
                                pointers, binds, rebases, nonPointers);
                        pointers = counts[0]; binds = counts[1]; rebases = counts[2]; nonPointers = counts[3];
                        chains++;
                        overflowIndex++;
                    }
                } else {
                    long[] counts = walkChain(image, sliceBase, sliceEnd, segment, pageBase,
                            pageStart, pageSize, pointerWidth, pointerFormat, maxValidPointer, imports, samples,
                            pointers, binds, rebases, nonPointers);
                    pointers = counts[0]; binds = counts[1]; rebases = counts[2]; nonPointers = counts[3];
                    chains++;
                }
            }
        }

        StringBuilder out = new StringBuilder("Chained pointer walk: completed (read-only)");
        out.append("\nSegments in Mach-O: ").append(segments.size())
                .append("\nChains visited: ").append(chains)
                .append("\nPointer words decoded: ").append(pointers)
                .append("\nBind entries: ").append(binds)
                .append("\nRebase entries: ").append(rebases)
                .append("\n32-bit non-pointer entries: ").append(nonPointers)
                .append("\nUnsupported segment pointer formats: ").append(unsupported)
                .append("\nImport symbols parsed: ").append(imports.size());
        if (importWarning != null) out.append("\nImport table warning: ").append(importWarning);
        if (!samples.isEmpty()) {
            out.append("\nPointer samples:");
            for (String sample : samples) out.append("\n  • ").append(sample);
        }
        out.append("\nNo pointer was changed; no relocation, symbol resolution or code execution occurred.");
        return out.toString();
    }

    private static long[] walkChain(byte[] image, long sliceBase, long sliceEnd, Segment segment,
            long pageBase, int chainStart, int pageSize, int pointerWidth, int pointerFormat,
            long maxValidPointer, List<DyldImportTable.Entry> imports, List<String> samples, long pointers, long binds,
            long rebases, long nonPointers) {
        if (chainStart < 0 || chainStart + pointerWidth > pageSize)
            throw new IllegalArgumentException("chain start outside page in " + segment.name);
        long pageFile = segment.fileOffset + pageBase;
        if (pageFile < segment.fileOffset || pageFile >= segment.fileOffset + segment.fileSize)
            throw new IllegalArgumentException("page is outside file-backed segment " + segment.name);
        long cursor = chainStart;
        int steps = 0;
        while (true) {
            if (++steps > pageSize / Math.max(1, pointerWidth) + 1)
                throw new IllegalArgumentException("chain exceeds page step limit");
            if (cursor < 0 || cursor + pointerWidth > pageSize)
                throw new IllegalArgumentException("pointer word crosses page boundary");
            long fileOffset = sliceBase + pageFile + cursor;
            if (fileOffset < sliceBase || fileOffset > sliceEnd
                    || pointerWidth > sliceEnd-fileOffset || fileOffset > image.length
                    || pointerWidth > image.length-fileOffset)
                throw new IllegalArgumentException("pointer word outside Mach-O image");
            if (pageBase + cursor + pointerWidth > segment.fileSize)
                throw new IllegalArgumentException("pointer word is not file-backed in " + segment.name);
            long raw = pointerWidth == 8 ? u64(image, (int)fileOffset) : u32(image, (int)fileOffset);
            DyldChainedPointerDecoder.Decoded decoded = DyldChainedPointerDecoder.decode(pointerFormat, raw);
            if (!decoded.supported) throw new IllegalArgumentException("unsupported pointer format " + pointerFormat);
            pointers++;
            if (pointers > MAX_POINTERS) throw new IllegalArgumentException("pointer count exceeds safety limit");
            boolean nonPointer = pointerFormat == 3 && !decoded.bind && decoded.target > maxValidPointer;
            if (nonPointer) nonPointers++;
            else if (decoded.bind) binds++;
            else rebases++;
            if (samples.size() < 12) {
                String detail = decoded.describe();
                if (decoded.bind && decoded.ordinal >= 0 && decoded.ordinal < imports.size()) {
                    detail += ", import={" + imports.get((int)decoded.ordinal).describe() + "}";
                } else if (decoded.bind) {
                    detail += ", import=(ordinal outside parsed import table)";
                }
                samples.add(segment.name + " +0x" + Long.toHexString(pageBase+cursor)
                        + ": " + detail);
            }
            long next = decoded.nextBytes();
            if (decoded.next == 0) break;
            if (next <= 0 || next > pageSize || cursor + next <= cursor)
                throw new IllegalArgumentException("invalid next-pointer stride");
            cursor += next;
        }
        return new long[] {pointers, binds, rebases, nonPointers};
    }

    private static List<Segment> readSegments(byte[] image, int base, int limit) {
        if (limit-base < 32) throw new IllegalArgumentException("ARM64 Mach-O header truncated");
        boolean little = u32le(image, base) == 0xfeedfacf;
        if (!little && u32be(image, base) != 0xfeedfacf)
            throw new IllegalArgumentException("selected ARM64 slice has invalid magic");
        int ncmds = read32(image, base+16, little);
        long commandBytes = u32(image, base+20, little);
        if (ncmds < 0 || ncmds > 65536 || commandBytes > limit-base-32)
            throw new IllegalArgumentException("Mach-O load command region invalid");
        long p=(long)base+32, end=p+commandBytes;
        List<Segment> result=new ArrayList<>();
        for(int i=0;i<ncmds;i++) {
            if(p+8>end) throw new IllegalArgumentException("truncated load command");
            long cmd=u32(image,(int)p,little), size=u32(image,(int)p+4,little);
            if(size<8 || p+size>end) throw new IllegalArgumentException("invalid load-command size");
            if(cmd==0x19L) {
                if(size<72) throw new IllegalArgumentException("short LC_SEGMENT_64");
                String name=cString(image,(int)p+8,(int)p+24);
                long vmAddr=u64(image,(int)p+24,little), vmSize=u64(image,(int)p+32,little);
                long fileOff=u64(image,(int)p+40,little), fileSize=u64(image,(int)p+48,little);
                if(vmAddr<0 || vmSize<0 || fileOff<0 || fileSize<0 || fileSize>vmSize
                        || fileOff > limit-base || fileSize > limit-base-fileOff)
                    throw new IllegalArgumentException("invalid segment ranges or file bounds");
                result.add(new Segment(name,vmAddr,vmSize,fileOff,fileSize));
            }
            p+=size;
        }
        return result;
    }

    private static String cString(byte[] b,int start,int end) {
        int p=start; while(p<end && b[p]!=0)p++;
        return new String(b,start,p-start,java.nio.charset.StandardCharsets.UTF_8);
    }
    private static int u16(byte[] b,int p){require(b,p,2);return(b[p]&255)|((b[p+1]&255)<<8);}
    private static int read32(byte[] b,int p,boolean little){return (int)u32(b,p,little);}
    private static int u32le(byte[] b,int p){return (int)u32(b,p,true);}
    private static int u32be(byte[] b,int p){return (int)u32(b,p,false);}
    private static long u32(byte[] b,int p) { return u32(b,p,true); }
    private static long u64(byte[] b,int p,boolean little) {
        require(b,p,8);
        long v=0;
        if (little) {
            for (int i=7;i>=0;i--) v=(v<<8)|(b[p+i]&255L);
        } else {
            for (int i=0;i<8;i++) v=(v<<8)|(b[p+i]&255L);
        }
        return v;
    }
    private static long u32(byte[] b,int p,boolean little) {
        require(b,p,4);
        if(little)return(b[p]&255L)|((b[p+1]&255L)<<8)|((b[p+2]&255L)<<16)|((b[p+3]&255L)<<24);
        return((b[p]&255L)<<24)|((b[p+1]&255L)<<16)|((b[p+2]&255L)<<8)|(b[p+3]&255L);
    }
    private static long u64(byte[] b,int p) {
        require(b,p,8); long v=0;
        for(int i=7;i>=0;i--)v=(v<<8)|(b[p+i]&255L);
        return v;
    }
    private static void require(byte[] b,long p,long n) {
        if(p<0||n<0||p>b.length||n>b.length-p)
            throw new IllegalArgumentException("binary range outside input");
    }
    private static final class Segment {
        final String name; final long vmAddr,vmSize,fileOffset,fileSize;
        Segment(String n,long a,long vs,long fo,long fs){name=n;vmAddr=a;vmSize=vs;fileOffset=fo;fileSize=fs;}
    }
}
