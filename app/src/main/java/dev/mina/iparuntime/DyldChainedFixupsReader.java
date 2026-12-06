package dev.mina.iparuntime;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Reader/validator for dyld_chained_fixups data blobs. It does not apply rebases or binds. */
final class DyldChainedFixupsReader {
    private DyldChainedFixupsReader() {}

    static String inspect(byte[] data) {
        try {
            return inspectChecked(data);
        } catch (RuntimeException ex) {
            return "Chained fixups rejected: " + ex.getMessage();
        }
    }

    private static String inspectChecked(byte[] b) {
        if (b == null || b.length < 28) throw new IllegalArgumentException("header truncated");
        long version = u32(b,0), startsOffset = u32(b,4), importsOffset = u32(b,8);
        long symbolsOffset = u32(b,12), importsCount = u32(b,16);
        long importsFormat = u32(b,20), symbolsFormat = u32(b,24);
        if (version != 0) throw new IllegalArgumentException("unsupported fixups version " + version);
        if (startsOffset < 28) throw new IllegalArgumentException("starts table overlaps fixups header");
        require(b, startsOffset, 4);
        if (importsCount > 100000) throw new IllegalArgumentException("too many imports");
        int recordSize;
        if (importsFormat == 1) recordSize = 4;
        else if (importsFormat == 2) recordSize = 8;
        else if (importsFormat == 3) recordSize = 16;
        else if (importsCount == 0) recordSize = 0;
        else throw new IllegalArgumentException("unsupported imports format " + importsFormat);

        long segmentCount = u32(b, (int)startsOffset);
        if (segmentCount > 4096) throw new IllegalArgumentException("too many segments in starts table");
        require(b, startsOffset + 4, segmentCount * 4);
        StringBuilder out = new StringBuilder("Chained fixups header: valid");
        out.append("\nVersion: ").append(version)
                .append("\nSegments in starts table: ").append(segmentCount)
                .append("\nImports: ").append(importsCount)
                .append(" (format ").append(importsFormat).append(")")
                .append("\nSymbols format: ").append(symbolsFormat == 0 ? "uncompressed" : "compressed/unknown");

        List<String> segmentReports = new ArrayList<>();
        int multiPages = 0;
        for (int i=0;i<(int)segmentCount;i++) {
            long relative = u32(b, (int)startsOffset + 4 + i*4);
            if (relative == 0) continue;
            long info = startsOffset + relative;
            require(b, info, 22);
            long size = u32(b,(int)info);
            if (size < 22 || size > b.length-info) throw new IllegalArgumentException("segment starts record out of bounds");
            int pageSize = u16(b,(int)info+4);
            int pointerFormat = u16(b,(int)info+6);
            long segmentOffset = u64(b,(int)info+8);
            long maxValidPointer = u32(b,(int)info+16);
            int pageCount = u16(b,(int)info+20);
            if (pageSize < 4096 || (pageSize & (pageSize - 1)) != 0)
                throw new IllegalArgumentException("invalid chained-fixups page size");
            if (22L + pageCount*2L > size) throw new IllegalArgumentException("page-start array exceeds segment record");
            int multi = 0;
            for (int p=0;p<pageCount;p++) {
                int start = u16(b,(int)info+22+p*2);
                if (start == 0xffff) continue; // no chain on this page
                if ((start & 0x8000) != 0) {
                    multi++; multiPages++;
                    int overflowIndex = start & 0x7fff;
                    long overflowPos = info + 22L + overflowIndex*2L;
                    if (overflowPos + 2 > info + size)
                        throw new IllegalArgumentException("multi-start overflow index out of bounds");
                }
            }
            boolean decoderSupported = DyldChainedPointerDecoder.decode(pointerFormat, 0).supported;
            segmentReports.add("segment " + i + ": " + pointerFormatName(pointerFormat)
                    + ", pageSize=" + pageSize + ", pages=" + pageCount
                    + ", multi-start pages=" + multi + ", segmentOffset=0x" + Long.toHexString(segmentOffset)
                    + ", maxValidPointer=0x" + Long.toHexString(maxValidPointer)
                    + ", word decoder=" + (decoderSupported ? "available" : "not implemented"));
        }
        out.append("\nSegment fixup tables: ").append(segmentReports.size());
        for (String line : segmentReports) out.append("\n  • ").append(line);
        out.append("\nMulti-start page entries: ").append(multiPages);

        if (importsCount > 0) {
            long importBytes = importsCount * recordSize;
            require(b, importsOffset, importBytes);
            if (symbolsOffset > b.length) throw new IllegalArgumentException("symbol pool offset out of bounds");
            int show = (int)Math.min(importsCount, 8);
            out.append("\nImport samples:");
            for (int i=0;i<show;i++) {
                long pos = importsOffset + (long)i*recordSize;
                long nameOffset;
                int ordinal;
                boolean weak;
                if (importsFormat == 3) {
                    long raw = u64(b,(int)pos);
                    ordinal = (short)(raw & 0xffff);
                    weak = ((raw >>> 16) & 1) != 0;
                    nameOffset = (raw >>> 32) & 0xffffffffL;
                } else {
                    long raw = u32(b,(int)pos);
                    ordinal = (byte)(raw & 0xff);
                    weak = ((raw >>> 8) & 1) != 0;
                    nameOffset = (raw >>> 9) & 0x7fffff;
                }
                String symbol = symbolsFormat == 0
                        ? cString(b, symbolsOffset + nameOffset, b.length)
                        : "(compressed symbol pool)";
                out.append("\n  • ordinal=").append(ordinal)
                        .append(", weak=").append(weak)
                        .append(", symbol=").append(symbol);
            }
            if (importsCount > show) out.append("\n  • ... ").append(importsCount-show).append(" more");
        }
        out.append("\nNote: chain pointers, rebases and symbol binds are not applied in this build.");
        return out.toString();
    }

    private static String pointerFormatName(int f) {
        switch(f) {
            case 1:return "ARM64E";
            case 2:return "PTR_64";
            case 3:return "PTR_32";
            case 4:return "PTR_32_CACHE";
            case 5:return "PTR_32_FIRMWARE";
            case 6:return "PTR_64_OFFSET";
            case 7:return "ARM64E_OFFSET";
            case 8:return "PTR_64_KERNEL_CACHE";
            case 9:return "ARM64E_USERLAND";
            case 10:return "ARM64E_FIRMWARE";
            case 11:return "X86_64_KERNEL_CACHE";
            case 12:return "ARM64E_USERLAND24";
            case 13:return "ARM64E_SHARED_CACHE";
            default:return "unknown(" + f + ")";
        }
    }
    private static String cString(byte[] b,long p,int end) {
        if(p<0 || p>=end || p>Integer.MAX_VALUE) return "(invalid name offset)";
        int start=(int)p, stop=start, limit=Math.min(end,start+256);
        while(stop<limit && b[stop]!=0) stop++;
        if(stop==limit) return "(unterminated symbol name)";
        return new String(b,start,stop-start,StandardCharsets.UTF_8);
    }
    private static int u16(byte[] b,int p) { require(b,p,2); return (b[p]&255)|((b[p+1]&255)<<8); }
    private static long u32(byte[] b,int p) {
        require(b,p,4);
        return (b[p]&255L)|((b[p+1]&255L)<<8)|((b[p+2]&255L)<<16)|((b[p+3]&255L)<<24);
    }
    private static long u64(byte[] b,int p) {
        require(b,p,8); long v=0;
        for(int i=7;i>=0;i--)v=(v<<8)|(b[p+i]&255L);
        return v;
    }
    private static void require(byte[] b,long p,long n) {
        if(p<0||n<0||p>b.length||n>b.length-p)
            throw new IllegalArgumentException("offset/size outside fixups blob");
    }
}
