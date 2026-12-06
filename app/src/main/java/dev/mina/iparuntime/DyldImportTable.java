package dev.mina.iparuntime;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.zip.InflaterInputStream;

/** Reads the chained-fixups import table and symbol pool; does not resolve symbols. */
final class DyldImportTable {
    private static final int MAX_IMPORTS = 100000;
    private static final int MAX_SYMBOL_POOL = 16 * 1024 * 1024;

    private DyldImportTable() {}

    static List<Entry> parse(byte[] blob) {
        if (blob == null || blob.length < 28) return Collections.emptyList();
        long importsOffset = u32(blob, 8);
        long symbolsOffset = u32(blob, 12);
        long importCount = u32(blob, 16);
        long importsFormat = u32(blob, 20);
        long symbolsFormat = u32(blob, 24);
        if (importCount == 0) return Collections.emptyList();
        if (importCount > MAX_IMPORTS) throw new IllegalArgumentException("too many chained imports");
        int recordSize;
        if (importsFormat == 1) recordSize = 4;
        else if (importsFormat == 2) recordSize = 8;
        else if (importsFormat == 3) recordSize = 16;
        else throw new IllegalArgumentException("unsupported import record format " + importsFormat);
        require(blob, importsOffset, importCount * recordSize);
        require(blob, symbolsOffset, 1);

        byte[] pool;
        if (symbolsFormat == 0) {
            pool = Arrays.copyOfRange(blob, (int)symbolsOffset, blob.length);
        } else if (symbolsFormat == 1) {
            pool = inflatePool(blob, (int)symbolsOffset);
        } else {
            throw new IllegalArgumentException("unsupported symbol pool format " + symbolsFormat);
        }

        List<Entry> entries = new ArrayList<>((int)importCount);
        for (int i=0; i<(int)importCount; i++) {
            int pos = (int)(importsOffset + (long)i * recordSize);
            int libraryOrdinal;
            boolean weak;
            long nameOffset;
            long addend = 0;
            if (importsFormat == 3) {
                long raw = u64(blob, pos);
                int rawOrdinal = (int)(raw & 0xffff);
                libraryOrdinal = rawOrdinal > 0xfff0 ? (short)rawOrdinal : rawOrdinal;
                weak = ((raw >>> 16) & 1) != 0;
                nameOffset = (raw >>> 32) & 0xffffffffL;
                addend = u64(blob, pos + 8);
            } else {
                long raw = u32(blob, pos);
                int rawOrdinal = (int)(raw & 0xff);
                libraryOrdinal = rawOrdinal > 0xf0 ? (byte)rawOrdinal : rawOrdinal;
                weak = ((raw >>> 8) & 1) != 0;
                nameOffset = (raw >>> 9) & 0x7fffff;
                if (importsFormat == 2) addend = (int)u32(blob, pos + 4);
            }
            String symbol = readName(pool, nameOffset);
            entries.add(new Entry(i, libraryOrdinal, weak, nameOffset, addend, symbol));
        }
        return entries;
    }

    private static byte[] inflatePool(byte[] blob, int offset) {
        try (InflaterInputStream in = new InflaterInputStream(new ByteArrayInputStream(blob, offset, blob.length-offset));
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            int n;
            while ((n = in.read(buffer)) != -1) {
                if ((long)out.size() + n > MAX_SYMBOL_POOL)
                    throw new IllegalArgumentException("decompressed chained symbol pool exceeds 16 MiB");
                out.write(buffer, 0, n);
            }
            return out.toByteArray();
        } catch (IOException ex) {
            throw new IllegalArgumentException("unable to decompress chained symbol pool", ex);
        }
    }

    private static String readName(byte[] pool, long offset) {
        if (offset < 0 || offset >= pool.length || offset > Integer.MAX_VALUE) return "(invalid symbol offset)";
        int start = (int)offset;
        int end = start;
        int limit = Math.min(pool.length, start + 512);
        while (end < limit && pool[end] != 0) end++;
        if (end == limit) return "(unterminated symbol name)";
        return new String(pool, start, end-start, java.nio.charset.StandardCharsets.UTF_8);
    }

    private static long u32(byte[] b, int p) {
        require(b, p, 4);
        return (b[p]&255L)|((b[p+1]&255L)<<8)|((b[p+2]&255L)<<16)|((b[p+3]&255L)<<24);
    }
    private static long u64(byte[] b, int p) {
        require(b, p, 8);
        long v=0; for(int i=7;i>=0;i--) v=(v<<8)|(b[p+i]&255L);
        return v;
    }
    private static void require(byte[] b, long p, long n) {
        if (p < 0 || n < 0 || p > b.length || n > b.length-p)
            throw new IllegalArgumentException("import table range outside fixups blob");
    }

    static final class Entry {
        final int index;
        final int libraryOrdinal;
        final boolean weak;
        final long nameOffset;
        final long addend;
        final String symbol;
        Entry(int i, int lib, boolean w, long off, long a, String s) {
            index=i; libraryOrdinal=lib; weak=w; nameOffset=off; addend=a; symbol=s;
        }
        String describe() {
            return "#" + index + " " + symbol + " (library ordinal " + libraryOrdinal
                    + (weak ? ", weak" : ", strong") + ", addend " + addend + ")";
        }
    }
}
