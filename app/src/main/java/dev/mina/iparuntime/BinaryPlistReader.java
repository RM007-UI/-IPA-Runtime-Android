package dev.mina.iparuntime;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;

/** Bounds-checked reader for Apple's binary property-list (bplist00) format. */
final class BinaryPlistReader {
    private final byte[] b;
    private final long[] offsets;
    private final int refSize;
    private final int offsetSize;
    private final int top;
    private final Object[] cache;
    private final boolean[] active;

    private BinaryPlistReader(byte[] bytes) {
        if (bytes == null || bytes.length < 40) throw new IllegalArgumentException("Binary plist is truncated");
        b = bytes;
        if (!ascii(0, "bplist00")) throw new IllegalArgumentException("Not a bplist00 file");
        int trailer = b.length - 32;
        offsetSize = u8(trailer + 6);
        refSize = u8(trailer + 7);
        long count = u64(trailer + 8);
        long topObject = u64(trailer + 16);
        long table = u64(trailer + 24);
        if (offsetSize < 1 || offsetSize > 8 || refSize < 1 || refSize > 8)
            throw new IllegalArgumentException("Invalid binary plist integer sizes");
        if (count < 1 || count > 200000 || topObject >= count || table < 8 || table > trailer)
            throw new IllegalArgumentException("Invalid binary plist object table");
        if (table + count * offsetSize > trailer)
            throw new IllegalArgumentException("Binary plist offset table is out of bounds");
        offsets = new long[(int) count];
        for (int i = 0; i < offsets.length; i++) {
            long off = unsigned(table + (long)i * offsetSize, offsetSize);
            if (off < 8 || off >= table) throw new IllegalArgumentException("Invalid object offset");
            offsets[i] = off;
        }
        top = (int) topObject;
        cache = new Object[offsets.length];
        active = new boolean[offsets.length];
    }

    static Map<String, Object> read(byte[] bytes) {
        BinaryPlistReader reader = new BinaryPlistReader(bytes);
        Object root = reader.object(reader.top, 0);
        if (!(root instanceof Map)) throw new IllegalArgumentException("Binary plist root is not a dictionary");
        @SuppressWarnings("unchecked") Map<String, Object> result = (Map<String, Object>) root;
        return result;
    }

    private Object object(int index, int depth) {
        if (index < 0 || index >= offsets.length || depth > 64) throw new IllegalArgumentException("Invalid plist object reference/depth");
        if (cache[index] != null) return cache[index] == Null.VALUE ? null : cache[index];
        if (active[index]) throw new IllegalArgumentException("Cyclic plist object graph");
        active[index] = true;
        int p = (int) offsets[index];
        int marker = u8(p++);
        int type = marker >>> 4, info = marker & 15;
        Object value;
        if (type == 0) {
            if (info == 8) value = Boolean.FALSE;
            else if (info == 9) value = Boolean.TRUE;
            else if (info == 0) value = null;
            else throw new IllegalArgumentException("Unsupported simple plist value");
        } else if (type == 1) {
            int n = 1 << info; require(p, n);
            value = n <= 8 ? signed(p, n) : new BigInteger(Arrays.copyOfRange(b, p, p + n));
        } else if (type == 2) {
            int n = 1 << info; require(p, n);
            if (n == 4) value = Float.intBitsToFloat((int) unsigned(p, n));
            else if (n == 8) value = Double.longBitsToDouble(unsigned(p, n));
            else throw new IllegalArgumentException("Unsupported plist real width");
        } else if (type == 3) {
            if (info != 3) throw new IllegalArgumentException("Invalid plist date");
            require(p, 8);
            value = Double.longBitsToDouble(unsigned(p, 8)); // seconds since 2001-01-01 UTC
        } else if (type == 8) {
            int n = info + 1;
            require(p, n);
            value = n <= 8 ? unsigned(p, n) : new BigInteger(1, Arrays.copyOfRange(b, p, p + n));
        } else if (type == 4 || type == 5 || type == 6) {
            Length len = length(info, p); p = len.next;
            {
                if (len.count > 16_000_000) throw new IllegalArgumentException("Plist value too large");
                int bytes = type == 6 ? Math.multiplyExact((int)len.count, 2) : (int)len.count;
                require(p, bytes);
                if (type == 4) { byte[] data = new byte[bytes]; System.arraycopy(b, p, data, 0, bytes); value = data; }
                else value = new String(b, p, bytes, type == 6 ? StandardCharsets.UTF_16BE : StandardCharsets.US_ASCII);
            }
        } else if (type == 10) {
            Length len = length(info, p); p = len.next;
            if (len.count > 200000) throw new IllegalArgumentException("Plist array too large");
            ArrayList<Object> list = new ArrayList<>((int)len.count);
            require(p, Math.multiplyExact((int)len.count, refSize));
            for (int i=0;i<(int)len.count;i++) list.add(object((int)unsigned(p+(long)i*refSize,refSize),depth+1));
            value = list;
        } else if (type == 13) {
            Length len = length(info, p); p = len.next;
            if (len.count > 200000) throw new IllegalArgumentException("Plist dictionary too large");
            long bytes = len.count * refSize * 2;
            require(p, bytes);
            LinkedHashMap<String,Object> map = new LinkedHashMap<>();
            long values = p + len.count * refSize;
            for (int i=0;i<(int)len.count;i++) {
                Object key = object((int)unsigned(p+(long)i*refSize,refSize),depth+1);
                if (!(key instanceof String)) throw new IllegalArgumentException("Non-string plist dictionary key");
                map.put((String)key, object((int)unsigned(values+(long)i*refSize,refSize),depth+1));
            }
            value = map;
        } else {
            throw new IllegalArgumentException("Unsupported binary plist object type: " + type);
        }
        active[index] = false;
        cache[index] = value == null ? Null.VALUE : value;
        return value;
    }

    private Length length(int info, int p) {
        if (info < 15) return new Length(info, p);
        int marker = u8(p++);
        if ((marker >>> 4) != 1) throw new IllegalArgumentException("Invalid extended plist length");
        int n = 1 << (marker & 15);
        if (n > 8) throw new IllegalArgumentException("Extended plist length is too wide");
        long count = unsigned(p, n);
        if (count > Integer.MAX_VALUE) throw new IllegalArgumentException("Plist length overflow");
        return new Length((int)count, p+n);
    }
    private long signed(int p, int n) {
        require(p,n);
        if (n > 8) throw new IllegalArgumentException("Integer wider than 64 bits");
        long v = unsigned(p,n);
        if (n < 8 && (b[p] & 0x80) != 0) v |= (-1L << (n*8));
        return v;
    }
    private long u64(int p) { return unsigned(p,8); }
    private long unsigned(long p, int n) {
        require(p,n);
        long v=0;
        for(int i=0;i<n;i++) v=(v<<8)|(b[(int)p+i]&255L);
        return v;
    }
    private int u8(int p) { require(p,1); return b[p]&255; }
    private boolean ascii(int p,String s) {
        if(p<0 || p+s.length()>b.length) return false;
        for(int i=0;i<s.length();i++) if(b[p+i]!=(byte)s.charAt(i)) return false;
        return true;
    }
    private void require(long p,long n) {
        if(p<0 || n<0 || p+n>b.length) throw new IllegalArgumentException("Binary plist data is out of bounds");
    }
    private static final class Length { final int count,next; Length(int c,int n){count=c;next=n;} }
    private enum Null { VALUE }
}
