package dev.mina.iparuntime;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/** Bounded parser for the dyld exports trie. Values are unslid trie addresses. */
final class DyldExportTrie {
    private static final int MAX_NODES = 200000;
    private static final int MAX_DEPTH = 1024;

    private DyldExportTrie() {}

    static Map<String, Export> parse(byte[] trie) {
        if (trie == null || trie.length == 0) return new LinkedHashMap<>();
        Map<String, Export> out = new LinkedHashMap<>();
        Set<String> visited = new HashSet<>();
        walk(trie, 0, "", out, visited, 0);
        return out;
    }

    private static void walk(byte[] data, long offset, String prefix, Map<String, Export> out,
                             Set<String> visited, int depth) {
        if (depth > MAX_DEPTH) throw new IllegalArgumentException("exports trie exceeds depth limit");
        if (offset < 0 || offset >= data.length) throw new IllegalArgumentException("exports trie node offset is invalid");
        String visitKey = offset + ":" + prefix;
        if (!visited.add(visitKey)) return;
        if (visited.size() > MAX_NODES) throw new IllegalArgumentException("exports trie exceeds node limit");

        Cursor cursor = new Cursor((int) offset);
        long terminalSize = readUleb(data, cursor);
        long terminalStart = cursor.position;
        long terminalEnd = terminalStart + terminalSize;
        require(data, terminalStart, terminalSize);
        if (terminalSize > 0) {
            Cursor terminal = new Cursor((int) terminalStart);
            long flags = readUleb(data, terminal);
            Export export = new Export();
            export.flags = flags;
            export.absolute = (flags & 0x03) == 0x02;
            export.weak = (flags & 0x04) != 0;
            export.reexport = (flags & 0x08) != 0;
            export.stubAndResolver = (flags & 0x10) != 0;
            if (export.reexport) {
                export.reexportOrdinal = readUleb(data, terminal);
                export.reexportName = readCString(data, terminal);
            } else {
                export.address = readUleb(data, terminal);
                if (export.stubAndResolver) export.resolverAddress = readUleb(data, terminal);
            }
            if (terminal.position > terminalEnd) throw new IllegalArgumentException("exports trie terminal exceeds its record");
            out.put(prefix, export);
        }

        cursor.position = (int) terminalEnd;
        require(data, cursor.position, 1);
        int childCount = data[cursor.position++] & 255;
        for (int i = 0; i < childCount; i++) {
            String edge = readCString(data, cursor);
            if (edge.isEmpty()) throw new IllegalArgumentException("empty exports-trie edge");
            long childOffset = readUleb(data, cursor);
            if (childOffset >= data.length) throw new IllegalArgumentException("exports-trie child offset is invalid");
            walk(data, childOffset, prefix + edge, out, visited, depth + 1);
        }
    }

    private static long readUleb(byte[] data, Cursor cursor) {
        long value = 0;
        int shift = 0;
        for (int i = 0; i < 10; i++) {
            require(data, cursor.position, 1);
            int b = data[cursor.position++] & 255;
            if (shift == 63 && (b & 0x7e) != 0) throw new IllegalArgumentException("ULEB128 overflow");
            value |= (long) (b & 0x7f) << shift;
            if ((b & 0x80) == 0) return value;
            shift += 7;
        }
        throw new IllegalArgumentException("unterminated ULEB128 value");
    }

    private static String readCString(byte[] data, Cursor cursor) {
        int start = cursor.position;
        while (cursor.position < data.length && data[cursor.position] != 0) cursor.position++;
        if (cursor.position >= data.length) throw new IllegalArgumentException("unterminated exports-trie string");
        String value = new String(data, start, cursor.position - start, StandardCharsets.UTF_8);
        cursor.position++;
        return value;
    }

    private static void require(byte[] data, long offset, long size) {
        if (offset < 0 || size < 0 || offset > data.length || size > data.length - offset)
            throw new IllegalArgumentException("exports trie range is outside buffer");
    }

    static final class Export {
        long flags, address, resolverAddress, reexportOrdinal;
        boolean absolute, weak, reexport, stubAndResolver;
        String reexportName;
    }

    private static final class Cursor {
        int position;
        Cursor(int position) { this.position = position; }
    }
}
