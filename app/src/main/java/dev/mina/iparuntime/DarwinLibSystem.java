package dev.mina.iparuntime;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Synthetic ARM64 libSystem shim. It exports a small, explicit set of C
 * functions as real AArch64 stubs which enter the host bridge via SVC #0x81.
 */
final class DarwinLibSystem {
    static final String INSTALL_NAME = "/usr/lib/libSystem.B.dylib";
    static final int SVC_HOST_FUNCTION = 0x81;

    static final int FN_MALLOC = 1;
    static final int FN_FREE = 2;
    static final int FN_MEMCPY = 3;
    static final int FN_MEMMOVE = 4;
    static final int FN_MEMSET = 5;
    static final int FN_STRLEN = 6;
    static final int FN_STRCMP = 7;
    static final int FN_CALLOC = 8;
    static final int FN_REALLOC = 9;
    static final int FN_ABORT = 10;
    static final int FN_STACK_CHECK_FAIL = 11;

    private static final long TEXT_BASE = 0x600000000L;
    private static final int STUB_BASE = 0x100;
    private static final int STUB_SIZE = 12;
    private static final int LINKEDIT_OFFSET = 0x2000;
    private static final int FILE_SIZE = 0x3000;

    private DarwinLibSystem() {}

    static byte[] createMachO() {
        TreeMap<String, Integer> functions = new TreeMap<>();
        functions.put("_malloc", FN_MALLOC);
        functions.put("_free", FN_FREE);
        functions.put("_memcpy", FN_MEMCPY);
        functions.put("_memmove", FN_MEMMOVE);
        functions.put("_memset", FN_MEMSET);
        functions.put("_strlen", FN_STRLEN);
        functions.put("_strcmp", FN_STRCMP);
        functions.put("_calloc", FN_CALLOC);
        functions.put("_realloc", FN_REALLOC);
        functions.put("_abort", FN_ABORT);
        functions.put("___stack_chk_fail", FN_STACK_CHECK_FAIL);

        TreeMap<String, Long> exports = new TreeMap<>();
        int index = 0;
        for (String name : functions.keySet()) {
            int offset = STUB_BASE + index * STUB_SIZE;
            exports.put(name, (long) offset);
            index++;
        }
        byte[] trie = buildExportTrie(exports);

        byte[] installName = INSTALL_NAME.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        int idCommandSize = (24 + installName.length + 1 + 7) & ~7;
        int commandBytes = 72 + 72 + idCommandSize + 16;
        byte[] file = new byte[FILE_SIZE];

        put32(file,0,0xfeedfacfL);
        put32(file,4,0x0100000cL);
        put32(file,8,0);
        put32(file,12,6); // MH_DYLIB
        put32(file,16,4);
        put32(file,20,commandBytes);
        put32(file,24,0);
        put32(file,28,0);

        int p = 32;
        p = segment(file,p,"__TEXT",TEXT_BASE,0x2000,0,0x2000,5);
        p = segment(file,p,"__LINKEDIT",TEXT_BASE+0x2000,0x1000,LINKEDIT_OFFSET,0x1000,1);

        put32(file,p,0x0d); // LC_ID_DYLIB
        put32(file,p+4,idCommandSize);
        put32(file,p+8,24);
        System.arraycopy(installName,0,file,p+24,installName.length);
        file[p+24+installName.length]=0;
        p += idCommandSize;

        put32(file,p,0x80000033L); // LC_DYLD_EXPORTS_TRIE
        put32(file,p+4,16);
        put32(file,p+8,LINKEDIT_OFFSET);
        put32(file,p+12,trie.length);

        // Each symbol resolves to a real ARM64 call stub: movz x16,#id; svc #0x81; ret.
        index = 0;
        for (Map.Entry<String,Integer> entry : functions.entrySet()) {
            int offset = STUB_BASE + index * STUB_SIZE;
            int movz = (int)(0xd2800000L | ((long)entry.getValue() << 5) | 16L);
            put32(file,offset,movz);
            put32(file,offset+4,0xd4001021L); // SVC #0x81
            put32(file,offset+8,0xd65f03c0L); // RET
            index++;
        }

        System.arraycopy(trie,0,file,LINKEDIT_OFFSET,trie.length);
        return file;
    }

    private static byte[] buildExportTrie(TreeMap<String, Long> exports) {
        Node root = new Node();
        for (Map.Entry<String,Long> entry : exports.entrySet()) {
            Node node = root;
            for (int i=0;i<entry.getKey().length();i++) {
                char ch = entry.getKey().charAt(i);
                if (ch > 0x7f) throw new IllegalArgumentException("synthetic export names must be ASCII");
                Node next = node.children.get(ch);
                if (next == null) {
                    next = new Node();
                    node.children.put(ch,next);
                }
                node = next;
            }
            node.terminal = true;
            node.address = entry.getValue();
        }

        List<Node> nodes = new ArrayList<>();
        collect(root,nodes);
        IdentityHashMap<Node,Long> offsets = new IdentityHashMap<>();
        for (Node node : nodes) offsets.put(node,0L);

        long total = 0;
        boolean stable = false;
        for (int iteration=0;iteration<32;iteration++) {
            IdentityHashMap<Node,Long> next = new IdentityHashMap<>();
            long cursor = 0;
            for (Node node : nodes) {
                next.put(node,cursor);
                cursor += nodeSize(node,offsets);
            }
            stable = true;
            for (Node node : nodes) {
                if (!next.get(node).equals(offsets.get(node))) { stable = false; break; }
            }
            offsets = next;
            total = cursor;
            if (stable) break;
        }
        if (!stable || total <= 0 || total > 1024 * 1024)
            throw new IllegalStateException("unable to size synthetic exports trie");

        byte[] result = new byte[(int)total];
        for (Node node : nodes) {
            int cursor = offsets.get(node).intValue();
            long terminalSize = node.terminal ? 1 + ulebSize(node.address) : 0;
            cursor = writeUleb(result,cursor,terminalSize);
            if (node.terminal) {
                cursor = writeUleb(result,cursor,0); // regular export flags
                cursor = writeUleb(result,cursor,node.address);
            }
            result[cursor++] = (byte)node.children.size();
            for (Map.Entry<Character,Node> child : node.children.entrySet()) {
                result[cursor++] = (byte)(char)child.getKey();
                result[cursor++] = 0;
                cursor = writeUleb(result,cursor,offsets.get(child.getValue()));
            }
        }
        return result;
    }

    private static void collect(Node node,List<Node> output) {
        output.add(node);
        for (Node child : node.children.values()) collect(child,output);
    }

    private static long nodeSize(Node node, Map<Node,Long> offsets) {
        long terminalSize = node.terminal ? 1 + ulebSize(node.address) : 0;
        long size = ulebSize(terminalSize) + terminalSize + 1;
        for (Map.Entry<Character,Node> child : node.children.entrySet())
            size += 2 + ulebSize(offsets.get(child.getValue()));
        return size;
    }

    private static long ulebSize(long value) {
        int count=1;
        while ((value >>>= 7) != 0) count++;
        return count;
    }

    private static int writeUleb(byte[] output,int offset,long value) {
        do {
            int b=(int)(value & 0x7f);
            value >>>= 7;
            if (value != 0) b |= 0x80;
            output[offset++]=(byte)b;
        } while (value != 0);
        return offset;
    }

    private static int segment(byte[] b,int p,String name,long vm,long vmSize,long fileOff,long fileSize,int prot) {
        put32(b,p,0x19); put32(b,p+4,72); putName(b,p+8,name);
        put64(b,p+24,vm); put64(b,p+32,vmSize); put64(b,p+40,fileOff); put64(b,p+48,fileSize);
        put32(b,p+56,prot); put32(b,p+60,prot); put32(b,p+64,0); put32(b,p+68,0);
        return p+72;
    }

    private static void putName(byte[] b,int p,String name) {
        byte[] bytes=name.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        System.arraycopy(bytes,0,b,p,Math.min(16,bytes.length));
    }
    private static void put32(byte[] b,int p,long value) {
        for(int i=0;i<4;i++) b[p+i]=(byte)(value >>> (i*8));
    }
    private static void put64(byte[] b,int p,long value) {
        for(int i=0;i<8;i++) b[p+i]=(byte)(value >>> (i*8));
    }

    private static final class Node {
        final TreeMap<Character,Node> children = new TreeMap<>();
        boolean terminal;
        long address;
    }
}
