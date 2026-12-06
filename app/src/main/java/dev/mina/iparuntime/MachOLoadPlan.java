package dev.mina.iparuntime;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Validates an ARM64 Mach-O image's basic segment map before a future loader.
 * It does not mmap memory, relocate pointers, resolve dylibs or execute code.
 */
final class MachOLoadPlan {
    private static final long MAX_SEGMENT_VM_SIZE = 1L << 40;
    private static final long PAGE_SIZE = 4096L;

    private MachOLoadPlan() {}

    static String inspect(byte[] data, long executableSize) {
        try {
            Slice slice = selectArm64Slice(data);
            if (slice == null) return "\nLoad plan: no complete ARM64 Mach-O slice in inspected data";
            return buildPlan(data, slice.base, slice.limit, executableSize, slice.little);
        } catch (RuntimeException ex) {
            return "\nLoad plan rejected: " + ex.getMessage();
        }
    }

    private static String buildPlan(byte[] b, int base, int limit, long executableSize, boolean little) {
        if (limit - base < 32) throw new IllegalArgumentException("truncated 64-bit header");
        if (read32(b, base, little) != 0xfeedfacf) throw new IllegalArgumentException("not a 64-bit Mach-O image");
        int cpu = read32(b, base + 4, little);
        if (cpu != 0x0100000c) throw new IllegalArgumentException("CPU is not ARM64");
        int fileType = read32(b, base + 12, little);
        int ncmds = read32(b, base + 16, little);
        long commandBytes = u32(b, base + 20, little);
        if (ncmds < 0 || ncmds > 65536 || commandBytes > limit - base - 32)
            throw new IllegalArgumentException("load-command region is truncated");

        List<Segment> segments = new ArrayList<>();
        Long entryOffset = null;
        long p = (long)base + 32;
        long end = p + commandBytes;
        for (int i=0;i<ncmds;i++) {
            if (p + 8 > end) throw new IllegalArgumentException("truncated load-command header");
            long cmd = u32(b, (int)p, little);
            long size = u32(b, (int)p + 4, little);
            if (size < 8 || p + size > end) throw new IllegalArgumentException("invalid load-command size");
            if (cmd == 0x19L) {
                if (size < 72) throw new IllegalArgumentException("short LC_SEGMENT_64");
                String name = cString(b, (int)p + 8, (int)p + 24);
                long vmAddr = u64(b, (int)p + 24, little);
                long vmSize = u64(b, (int)p + 32, little);
                long fileOff = u64(b, (int)p + 40, little);
                long fileSize = u64(b, (int)p + 48, little);
                int initProt = read32(b, (int)p + 60, little);
                if (vmAddr < 0 || vmSize < 0 || fileOff < 0 || fileSize < 0)
                    throw new IllegalArgumentException("segment uses unsupported unsigned 64-bit range");
                if (vmSize > MAX_SEGMENT_VM_SIZE || fileSize > vmSize)
                    throw new IllegalArgumentException("invalid segment size: " + name);
                if (vmAddr + vmSize < vmAddr)
                    throw new IllegalArgumentException("virtual address overflow: " + name);
                if (executableSize >= 0 && (fileOff > executableSize || fileSize > executableSize - fileOff))
                    throw new IllegalArgumentException("segment exceeds executable file: " + name);
                if (fileSize > 0 && (vmAddr % PAGE_SIZE) != (fileOff % PAGE_SIZE))
                    throw new IllegalArgumentException("segment page offset mismatch: " + name);
                segments.add(new Segment(name, vmAddr, vmSize, fileOff, fileSize, initProt));
            } else if (cmd == 0x80000028L && size >= 24) {
                long offset = u64(b, (int)p + 8, little);
                if (offset < 0) throw new IllegalArgumentException("invalid LC_MAIN entry offset");
                entryOffset = offset;
            }
            p += size;
        }
        if (segments.isEmpty()) throw new IllegalArgumentException("no LC_SEGMENT_64 commands");
        segments.sort((a, b2) -> Long.compareUnsigned(a.vmAddr, b2.vmAddr));
        for (int i=1;i<segments.size();i++) {
            Segment prev=segments.get(i-1), next=segments.get(i);
            long prevEnd=prev.vmAddr+prev.vmSize;
            if (Long.compareUnsigned(next.vmAddr, prevEnd) < 0 && prev.vmSize != 0 && next.vmSize != 0)
                throw new IllegalArgumentException("overlapping virtual segments: " + prev.name + " / " + next.name);
        }
        if (entryOffset != null) {
            boolean found=false;
            for (Segment s:segments) {
                if (s.fileSize > 0 && entryOffset >= s.fileOff && entryOffset < s.fileOff+s.fileSize) {
                    found=true; break;
                }
            }
            if (!found) throw new IllegalArgumentException("LC_MAIN entry point is outside file-backed segments");
        }

        StringBuilder out=new StringBuilder("\nLoad-map validation: PASS (metadata only)");
        out.append("\nImage type: ").append(fileTypeName(fileType));
        out.append("\nSegments validated: ").append(segments.size());
        for (Segment s:segments) {
            out.append("\n  • ").append(s.name)
                    .append(" vm=0x").append(Long.toHexString(s.vmAddr))
                    .append("+0x").append(Long.toHexString(s.vmSize))
                    .append(" file=0x").append(Long.toHexString(s.fileOff))
                    .append("+0x").append(Long.toHexString(s.fileSize))
                    .append(" prot=").append(protection(s.initProt));
        }
        if (entryOffset != null) out.append("\nEntry point validation: PASS (file offset 0x").append(Long.toHexString(entryOffset)).append(")");
        out.append("\nNote: no memory mapping, relocations, linking or execution performed.");
        return out.toString();
    }

    private static Slice selectArm64Slice(byte[] b) {
        if (b == null || b.length < 4) return null;
        int le=u32le(b,0), be=u32be(b,0);
        if (le==0xfeedfacf) return new Slice(0,b.length,true);
        if (be==0xfeedfacf) return new Slice(0,b.length,false);
        boolean fatBig=be==0xcafebabe || be==0xcafebabf;
        boolean fatLittle=le==0xcafebabe || le==0xcafebabf;
        if (!fatBig && !fatLittle) return null;
        boolean little=fatLittle;
        boolean fat64= (fatBig && be==0xcafebabf) || (fatLittle && le==0xcafebabf);
        if (b.length<8) return null;
        long count=u32(b,4,little);
        int stride=fat64?32:20;
        if (count<1 || count>64 || 8L+count*stride>b.length) return null;
        for(int i=0;i<(int)count;i++) {
            int p=8+i*stride;
            if(read32(b,p,little)!=0x0100000c) continue;
            long off=fat64?u64(b,p+8,little):u32(b,p+8,little);
            long size=fat64?u64(b,p+16,little):u32(b,p+12,little);
            if(off<0 || size<32 || off>b.length || size>b.length-off) return null;
            int base=(int)off;
            int ml=u32le(b,base), mb=u32be(b,base);
            boolean sliceLittle=ml==0xfeedfacf;
            if(!sliceLittle && mb!=0xfeedfacf) return null;
            return new Slice(base,(int)(off+size),sliceLittle);
        }
        return null;
    }

    private static String protection(int p) {
        StringBuilder s=new StringBuilder();
        if((p&1)!=0)s.append('R');
        if((p&2)!=0)s.append('W');
        if((p&4)!=0)s.append('X');
        return s.length()==0?"---":s.toString();
    }
    private static String fileTypeName(int t) {
        switch(t){case 2:return "MH_EXECUTE";case 6:return "MH_DYLIB";case 8:return "MH_BUNDLE";default:return "Mach-O type "+t;}
    }
    private static String cString(byte[] b,int start,int end) {
        int p=start; while(p<end && b[p]!=0)p++;
        return new String(b,start,p-start,java.nio.charset.StandardCharsets.UTF_8);
    }
    private static int u32le(byte[] b,int p){return (int)u32(b,p,true);}
    private static int u32be(byte[] b,int p){return (int)u32(b,p,false);}
    private static int read32(byte[] b,int p,boolean le){return (int)u32(b,p,le);}
    private static long u32(byte[] b,int p,boolean le){
        if(p<0||p+4>b.length)throw new IllegalArgumentException("out-of-bounds read");
        if(le)return (b[p]&255L)|((b[p+1]&255L)<<8)|((b[p+2]&255L)<<16)|((b[p+3]&255L)<<24);
        return ((b[p]&255L)<<24)|((b[p+1]&255L)<<16)|((b[p+2]&255L)<<8)|(b[p+3]&255L);
    }
    private static long u64(byte[] b,int p,boolean le){
        if(p<0||p+8>b.length)throw new IllegalArgumentException("out-of-bounds 64-bit read");
        long v=0;
        if(le)for(int i=7;i>=0;i--)v=(v<<8)|(b[p+i]&255L);
        else for(int i=0;i<8;i++)v=(v<<8)|(b[p+i]&255L);
        return v;
    }
    private static final class Slice {
        final int base,limit; final boolean little;
        Slice(int base,int limit,boolean little){this.base=base;this.limit=limit;this.little=little;}
    }
    private static final class Segment {
        final String name;final long vmAddr,vmSize,fileOff,fileSize;final int initProt;
        Segment(String n,long a,long s,long o,long fs,int p){name=n;vmAddr=a;vmSize=s;fileOff=o;fileSize=fs;initProt=p;}
    }
}
