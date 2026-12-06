package dev.mina.iparuntime;

/** Decodes on-disk chained-fixup pointer words without modifying or applying them. */
final class DyldChainedPointerDecoder {
    private DyldChainedPointerDecoder() {}

    static Decoded decode(int format, long raw) {
        Decoded d = new Decoded();
        d.format = format;
        switch (format) {
            case 2: // DYLD_CHAINED_PTR_64
            case 6: // DYLD_CHAINED_PTR_64_OFFSET
                d.stride = 4;
                d.next = (int)((raw >>> 51) & 0xfff);
                d.bind = (raw & Long.MIN_VALUE) != 0;
                if (d.bind) {
                    d.ordinal = raw & 0xffffffL;
                    d.addend = (raw >>> 24) & 0xffL;
                } else {
                    d.target = raw & 0xfffffffffL;
                    d.high8 = (int)((raw >>> 36) & 0xff);
                }
                break;

            case 4: // DYLD_CHAINED_PTR_32_CACHE
                d.stride = 4;
                d.next = (int)((raw >>> 30) & 0x3);
                d.target = raw & 0x3fffffffL;
                break;

            case 5: // DYLD_CHAINED_PTR_32_FIRMWARE
                d.stride = 4;
                d.next = (int)((raw >>> 26) & 0x3f);
                d.target = raw & 0x3ffffffL;
                break;

            case 3: // DYLD_CHAINED_PTR_32
                d.stride = 4;
                d.bind = ((raw >>> 31) & 1) != 0;
                d.next = (int)((raw >>> 26) & 0x1f);
                if (d.bind) {
                    d.ordinal = raw & 0xfffffL;
                    d.addend = (raw >>> 20) & 0x3fL;
                } else {
                    d.target = raw & 0x3ffffffL;
                }
                break;

            case 1:  // DYLD_CHAINED_PTR_ARM64E
            case 7:  // legacy ARM64E_OFFSET / kernel layout
            case 9:  // DYLD_CHAINED_PTR_ARM64E_USERLAND
            case 10: // DYLD_CHAINED_PTR_ARM64E_FIRMWARE
            case 12: // DYLD_CHAINED_PTR_ARM64E_USERLAND24
                decodeArm64e(d, raw);
                d.stride = (format == 7 || format == 10) ? 4 : 8;
                break;

            case 13: // DYLD_CHAINED_PTR_ARM64E_SHARED_CACHE
                d.authenticated = ((raw >>> 63) & 1) != 0;
                d.bind = false;
                d.next = (int)((raw >>> 52) & 0x7ff);
                d.target = raw & 0x3ffffffffL;
                if (d.authenticated) {
                    d.diversity = (int)((raw >>> 34) & 0xffff);
                    d.addressDiversity = ((raw >>> 50) & 1) != 0;
                    d.key = (int)((raw >>> 51) & 1); // keyIsData
                } else {
                    d.high8 = (int)((raw >>> 34) & 0xff);
                }
                d.stride = 8;
                break;

            default:
                d.supported = false;
                d.note = "pointer format is not implemented by this decoder";
                return d;
        }
        return d;
    }

    private static void decodeArm64e(Decoded d, long raw) {
        d.authenticated = ((raw >>> 63) & 1) != 0;
        d.bind = ((raw >>> 62) & 1) != 0;
        d.next = (int)((raw >>> 51) & 0x7ff);
        boolean ordinal24 = d.format == 12;
        if (d.authenticated) {
            if (d.bind) {
                d.ordinal = raw & (ordinal24 ? 0xffffffL : 0xffffL);
                d.diversity = (int)((raw >>> 32) & 0xffff);
                d.addressDiversity = ((raw >>> 48) & 1) != 0;
                d.key = (int)((raw >>> 49) & 3);
            } else {
                d.target = raw & 0xffffffffL;
                d.diversity = (int)((raw >>> 32) & 0xffff);
                d.addressDiversity = ((raw >>> 48) & 1) != 0;
                d.key = (int)((raw >>> 49) & 3);
            }
        } else if (d.bind) {
            d.ordinal = raw & (ordinal24 ? 0xffffffL : 0xffffL);
            d.addend = signExtend((raw >>> 32) & 0x7ffffL, 19);
        } else {
            d.target = raw & 0x7ffffffffffL;
            d.high8 = (int)((raw >>> 43) & 0xff);
        }
    }

    private static long signExtend(long value, int bits) {
        long shift = 64 - bits;
        return (value << shift) >> shift;
    }

    static final class Decoded {
        int format;
        int stride;
        int next;
        int high8;
        int diversity;
        int key;
        long target;
        long ordinal;
        long addend;
        boolean bind;
        boolean authenticated;
        boolean addressDiversity;
        boolean supported = true;

        long nextBytes() {
            return (long)next * stride;
        }

        String describe() {
            if (!supported) return "unsupported pointer format " + format + ": " + note;
            StringBuilder out = new StringBuilder();
            out.append(bind ? "bind" : "rebase");
            out.append(", format=").append(format);
            out.append(", next=").append(next).append(" (").append(nextBytes()).append(" bytes)");
            if (bind) {
                out.append(", ordinal=").append(ordinal);
                out.append(", addend=").append(addend);
            } else {
                out.append(", target=0x").append(Long.toHexString(target));
                if (high8 != 0) out.append(", high8=0x").append(Integer.toHexString(high8));
            }
            if (authenticated) {
                out.append(", authenticated=true, diversity=0x").append(Integer.toHexString(diversity));
                out.append(", addrDiv=").append(addressDiversity).append(", key=").append(key);
            }
            return out.toString();
        }

        String note;
    }
}
