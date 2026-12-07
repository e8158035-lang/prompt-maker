package com.tool.promptmaker;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

/** Minimal resources.arsc reader: resolves strings, colors and resource names (default config). */
final class Arsc {
    static final class Entry { int id; String type = "?", name = "?", str; int dataType, data; boolean dflt; }

    final Map<Integer, Entry> byId = new HashMap<>();
    String[] global = new String[0];

    static Arsc parse(byte[] d) {
        Arsc a = new Arsc();
        try {
            ByteBuffer b = ByteBuffer.wrap(d).order(ByteOrder.LITTLE_ENDIAN);
            int pos = b.getShort(2) & 0xffff;
            while (pos + 8 <= d.length) {
                int type = b.getShort(pos) & 0xffff, size = b.getInt(pos + 4);
                if (size <= 0) break;
                if (type == 0x0001 && a.global.length == 0) a.global = Analyzer.readPool(b, pos);
                else if (type == 0x0200) a.pkg(b, pos);
                pos += size;
            }
        } catch (RuntimeException e) { /* partial result */ }
        return a;
    }

    private void pkg(ByteBuffer b, int pos) {
        int pkgId = b.getInt(pos + 8);
        String[] types = Analyzer.readPool(b, pos + b.getInt(pos + 268));
        String[] keys = Analyzer.readPool(b, pos + b.getInt(pos + 276));
        int hs = b.getShort(pos + 2) & 0xffff, end = pos + b.getInt(pos + 4), p = pos + hs;
        while (p + 8 <= end) {
            int ct = b.getShort(p) & 0xffff, csz = b.getInt(p + 4);
            if (csz <= 0) break;
            if (ct == 0x0201) type(b, p, pkgId, types, keys);
            p += csz;
        }
    }

    private void type(ByteBuffer b, int p, int pkgId, String[] types, String[] keys) {
        int chs = b.getShort(p + 2) & 0xffff, typeId = b.get(p + 8) & 0xff, flags = b.get(p + 9) & 0xff;
        int count = b.getInt(p + 12), entriesStart = b.getInt(p + 16), cfgSize = b.getInt(p + 20);
        if ((flags & 3) != 0) return; // sparse / 16-bit offsets: skipped
        boolean dflt = true;
        for (int i = 4; i < cfgSize && dflt; i++) if (b.get(p + 20 + i) != 0) dflt = false;
        for (int i = 0; i < count; i++) {
            int off = b.getInt(p + chs + i * 4);
            if (off == -1) continue;
            int e = p + entriesStart + off;
            int ef = b.getShort(e + 2) & 0xffff, key = b.getInt(e + 4);
            if ((ef & 1) != 0) continue; // complex (styles, arrays): skipped
            int id = (pkgId << 24) | (typeId << 16) | i;
            Entry old = byId.get(id);
            if (old != null && (old.dflt || !dflt)) continue;
            Entry en = new Entry();
            en.id = id; en.dflt = dflt;
            en.type = typeId - 1 < types.length ? types[typeId - 1] : "?";
            en.name = key >= 0 && key < keys.length ? keys[key] : "?";
            en.dataType = b.get(e + 11) & 0xff; en.data = b.getInt(e + 12);
            if (en.dataType == 3 && en.data >= 0 && en.data < global.length) en.str = global[en.data];
            byId.put(id, en);
        }
    }

    static boolean isColor(int dt) { return dt >= 0x1c && dt <= 0x1f; }

    static String color(int dt, int data) {
        if (dt == 0x1c) return String.format("#%08X", data);
        if (dt == 0x1d) return String.format("#%06X", data & 0xffffff);
        return "#" + Integer.toHexString(data);
    }

    String desc(int dt, int data) {
        switch (dt) {
            case 0x03: return data >= 0 && data < global.length ? "\"" + global[data] + "\"" : "?";
            case 0x01: {
                Entry r = byId.get(data);
                if (r == null) return "@0x" + Integer.toHexString(data);
                String v = r.str != null && r.type.equals("string") ? " \"" + r.str + "\""
                        : isColor(r.dataType) ? " " + color(r.dataType, r.data) : "";
                return "@" + r.type + "/" + r.name + v;
            }
            case 0x10: return String.valueOf(data);
            case 0x11: return "0x" + Integer.toHexString(data);
            case 0x12: return data != 0 ? "true" : "false";
            case 0x04: return String.valueOf(Float.intBitsToFloat(data));
            case 0x05: {
                float[] radix = {1f / (1 << 8), 1f / (1 << 15), 1f / (1 << 23), 1f / (1L << 31)};
                String[] unit = {"px", "dp", "sp", "pt", "in", "mm"};
                float v = (data & 0xffffff00) * radix[(data >> 4) & 3];
                int u = data & 0xf;
                return (Math.round(v * 10) / 10f) + (u < unit.length ? unit[u] : "");
            }
            default: return isColor(dt) ? color(dt, data) : String.valueOf(data);
        }
    }

    String resolveName(String ref) {
        if (ref != null && ref.startsWith("@0x")) {
            try {
                Entry e = byId.get((int) Long.parseLong(ref.substring(3), 16));
                if (e != null && e.str != null) return e.str;
            } catch (NumberFormatException ignored) { }
        }
        return ref;
    }
}
