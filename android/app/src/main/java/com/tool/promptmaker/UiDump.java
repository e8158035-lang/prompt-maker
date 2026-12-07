package com.tool.promptmaker;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Readable outline of compiled layout XML, plus Flutter/Dart UI-string extraction. */
final class UiDump {
    static final Set<String> KEEP = new HashSet<>(Arrays.asList("id", "text", "hint", "textColor", "textColorHint",
            "textSize", "textStyle", "fontFamily", "background", "backgroundTint", "src", "srcCompat", "tint", "onClick",
            "contentDescription", "layout_width", "layout_height", "orientation", "gravity", "visibility",
            "cardBackgroundColor", "cornerRadius", "style", "title", "label", "icon", "color", "radius", "startColor",
            "endColor", "centerColor", "angle", "width", "height", "shape", "topLeftRadius", "topRightRadius",
            "bottomLeftRadius", "bottomRightRadius", "name", "destination", "startDestination", "orderInCategory",
            "showAsAction", "checked", "padding", "paddingStart", "paddingEnd", "paddingTop", "paddingBottom",
            "layout_margin", "layout_marginTop", "layout_marginBottom", "layout_marginStart", "layout_marginEnd",
            "elevation", "minHeight", "maxLines", "inputType", "lines", "layout_weight", "scaleType", "strokeColor", "strokeWidth"));

    static String outline(byte[] d, Arsc arsc, int maxLines) {
        StringBuilder sb = new StringBuilder();
        try {
            ByteBuffer b = ByteBuffer.wrap(d).order(ByteOrder.LITTLE_ENDIAN);
            String[] pool = null;
            int pos = 8, depth = 0, lines = 0;
            while (pos + 8 <= d.length && lines < maxLines) {
                int type = b.getShort(pos) & 0xffff, size = b.getInt(pos + 4);
                if (size <= 0) break;
                if (type == 0x0001) pool = Analyzer.readPool(b, pos);
                else if (type == 0x0102 && pool != null) {
                    String el = pool[b.getInt(pos + 20)];
                    int as = b.getShort(pos + 24) & 0xffff, asz = b.getShort(pos + 26) & 0xffff, cnt = b.getShort(pos + 28) & 0xffff;
                    for (int i = 0; i < depth; i++) sb.append("  ");
                    sb.append("- ").append(el);
                    for (int i = 0; i < cnt; i++) {
                        int a = pos + 16 + as + i * asz;
                        String name = pool[b.getInt(a + 4)];
                        if (!KEEP.contains(name)) continue;
                        int raw = b.getInt(a + 8), t = b.get(a + 15) & 0xff, data = b.getInt(a + 16);
                        String v = raw != -1 && raw < pool.length ? pool[raw] : arsc.desc(t, data);
                        if (name.startsWith("layout_") && (v.equals("-1") || v.equals("-2"))) v = v.equals("-1") ? "match_parent" : "wrap_content";
                        if (name.equals("orientation")) v = v.equals("1") ? "vertical" : v.equals("0") ? "horizontal" : v;
                        if (v.length() > 90) v = v.substring(0, 90) + "...";
                        sb.append(' ').append(name).append('=').append(v);
                    }
                    sb.append('\n'); lines++; depth++;
                } else if (type == 0x0103) depth = Math.max(0, depth - 1);
                pos += size;
            }
        } catch (RuntimeException e) { sb.append("(partial)\n"); }
        return sb.toString();
    }

    /** UI-looking strings from a Dart AOT snapshot (libapp.so): Arabic runs and multi-word English text. */
    static List<String> dartStrings(InputStream in, int cap) throws IOException {
        Set<String> out = new LinkedHashSet<>();
        byte[] buf = new byte[1 << 16];
        StringBuilder u16 = new StringBuilder(), a8 = new StringBuilder();
        int n, prev = -1;
        long idx = 0;
        while ((n = in.read(buf)) > 0 && out.size() < cap) {
            for (int i = 0; i < n; i++, idx++) {
                int c = buf[i] & 0xff;
                // ASCII runs
                if (c >= 0x20 && c < 0x7f) { if (a8.length() < 300) a8.append((char) c); }
                else { flushAscii(a8, out); }
                // UTF-16LE runs (low byte then high byte)
                if ((idx & 1) == 1 && prev >= 0) {
                    int cu = (c << 8) | prev;
                    boolean ok = (cu >= 0x20 && cu < 0x7f) || (cu >= 0x0600 && cu <= 0x06ff) || cu == 0x200f || cu == 0x200e;
                    if (ok) { if (u16.length() < 300) u16.append((char) cu); }
                    else flushU16(u16, out);
                }
                prev = c;
            }
        }
        flushAscii(a8, out); flushU16(u16, out);
        return new ArrayList<>(out);
    }

    private static boolean arabic(CharSequence s) {
        for (int i = 0; i < s.length(); i++) if (s.charAt(i) >= 0x0600 && s.charAt(i) <= 0x06ff) return true;
        return false;
    }

    private static void flushU16(StringBuilder sb, Set<String> out) {
        String s = sb.toString().trim(); sb.setLength(0);
        if (s.length() >= 3 && arabic(s) && out.size() < 600) out.add(s);
    }

    private static void flushAscii(StringBuilder sb, Set<String> out) {
        String s = sb.toString().trim(); sb.setLength(0);
        if (s.length() < 8 || s.length() > 120 || out.size() >= 600) return;
        if (s.indexOf(' ') < 0 || s.contains("/") || s.contains("_") || s.contains("::") || s.contains("(")
                || s.contains("package:") || s.contains("dart:") || s.contains("=") || s.contains("{")) return;
        int letters = 0;
        for (int i = 0; i < s.length(); i++) if (Character.isLetter(s.charAt(i))) letters++;
        if (letters * 10 >= s.length() * 8 && s.split(" +").length >= 2 && Character.isUpperCase(s.charAt(0))) out.add(s);
    }
}
