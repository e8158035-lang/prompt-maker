package com.tool.promptmaker;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.*;

/** On-device APK/XAPK analysis (fingerprint, manifest, SDKs, URLs) and ZIP packaging. Pure Java. */
public final class Analyzer {
    public interface Progress { void update(String msg); }
    public interface Sampler { List<String> topColors(byte[] image); }

    // ---------- Manifest (binary XML) ----------
    static final class Manifest {
        String appLabel = "", pkg = "?", versionName = "?", versionCode = "?", minSdk = "?", targetSdk = "?", launcher = "?";
        boolean debuggable, cleartext, allowBackup = true;
        List<String> perms = new ArrayList<>(), activities = new ArrayList<>(), services = new ArrayList<>(),
                receivers = new ArrayList<>(), providers = new ArrayList<>();
    }

    static String[] readPool(ByteBuffer b, int pos) {
        int count = b.getInt(pos + 8), flags = b.getInt(pos + 16), strStart = b.getInt(pos + 20);
        int hs = b.getShort(pos + 2) & 0xffff;
        boolean utf8 = (flags & 0x100) != 0;
        String[] out = new String[count];
        for (int i = 0; i < count; i++) {
            try {
                int p = pos + strStart + b.getInt(pos + hs + i * 4);
                if (utf8) {
                    int l = b.get(p) & 0xff; p++;
                    if ((l & 0x80) != 0) p++;
                    int bl = b.get(p) & 0xff; p++;
                    if ((bl & 0x80) != 0) { bl = ((bl & 0x7f) << 8) | (b.get(p) & 0xff); p++; }
                    byte[] t = new byte[bl];
                    for (int k = 0; k < bl; k++) t[k] = b.get(p + k);
                    out[i] = new String(t, StandardCharsets.UTF_8);
                } else {
                    int l = b.getShort(p) & 0xffff; p += 2;
                    if ((l & 0x8000) != 0) { l = ((l & 0x7fff) << 16) | (b.getShort(p) & 0xffff); p += 2; }
                    byte[] t = new byte[l * 2];
                    for (int k = 0; k < t.length; k++) t[k] = b.get(p + k);
                    out[i] = new String(t, StandardCharsets.UTF_16LE);
                }
            } catch (RuntimeException e) { out[i] = ""; }
        }
        return out;
    }

    static Manifest parseManifest(byte[] d) {
        Manifest m = new Manifest();
        try {
            ByteBuffer b = ByteBuffer.wrap(d).order(ByteOrder.LITTLE_ENDIAN);
            String[] pool = null;
            int pos = 8;
            String comp = null; boolean sawMain = false, sawLauncher = false;
            while (pos + 8 <= d.length) {
                int type = b.getShort(pos) & 0xffff, size = b.getInt(pos + 4);
                if (size <= 0) break;
                if (type == 0x0001) {
                    pool = readPool(b, pos);
                } else if (type == 0x0102 && pool != null) {
                    String el = pool[b.getInt(pos + 20)];
                    int attrStart = b.getShort(pos + 24) & 0xffff, attrSize = b.getShort(pos + 26) & 0xffff,
                            cnt = b.getShort(pos + 28) & 0xffff;
                    Map<String, String> at = new HashMap<>();
                    for (int i = 0; i < cnt; i++) {
                        int a = pos + 16 + attrStart + i * attrSize;
                        int nameIdx = b.getInt(a + 4), raw = b.getInt(a + 8), t = b.get(a + 15) & 0xff, data = b.getInt(a + 16);
                        String v;
                        if (raw != -1 && raw < pool.length) v = pool[raw];
                        else if (t == 0x12) v = data != 0 ? "true" : "false";
                        else if (t == 0x11) v = "0x" + Integer.toHexString(data);
                        else if (t == 0x01) v = "@0x" + Integer.toHexString(data);
                        else v = String.valueOf(data);
                        at.put(pool[nameIdx], v);
                    }
                    String name = at.get("name");
                    switch (el) {
                        case "manifest":
                            m.pkg = at.getOrDefault("package", "?");
                            m.versionName = at.getOrDefault("versionName", "?");
                            m.versionCode = at.getOrDefault("versionCode", "?");
                            break;
                        case "uses-sdk":
                            m.minSdk = at.getOrDefault("minSdkVersion", "?");
                            m.targetSdk = at.getOrDefault("targetSdkVersion", "?");
                            break;
                        case "uses-permission": case "uses-permission-sdk-23":
                            if (name != null) m.perms.add(name);
                            break;
                        case "application":
                            m.debuggable = "true".equals(at.get("debuggable"));
                            m.cleartext = "true".equals(at.get("usesCleartextTraffic"));
                            m.allowBackup = !"false".equals(at.get("allowBackup"));
                            m.appLabel = at.getOrDefault("label", "");
                            break;
                        case "activity": case "activity-alias": case "service": case "receiver": case "provider":
                            if (name != null) {
                                String full = name.startsWith(".") ? m.pkg + name : (name.contains(".") ? name : m.pkg + "." + name);
                                (el.startsWith("activity") ? m.activities : el.equals("service") ? m.services
                                        : el.equals("receiver") ? m.receivers : m.providers).add(full);
                                comp = el.startsWith("activity") ? full : null;
                            }
                            break;
                        case "intent-filter": sawMain = false; sawLauncher = false; break;
                        case "action": if ("android.intent.action.MAIN".equals(name)) sawMain = true; break;
                        case "category": if ("android.intent.category.LAUNCHER".equals(name)) sawLauncher = true; break;
                        default: break;
                    }
                } else if (type == 0x0103 && pool != null) {
                    String el = pool[b.getInt(pos + 20)];
                    if (el.equals("intent-filter") && sawMain && sawLauncher && comp != null) m.launcher = comp;
                }
                pos += size;
            }
        } catch (RuntimeException e) { /* partial result is fine */ }
        return m;
    }

    // ---------- DEX string scan ----------
    static final String[][] MARKERS = {
        {"Lokhttp3/", "OkHttp", "HTTP"}, {"Lretrofit2/", "Retrofit", "HTTP"}, {"Lio/ktor/", "Ktor", "HTTP"},
        {"Lcom/android/volley/", "Volley", "HTTP"}, {"Lcom/apollographql/", "Apollo GraphQL", "HTTP"},
        {"Lcom/google/gson/", "Gson", "Serialization"}, {"Lcom/squareup/moshi/", "Moshi", "Serialization"},
        {"Lkotlinx/serialization/", "kotlinx.serialization", "Serialization"},
        {"Lcom/fasterxml/jackson/", "Jackson", "Serialization"},
        {"Ldagger/hilt/", "Hilt", "DI"}, {"Ldagger/", "Dagger", "DI"}, {"Lorg/koin/", "Koin", "DI"},
        {"Lio/reactivex/", "RxJava", "Async"}, {"Lkotlinx/coroutines/", "Coroutines", "Async"},
        {"Lcom/google/firebase/", "Firebase", "SDK"}, {"Lcom/google/android/gms/ads/", "Google Ads", "SDK"},
        {"Lcom/appsflyer/", "AppsFlyer", "SDK"}, {"Lcom/adjust/sdk/", "Adjust", "SDK"},
        {"Lcom/facebook/", "Facebook SDK", "SDK"}, {"Lio/sentry/", "Sentry", "SDK"},
        {"Lcom/onesignal/", "OneSignal", "SDK"}, {"Lcom/stripe/", "Stripe", "SDK"},
        {"Lcom/unity3d/", "Unity Ads/Unity", "SDK"}, {"Lcom/bumptech/glide/", "Glide", "SDK"},
        {"Lcom/airbnb/lottie/", "Lottie", "SDK"}, {"Landroidx/room/", "Room", "Storage"},
        {"Lio/realm/", "Realm", "Storage"}, {"Lcom/google/android/exoplayer2/", "ExoPlayer", "Media"},
    };
    static final String[] URL_NOISE = {"schemas.android.com", "www.w3.org", "xmlpull.org", "ns.adobe.com",
            "java.sun.com", "apache.org/licenses", "www.apache.org", "xml.org", "example.com", "localhost"};

    static final class Scan {
        int classes, shortNamed;
        Set<String> markers = new TreeSet<>();
        Set<String> urls = new LinkedHashSet<>();
        Set<String> authNames = new LinkedHashSet<>();

        void accept(String t) {
            if (t.charAt(0) == 'L' && t.charAt(t.length() - 1) == ';' && t.indexOf('/') > 0) {
                classes++;
                String[] p = t.substring(1, t.length() - 1).split("/");
                if (p.length >= 2 && p[0].length() <= 2 && p[1].length() <= 2) shortNamed++;
                for (String[] mk : MARKERS) if (t.startsWith(mk[0])) markers.add(mk[2] + "|" + mk[1]);
                return;
            }
            int i = t.indexOf("https://");
            if (i < 0) i = t.indexOf("http://");
            if (i >= 0 && urls.size() < 500) {
                int e = i;
                while (e < t.length() && " \"'<>\\)".indexOf(t.charAt(e)) < 0) e++;
                String u = t.substring(i, e).replaceAll("[.,;]+$", "");
                boolean noise = u.length() < 12;
                for (String n : URL_NOISE) if (u.contains(n)) noise = true;
                if (!noise) urls.add(u);
            }
            if (t.length() <= 60 && authNames.size() < 40) {
                String l = t.toLowerCase(Locale.ROOT);
                if (l.contains("api_key") || l.contains("apikey") || l.contains("api-key")
                        || l.equals("authorization") || l.startsWith("bearer")) authNames.add(t);
            }
        }
    }

    static void scanDex(InputStream in, Scan s) throws IOException {
        byte[] buf = new byte[65536];
        StringBuilder cur = new StringBuilder();
        int n;
        while ((n = in.read(buf)) > 0) {
            for (int i = 0; i < n; i++) {
                int c = buf[i] & 0xff;
                if (c >= 0x20 && c < 0x7f) { if (cur.length() < 2000) cur.append((char) c); }
                else { if (cur.length() >= 5) s.accept(cur.toString()); cur.setLength(0); }
            }
        }
        if (cur.length() >= 5) s.accept(cur.toString());
    }

    // ---------- helpers ----------
    static void copy(InputStream in, OutputStream out) throws IOException {
        byte[] buf = new byte[65536]; int n;
        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
    }

    static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream(); copy(in, o); return o.toByteArray();
    }

    static boolean hasName(Set<String> names, String suffix) {
        for (String n : names) if (n.endsWith(suffix)) return true;
        return false;
    }

    static boolean hasPrefix(Set<String> names, String prefix) {
        for (String n : names) if (n.startsWith(prefix)) return true;
        return false;
    }

    static String safe(String n) { return n.replace('\\', '/').replaceAll("^/+", "").replace("../", ""); }

    // ---------- main entry ----------
    /** Returns the package name (or "app") for naming the output. */
    public static String run(File input, String displayName, String prompt, Map<String, byte[]> extra,
                             OutputStream out, File tmp, boolean appOnly, Sampler sampler, StringBuilder capture, Progress prog) throws IOException {
        prog.update("فتح الملف...");
        List<File> apks = new ArrayList<>();
        Map<File, String> apkNames = new LinkedHashMap<>();
        byte[] xapkManifest = null;
        try (ZipFile z = new ZipFile(input)) {
            if (z.getEntry("AndroidManifest.xml") != null) {
                apks.add(input); apkNames.put(input, displayName);
            } else {
                for (Enumeration<? extends ZipEntry> e = z.entries(); e.hasMoreElements(); ) {
                    ZipEntry en = e.nextElement();
                    String nm = en.getName();
                    if (nm.equals("manifest.json")) xapkManifest = readAll(z.getInputStream(en));
                    if (!en.isDirectory() && nm.toLowerCase(Locale.ROOT).endsWith(".apk")) {
                        File f = new File(tmp, "split_" + apks.size() + ".apk");
                        try (InputStream is = z.getInputStream(en); OutputStream os = new FileOutputStream(f)) { copy(is, os); }
                        apks.add(f); apkNames.put(f, nm);
                    }
                }
            }
        } catch (ZipException ze) { throw new IOException("الملف مش APK/XAPK صالح"); }
        if (apks.isEmpty()) throw new IOException("مفيش APK جوه الملف");

        // pick base: biggest apk that has classes.dex, else biggest
        File base = null;
        for (File f : apks) {
            try (ZipFile z = new ZipFile(f)) {
                if (z.getEntry("classes.dex") != null && (base == null || f.length() > base.length())) base = f;
            } catch (IOException ignored) { }
        }
        if (base == null) { base = apks.get(0); for (File f : apks) if (f.length() > base.length()) base = f; }

        prog.update("قراءة محتويات الـ APK...");
        Set<String> names = new TreeSet<>();
        Map<String, Integer> abis = new TreeMap<>();
        Map<String, Long> soLibs = new TreeMap<>();
        for (File f : apks) {
            try (ZipFile z = new ZipFile(f)) {
                for (Enumeration<? extends ZipEntry> e = z.entries(); e.hasMoreElements(); ) {
                    ZipEntry en = e.nextElement(); String n = en.getName(); names.add(n);
                    if (n.startsWith("lib/") && n.endsWith(".so")) {
                        String[] p = n.split("/");
                        if (p.length >= 3) { abis.merge(p[1], 1, Integer::sum); soLibs.put(p[2], en.getSize()); }
                    }
                }
            }
        }

        Manifest m = new Manifest();
        try (ZipFile z = new ZipFile(base)) {
            ZipEntry me = z.getEntry("AndroidManifest.xml");
            if (me != null) m = parseManifest(readAll(z.getInputStream(me)));
        }

        prog.update("فحص الكود (DEX) والروابط...");
        Scan scan = new Scan();
        for (File f : apks) {
            try (ZipFile z = new ZipFile(f)) {
                for (Enumeration<? extends ZipEntry> e = z.entries(); e.hasMoreElements(); ) {
                    ZipEntry en = e.nextElement();
                    if (en.getName().matches("(.*/)?classes\\d*\\.dex")) try (InputStream is = z.getInputStream(en)) { scanDex(is, scan); }
                }
            }
        }

        // framework fingerprint
        String fw = "Native Android (Java/Kotlin)", next;
        if (hasName(names, "libflutter.so") || hasPrefix(names, "assets/flutter_assets/")) {
            fw = "Flutter";
            next = "Dart code is in lib/<abi>/libapp.so (AOT). Java decompiling is mostly useless; analyze libapp.so and assets/flutter_assets with REA native tools.";
        } else if (hasName(names, "libreactnativejni.so") || hasName(names, "index.android.bundle")) {
            fw = hasName(names, "libhermes.so") ? "React Native (Hermes)" : "React Native";
            next = "Logic is in assets/index.android.bundle (JS or Hermes bytecode). Analyze that bundle, not the Java layer.";
        } else if (names.contains("assets/capacitor.config.json")) {
            fw = "Capacitor"; next = "Web app in assets/public. Analyze the JavaScript/HTML there.";
        } else if (names.contains("assets/www/cordova.js") || names.contains("assets/www/index.html")) {
            fw = "Cordova"; next = "Web app in assets/www. Analyze the JavaScript/HTML there.";
        } else if (hasName(names, "libmonodroid.so") || hasName(names, "libxamarin-app.so") || hasPrefix(names, "assemblies/")) {
            fw = "Xamarin / .NET MAUI"; next = "Logic is in assemblies/*.dll. Use .NET decompilation tools.";
        } else if (hasName(names, "libunity.so") || hasPrefix(names, "assets/bin/Data/")) {
            fw = "Unity"; next = "Game logic is in Il2Cpp/Mono assemblies and libil2cpp.so, not the Java layer.";
        } else if (hasName(names, "libgodot_android.so")) {
            fw = "Godot"; next = "Game data is in the .pck file; analyze it with Godot tooling.";
        } else {
            next = "Native app: decompile classes*.dex with jadx (or REA's Android tools) and follow the call flow from the launcher activity.";
        }
        String obf;
        double ratio = scan.classes == 0 ? 0 : (double) scan.shortNamed / scan.classes;
        obf = ratio > 0.4 ? "HIGH" : ratio > 0.15 ? "MEDIUM" : "LOW";

        // ---- ANALYSIS.md ----
        StringBuilder a = new StringBuilder();
        a.append("# App analysis\n\nGenerated on-device by APK Studio, following the fingerprint-first method of the REA skill (see rea-skill/).\n\n");
        a.append("## Overview\n\n- File: ").append(displayName).append('\n');
        a.append("- Package: ").append(m.pkg).append('\n');
        a.append("- Version: ").append(m.versionName).append(" (code ").append(m.versionCode).append(")\n");
        a.append("- minSdk / targetSdk: ").append(m.minSdk).append(" / ").append(m.targetSdk).append('\n');
        a.append("- Launcher activity: ").append(m.launcher).append('\n');
        a.append("- Framework: ").append(fw).append('\n');
        a.append("- Obfuscation: ").append(obf).append(" (").append(scan.shortNamed).append(" of ").append(scan.classes).append(" class names are 1-2 char)\n");
        a.append("- debuggable: ").append(m.debuggable).append(", allowBackup: ").append(m.allowBackup)
                .append(", usesCleartextTraffic: ").append(m.cleartext).append('\n');
        a.append("- APK files: ").append(apks.size()).append(apks.size() > 1 ? " (XAPK/split bundle)" : "").append('\n');
        a.append("\n## Recommended next step\n\n").append(next).append("\n");
        a.append("\n## Libraries detected (DEX strings)\n\n");
        if (scan.markers.isEmpty()) a.append("none detected\n");
        for (String s : scan.markers) { String[] p = s.split("\\|"); a.append("- [").append(p[0]).append("] ").append(p[1]).append('\n'); }
        a.append("\n## Native libraries\n\n");
        if (soLibs.isEmpty()) a.append("none\n");
        else {
            a.append("ABIs: ").append(abis.keySet()).append("\n\n");
            for (Map.Entry<String, Long> e : soLibs.entrySet()) a.append("- ").append(e.getKey()).append(" (").append(e.getValue()).append(" bytes)\n");
        }
        a.append("\n## Permissions (").append(m.perms.size()).append(")\n\n");
        for (String s : m.perms) a.append("- ").append(s).append('\n');
        a.append("\n## Components\n\nActivities: ").append(m.activities.size()).append(", Services: ").append(m.services.size())
                .append(", Receivers: ").append(m.receivers.size()).append(", Providers: ").append(m.providers.size()).append("\n\n");
        for (String s : m.activities) a.append("- activity ").append(s).append('\n');
        for (String s : m.services) a.append("- service ").append(s).append('\n');
        for (String s : m.receivers) a.append("- receiver ").append(s).append('\n');
        for (String s : m.providers) a.append("- provider ").append(s).append('\n');
        a.append("\n## Hardcoded URLs (").append(scan.urls.size()).append(")\n\n");
        for (String s : scan.urls) a.append("- ").append(s).append('\n');
        if (!scan.authNames.isEmpty()) {
            a.append("\n## Auth-related string names\n\n");
            for (String s : scan.authNames) a.append("- ").append(s).append('\n');
        }
        a.append("\n## Limits\n\nThis is a static, on-device summary (no decompiled Java). For decompiled sources and call flows, use REA or jadx on the files in extracted/.\n");

        String pr = "# Task\n\n" + prompt + "\n\n# Project layout\n\n"
                + "- `FULL_PROMPT.md`: long detailed prompt to build a similar ORIGINAL app (screens, UI, colors, text, features)\n"
                + "- `ANALYSIS.md`: fingerprint, manifest, libraries, URLs\n"
                + "- `smali/`: real DEX disassembly (baksmali); `classes.txt`: every class with its method count\n"
                + "- `extracted/`: all files unpacked from the base APK (" + apkNames.get(base) + ")\n"
                + (apks.size() > 1 ? "- `splits/`: the other APK files from the bundle\n" : "")
                + "- `rea-skill/`: the REA skill (SKILL.md + references) for deeper reverse engineering\n\n"
                + "# Instructions for the AI\n\n"
                + "1. Read ANALYSIS.md first; follow its recommended next step.\n"
                + "2. If you have REA available, follow rea-skill/SKILL.md (use it for decompilation and evidence). Otherwise use jadx/apktool on the files in extracted/.\n"
                + "3. Carry out the task above and output the complete modified project.\n"
                + "4. Work only on apps the user owns or is authorized to modify.\n";

        prog.update("بناء ملف ZIP...");
        Set<String> written = new HashSet<>();
        try (ZipOutputStream zo = new ZipOutputStream(new BufferedOutputStream(out, 1 << 16))) {
            zo.setLevel(6);
            putBytes(zo, written, "PROMPT.md", pr.getBytes(StandardCharsets.UTF_8));
            if (!scan.urls.isEmpty()) putBytes(zo, written, "urls.txt", String.join("\n", scan.urls).getBytes(StandardCharsets.UTF_8));
            if (xapkManifest != null) putBytes(zo, written, "xapk_manifest.json", xapkManifest);
            for (Map.Entry<String, byte[]> e : extra.entrySet()) putBytes(zo, written, "rea-skill/" + e.getKey(), e.getValue());
            String prefix = null;
            if (!m.pkg.equals("?")) {
                String[] pp = m.pkg.split("\\.");
                prefix = "L" + (pp.length >= 2 ? pp[0] + "/" + pp[1] + "/" : pp[0] + "/");
            }
            Set<String> actTypes = new HashSet<>();
            for (String act : m.activities) actTypes.add("L" + act.replace('.', '/') + ";");
            SmaliDump.Result sr = SmaliDump.run(base, prefix, appOnly, zo, written, prog, actTypes);
            putBytes(zo, written, "classes.txt", sr.inventory.toString().getBytes(StandardCharsets.UTF_8));
            a.append("\n## DEX disassembly (baksmali, on-device)\n\n- DEX files: ").append(sr.dexFiles)
                    .append("\n- Classes: ").append(sr.classes).append("\n- smali files written: ").append(sr.smaliWritten)
                    .append(appOnly ? " (app package only; library classes are listed in classes.txt)" : " (all classes)").append('\n');
            if (!sr.error.isEmpty()) a.append("- Warnings: ").append(sr.error.replace('\n', ' ')).append('\n');
            a.append("\n## Retrofit endpoints (").append(sr.endpoints.size()).append(")\n\n");
            for (String e : sr.endpoints) a.append("- ").append(e).append('\n');
            a.append("\n## Network-related classes (").append(sr.netClasses.size()).append(")\n\n");
            for (String e : sr.netClasses) a.append("- ").append(e).append('\n');
            prog.update("بناء البرومت الكامل...");
            SpecBuilder sp = new SpecBuilder();
            sp.pkg = m.pkg; sp.version = m.versionName; sp.framework = fw; sp.launcher = m.launcher;
            sp.minSdk = m.minSdk; sp.targetSdk = m.targetSdk; sp.userPrompt = prompt;
            sp.perms = m.perms; sp.activities = m.activities; sp.services = m.services; sp.receivers = m.receivers;
            for (String s2 : scan.markers) sp.libs.add(s2.replace("|", ": "));
            sp.urls.addAll(scan.urls); sp.endpoints.addAll(sr.endpoints);
            for (Map.Entry<String, Set<String>> ne : sr.nav.entrySet()) sp.nav.put(ne.getKey(), new ArrayList<>(ne.getValue()));
            for (Map.Entry<String, Long> e : soLibs.entrySet()) sp.nativeLibs.add(e.getKey());
            Arsc arsc = new Arsc();
            try (ZipFile z = new ZipFile(base)) {
                ZipEntry re = z.getEntry("resources.arsc");
                if (re != null) arsc = Arsc.parse(readAll(z.getInputStream(re)));
                String nm = null;
                if (xapkManifest != null) {
                    java.util.regex.Matcher mm = java.util.regex.Pattern.compile("\"name\"\\s*:\\s*\"([^\"]+)\"").matcher(new String(xapkManifest, StandardCharsets.UTF_8));
                    if (mm.find()) nm = mm.group(1);
                }
                if (nm == null && !m.appLabel.isEmpty()) nm = arsc.resolveName(m.appLabel);
                sp.name = nm != null ? nm : m.pkg;
                List<Arsc.Entry> es = new ArrayList<>(arsc.byId.values());
                Collections.sort(es, (x, y) -> Integer.compare(x.id, y.id));
                int lay = 0;
                for (Arsc.Entry e : es) {
                    if (e.type.equals("color") && Arsc.isColor(e.dataType) && sp.colors.size() < 150 && !e.name.matches("(abc_|androidx|bright_|browser_actions|button_material|call_notification|common_google|design_|dim_foreground|error_color|foreground_material|highlighted_text|material_|mtrl_|m3_|notification_|primary_.*material|ripple_material|secondary_text|switch_thumb|tooltip|background_floating|background_material|accent_material|gnt_|exo_|ucrop|vector_tint|google_|firebase_|gcm_|fcm_|offline_|native_|not_set|notifications_permission|status_bar|fallback_|search_menu|navigation_menu|character_counter|icon_content|password_toggle|appbar_|bottom_sheet|side_sheet|default_popup|summary_collapsed|v7_|facebook_|expand_button|copy|com\\.google).*")) sp.colors.put(e.name, Arsc.color(e.dataType, e.data));
                    else if (e.type.equals("string") && e.str != null && sp.strings.size() < 400 && !e.name.matches("(abc_|androidx|bright_|browser_actions|button_material|call_notification|common_google|design_|dim_foreground|error_color|foreground_material|highlighted_text|material_|mtrl_|m3_|notification_|primary_.*material|ripple_material|secondary_text|switch_thumb|tooltip|background_floating|background_material|accent_material|gnt_|exo_|ucrop|vector_tint|google_|firebase_|gcm_|fcm_|offline_|native_|not_set|notifications_permission|status_bar|fallback_|search_menu|navigation_menu|character_counter|icon_content|password_toggle|appbar_|bottom_sheet|side_sheet|default_popup|summary_collapsed|v7_|facebook_|expand_button|copy|com\\.google).*") && e.str.length() < 200)
                        sp.strings.put(e.name, e.str);
                    else if (e.str != null && e.str.endsWith(".xml") && !e.name.matches("(abc_|mtrl_|material_|design_|notification_|m3_|exo_|ucrop|common_google|gnt_|googleg|ic_call|ic_m3|btn_|tooltip|abc).*")
                            && (e.type.equals("drawable") || e.type.equals("menu") || e.type.equals("navigation"))) {
                        Map<String, String> tgt = e.type.equals("drawable") ? sp.drawables : e.type.equals("menu") ? sp.menus : sp.navGraphs;
                        ZipEntry xe = z.getEntry(e.str);
                        if (xe != null && tgt.size() < (e.type.equals("drawable") ? 40 : 15)) tgt.put(e.name, UiDump.outline(readAll(z.getInputStream(xe)), arsc, 40));
                    }
                    else if (e.type.equals("anim") || e.type.equals("animator")) { if (sp.anims.size() < 40) sp.anims.add(e.type + "/" + e.name); }
                    else if (e.type.equals("raw") && sp.rawFiles.size() < 40) sp.rawFiles.add(e.name + (e.str != null ? " (" + e.str + ")" : ""));
                    else if (e.type.equals("layout") && e.str != null && e.str.endsWith(".xml") && lay < 60 && !e.name.matches("(abc_|mtrl_|material_|design_|notification_|m3_|exo_|support_|select_dialog|ucrop|fragment_|custom_dialog|expand_button|preference|image_frame|browser_actions).*")) {
                        ZipEntry le = z.getEntry(e.str);
                        if (le != null) { sp.layouts.put(e.name, UiDump.outline(readAll(z.getInputStream(le)), arsc, 220)); lay++; }
                    }
                }
                // asset inventory
                for (String n : names) {
                    String l = n.toLowerCase(Locale.ROOT);
                    if (!(l.startsWith("assets/") || l.startsWith("res/"))) continue;
                    int dot = l.lastIndexOf('.');
                    String ext = dot > 0 ? l.substring(dot + 1) : "other";
                    if (ext.equals("xml") && l.startsWith("res/")) ext = "res xml";
                    sp.assetCounts.merge(ext, 1, Integer::sum);
                    if ((l.endsWith(".ttf") || l.endsWith(".otf")) && sp.fonts.size() < 20) sp.fonts.add(n);
                    if (l.startsWith("assets/") && sp.assetSamples.size() < 80 && !l.endsWith(".dex")) sp.assetSamples.add(n);
                }
                // colors sampled from a few images
                if (sampler != null) {
                    List<ZipEntry> imgs = new ArrayList<>();
                    for (Enumeration<? extends ZipEntry> e = z.entries(); e.hasMoreElements(); ) {
                        ZipEntry en = e.nextElement(); String l = en.getName().toLowerCase(Locale.ROOT);
                        if ((l.startsWith("assets/") || l.startsWith("res/")) && l.matches(".*\\.(png|webp|jpg|jpeg)$") && en.getSize() > 0 && en.getSize() < 3_000_000) imgs.add(en);
                    }
                    Collections.sort(imgs, (x, y) -> Boolean.compare(y.getName().contains("launcher") || y.getName().contains("icon"), x.getName().contains("launcher") || x.getName().contains("icon")) != 0
                            ? Boolean.compare(y.getName().contains("launcher") || y.getName().contains("icon"), x.getName().contains("launcher") || x.getName().contains("icon"))
                            : Long.compare(y.getSize(), x.getSize()));
                    for (int i = 0; i < Math.min(8, imgs.size()); i++) {
                        try (InputStream is = z.getInputStream(imgs.get(i))) {
                            List<String> cs = sampler.topColors(readAll(is));
                            if (cs != null && !cs.isEmpty()) sp.imageColors.put(imgs.get(i).getName(), cs);
                        } catch (Exception ignored) { }
                    }
                }
            }
            if (fw.equals("Flutter")) {
                for (File f : apks) try (ZipFile z = new ZipFile(f)) {
                    for (Enumeration<? extends ZipEntry> e = z.entries(); e.hasMoreElements(); ) {
                        ZipEntry en = e.nextElement();
                        if (en.getName().endsWith("libapp.so") && sp.dartStrings.isEmpty()) {
                            prog.update("استخراج نصوص Flutter...");
                            try (InputStream is = z.getInputStream(en)) { sp.dartStrings = UiDump.dartStrings(is, 500); }
                        }
                    }
                }
            }
            String promptText = sp.build();
            putBytes(zo, written, "FULL_PROMPT.md", promptText.getBytes(StandardCharsets.UTF_8));
            if (capture != null) { capture.append(promptText); return sp.name; }
            putBytes(zo, written, "ANALYSIS.md", a.toString().getBytes(StandardCharsets.UTF_8));
            try (ZipFile z = new ZipFile(base)) {
                int i = 0;
                for (Enumeration<? extends ZipEntry> e = z.entries(); e.hasMoreElements(); ) {
                    ZipEntry en = e.nextElement();
                    if (en.isDirectory()) continue;
                    String nm = "extracted/" + safe(en.getName());
                    if (!written.add(nm)) continue;
                    zo.putNextEntry(new ZipEntry(nm));
                    try (InputStream is = z.getInputStream(en)) { copy(is, zo); }
                    zo.closeEntry();
                    if (++i % 200 == 0) prog.update("تعبئة الملفات... " + i);
                }
            }
            for (File f : apks) {
                if (f.equals(base) || apks.size() == 1) continue;
                String nm = "splits/" + safe(apkNames.get(f));
                if (!written.add(nm)) continue;
                zo.putNextEntry(new ZipEntry(nm));
                try (InputStream is = new FileInputStream(f)) { copy(is, zo); }
                zo.closeEntry();
            }
        }
        return m.pkg.equals("?") ? "app" : m.pkg;
    }

    static void putBytes(ZipOutputStream zo, Set<String> written, String name, byte[] data) throws IOException {
        if (!written.add(name)) return;
        zo.putNextEntry(new ZipEntry(name));
        zo.write(data);
        zo.closeEntry();
    }
}
