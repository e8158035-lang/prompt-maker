package com.tool.promptmaker;

import com.android.tools.smali.baksmali.Adaptors.ClassDefinition;
import com.android.tools.smali.baksmali.BaksmaliOptions;
import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.MultiDexContainer;
import com.android.tools.smali.baksmali.formatter.BaksmaliWriter;

import java.io.File;
import java.io.IOException;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/** Real DEX disassembly (baksmali): smali files, class inventory, Retrofit endpoints, network classes. */
final class SmaliDump {
    static final class Result {
        int dexFiles, classes, smaliWritten;
        StringBuilder inventory = new StringBuilder();
        List<String> endpoints = new ArrayList<>();
        Set<String> netClasses = new TreeSet<>();
        Map<String, Set<String>> nav = new TreeMap<>();
        String error = "";
    }

    private static final Pattern RETROFIT = Pattern.compile(
            "\\.annotation runtime Lretrofit2/http/(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS);\\s+value = \"([^\"]*)\"");

    private static final Pattern CONSTCLASS = Pattern.compile("const-class [vp]\\d+, (L[^;]+;)");

    static Result run(File apk, String appPrefix, boolean appOnly, ZipOutputStream zo, Set<String> written,
                      Analyzer.Progress prog, Set<String> activityTypes) {
        Result r = new Result();
        try {
            MultiDexContainer<? extends DexBackedDexFile> c = DexFileFactory.loadDexContainer(apk, Opcodes.forApi(34));
            BaksmaliOptions opts = new BaksmaliOptions();
            for (String entry : c.getDexEntryNames()) {
                r.dexFiles++;
                String dir = entry.equals("classes.dex") ? "smali" : "smali_" + entry.replace(".dex", "");
                try {
                    DexBackedDexFile dex = c.getEntry(entry).getDexFile();
                    for (ClassDef cd : dex.getClasses()) {
                        r.classes++;
                        String type = cd.getType();
                        int methods = 0;
                        for (Object ignored : cd.getMethods()) methods++;
                        if (r.inventory.length() < 4_000_000) r.inventory.append(type).append('\t').append(methods).append('\n');
                        if (appOnly && appPrefix != null && !type.startsWith(appPrefix)) continue;
                        StringWriter sw = new StringWriter();
                        try {
                            BaksmaliWriter iw = new BaksmaliWriter(sw, null);
                            new ClassDefinition(opts, cd).writeTo(iw);
                            iw.flush();
                        } catch (Exception e) { continue; }
                        String s = sw.toString();
                        String name = dir + "/" + type.substring(1, type.length() - 1) + ".smali";
                        if (!written.add(name)) continue;
                        zo.putNextEntry(new ZipEntry(name));
                        zo.write(s.getBytes(StandardCharsets.UTF_8));
                        zo.closeEntry();
                        r.smaliWritten++;
                        Matcher cm = CONSTCLASS.matcher(s);
                        String owner = type.contains("$") ? type.substring(0, type.indexOf('$')) + ";" : type;
                        while (cm.find()) {
                            String t = cm.group(1);
                            if (activityTypes.contains(t) && !t.equals(owner))
                                r.nav.computeIfAbsent(owner, k -> new TreeSet<>()).add(t);
                        }
                        Matcher m = RETROFIT.matcher(s);
                        while (m.find() && r.endpoints.size() < 2000) r.endpoints.add(m.group(1) + " " + m.group(2) + "  (" + type + ")");
                        if (s.contains("Lokhttp3/Request$Builder;->url(") || s.contains("Ljava/net/HttpURLConnection;")
                                || s.contains("Ljava/net/URL;->openConnection") || s.contains("->loadUrl(Ljava/lang/String;"))
                            if (r.netClasses.size() < 500) r.netClasses.add(type);
                        if (r.smaliWritten % 100 == 0) prog.update("تفكيك smali... " + r.smaliWritten + " كلاس");
                    }
                } catch (Exception e) { r.error += entry + ": " + e.getMessage() + "\n"; }
            }
        } catch (IOException | RuntimeException e) { r.error += e.getMessage() + "\n"; }
        return r;
    }
}
