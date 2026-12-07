package com.tool.promptmaker;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.text.format.Formatter;
import android.view.View;
import android.view.ViewGroup;
import android.widget.*;

import java.io.File;
import java.util.*;

public class MainActivity extends Activity implements AnalyzeService.Listener {
    private static final int REQ_PICK = 1, REQ_PERM = 2, REQ_NOTIF = 3;
    private Uri pickedUri;
    private File pickedFile;
    private String pickedName;
    private View fileCard, statusBox;
    private TextView fileName, fileMeta, status, footer;
    private Button startBtn;
    private boolean awaitingAccess;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        // borderless: content draws under transparent system bars
        getWindow().setStatusBarColor(Color.TRANSPARENT);
        getWindow().setNavigationBarColor(Color.TRANSPARENT);
        int flags = View.SYSTEM_UI_FLAG_LAYOUT_STABLE | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION | View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
        if (Build.VERSION.SDK_INT >= 26) flags |= View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
        getWindow().getDecorView().setSystemUiVisibility(flags);
        setContentView(R.layout.activity_main);
        View root = findViewById(R.id.root);
        root.setOnApplyWindowInsetsListener((v, in) -> {
            v.setPadding(0, in.getSystemWindowInsetTop(), 0, in.getSystemWindowInsetBottom());
            return in;
        });

        fileCard = findViewById(R.id.fileCard);
        statusBox = findViewById(R.id.statusBox);
        fileName = findViewById(R.id.fileName);
        fileMeta = findViewById(R.id.fileMeta);
        status = findViewById(R.id.status);
        footer = findViewById(R.id.footer);
        startBtn = findViewById(R.id.startBtn);

        fileCard.setOnClickListener(v -> ensureAccessThenScan());
        findViewById(R.id.pickerLink).setOnClickListener(v -> {
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("*/*");
            i.putExtra(Intent.EXTRA_MIME_TYPES, new String[]{"application/vnd.android.package-archive",
                    "application/octet-stream", "application/zip", "application/x-xapk"});
            startActivityForResult(i, REQ_PICK);
        });
        startBtn.setOnClickListener(v -> startWork());
    }

    @Override protected void onResume() {
        super.onResume();
        AnalyzeService.listener = this;
        if (AnalyzeService.running) { showBusy(AnalyzeService.lastStatus); }
        if (awaitingAccess && hasStorageAccess()) { awaitingAccess = false; scanFiles(); }
    }

    @Override protected void onPause() {
        super.onPause();
        if (AnalyzeService.listener == this) AnalyzeService.listener = null;
    }

    // ---------- start ----------
    private void startWork() {
        if (pickedUri == null && pickedFile == null) return;
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF);
            return;
        }
        launchService();
    }

    private void launchService() {
        Intent s = new Intent(this, AnalyzeService.class);
        s.putExtra("name", pickedName);
        if (pickedFile != null) s.putExtra("path", pickedFile.getAbsolutePath());
        else { s.setData(pickedUri); s.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION); }
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(s); else startService(s);
        showBusy("بدأ التحليل... تقدر تقفل التطبيق، هيكمّل في الخلفية");
    }

    private void showBusy(String msg) {
        statusBox.setVisibility(View.VISIBLE);
        findViewById(R.id.progress).setVisibility(View.VISIBLE);
        status.setText(msg);
        setStartEnabled(false);
        fileCard.setEnabled(false);
    }

    private void setStartEnabled(boolean on) {
        startBtn.setEnabled(on);
        startBtn.setBackgroundResource(on ? R.drawable.bg_btn : R.drawable.bg_btn_off);
    }

    // ---------- service callbacks ----------
    @Override public void onStatus(String s) { status.setText(s); }

    @Override public void onDone(Uri u, String name) {
        findViewById(R.id.progress).setVisibility(View.GONE);
        status.setText("✔ البرومبت اتحفظ في التنزيلات:\n" + name);
        fileCard.setEnabled(true);
        setStartEnabled(true);
    }

    @Override public void onError(String e) {
        findViewById(R.id.progress).setVisibility(View.GONE);
        status.setText("✖ حصل خطأ: " + e);
        fileCard.setEnabled(true);
        setStartEnabled(pickedUri != null || pickedFile != null);
    }

    // ---------- file selection ----------
    private boolean hasStorageAccess() {
        if (Build.VERSION.SDK_INT >= 30) return Environment.isExternalStorageManager();
        return checkSelfPermission(android.Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED;
    }

    private void ensureAccessThenScan() {
        if (hasStorageAccess()) { scanFiles(); return; }
        if (Build.VERSION.SDK_INT >= 30) {
            awaitingAccess = true;
            Toast.makeText(this, "فعّل \"السماح بالوصول لكل الملفات\" ثم ارجع", Toast.LENGTH_LONG).show();
            try {
                startActivity(new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:" + getPackageName())));
            } catch (Exception e) {
                startActivity(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION));
            }
        } else {
            requestPermissions(new String[]{android.Manifest.permission.READ_EXTERNAL_STORAGE,
                    android.Manifest.permission.WRITE_EXTERNAL_STORAGE}, REQ_PERM);
        }
    }

    @Override public void onRequestPermissionsResult(int req, String[] p, int[] r) {
        if (req == REQ_PERM && r.length > 0 && r[0] == PackageManager.PERMISSION_GRANTED) scanFiles();
        else if (req == REQ_PERM) Toast.makeText(this, "استخدم مدير الملفات بدل كده", Toast.LENGTH_LONG).show();
        else if (req == REQ_NOTIF) launchService();
    }

    private void scanFiles() {
        fileName.setText("بدوّر على ملفات APK / XAPK...");
        new Thread(() -> {
            List<File> found = new ArrayList<>();
            Deque<File> st = new ArrayDeque<>();
            st.push(Environment.getExternalStorageDirectory());
            File[] vols = new File("/storage").listFiles();
            if (vols != null) for (File v : vols) {
                String n = v.getName();
                if (!n.equals("emulated") && !n.equals("self") && v.canRead()) st.push(v);
            }
            while (!st.isEmpty() && found.size() < 3000) {
                File d = st.pop();
                File[] ch = d.listFiles();
                if (ch == null) continue;
                for (File f : ch) {
                    String n = f.getName();
                    if (n.startsWith(".")) continue;
                    if (f.isDirectory()) {
                        String p = f.getAbsolutePath();
                        if (p.endsWith("/Android/data") || p.endsWith("/Android/obb")) continue;
                        st.push(f);
                    } else {
                        String l = n.toLowerCase(Locale.ROOT);
                        if (l.endsWith(".apk") || l.endsWith(".xapk")) found.add(f);
                    }
                }
            }
            Collections.sort(found, (x, y) -> Long.compare(y.lastModified(), x.lastModified()));
            runOnUiThread(() -> { fileName.setText(pickedName != null ? pickedName : "اضغط لاختيار ملف"); showList(found); });
        }).start();
    }

    private void showList(List<File> files) {
        if (files.isEmpty()) { Toast.makeText(this, "مفيش ملفات APK أو XAPK على الجهاز", Toast.LENGTH_LONG).show(); return; }
        ArrayAdapter<File> ad = new ArrayAdapter<File>(this, android.R.layout.simple_list_item_2, android.R.id.text1, files) {
            @Override public View getView(int pos, View cv, ViewGroup parent) {
                View v = super.getView(pos, cv, parent);
                File f = getItem(pos);
                ((TextView) v.findViewById(android.R.id.text1)).setText(f.getName());
                ((TextView) v.findViewById(android.R.id.text2)).setText(
                        Formatter.formatShortFileSize(MainActivity.this, f.length()) + "  ·  " + f.getParent());
                return v;
            }
        };
        new AlertDialog.Builder(this, android.R.style.Theme_Material_Light_Dialog_Alert)
                .setTitle("ملفات APK / XAPK (" + files.size() + ")")
                .setAdapter(ad, (d, which) -> pick(files.get(which), null, files.get(which).getName(), files.get(which).length()))
                .setNegativeButton("إلغاء", null).show();
    }

    @Override protected void onActivityResult(int req, int res, Intent data) {
        if (req != REQ_PICK || res != RESULT_OK || data == null || data.getData() == null) return;
        Uri u = data.getData();
        String n = "app.apk"; long size = -1;
        try (Cursor c = getContentResolver().query(u, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int i = c.getColumnIndex(OpenableColumns.DISPLAY_NAME), j = c.getColumnIndex(OpenableColumns.SIZE);
                if (i >= 0) n = c.getString(i);
                if (j >= 0) size = c.getLong(j);
            }
        } catch (Exception ignored) { }
        String l = n.toLowerCase(Locale.ROOT);
        if (!l.endsWith(".apk") && !l.endsWith(".xapk")) { Toast.makeText(this, "الملف ده مش APK ولا XAPK", Toast.LENGTH_LONG).show(); return; }
        pick(null, u, n, size);
    }

    private void pick(File f, Uri u, String name, long size) {
        pickedFile = f; pickedUri = u; pickedName = name;
        fileName.setText(name);
        fileMeta.setText(size >= 0 ? Formatter.formatShortFileSize(this, size) : "");
        statusBox.setVisibility(View.GONE);
        setStartEnabled(true);
    }
}
