package com.tool.promptmaker;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.ContentValues;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.provider.MediaStore;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Foreground service: analyzes the app, builds the prompt, saves it to Downloads. */
public class AnalyzeService extends Service {
    public interface Listener { void onStatus(String s); void onDone(Uri u, String name); void onError(String e); }

    static volatile Listener listener;
    static volatile boolean running;
    static volatile String lastStatus = "";
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static final String CH_PROGRESS = "progress", CH_DONE = "done";
    private long lastNotify;

    @Override public IBinder onBind(Intent i) { return null; }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        createChannels();
        Notification n = build(CH_PROGRESS, "جاري تحليل التطبيق...", true, null).build();
        if (Build.VERSION.SDK_INT >= 29) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        else startForeground(1, n);
        if (intent == null || running) { if (!running) stopSelf(); return START_NOT_STICKY; }
        running = true;
        final String path = intent.getStringExtra("path");
        final Uri uri = intent.getData();
        final String name = intent.getStringExtra("name") != null ? intent.getStringExtra("name") : "app";
        new Thread(() -> work(path, uri, name)).start();
        return START_NOT_STICKY;
    }

    private void work(String path, Uri uri, String name) {
        File tmp = new File(getCacheDir(), "w" + System.nanoTime());
        tmp.mkdirs();
        try {
            File input;
            if (path != null) input = new File(path);
            else {
                status("بنسخ الملف...");
                input = new File(tmp, "input.bin");
                try (InputStream is = getContentResolver().openInputStream(uri); OutputStream os = new FileOutputStream(input)) {
                    Analyzer.copy(is, os);
                }
            }
            StringBuilder cap = new StringBuilder();
            OutputStream sink = new OutputStream() {
                @Override public void write(int b) { }
                @Override public void write(byte[] b, int o, int l) { }
            };
            String appName = Analyzer.run(input, name, "", new LinkedHashMap<>(), sink, tmp, true,
                    AnalyzeService::sampleColors, cap, this::status);
            status("حفظ في التنزيلات...");
            String fileName = safeName(appName) + "-prompt.txt";
            Uri saved = saveToDownloads(fileName, cap.toString().getBytes(StandardCharsets.UTF_8));
            done(saved, fileName);
        } catch (Throwable t) {
            fail(t.getMessage() == null ? t.toString() : t.getMessage());
        } finally {
            deleteTree(tmp);
            running = false;
            stopForeground(true);
            stopSelf();
        }
    }

    private Uri saveToDownloads(String fileName, byte[] data) throws IOException {
        if (Build.VERSION.SDK_INT >= 29) {
            ContentValues cv = new ContentValues();
            cv.put(MediaStore.MediaColumns.DISPLAY_NAME, fileName);
            cv.put(MediaStore.MediaColumns.MIME_TYPE, "text/plain");
            cv.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
            Uri u = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
            if (u == null) throw new IOException("تعذّر إنشاء الملف في التنزيلات");
            try (OutputStream os = getContentResolver().openOutputStream(u)) { os.write(data); }
            return u;
        }
        File dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
        dir.mkdirs();
        File f = new File(dir, fileName);
        try (OutputStream os = new FileOutputStream(f)) { os.write(data); }
        return Uri.fromFile(f);
    }

    // ---------- notifications / callbacks ----------
    private void createChannels() {
        if (Build.VERSION.SDK_INT < 26) return;
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CH_PROGRESS, "التحليل", NotificationManager.IMPORTANCE_LOW));
        nm.createNotificationChannel(new NotificationChannel(CH_DONE, "النتيجة", NotificationManager.IMPORTANCE_DEFAULT));
    }

    private Notification.Builder build(String ch, String text, boolean ongoing, PendingIntent pi) {
        Notification.Builder b = Build.VERSION.SDK_INT >= 26 ? new Notification.Builder(this, ch) : new Notification.Builder(this);
        b.setSmallIcon(ongoing ? android.R.drawable.stat_notify_sync : android.R.drawable.stat_sys_download_done)
                .setContentTitle("منشئ البرومبت").setContentText(text).setOngoing(ongoing).setOnlyAlertOnce(true);
        if (pi != null) b.setContentIntent(pi).setAutoCancel(true);
        return b;
    }

    private void status(String s) {
        lastStatus = s;
        long now = System.currentTimeMillis();
        if (now - lastNotify > 700) {
            lastNotify = now;
            getSystemService(NotificationManager.class).notify(1, build(CH_PROGRESS, s, true, null).build());
        }
        final Listener l = listener;
        if (l != null) MAIN.post(() -> l.onStatus(s));
    }

    private void done(Uri uri, String fileName) {
        Intent view = new Intent(Intent.ACTION_VIEW).setDataAndType(uri, "text/plain")
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        PendingIntent pi = PendingIntent.getActivity(this, 0, view, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        getSystemService(NotificationManager.class).notify(2,
                build(CH_DONE, "البرومبت جاهز في التنزيلات: " + fileName, false, pi).build());
        final Listener l = listener;
        if (l != null) MAIN.post(() -> l.onDone(uri, fileName));
    }

    private void fail(String msg) {
        getSystemService(NotificationManager.class).notify(2, build(CH_DONE, "فشل: " + msg, false, null).build());
        final Listener l = listener;
        if (l != null) MAIN.post(() -> l.onError(msg));
    }

    // ---------- helpers ----------
    static List<String> sampleColors(byte[] data) {
        BitmapFactory.Options o = new BitmapFactory.Options();
        o.inSampleSize = 8;
        Bitmap bm = BitmapFactory.decodeByteArray(data, 0, data.length, o);
        if (bm == null) return null;
        Map<Integer, Integer> h = new HashMap<>();
        int w = bm.getWidth(), ht = bm.getHeight(), sx = Math.max(1, w / 40), sy = Math.max(1, ht / 40);
        for (int y = 0; y < ht; y += sy) for (int x = 0; x < w; x += sx) {
            int c = bm.getPixel(x, y);
            if ((c >>> 24) < 128) continue;
            h.merge((((c >> 20) & 0xF) << 8) | (((c >> 12) & 0xF) << 4) | ((c >> 4) & 0xF), 1, Integer::sum);
        }
        bm.recycle();
        List<Map.Entry<Integer, Integer>> es = new ArrayList<>(h.entrySet());
        Collections.sort(es, (a, b) -> b.getValue() - a.getValue());
        List<String> out = new ArrayList<>();
        for (int i = 0; i < Math.min(5, es.size()); i++) {
            int k = es.get(i).getKey();
            out.add(String.format("#%02X%02X%02X", ((k >> 8) & 0xF) * 17, ((k >> 4) & 0xF) * 17, (k & 0xF) * 17));
        }
        return out;
    }

    static String safeName(String n) {
        String s = n == null ? "app" : n.replaceAll("[\\\\/:*?\"<>|\\s]+", "_");
        return s.isEmpty() ? "app" : s;
    }

    private static void deleteTree(File f) {
        File[] c = f.listFiles();
        if (c != null) for (File x : c) deleteTree(x);
        f.delete();
    }
}
