package local.fota.client;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/** 設定・状態・履歴・通知など、各部品が共有する小さな道具。 */
final class Fota {
    private Fota() { }

    static final String TAG = "FOTA";
    static final String CHANNEL = "fota_updates";
    static final String CHANNEL_PROGRESS = "fota_progress";
    static final int NOTIFY_UPDATE = 1;
    static final int NOTIFY_REBOOT = 2;
    static final int NOTIFY_WARN = 3;
    static final int NOTIFY_PROGRESS = 4;

    // 安全側の既定値はここ 1 か所に置く。「初期設定に戻す」はここへ戻すだけ（REQ-FOTA-C53）
    static final boolean DEFAULT_AUTO_UPDATE = true;

    // ---------------- 同梱の設定（利用者は変えられない: C04） ----------------

    private static JSONObject config;
    private static JSONObject product;

    /** 自分の SELinux のコンテキスト（例: u:r:system_app:s0）。読めなければ「不明」 */
    static String selinuxDomain() {
        try (java.io.FileInputStream in = new java.io.FileInputStream("/proc/self/attr/current")) {
            byte[] b = new byte[256];
            int n = in.read(b);
            return n > 0 ? new String(b, 0, n, java.nio.charset.StandardCharsets.US_ASCII).trim().replace("\0", "") : "不明";
        } catch (Exception e) {
            return "unknown";
        }
    }

    static synchronized JSONObject config(Context c) {
        if (config == null) config = asset(c, "config.json");
        return config;
    }

    /** 端末の言語の値（obj.i18n.<lang>.<key>）。無ければ既定の値 */
    static String localized(JSONObject obj, String key) {
        String lang = java.util.Locale.getDefault().getLanguage();
        JSONObject i = obj.optJSONObject("i18n");
        JSONObject l = i == null ? null : i.optJSONObject(lang);
        String v = l == null ? "" : l.optString(key, "");
        return v.isEmpty() ? obj.optString(key) : v;
    }

    static synchronized JSONObject product(Context c) {
        if (product == null) product = asset(c, "product.json");
        return product;
    }

    static JSONObject asset(Context c, String name) {
        try (InputStream in = c.getAssets().open(name)) {
            return new JSONObject(new String(readAll(in), StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("asset " + name, e);
        }
    }

    static byte[] readAll(InputStream in) throws java.io.IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    // ---------------- 状態 ----------------

    static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences("fota", Context.MODE_PRIVATE);
    }

    static boolean autoUpdate(Context c) {
        return prefs(c).getBoolean("autoUpdate", DEFAULT_AUTO_UPDATE);
    }

    /** 設定だけを既定値に戻す（端末鍵・履歴は残す） */
    static void resetSettings(Context c) {
        prefs(c).edit().putBoolean("autoUpdate", DEFAULT_AUTO_UPDATE).remove("allowMobile").remove("rebootAt").remove("failRelease").remove("failCount")
                .remove("postponeUntil").remove("postponeCount").remove("postponeRelease")
                .remove("rebootRemindAt").apply();
    }

    static String sysprop(String key) {
        try {
            Class<?> k = Class.forName("android.os.SystemProperties");
            return (String) k.getMethod("get", String.class).invoke(null, key);
        } catch (Exception e) {
            return "";
        }
    }

    static long buildUtc() {
        try { return Long.parseLong(sysprop("ro.build.date.utc")); } catch (Exception e) { return 0; }
    }

    // ---------------- 履歴（REQ-FOTA-C51） ----------------

    private static final int MAX_HISTORY = 200;

    static synchronized void history(Context c, String event, String detail) {
        android.util.Log.i(TAG, "history: " + event + (detail == null ? "" : " / " + detail));
        try {
            File f = new File(c.getFilesDir(), "history.json");
            JSONArray a = f.exists() ? new JSONArray(new String(java.nio.file.Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8)) : new JSONArray();
            JSONObject o = new JSONObject();
            o.put("at", System.currentTimeMillis());
            o.put("event", event);
            if (detail != null) o.put("detail", detail.length() > 300 ? detail.substring(0, 300) : detail);
            a.put(o);
            while (a.length() > MAX_HISTORY) a.remove(0);
            try (FileOutputStream os = new FileOutputStream(f)) { os.write(a.toString().getBytes(StandardCharsets.UTF_8)); }
        } catch (Exception e) {
            android.util.Log.w(TAG, "history write failed: " + e.getClass().getSimpleName());
        }
    }

    static synchronized JSONArray history(Context c) {
        try {
            File f = new File(c.getFilesDir(), "history.json");
            return f.exists() ? new JSONArray(new String(java.nio.file.Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8)) : new JSONArray();
        } catch (Exception e) {
            return new JSONArray();
        }
    }

    static synchronized void clearHistory(Context c) {
        new File(c.getFilesDir(), "history.json").delete();
    }

    // ---------------- 通知（REQ-FOTA-C05, C07） ----------------

    static void ensureChannel(Context c) {
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        // 名前は毎回入れ直す（端末の言語を変えたときに追従する）
        NotificationChannel ch = new NotificationChannel(CHANNEL, c.getString(R.string.ch_updates), NotificationManager.IMPORTANCE_HIGH);
        ch.setDescription(c.getString(R.string.ch_updates_desc));
        nm.createNotificationChannel(ch);
        NotificationChannel pr = new NotificationChannel(CHANNEL_PROGRESS, c.getString(R.string.ch_progress), NotificationManager.IMPORTANCE_LOW);
        pr.setShowBadge(false);
        nm.createNotificationChannel(pr);
    }

    static PendingIntent action(Context c, String action, int req) {
        Intent i = new Intent(c, ActionReceiver.class).setAction(action);
        return PendingIntent.getBroadcast(c, req, i, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    static PendingIntent openApp(Context c) {
        Intent i = new Intent(c, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        return PendingIntent.getActivity(c, 0, i, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    static void notify(Context c, int id, String title, String text, Notification.Action... actions) {
        ensureChannel(c);
        Notification.Builder b = new Notification.Builder(c, CHANNEL)
                .setSmallIcon(R.drawable.ic_notify)
                .setColor(c.getColor(R.color.brand))
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text))
                .setContentIntent(openApp(c))
                .setAutoCancel(true);
        for (Notification.Action a : actions) b.addAction(a);
        c.getSystemService(NotificationManager.class).notify(id, b.build());
    }

    static Notification.Action act(Context c, String label, String action, int req) {
        return new Notification.Action.Builder(null, label, action(c, action, req)).build();
    }

    // 進み具合の通知を出した最後の内容と時刻。Android は 1 アプリあたり毎秒 5 回ほどで通知の更新を間引く
    // （NotificationManager: Shedding notify ... rate limit）ので、割合が変わったときだけ、1 秒に 1 回まで出す
    static final long PROGRESS_MIN_INTERVAL_MS = 1000;
    private static String progressTitle;
    private static int progressPercent = Integer.MIN_VALUE;
    private static long progressAt;

    /** 同じ題名・同じ割合の出し直しと、1 秒より短い間隔の出し直しを省く。題名が変わったとき（ダウンロード→インストール）はすぐ出す */
    static synchronized boolean progressDue(String title, int percent, long now) {
        boolean newTitle = !title.equals(progressTitle);
        if (!newTitle && (percent == progressPercent || now - progressAt < PROGRESS_MIN_INTERVAL_MS)) return false;
        progressTitle = title;
        progressPercent = percent;
        progressAt = now;
        return true;
    }

    static synchronized void progressReset() {
        progressTitle = null;
        progressPercent = Integer.MIN_VALUE;
        progressAt = 0;
    }

    /** 進み具合の通知（F-C05）。percent が負なら不定。「中止」のボタンつき */
    static void progress(Context c, String title, String text, int percent) {
        if (!progressDue(title, percent, android.os.SystemClock.elapsedRealtime())) return;
        ensureChannel(c);
        Notification.Builder b = new Notification.Builder(c, CHANNEL_PROGRESS)
                .setSmallIcon(R.drawable.ic_notify)
                .setColor(c.getColor(R.color.brand))
                .setContentTitle(title)
                .setContentText(text)
                .setContentIntent(openApp(c))
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setProgress(100, Math.max(0, percent), percent < 0)
                .addAction(act(c, c.getString(R.string.btn_pause), ActionReceiver.PAUSE, 6))
                .addAction(act(c, c.getString(R.string.act_stop), ActionReceiver.CANCEL, 5));
        c.getSystemService(NotificationManager.class).notify(NOTIFY_PROGRESS, b.build());
    }

    // ---------------- 更新の条件（F-C01, F-C02） ----------------

    /** 従量制でない回線（Wi‑Fi・有線）につながっているか */
    static boolean unmetered(Context c) {
        android.net.ConnectivityManager cm = c.getSystemService(android.net.ConnectivityManager.class);
        android.net.NetworkCapabilities nc = cm.getNetworkCapabilities(cm.getActiveNetwork());
        return nc != null && nc.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_METERED);
    }

    static int batteryPercent(Context c) {
        return c.getSystemService(android.os.BatteryManager.class).getIntProperty(android.os.BatteryManager.BATTERY_PROPERTY_CAPACITY);
    }

    static boolean charging(Context c) {
        return c.getSystemService(android.os.BatteryManager.class).isCharging();
    }

    /** 電池の条件を満たすか（残量が下限以上、または充電中） */
    static boolean batteryOk(Context c) {
        return charging(c) || batteryPercent(c) >= config(c).optInt("minBatteryPercent", 30);
    }

    /** ネットワークにつながっているか（Wi‑Fi オフ・機内モードを見分ける: GOTA の前提条件） */
    static boolean online(Context c) {
        android.net.ConnectivityManager cm = c.getSystemService(android.net.ConnectivityManager.class);
        android.net.NetworkCapabilities nc = cm.getNetworkCapabilities(cm.getActiveNetwork());
        return nc != null && nc.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET);
    }

    /** 端末の時計がビルドの日時より前なら、明らかにずれている（証明書の検証に失敗する） */
    static boolean clockWrong() {
        return System.currentTimeMillis() < android.os.Build.TIME - 86400_000L;
    }

    /**
     * 組織（MDM）のシステム更新ポリシー（SystemUpdatePolicy）。入れてはいけない間なら、待つ理由を返す。
     *  [0] = "freeze" + 終わる日 / "window" + 開始・終了（分）。入れてよければ null
     */
    static String[] policyBlock(Context c) {
        try {
            android.app.admin.DevicePolicyManager dpm = c.getSystemService(android.app.admin.DevicePolicyManager.class);
            android.app.admin.SystemUpdatePolicy p = dpm.getSystemUpdatePolicy();
            if (p == null) return null;
            java.time.MonthDay today = java.time.MonthDay.now();
            for (android.app.admin.FreezePeriod f : p.getFreezePeriods()) {
                java.time.MonthDay s = f.getStart(), e = f.getEnd();
                boolean in = s.isAfter(e) ? (!today.isBefore(s) || !today.isAfter(e)) : (!today.isBefore(s) && !today.isAfter(e));
                if (in) return new String[]{"freeze", e.toString()};
            }
            if (p.getPolicyType() == android.app.admin.SystemUpdatePolicy.TYPE_INSTALL_WINDOWED) {
                int st = p.getInstallWindowStart(), en = p.getInstallWindowEnd();
                java.util.Calendar cal = java.util.Calendar.getInstance();
                int now = cal.get(java.util.Calendar.HOUR_OF_DAY) * 60 + cal.get(java.util.Calendar.MINUTE);
                boolean in = st <= en ? (now >= st && now < en) : (now >= st || now < en);
                if (!in) return new String[]{"window", String.valueOf(st), String.valueOf(en)};
            }
        } catch (Exception ignored) { }
        return null;
    }

    static boolean allowMobile(Context c) {
        return prefs(c).getBoolean("allowMobile", false);
    }

    static void cancel(Context c, int id) {
        if (id == NOTIFY_PROGRESS) progressReset();
        c.getSystemService(NotificationManager.class).cancel(id);
    }

    // ---------------- 小物 ----------------

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    static byte[] sha256(byte[] b) {
        try { return MessageDigest.getInstance("SHA-256").digest(b); } catch (Exception e) { throw new IllegalStateException(e); }
    }

    /** 端末の言語と 12/24 時間の設定に合わせた日時 */
    static String fmtTime(Context c, long ms) {
        if (ms <= 0) return "-";
        return android.text.format.DateUtils.formatDateTime(c, ms,
                android.text.format.DateUtils.FORMAT_SHOW_DATE | android.text.format.DateUtils.FORMAT_SHOW_TIME | android.text.format.DateUtils.FORMAT_NUMERIC_DATE);
    }

    static String fmtClock(Context c, long ms) {
        return android.text.format.DateFormat.getTimeFormat(c).format(new java.util.Date(ms));
    }

    /** 「5 分前」のような相対時刻。1 日以上前は日時 */
    static String ago(Context c, long ms) {
        if (ms <= 0) return c.getString(R.string.st_never_checked);
        long d = System.currentTimeMillis() - ms;
        if (d < 60_000L) return c.getString(R.string.time_just_now);
        if (d < 3600_000L) return c.getString(R.string.time_min_ago, (int) (d / 60_000L));
        if (d < 86400_000L) return c.getString(R.string.time_hours_ago, (int) (d / 3600_000L));
        return fmtTime(c, ms);
    }

    static String size(Context c, long bytes) {
        return android.text.format.Formatter.formatShortFileSize(c, bytes);
    }
}
