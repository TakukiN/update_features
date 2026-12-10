package local.fota.client;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.UpdateEngine;
import android.os.UpdateEngineCallback;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.security.MessageDigest;
import java.util.Calendar;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * 更新の流れ:
 *   確認（署名つき） → 検査（機種・新旧・サイズ） → 条件（回線・電池） → 取得（Range で再開） → SHA-256 の照合
 *   → update_engine へ依頼 → 完了 → 再起動（今すぐ／今夜） → 再起動後に版を確かめて報告（成功／切り戻し）
 * 自動更新は既定で有効（C01）。止める・延期する・通知する（C02, C05, C06）。
 *
 * 状態（prefs "state"）: IDLE AVAILABLE WAIT_WIFI WAIT_BATTERY DOWNLOADING VERIFYING APPLYING NEED_REBOOT
 *                        FAILED REJECTED ROLLED_BACK NOT_WRITABLE NO_SPACE
 * 履歴の事象は文言のキー（R.string.h_*）で残し、表示のときに端末の言語へ訳す。
 */
final class Updater {
    private Updater() { }

    static final int JOB_ID = 4201;
    static final int JOB_WAIT = 4202;
    private static final ExecutorService IO = Executors.newSingleThreadExecutor();
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static UpdateEngine engine;
    static volatile int engineStatus = -1;
    static volatile float enginePercent = 0f;
    static volatile long downloaded = 0;
    static volatile boolean checking = false;
    private static volatile boolean canceled = false;
    static final CopyOnWriteArrayList<Runnable> LISTENERS = new CopyOnWriteArrayList<>();

    static final class Canceled extends RuntimeException {
        private static final long serialVersionUID = 1L;
    }

    // ---------------- スケジュール（C01, C43） ----------------

    static void schedule(Context c) {
        try {
            int hours = Fota.config(c).optInt("checkIntervalHours", 6);
            JobInfo job = new JobInfo.Builder(JOB_ID, new ComponentName(c, UpdateJobService.class))
                    .setPeriodic(hours * 3600_000L, 3600_000L) // 1 時間の幅で実行時刻がずれる（一斉に要求しない）
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPersisted(true)
                    .setBackoffCriteria(30 * 60_000L, JobInfo.BACKOFF_POLICY_EXPONENTIAL)
                    .build();
            c.getSystemService(JobScheduler.class).schedule(job);
        } catch (Exception e) {
            Log.w(Fota.TAG, "schedule failed: " + e.getClass().getSimpleName());
        }
    }

    /** 条件がそろったら 1 回だけ動くジョブ（Wi‑Fi につながった・充電を始めた: F-C01, F-C02） */
    static void scheduleWait(Context c, boolean needUnmetered, boolean needCharging) {
        try {
            JobInfo.Builder b = new JobInfo.Builder(JOB_WAIT, new ComponentName(c, UpdateJobService.class))
                    .setRequiredNetworkType(needUnmetered ? JobInfo.NETWORK_TYPE_UNMETERED : JobInfo.NETWORK_TYPE_ANY)
                    .setRequiresCharging(needCharging)
                    .setPersisted(true);
            c.getSystemService(JobScheduler.class).schedule(b.build());
        } catch (Exception e) {
            Log.w(Fota.TAG, "scheduleWait failed: " + e.getClass().getSimpleName());
        }
    }

    static void unschedule(Context c) {
        JobScheduler js = c.getSystemService(JobScheduler.class);
        js.cancel(JOB_ID);
        js.cancel(JOB_WAIT);
    }

    // ---------------- update_engine ----------------

    static synchronized boolean bindEngine(final Context app) {
        if (engine != null) return true;
        try {
            UpdateEngine e = new UpdateEngine();
            boolean ok = e.bind(new UpdateEngineCallback() {
                @Override
                public void onStatusUpdate(int status, float percent) {
                    engineStatus = status;
                    enginePercent = percent;
                    if ("APPLYING".equals(state(app)) && (status == 3 || status == 4 || status == 5)) {
                        Fota.progress(app, app.getString(R.string.n_installing), Math.round(percent * 100) + "%", Math.round(percent * 100));
                    }
                    if (status == 6) onNeedReboot(app);
                    fire();
                }

                @Override
                public void onPayloadApplicationComplete(int errorCode) {
                    onApplyComplete(app, errorCode);
                    fire();
                }
            }, MAIN);
            engine = e;
            return ok;
        } catch (Throwable t) {
            Log.w(Fota.TAG, "bind failed: " + t.getClass().getSimpleName());
            return false;
        }
    }

    static boolean engineBound() { return engine != null; }

    static void fire() {
        for (Runnable r : LISTENERS) MAIN.post(r);
    }

    static String state(Context c) {
        return Fota.prefs(c).getString("state", "IDLE");
    }

    static JSONObject pending(Context c) {
        try {
            String s = Fota.prefs(c).getString("pendingRelease", null);
            return s == null ? null : new JSONObject(s);
        } catch (Exception e) {
            return null;
        }
    }

    // ---------------- 確認 ----------------

    /** 確認する。auto=true は定期ジョブから（自動更新の設定に従う） */
    static void checkAsync(final Context c, final boolean auto) {
        checking = true;
        fire();
        IO.execute(() -> check(c.getApplicationContext(), auto));
    }

    /** @return 成功したか（ジョブの再試行の判断に使う） */
    static boolean check(Context c, boolean auto) {
        SharedPreferences p = Fota.prefs(c);
        bindEngine(c);
        boolean ok = false;
        // 書き込んだ記録の無い「再起動待ち」は誤り（以前の版の取り違え）。元に戻す
        if ("NEED_REBOOT".equals(state(c)) && p.getString("applyingRelease", "").isEmpty()) {
            Log.i(Fota.TAG, "stale NEED_REBOOT without applyingRelease -> IDLE");
            setState(c, "IDLE");
        }
        checking = true;
        fire();
        try {
            DeviceKey.ensure();
            ServerConfig sc = ServerConfig.load(c);
            ServerConfig.noteServer(c, sc);   // 接続先が変わったら登録からやり直す
            Api api = new Api(c, sc);
            if (!"approved".equals(p.getString("enrollStatus", ""))) {
                JSONObject r = api.enroll();
                String st = r.optString("status");
                p.edit().putString("enrollStatus", st).putLong("lastContact", System.currentTimeMillis()).remove("lastCheckError").apply();
                if (!"approved".equals(st)) {
                    Fota.history(c, "h_enroll_pending", "device " + DeviceKey.deviceId());
                    return true;
                }
            }
            flushReports(c, api);
            JSONObject q = new JSONObject();
            q.put("fingerprint", Build.FINGERPRINT);
            q.put("device", Fota.sysprop("ro.product.device"));
            q.put("buildUtc", Fota.buildUtc());
            JSONObject res;
            try {
                res = api.post("/api/v1/check", q);
            } catch (Api.HttpError e) {
                if (e.code == 403) {
                    String st = new JSONObject(e.body.isEmpty() ? "{}" : e.body).optString("status", "revoked");
                    p.edit().putString("enrollStatus", st).putLong("lastContact", System.currentTimeMillis()).remove("lastCheckError").apply();
                    Fota.history(c, "h_not_served", "status " + st);
                    return true;
                }
                throw e;
            }
            ok = true;
            p.edit().putLong("lastCheckOk", System.currentTimeMillis()).putLong("lastContact", System.currentTimeMillis())
                    .putString("enrollStatus", "approved").remove("lastCheckError").apply();
            Fota.cancel(c, Fota.NOTIFY_WARN);
            String st = state(c);
            if (!res.optBoolean("update")) {
                p.edit().remove("pendingRelease").apply();
                if (!"NEED_REBOOT".equals(st) && !"ROLLED_BACK".equals(st)) setState(c, "IDLE");
                Fota.cancel(c, Fota.NOTIFY_UPDATE);
                return true;
            }
            JSONObject rel = res.getJSONObject("release");
            String id = rel.optString("id");
            String problem = validate(c, rel);
            if (problem != null) {
                reject(c, id, problem, "REJECTED");
                return true;
            }
            p.edit().putString("pendingRelease", rel.toString()).apply();
            if ("NEED_REBOOT".equals(st) && id.equals(p.getString("applyingRelease", ""))) {
                remindReboot(c, false);
                return true;
            }
            if (busy(st) || "PAUSED".equals(st)) return true; // 取得・適用の途中、または利用者が一時停止中
            boolean postponed = postponedNow(c);
            // 同じ版の適用に 2 回失敗したら、自動では繰り返さない（端末と回線への負荷を避ける）
            boolean gaveUp = gaveUp(c, id);
            // 正しい更新が届いたら、前の「拒否」の状態は解く（TA-05）。自動をやめた版は「失敗」として手動のやり直しを出す
            setState(c, gaveUp ? "FAILED" : "AVAILABLE");
            if (auto && Fota.autoUpdate(c) && !postponed && !gaveUp) {
                startInstall(c, rel, false);
            } else if (auto && !postponed) {
                notifyAvailable(c, rel);
            }
        } catch (Exception e) {
            String why = e instanceof Api.HttpError ? "HTTP " + ((Api.HttpError) e).code : e.getClass().getSimpleName();
            // 原因を見分けて、画面で直し方を出す（GOTA で観測: Wi‑Fi オフ・時計のずれで確認できない）
            if (e instanceof ServerConfig.Invalid) why = "CONFIG " + ((ServerConfig.Invalid) e).reason;
            else if (!Fota.online(c)) why = "NO_NETWORK";
            else if (Fota.clockWrong() && e instanceof javax.net.ssl.SSLException) why = "CLOCK";
            p.edit().putString("lastCheckError", why).apply();
            Fota.history(c, "h_check_failed", why);
        } finally {
            checking = false;
            checkFreeze(c);
            fire();
        }
        return ok;
    }

    static boolean busy(String st) {
        return "DOWNLOADING".equals(st) || "VERIFYING".equals(st) || "APPLYING".equals(st);
    }

    static boolean gaveUp(Context c, String id) {
        SharedPreferences p = Fota.prefs(c);
        return id.equals(p.getString("failRelease", "")) && p.getInt("failCount", 0) >= 2;
    }

    /** 届いた更新が、この端末に当ててよいものかを確かめる（C21, C22, C23） */
    static String validate(Context c, JSONObject r) throws Exception {
        String device = Fota.sysprop("ro.product.device");
        JSONArray pre = r.getJSONArray("preDevice");
        boolean match = false;
        for (int i = 0; i < pre.length(); i++) if (device.equals(pre.getString(i))) match = true;
        if (!match) return "device_mismatch";
        long post = r.getLong("postTimestamp");
        // 古い版は常に拒否。同じ版は、サーバが「入れ直し」と明示し、フィンガープリントまで一致するときだけ
        boolean reinstall = post == Fota.buildUtc() && r.optBoolean("reinstall", false)
                && Build.FINGERPRINT.equals(r.optString("postBuild", ""));
        if (post < Fota.buildUtc() || (post == Fota.buildUtc() && !reinstall)) return "downgrade";
        long size = r.getLong("size");
        long max = Fota.config(c).optLong("maxOtaBytes", 8L << 30);
        if (size <= 0 || size > max) return "size_out_of_range";
        long payloadEnd = r.getLong("payloadOffset") + r.getLong("payloadSize");
        if (r.getLong("payloadOffset") < 0 || payloadEnd > size) return "payload_out_of_range";
        if (!r.getString("sha256").matches("[0-9a-f]{64}")) return "bad_hash_format";
        if (!r.getString("url").startsWith("/api/v1/ota/")) return "bad_url";
        if (r.getJSONArray("headers").length() == 0) return "no_payload_properties";
        return null;
    }

    private static void reject(Context c, String id, String problem, String status) {
        setState(c, "REJECTED");
        Fota.prefs(c).edit().putString("lastError", problem).apply();
        Fota.history(c, "h_rejected", id + ": " + problem);
        report(c, status, problem, id);
        Fota.notify(c, Fota.NOTIFY_WARN, c.getString(R.string.n_rejected_title), c.getString(R.string.n_rejected_text));
    }

    // ---------------- 取得と適用 ----------------

    /** 画面・通知から。mobileOk=true は利用者がモバイル データでの取得を確認済み */
    static void installAsync(final Context c, final boolean mobileOk) {
        IO.execute(() -> {
            JSONObject rel = pending(c);
            if (rel == null) return;
            try {
                startInstall(c.getApplicationContext(), rel, mobileOk || Fota.allowMobile(c));
            } catch (Exception e) {
                Fota.history(c, "h_apply_failed", e.getClass().getSimpleName());
            }
            fire();
        });
    }

    /** 条件（電池・回線）を確かめてから取得と適用に進む */
    private static void startInstall(Context c, JSONObject rel, boolean mobileOk) throws Exception {
        String id = rel.getString("id");
        if (Fota.policyBlock(c) != null) {
            // 組織の更新ポリシー（凍結期間・時間帯）に従う（GOTA: FR-12）
            setState(c, "WAIT_POLICY");
            Fota.history(c, "h_policy", id);
            return;
        }
        if (!Fota.batteryOk(c)) {
            setState(c, "WAIT_BATTERY");
            Fota.history(c, "h_waiting", id + ": battery " + Fota.batteryPercent(c) + "%");
            scheduleWait(c, false, true);
            return;
        }
        if (!mobileOk && !Fota.allowMobile(c) && !Fota.unmetered(c)) {
            setState(c, "WAIT_WIFI");
            Fota.history(c, "h_waiting", id + ": metered network");
            scheduleWait(c, true, false);
            return;
        }
        install(c, rel);
    }

    /**
     * OTA の置き場所。
     *  1. AOSP の決まった場所 /data/ota_package（ota_package_file）。update_engine が file:// で直接読める。
     *     ただし標準の sepolicy では system_app が開けない（実機で avc denied を確認）。端末の sepolicy で許す（P05）
     *  2. 開けなければアプリ専用の領域に置き、LocalRelay（ループバック）経由で update_engine に渡す
     *     （update_engine はアプリ専用の領域を、ファイル記述子経由でも読めない。実機で avc denied を確認）
     */
    static final File OTA_PACKAGE_DIR = new File("/data/ota_package");

    static boolean otaPackageWritable() {
        File probe = new File(OTA_PACKAGE_DIR, "fota-probe");
        try {
            boolean ok = probe.createNewFile() || probe.exists();
            probe.delete();
            return ok;
        } catch (Exception e) {
            return false;
        }
    }

    static File otaDir(Context c) {
        if (otaPackageWritable()) return OTA_PACKAGE_DIR;
        File d = new File(c.getFilesDir(), "ota");
        d.mkdirs();
        return d;
    }

    private static void install(Context c, JSONObject rel) throws Exception {
        SharedPreferences p = Fota.prefs(c);
        String id = rel.getString("id");
        long size = rel.getLong("size");
        File dir = otaDir(c);
        canceled = false;
        if (!dir.equals(OTA_PACKAGE_DIR) && !Fota.config(c).optBoolean("allowLoopbackRelay", false)) {
            // 量産の設定（allowLoopbackRelay=false）で、端末の sepolicy が未対応。黙って別経路を使わず、失敗として知らせる
            setState(c, "NOT_WRITABLE");
            Fota.history(c, "h_cannot_apply", id + ": /data/ota_package not writable (device sepolicy)");
            report(c, "FAILED", "ota_package_not_writable", id);
            Fota.notify(c, Fota.NOTIFY_WARN, c.getString(R.string.n_not_writable_title), c.getString(R.string.n_not_writable_text));
            return;
        }
        long need = size + (64L << 20) - dir.getUsableSpace();
        if (need > 0) {
            setState(c, "NO_SPACE");
            p.edit().putLong("spaceNeeded", need).apply();
            Fota.history(c, "h_cannot_apply", id + ": not enough space");
            report(c, "FAILED", "not_enough_space", id);
            return;
        }
        File f = new File(dir, "fota-" + id.replaceAll("[^A-Za-z0-9._-]", "_") + ".zip");
        setState(c, "DOWNLOADING");
        downloaded = f.exists() ? f.length() : 0;
        Fota.history(c, "h_download_started", id + " (" + (size / 1024) + " KiB)");
        report(c, "DOWNLOADING", null, id);
        final String title = c.getString(R.string.n_downloading);
        Fota.progress(c, title, Fota.size(c, downloaded) + " / " + Fota.size(c, size), (int) (downloaded * 100 / Math.max(1, size)));
        fire();
        try {
            new Api(c).download(rel.getString("url"), f, size, (done, total) -> {
                if (canceled) throw new Canceled();
                downloaded = done;
                Fota.progress(c, title, Fota.size(c, done) + " / " + Fota.size(c, total), (int) (done * 100 / Math.max(1, total)));
                fire();
            });
        } catch (Canceled e) {
            Fota.cancel(c, Fota.NOTIFY_PROGRESS);
            return; // 取得済みの分は残す（次は続きから）
        } catch (Exception e) {
            Fota.cancel(c, Fota.NOTIFY_PROGRESS);
            setState(c, "FAILED");
            p.edit().putString("lastError", "download: " + e.getClass().getSimpleName()).apply();
            Fota.history(c, "h_apply_failed", id + ": download " + e.getClass().getSimpleName());
            report(c, "FAILED", "download_failed", id);
            throw e;
        }
        if (canceled) { Fota.cancel(c, Fota.NOTIFY_PROGRESS); return; }
        setState(c, "VERIFYING");
        fire();
        String got = sha256File(f);
        if (!got.equals(rel.getString("sha256"))) {
            f.delete();
            Fota.cancel(c, Fota.NOTIFY_PROGRESS);
            reject(c, id, "sha256_mismatch", "HASH_MISMATCH");
            return;
        }
        Fota.history(c, "h_verified", id + ": SHA-256 OK");
        if (!bindEngine(c)) throw new IllegalStateException("update_engine unavailable");
        JSONArray h = rel.getJSONArray("headers");
        String[] headers = new String[h.length()];
        for (int i = 0; i < h.length(); i++) headers[i] = h.getString(i);
        p.edit().putString("applyingRelease", id).putString("preUpdateFingerprint", Build.FINGERPRINT)
                .putString("preUpdateSlot", Fota.sysprop("ro.boot.slot_suffix"))
                .putString("expectedPostBuild", rel.optString("postBuild", ""))
                .putString("applyingFile", f.getAbsolutePath()).apply();
        setState(c, "APPLYING");
        enginePercent = 0f;
        Fota.progress(c, c.getString(R.string.n_installing), "0%", 0);
        // 照合済みのファイルを update_engine に渡す（置き場所の説明は otaDir を参照）
        String url;
        if (f.getParentFile().equals(OTA_PACKAGE_DIR)) {
            url = "file://" + f.getAbsolutePath();
        } else {
            url = LocalRelay.start(f); // 試作用（allowLoopbackRelay=true のときだけ、ここに来る）
        }
        engine.applyPayload(url, rel.getLong("payloadOffset"), rel.getLong("payloadSize"), headers);
        Fota.history(c, "h_apply_started", id + (url.startsWith("file:") ? " (/data/ota_package)" : " (loopback)"));
        report(c, "APPLY_REQUESTED", null, id);
        Fota.cancel(c, Fota.NOTIFY_UPDATE);
        fire();
    }

    static String sha256File(File f) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] buf = new byte[256 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
        }
        return Fota.hex(md.digest());
    }

    /** 一時停止（GOTA の Pause）。取得中は取得済みの分を残して止め、書き込み中は update_engine を止める */
    static void pause(Context c) {
        String st = state(c);
        if (!busy(st)) return;
        boolean applying = "APPLYING".equals(st);
        if (applying) {
            try { engine.suspend(); } catch (Throwable t) { Log.w(Fota.TAG, "suspend failed: " + t.getClass().getSimpleName()); return; }
        } else {
            canceled = true;
        }
        Fota.prefs(c).edit().putString("pausedPhase", applying ? "APPLYING" : "DOWNLOADING").apply();
        setState(c, "PAUSED");
        Fota.cancel(c, Fota.NOTIFY_PROGRESS);
        JSONObject rel = pending(c);
        Fota.history(c, "h_paused", rel == null ? "" : rel.optString("id"));
        report(c, "PAUSED", null, rel == null ? null : rel.optString("id"));
        fire();
    }

    static void resume(Context c) {
        if (!"PAUSED".equals(state(c))) return;
        String phase = Fota.prefs(c).getString("pausedPhase", "DOWNLOADING");
        JSONObject rel = pending(c);
        Fota.history(c, "h_resumed", rel == null ? "" : rel.optString("id"));
        if ("APPLYING".equals(phase) && engine != null) {
            try {
                engine.resume();
                setState(c, "APPLYING");
                fire();
                return;
            } catch (Throwable t) {
                Log.w(Fota.TAG, "resume failed: " + t.getClass().getSimpleName());
            }
        }
        setState(c, "AVAILABLE");
        installAsync(c, true); // 取得済みの分は Range で続きから
    }

    /** 利用者が取得・適用を止める（F-C05）。端末は今の版のまま */
    static void userCancel(Context c) {
        if (!busy(state(c)) && !"PAUSED".equals(state(c))) return;
        canceled = true;
        LocalRelay.stop();
        try { if (engine != null) engine.cancel(); } catch (Exception ignored) { }
        JSONObject rel = pending(c);
        String id = rel == null ? "" : rel.optString("id");
        setState(c, "AVAILABLE");
        Fota.prefs(c).edit().remove("applyingRelease").remove("applyingFile").apply();
        Fota.cancel(c, Fota.NOTIFY_PROGRESS);
        Fota.history(c, "h_canceled", id);
        report(c, "CANCELED", null, id);
        fire();
    }

    /** このアプリが始めた書き込みの途中か。update_engine は、起動後の後片付け（スナップショットの統合）でも完了を知らせてくる */
    static boolean ownApplyInProgress(Context c) {
        String st = state(c);
        return !Fota.prefs(c).getString("applyingRelease", "").isEmpty() && ("APPLYING".equals(st) || "PAUSED".equals(st));
    }

    private static void onApplyComplete(Context c, int code) {
        SharedPreferences p = Fota.prefs(c);
        if (!ownApplyInProgress(c)) {
            Log.i(Fota.TAG, "engine complete " + code + " ignored (not our apply; e.g. post-boot cleanup)");
            return;
        }
        String id = p.getString("applyingRelease", "");
        String file = p.getString("applyingFile", null);
        LocalRelay.stop();
        Fota.cancel(c, Fota.NOTIFY_PROGRESS);
        if (file != null) new File(file).delete();
        if (code == 0) {
            setState(c, "NEED_REBOOT");
            p.edit().putLong("appliedAt", System.currentTimeMillis()).apply();
            Fota.history(c, "h_applied", id);
            report(c, "APPLIED", null, id);
            remindReboot(c, true);
        } else if (code == 48) { // USER_CANCELED
            if (!"AVAILABLE".equals(state(c))) setState(c, "AVAILABLE");
        } else {
            setState(c, "FAILED");
            String name = errorName(code) + " (" + code + ")";
            Fota.history(c, "h_apply_failed", id + ": " + name);
            report(c, "FAILED", name, id);
            int fails = id.equals(p.getString("failRelease", "")) ? p.getInt("failCount", 0) + 1 : 1;
            p.edit().remove("applyingRelease").remove("applyingFile").putString("lastError", name)
                    .putString("failRelease", id).putInt("failCount", fails).apply();
            Fota.notify(c, Fota.NOTIFY_WARN, c.getString(R.string.n_failed_title), c.getString(R.string.n_failed_text));
        }
    }

    private static void onNeedReboot(Context c) {
        if (!ownApplyInProgress(c)) return; // 自分で書き込んでいない「再起動が必要」は扱わない
        if (!"NEED_REBOOT".equals(state(c))) {
            setState(c, "NEED_REBOOT");
            Fota.prefs(c).edit().putLong("appliedAt", System.currentTimeMillis()).apply();
            remindReboot(c, true);
        }
    }

    // ---------------- 再起動（C07, F-C06） ----------------

    /** 再起動の依頼。force=false のときは「あとで」の期限が過ぎていれば出す */
    static void remindReboot(Context c, boolean force) {
        long at = Fota.prefs(c).getLong("rebootRemindAt", 0);
        if (!force && System.currentTimeMillis() < at) return;
        if (Fota.prefs(c).getLong("rebootAt", 0) > System.currentTimeMillis()) return; // 予約済み
        Fota.notify(c, Fota.NOTIFY_REBOOT, c.getString(R.string.n_reboot_title), c.getString(R.string.n_reboot_text),
                Fota.act(c, c.getString(R.string.n_reboot_now), ActionReceiver.REBOOT, 1),
                Fota.act(c, c.getString(R.string.n_reboot_tonight, Fota.fmtClock(c, nextNightly(c))), ActionReceiver.REBOOT_TONIGHT, 2));
    }

    /** 次の「夜間の再起動」の時刻（config の rebootHour、既定 2 時） */
    static long nextNightly(Context c) {
        Calendar cal = Calendar.getInstance();
        cal.set(Calendar.HOUR_OF_DAY, Fota.config(c).optInt("rebootHour", 2));
        cal.set(Calendar.MINUTE, 0);
        cal.set(Calendar.SECOND, 0);
        cal.set(Calendar.MILLISECOND, 0);
        if (cal.getTimeInMillis() <= System.currentTimeMillis() + 60_000L) cal.add(Calendar.DAY_OF_MONTH, 1);
        return cal.getTimeInMillis();
    }

    private static PendingIntent rebootAlarm(Context c) {
        Intent i = new Intent(c, ActionReceiver.class).setAction(ActionReceiver.REBOOT_SCHEDULED);
        return PendingIntent.getBroadcast(c, 10, i, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    static long scheduleReboot(Context c) {
        long at = nextNightly(c);
        c.getSystemService(AlarmManager.class).setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, at, rebootAlarm(c));
        Fota.prefs(c).edit().putLong("rebootAt", at).apply();
        Fota.cancel(c, Fota.NOTIFY_REBOOT);
        Fota.history(c, "h_reboot_scheduled", Fota.fmtTime(c, at));
        fire();
        return at;
    }

    static void unscheduleReboot(Context c) {
        c.getSystemService(AlarmManager.class).cancel(rebootAlarm(c));
        Fota.prefs(c).edit().remove("rebootAt").apply();
        fire();
    }

    /** 予約の時刻になった。画面が使われていれば再起動せず知らせる（作業を消さない） */
    static void onScheduledReboot(Context c) {
        long at = Fota.prefs(c).getLong("rebootAt", 0);
        Fota.prefs(c).edit().remove("rebootAt").apply();
        if (!"NEED_REBOOT".equals(state(c))) return;
        if (c.getSystemService(PowerManager.class).isInteractive()) {
            Fota.history(c, "h_reboot_skipped", "device in use");
            Fota.notify(c, Fota.NOTIFY_REBOOT, c.getString(R.string.n_reboot_skipped_title),
                    c.getString(R.string.n_reboot_skipped_text, Fota.fmtClock(c, at)),
                    Fota.act(c, c.getString(R.string.n_reboot_now), ActionReceiver.REBOOT, 1),
                    Fota.act(c, c.getString(R.string.n_reboot_tonight, Fota.fmtClock(c, nextNightly(c))), ActionReceiver.REBOOT_TONIGHT, 2));
            fire();
            return;
        }
        reboot(c, "scheduled");
    }

    static void reboot(Context c, String why) {
        Fota.history(c, "h_reboot", why);
        c.getSystemService(PowerManager.class).reboot(null);
    }

    static void notifyAvailable(Context c, JSONObject rel) {
        boolean sec = "security".equals(rel.optString("type"));
        String text = c.getString(R.string.n_available_text, Fota.localized(rel, "title"), Fota.size(c, rel.optLong("size")));
        Fota.notify(c, Fota.NOTIFY_UPDATE, c.getString(sec ? R.string.n_available_security : R.string.n_available), text,
                Fota.act(c, c.getString(R.string.n_install), ActionReceiver.INSTALL, 3),
                Fota.act(c, c.getString(R.string.n_later), ActionReceiver.POSTPONE, 4));
    }

    /** 一時的な延期（C06）。上限を超えたら false */
    static boolean postpone(Context c) {
        SharedPreferences p = Fota.prefs(c);
        JSONObject rel = pending(c);
        if (rel == null) return false;
        String id = rel.optString("id");
        int max = maxPostpone(c, rel);
        int count = id.equals(p.getString("postponeRelease", "")) ? p.getInt("postponeCount", 0) : 0;
        if (count >= max) return false;
        long hours = postponeHours(c);
        p.edit().putString("postponeRelease", id).putInt("postponeCount", count + 1)
                .putLong("postponeUntil", System.currentTimeMillis() + hours * 3600_000L).apply();
        Fota.history(c, "h_postponed", id + " (" + (count + 1) + "/" + max + ", " + hours + " h)");
        Fota.cancel(c, Fota.NOTIFY_UPDATE);
        fire();
        return true;
    }

    static long postponeHours(Context c) {
        return Fota.config(c).optLong("postponeHours", 24);
    }

    private static int maxPostpone(Context c, JSONObject rel) {
        boolean sec = "security".equals(rel.optString("type"));
        return Fota.config(c).optInt(sec ? "maxPostponeSecurity" : "maxPostponeFeature", 1);
    }

    static int postponeRemaining(Context c) {
        SharedPreferences p = Fota.prefs(c);
        JSONObject rel = pending(c);
        if (rel == null) return 0;
        int count = rel.optString("id").equals(p.getString("postponeRelease", "")) ? p.getInt("postponeCount", 0) : 0;
        return Math.max(0, maxPostpone(c, rel) - count);
    }

    static boolean postponedNow(Context c) {
        SharedPreferences p = Fota.prefs(c);
        JSONObject rel = pending(c);
        return rel != null && System.currentTimeMillis() < p.getLong("postponeUntil", 0)
                && rel.optString("id").equals(p.getString("postponeRelease", ""));
    }

    /** 凍結攻撃の検知（C30）。最後に確認に成功してから一定期間を超えたら、その日数（超えなければ 0） */
    static int freezeDays(Context c) {
        long last = Fota.prefs(c).getLong("lastCheckOk", 0);
        int days = Fota.config(c).optInt("freezeWarningDays", 7);
        if (last <= 0) return 0;
        long d = (System.currentTimeMillis() - last) / 86400_000L;
        return d >= days ? (int) d : 0;
    }

    static void checkFreeze(Context c) {
        int d = freezeDays(c);
        if (d > 0) {
            Fota.notify(c, Fota.NOTIFY_WARN, c.getString(R.string.n_freeze_title), c.getString(R.string.n_freeze_text, d));
        }
    }

    /**
     * 再起動の後に呼ぶ（F-C03）。
     *  適用済み（NEED_REBOOT）で fingerprint が変わっていれば成功。期待した版と違えば、その旨を添えて報告する。
     *  変わっていなければ、新しい版で起動できず元のスロットへ戻った（切り戻し）と判断する。
     */
    static void onBoot(Context c) {
        SharedPreferences p = Fota.prefs(c);
        p.edit().remove("rebootAt").apply();
        String id = p.getString("applyingRelease", null);
        String st = state(c);
        if (id == null) return;
        if ("APPLYING".equals(st)) {
            setState(c, "AVAILABLE"); // 適用の途中で再起動した。次の確認でやり直す
            p.edit().remove("applyingRelease").remove("applyingFile").apply();
            return;
        }
        if (!"NEED_REBOOT".equals(st)) return;
        // 適用より後に起動したときだけ判定する（アプリを開いただけでは「切り戻し」と誤判定しない）
        long bootAt = System.currentTimeMillis() - android.os.SystemClock.elapsedRealtime();
        if (bootAt < p.getLong("appliedAt", 0)) return;
        String before = p.getString("preUpdateFingerprint", "");
        String expected = p.getString("expectedPostBuild", "");
        // 切り替わったかはスロットで判定する（同じ版の入れ直しでは、フィンガープリントが変わらない）
        String slotBefore = p.getString("preUpdateSlot", "");
        String slotNow = Fota.sysprop("ro.boot.slot_suffix");
        boolean switched = !slotBefore.isEmpty() && !slotNow.isEmpty() ? !slotBefore.equals(slotNow) : !before.equals(Build.FINGERPRINT);
        p.edit().remove("preUpdateSlot").apply();
        if (switched) {
            boolean asExpected = expected.isEmpty() || expected.equals(Build.FINGERPRINT);
            Fota.history(c, "h_updated", id + " -> " + Build.FINGERPRINT + " (slot " + slotBefore + " -> " + slotNow + ")" + (asExpected ? "" : " (unexpected build)"));
            IO.execute(() -> report(c, "UPDATED", asExpected ? null : "post_build_mismatch", id));
            p.edit().remove("applyingRelease").remove("preUpdateFingerprint").remove("expectedPostBuild")
                    .remove("pendingRelease").remove("failRelease").remove("failCount").apply();
            setState(c, "IDLE");
        } else {
            int fails = id.equals(p.getString("failRelease", "")) ? p.getInt("failCount", 0) + 1 : 1;
            Fota.history(c, "h_rolled_back", id + ": still " + Build.FINGERPRINT + " (slot " + slotNow + ")");
            IO.execute(() -> report(c, "ROLLED_BACK", "boot_failed_or_reverted", id));
            p.edit().remove("applyingRelease").remove("preUpdateFingerprint").remove("expectedPostBuild")
                    .putString("failRelease", id).putInt("failCount", fails).putString("lastError", "ROLLED_BACK").apply();
            setState(c, "ROLLED_BACK");
            Fota.notify(c, Fota.NOTIFY_WARN, c.getString(R.string.n_rolled_back_title), c.getString(R.string.n_rolled_back_text));
        }
    }

    static void setState(Context c, String s) {
        Fota.prefs(c).edit().putString("state", s).apply();
    }

    /** サーバへの報告。どのスレッドから呼ばれても、通信は別のスレッドで行う */
    /** 送り直す価値のある「結果」の報告。途中経過（DOWNLOADING など）は送り直さない */
    static final java.util.Set<String> FINAL_STATUSES = new java.util.HashSet<>(java.util.Arrays.asList(
            "UPDATED", "ROLLED_BACK", "APPLIED", "FAILED", "REJECTED", "HASH_MISMATCH"));

    /** 送れなかった結果を、リリースごとに最新の 1 件だけ残す（端末の中だけ。数は最大 20） */
    private static synchronized void queueReport(Context c, String releaseId, JSONObject b) {
        try {
            JSONObject box = new JSONObject(Fota.prefs(c).getString("outbox", "{}"));
            if (box.length() >= 20 && !box.has(releaseId)) return;
            box.put(releaseId, b);
            Fota.prefs(c).edit().putString("outbox", box.toString()).apply();
        } catch (Exception ignored) { }
    }

    /** 送れなかった結果を送り直す。確認（check）の前に呼び、サーバが最新の結果で配る版を選べるようにする */
    static synchronized void flushReports(Context c, Api api) {
        try {
            JSONObject box = new JSONObject(Fota.prefs(c).getString("outbox", "{}"));
            if (box.length() == 0) return;
            java.util.Iterator<String> it = box.keys();
            java.util.List<String> sent = new java.util.ArrayList<>();
            while (it.hasNext()) {
                String id = it.next();
                api.post("/api/v1/report", box.getJSONObject(id));
                sent.add(id);
            }
            for (String id : sent) box.remove(id);
            Fota.prefs(c).edit().putString("outbox", box.toString()).apply();
            Log.i(Fota.TAG, "resent reports: " + sent.size());
        } catch (Exception e) {
            Log.i(Fota.TAG, "resend failed: " + e.getClass().getSimpleName());
        }
    }

    static void report(final Context c, String status, String error, String releaseId) {
        final JSONObject b = new JSONObject();
        try {
            b.put("status", status);
            b.put("percent", Math.round(enginePercent * 1000) / 10.0);
            if (error != null) b.put("error", error);
            if (releaseId != null) b.put("releaseId", releaseId);
        } catch (Exception ignored) { }
        Runnable send = () -> {
            try {
                new Api(c).post("/api/v1/report", b);
            } catch (Exception e) {
                Log.i(Fota.TAG, "report failed: " + e.getClass().getSimpleName());
                // 結果の報告は失くさない（起動直後はネットワークがまだ無いことが多い）。次の確認で送り直す
                if (releaseId != null && FINAL_STATUSES.contains(status)) queueReport(c, releaseId, b);
            }
        };
        if (Looper.myLooper() == Looper.getMainLooper()) IO.execute(send); else send.run();
    }

    static void cancelUpdate() {
        canceled = true;
        LocalRelay.stop();
        try { if (engine != null) engine.cancel(); } catch (Exception ignored) { }
    }

    /** 全データ消去（C52）: 端末鍵・設定・履歴・取得したファイル・予定したジョブ */
    static void wipe(Context c) {
        cancelUpdate();
        unschedule(c);
        unscheduleReboot(c);
        DeviceKey.delete();
        Fota.prefs(c).edit().clear().putBoolean("wiped", true).commit(); // 次にアプリを開くまで確認しない
        Fota.clearHistory(c);
        File[] fs = otaDir(c).listFiles();
        if (fs != null) for (File f : fs) if (f.getName().startsWith("fota-")) f.delete(); // 自分が置いたものだけ
        for (File f : new File[]{new File(c.getFilesDir(), "selftest.json")}) f.delete();
        Fota.cancel(c, Fota.NOTIFY_UPDATE);
        Fota.cancel(c, Fota.NOTIFY_REBOOT);
        Fota.cancel(c, Fota.NOTIFY_WARN);
        Fota.cancel(c, Fota.NOTIFY_PROGRESS);
    }

    // 値は AOSP の android.os.UpdateEngine.ErrorCodeConstants に合わせている（主なものだけ）
    static String errorName(int e) {
        switch (e) {
            case 0: return "SUCCESS";
            case 1: return "ERROR";
            case 4: return "FILESYSTEM_COPIER_ERROR";
            case 5: return "POST_INSTALL_RUNNER_ERROR";
            case 6: return "PAYLOAD_MISMATCHED_TYPE_ERROR";
            case 7: return "INSTALL_DEVICE_OPEN_ERROR";
            case 8: return "KERNEL_DEVICE_OPEN_ERROR";
            case 9: return "DOWNLOAD_TRANSFER_ERROR";
            case 10: return "PAYLOAD_HASH_MISMATCH_ERROR";
            case 11: return "PAYLOAD_SIZE_MISMATCH_ERROR";
            case 12: return "DOWNLOAD_PAYLOAD_VERIFICATION_ERROR";
            case 21: return "DOWNLOAD_INVALID_METADATA_MAGIC_STRING";
            case 48: return "USER_CANCELED";
            case 51: return "PAYLOAD_TIMESTAMP_ERROR";
            case 52: return "UPDATED_BUT_NOT_ACTIVE";
            case 60: return "NOT_ENOUGH_SPACE";
            case 61: return "DEVICE_CORRUPTED";
            default: return "ERROR_" + e;
        }
    }
}
