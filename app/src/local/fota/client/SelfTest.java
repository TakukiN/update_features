package local.fota.client;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.security.NetworkSecurityPolicy;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.Locale;

/**
 * 製品内の自己試験（REQ-FOTA-B12、Annex VII 6）。
 * 各項目を要件 ID・PASS / FAIL / WARN / INFO で出し、JSON にして端末に保存し、サーバにも送る。
 * 端末のビルドに関わる項目（P01・P03・P04）もここで見せる。アプリでは直せないが、出荷判定に必要なため。
 */
final class SelfTest {
    private SelfTest() { }

    static JSONObject run(Context c) {
        JSONArray items = new JSONArray();
        Item add = (req, st, title, detail) -> {
            JSONObject o = new JSONObject();
            try { o.put("req", req); o.put("status", st); o.put("title", title); o.put("detail", detail); } catch (Exception ignored) { }
            items.put(o);
        };
        // 通信
        add.put("REQ-FOTA-B01", NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted() ? "FAIL" : "PASS",
                c.getString(R.string.d_cleartext), "usesCleartextTraffic=false");
        try {
            ServerConfig sc = ServerConfig.load(c);
            String src = c.getString(sc.managed ? R.string.d_src_managed : R.string.d_src_builtin);
            add.put("REQ-FOTA-C04", "PASS", c.getString(R.string.d_url), sc.url + " (" + src + ")");
            long days = (sc.ca.getNotAfter().getTime() - System.currentTimeMillis()) / 86400_000L;
            add.put("REQ-FOTA-C03", days > 30 ? "PASS" : "WARN", c.getString(R.string.d_ca),
                    sc.ca.getSubjectX500Principal().getName() + ", " + days + " days left (" + src + ")");
        } catch (ServerConfig.Invalid e) {
            add.put("REQ-FOTA-C04", "FAIL", c.getString(R.string.d_config_invalid), e.reason);
        } catch (Exception e) {
            add.put("REQ-FOTA-C03", "FAIL", c.getString(R.string.d_ca_missing), e.getClass().getSimpleName());
        }
        // 端末の認証
        if (DeviceKey.exists()) {
            String lv = DeviceKey.securityLevel();
            add.put("REQ-FOTA-C10", "StrongBox".equals(lv) || "TEE".equals(lv) ? "PASS" : "WARN", c.getString(R.string.d_key), lv);
        } else {
            add.put("REQ-FOTA-C10", "WARN", c.getString(R.string.d_key_none), "");
        }
        String enroll = Fota.prefs(c).getString("enrollStatus", "not enrolled");
        add.put("REQ-FOTA-S10", "approved".equals(enroll) ? "PASS" : "WARN", c.getString(R.string.d_enroll), enroll);
        // 更新
        add.put("REQ-FOTA-C01", Fota.autoUpdate(c) ? "PASS" : "INFO", c.getString(R.string.d_auto),
                Fota.autoUpdate(c) ? "on (default)" : "off (by user)");
        long last = Fota.prefs(c).getLong("lastCheckOk", 0);
        int freeze = Fota.config(c).optInt("freezeWarningDays", 7);
        add.put("REQ-FOTA-C30", last == 0 ? "WARN" : (System.currentTimeMillis() - last > freeze * 86400_000L ? "FAIL" : "PASS"),
                c.getString(R.string.d_freeze, freeze), Fota.fmtTime(c, last));
        add.put("REQ-FOTA-P02", "true".equals(Fota.sysprop("ro.build.ab_update")) ? "PASS" : "FAIL", c.getString(R.string.d_ab),
                "ab_update=" + Fota.sysprop("ro.build.ab_update"));
        add.put("REQ-FOTA-C31", Updater.bindEngine(c.getApplicationContext()) ? "PASS" : "FAIL", c.getString(R.string.d_engine), "");
        // SELinux（端末の sepolicy。sepolicy/system_ext/private の変更案）
        String domain = Fota.selinuxDomain();
        add.put("REQ-FOTA-P05", domain.contains(":fota_app:") ? "PASS" : "WARN", c.getString(R.string.d_domain), domain);
        boolean otaPkg = Updater.otaPackageWritable();
        boolean relay = Fota.config(c).optBoolean("allowLoopbackRelay", false);
        add.put("REQ-FOTA-P05", otaPkg ? "PASS" : (relay ? "WARN" : "FAIL"), c.getString(R.string.d_otapkg),
                otaPkg ? "file:// (writable)" : (relay ? "not writable; prototype loopback relay is used" : "not writable; loopback relay disabled, cannot install"));
        // アプリの作り
        boolean debuggable = (c.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        add.put("REQ-FOTA-C40", debuggable ? "FAIL" : "PASS", c.getString(R.string.d_debuggable), "");
        boolean backup = (c.getApplicationInfo().flags & ApplicationInfo.FLAG_ALLOW_BACKUP) != 0;
        add.put("REQ-FOTA-C42", backup ? "FAIL" : "PASS", c.getString(R.string.d_backup), "allowBackup=" + backup);
        // 端末のビルド（アプリの外。出荷判定に必要）
        boolean testKeys = Build.TAGS != null && Build.TAGS.contains("test-keys");
        add.put("REQ-FOTA-P01", testKeys ? "FAIL" : "PASS", c.getString(R.string.d_keys), "tags=" + Build.TAGS + ", type=" + Build.TYPE);
        String locked = Fota.sysprop("ro.boot.flash.locked");
        String vbs = Fota.sysprop("ro.boot.verifiedbootstate");
        add.put("REQ-FOTA-P03", "1".equals(locked) && "green".equals(vbs) ? "PASS" : "FAIL", c.getString(R.string.d_boot),
                "flash.locked=" + locked + ", verifiedbootstate=" + vbs);
        try {
            long patch = new SimpleDateFormat("yyyy-MM-dd", Locale.US).parse(Build.VERSION.SECURITY_PATCH).getTime();
            long age = (System.currentTimeMillis() - patch) / 86400_000L;
            int warn = Fota.config(c).optInt("securityPatchWarnDays", 90);
            add.put("REQ-FOTA-P04", age <= warn ? "PASS" : "WARN", c.getString(R.string.d_patch, warn),
                    Build.VERSION.SECURITY_PATCH + " (" + age + " d)");
        } catch (Exception e) {
            add.put("REQ-FOTA-P04", "WARN", c.getString(R.string.d_patch_unknown), "");
        }
        // 事業判断の値
        JSONObject p = Fota.product(c);
        String[][] todo = {{"manufacturer", c.getString(R.string.d_biz_manufacturer)}, {"contact", c.getString(R.string.d_biz_contact)}, {"securityContact", c.getString(R.string.d_biz_security)}, {"supportEnd", c.getString(R.string.d_biz_support)}, {"postalAddress", c.getString(R.string.info_address)}, {"declarationUrl", c.getString(R.string.info_doc)}};
        for (String[] t : todo) {
            String v = p.optString(t[0]);
            add.put("REQ-FOTA-B10", v.isEmpty() || v.contains("TODO") ? "WARN" : "PASS", t[1], v.contains("TODO") ? "TODO (business decision)" : v);
        }

        JSONObject out = new JSONObject();
        try {
            out.put("product", p.optString("name"));
            out.put("version", p.optString("version"));
            out.put("at", System.currentTimeMillis());
            out.put("fingerprint", Build.FINGERPRINT);
            out.put("items", items);
            int pass = 0, fail = 0, warn = 0, info = 0;
            for (int i = 0; i < items.length(); i++) {
                switch (items.getJSONObject(i).getString("status")) {
                    case "PASS": pass++; break;
                    case "FAIL": fail++; break;
                    case "WARN": warn++; break;
                    default: info++;
                }
            }
            out.put("summary", "PASS " + pass + " / FAIL " + fail + " / WARN " + warn + " / INFO " + info);
            try (FileOutputStream os = new FileOutputStream(new File(c.getFilesDir(), "selftest.json"))) {
                os.write(out.toString(2).getBytes(StandardCharsets.UTF_8));
            }
        } catch (Exception ignored) { }
        return out;
    }

    interface Item { void put(String req, String status, String title, String detail); }
}
