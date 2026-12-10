package local.fota.client;

import android.content.Context;
import android.content.RestrictionsManager;
import android.os.Bundle;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.Date;
import java.util.Locale;

/**
 * 接続先のサーバ（URL と、信頼する CA）を決める。構築要件 C1。
 *
 *  1. 組織の端末管理（MDM / Device Owner）が「管理対象の設定」（app restrictions）で渡したもの
 *     - キー server_url（https://ホスト[:ポート]）と server_ca_pem（CA 証明書 1 枚の PEM）
 *     - 両方そろっているときだけ使う。片方だけ、または検査に通らないときは接続しない（黙って同梱の値へ戻さない）
 *  2. それが無ければ APK に同梱した値（assets/config.json の serverUrl と assets/fota-ca.pem）
 *
 * 管理対象の設定を書き換えられるのは、端末を管理する Device Owner / Profile Owner だけ（利用者やほかのアプリは書けない）。
 * 利用者が画面から URL を変える手段は作らない（REQ-FOTA-C04）。
 */
final class ServerConfig {
    static final String KEY_URL = "server_url";
    static final String KEY_CA = "server_ca_pem";

    /** 設定が使えない理由。画面とログに出す */
    static final class Invalid extends Exception {
        private static final long serialVersionUID = 1L;
        final String reason;
        Invalid(String reason) { super("managed config: " + reason); this.reason = reason; }
    }

    final String url;
    final X509Certificate ca;
    final boolean managed;

    private ServerConfig(String url, X509Certificate ca, boolean managed) {
        this.url = url; this.ca = ca; this.managed = managed;
    }

    /** 接続先を決める。設定は毎回読み直す（MDM の変更を次の確認から反映する） */
    static ServerConfig load(Context c) throws Exception {
        Bundle b = restrictions(c);
        String u = b == null ? "" : b.getString(KEY_URL, "").trim();
        String pem = b == null ? "" : b.getString(KEY_CA, "").trim();
        if (u.isEmpty() && pem.isEmpty()) {
            String url = Fota.config(c).getString("serverUrl");
            if (!url.startsWith("https://")) throw new IllegalStateException("serverUrl must be https");
            try (InputStream in = c.getAssets().open("fota-ca.pem")) {
                return new ServerConfig(url, (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in), false);
            }
        }
        if (u.isEmpty()) throw new Invalid("url_missing");
        if (pem.isEmpty()) throw new Invalid("ca_missing");
        return new ServerConfig(checkUrl(u), checkCa(pem), true);
    }

    private static Bundle restrictions(Context c) {
        RestrictionsManager rm = c.getSystemService(RestrictionsManager.class);
        return rm == null ? null : rm.getApplicationRestrictions();
    }

    /** https・ホストあり・利用者情報やパスやクエリなし。末尾の / は落とす */
    static String checkUrl(String u) throws Invalid {
        if (u.length() > 256) throw new Invalid("url_too_long");
        URI uri;
        try { uri = new URI(u); } catch (Exception e) { throw new Invalid("url_malformed"); }
        if (!"https".equalsIgnoreCase(uri.getScheme())) throw new Invalid("url_not_https");
        if (uri.getHost() == null || uri.getHost().isEmpty()) throw new Invalid("url_no_host");
        if (uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) throw new Invalid("url_extra_parts");
        String path = uri.getRawPath() == null ? "" : uri.getRawPath();
        if (!path.isEmpty() && !"/".equals(path)) throw new Invalid("url_has_path");
        int port = uri.getPort();
        if (port == 0 || port > 65535) throw new Invalid("url_bad_port");
        return "https://" + uri.getHost().toLowerCase(Locale.ROOT) + (port > 0 ? ":" + port : "");
    }

    /** PEM の証明書が 1 枚だけで、CA であり、期限内であること */
    static X509Certificate checkCa(String pem) throws Invalid {
        if (pem.length() > 16 * 1024 || !pem.contains("-----BEGIN CERTIFICATE-----")) throw new Invalid("ca_not_pem");
        Collection<? extends java.security.cert.Certificate> all;
        try {
            all = CertificateFactory.getInstance("X.509").generateCertificates(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
        } catch (Exception e) {
            throw new Invalid("ca_unparsable");
        }
        if (all.size() != 1) throw new Invalid("ca_not_single");
        X509Certificate ca = (X509Certificate) all.iterator().next();
        if (ca.getBasicConstraints() < 0) throw new Invalid("ca_not_ca");
        try { ca.checkValidity(new Date()); } catch (Exception e) { throw new Invalid("ca_expired_or_not_yet_valid"); }
        return ca;
    }

    /** 接続先の識別（URL と CA の SHA-256）。変わったら登録をやり直す */
    String identity() {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(url.getBytes(StandardCharsets.UTF_8));
            md.update((byte) 0);
            md.update(ca.getEncoded());
            return Fota.hex(md.digest());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** 接続先が前回と変わっていたら、登録状態と未送信の報告を消す（新しいサーバに改めて登録する） */
    static void noteServer(Context c, ServerConfig sc) {
        String id = sc.identity();
        String prev = Fota.prefs(c).getString("serverIdentity", "");
        if (id.equals(prev)) return;
        Fota.prefs(c).edit().putString("serverIdentity", id).remove("enrollStatus").remove("outbox").remove("lastCheckOk").apply();
        if (!prev.isEmpty()) Fota.history(c, "h_server_changed", sc.url + (sc.managed ? " (managed)" : " (built-in)"));
    }
}
