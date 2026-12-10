package local.fota.client;

import android.content.Context;
import android.util.Base64;

import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;

/**
 * サーバとの通信。
 *  - HTTPS のみ。信頼するのは 1 つの CA だけで、端末の CA ストアは使わない（C03）
 *  - 接続先（URL と CA）は ServerConfig が決める: 組織の端末管理の「管理対象の設定」、無ければ APK に同梱した値（C04、構築要件 C1）
 *  - すべての要求に端末鍵で署名する（C10）
 */
final class Api {
    static final class HttpError extends Exception {
        private static final long serialVersionUID = 1L;
        final int code;
        final String body;
        HttpError(int code, String body) { super("HTTP " + code); this.code = code; this.body = body; }
    }

    private final Context ctx;
    private final String base;
    private final SSLSocketFactory ssl;

    /** @throws ServerConfig.Invalid 組織の設定が不完全・不正（接続しない。同梱の値へ黙って戻さない） */
    Api(Context c) throws Exception {
        this(c, ServerConfig.load(c));
    }

    Api(Context c, ServerConfig sc) throws Exception {
        ctx = c.getApplicationContext();
        base = sc.url;
        ssl = pinnedFactory(sc.ca);
    }

    private static SSLSocketFactory pinnedFactory(X509Certificate ca) throws Exception {
        KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
        ks.load(null);
        ks.setCertificateEntry("fota-ca", ca);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        SSLContext sc = SSLContext.getInstance("TLS");
        sc.init(null, tmf.getTrustManagers(), new SecureRandom());
        return new TlsOnly(sc.getSocketFactory());
    }

    // ---------------- 署名つき要求 ----------------

    private HttpsURLConnection open(String method, String pathQuery, byte[] body) throws Exception {
        HttpsURLConnection c = (HttpsURLConnection) new URL(base + pathQuery).openConnection();
        c.setSSLSocketFactory(ssl);
        c.setRequestMethod(method);
        c.setConnectTimeout(15000);
        c.setReadTimeout(30000);
        c.setInstanceFollowRedirects(false);
        byte[] nonceB = new byte[16];
        new SecureRandom().nextBytes(nonceB);
        String ts = Long.toString(System.currentTimeMillis());
        String nonce = Fota.hex(nonceB);
        String msg = "FOTA1\n" + method + "\n" + pathQuery + "\n" + ts + "\n" + nonce + "\n"
                + Fota.hex(Fota.sha256(body == null ? new byte[0] : body));
        c.setRequestProperty("X-Fota-Device", DeviceKey.deviceId());
        c.setRequestProperty("X-Fota-Timestamp", ts);
        c.setRequestProperty("X-Fota-Nonce", nonce);
        c.setRequestProperty("X-Fota-Signature",
                Base64.encodeToString(DeviceKey.sign(msg.getBytes(StandardCharsets.UTF_8)), Base64.NO_WRAP));
        if (body != null) {
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type", "application/json");
            c.setFixedLengthStreamingMode(body.length);
            try (OutputStream os = c.getOutputStream()) { os.write(body); }
        }
        return c;
    }

    JSONObject post(String path, JSONObject body) throws Exception {
        byte[] b = body.toString().getBytes(StandardCharsets.UTF_8);
        HttpsURLConnection c = open("POST", path, b);
        int code = c.getResponseCode();
        InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
        byte[] resp = in == null ? new byte[0] : Fota.readAll(limited(in, 256 * 1024));
        String s = new String(resp, StandardCharsets.UTF_8);
        if (code != 200) throw new HttpError(code, s);
        return new JSONObject(s);
    }

    JSONObject enroll() throws Exception {
        JSONObject b = new JSONObject();
        b.put("publicKey", Base64.encodeToString(DeviceKey.publicKeySpki(), Base64.NO_WRAP));
        b.put("model", android.os.Build.MODEL);
        b.put("device", Fota.sysprop("ro.product.device"));
        b.put("fingerprint", android.os.Build.FINGERPRINT);
        return post("/api/v1/enroll", b);
    }

    /**
     * OTA を取得する。途中まであれば Range で続きから取る。上限を超える長さは受け取らない（C23）。
     * @return 受け取った後のファイルの長さ
     */
    long download(String path, File dest, long expectedSize, ProgressListener l) throws Exception {
        long have = dest.exists() ? dest.length() : 0;
        if (have > expectedSize) { dest.delete(); have = 0; }
        if (have == expectedSize) return have;
        HttpsURLConnection c = open("GET", path, null);
        if (have > 0) c.setRequestProperty("Range", "bytes=" + have + "-");
        int code = c.getResponseCode();
        if (code == 200) have = 0;
        else if (code != 206) throw new HttpError(code, "");
        long len = c.getContentLengthLong();
        if (len < 0 || have + len != expectedSize) throw new SecurityException("size_mismatch");
        try (InputStream in = c.getInputStream(); RandomAccessFile raf = new RandomAccessFile(dest, "rw")) {
            raf.setLength(have);
            raf.seek(have);
            byte[] buf = new byte[64 * 1024];
            long got = have;
            int n;
            long lastReport = 0;
            while ((n = in.read(buf)) > 0) {
                got += n;
                if (got > expectedSize) throw new SecurityException("size_exceeded");
                raf.write(buf, 0, n);
                if (l != null && got - lastReport > 1024 * 1024) { l.onProgress(got, expectedSize); lastReport = got; }
            }
            return got;
        }
    }

    interface ProgressListener { void onProgress(long done, long total); }

    private static InputStream limited(InputStream in, int max) throws java.io.IOException {
        byte[] all = Fota.readAll(in);
        if (all.length > max) throw new SecurityException("response_too_large");
        return new ByteArrayInputStream(all);
    }

    /** TLS 1.2 / 1.3 だけを有効にするソケット工場 */
    private static final class TlsOnly extends SSLSocketFactory {
        private final SSLSocketFactory d;
        TlsOnly(SSLSocketFactory d) { this.d = d; }
        private java.net.Socket fix(java.net.Socket s) {
            if (s instanceof javax.net.ssl.SSLSocket) ((javax.net.ssl.SSLSocket) s).setEnabledProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
            return s;
        }
        @Override public String[] getDefaultCipherSuites() { return d.getDefaultCipherSuites(); }
        @Override public String[] getSupportedCipherSuites() { return d.getSupportedCipherSuites(); }
        @Override public java.net.Socket createSocket(java.net.Socket s, String h, int p, boolean a) throws java.io.IOException { return fix(d.createSocket(s, h, p, a)); }
        @Override public java.net.Socket createSocket(String h, int p) throws java.io.IOException { return fix(d.createSocket(h, p)); }
        @Override public java.net.Socket createSocket(String h, int p, java.net.InetAddress la, int lp) throws java.io.IOException { return fix(d.createSocket(h, p, la, lp)); }
        @Override public java.net.Socket createSocket(java.net.InetAddress a, int p) throws java.io.IOException { return fix(d.createSocket(a, p)); }
        @Override public java.net.Socket createSocket(java.net.InetAddress a, int p, java.net.InetAddress la, int lp) throws java.io.IOException { return fix(d.createSocket(a, p, la, lp)); }
    }
}
