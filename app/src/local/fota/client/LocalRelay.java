package local.fota.client;

import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * update_engine へ照合済みの OTA を渡すための、ループバック専用の小さな配信口（試作用の代替経路）。
 *
 * なぜ要るか: 標準の AOSP の SELinux では、system_app は /data/ota_package を開けず、
 * update_engine はアプリ専用の領域（system_app_data_file）を読めない（どちらも実機の avc denied で確認）。
 * 量産では、端末の sepolicy で更新アプリに ota_package_file への書き込みを許すのが正しい（REQ-FOTA-P05）。
 *
 * 守り:
 *  - 127.0.0.1 だけで待ち受け、適用が終わるか 30 分で閉じる
 *  - パスは 128 bit の乱数。GET / HEAD だけ。照合済みのファイル 1 つだけを返す
 *  - 中身の完全性は、取得時の SHA-256 照合と、update_engine 自身の FILE_HASH・署名の検証で守る
 */
final class LocalRelay {
    private static LocalRelay current;
    private final ServerSocket ss;
    private final File file;
    private final String token;
    private volatile boolean open = true;

    private LocalRelay(File file) throws Exception {
        this.file = file;
        byte[] t = new byte[16];
        new SecureRandom().nextBytes(t);
        token = Fota.hex(t);
        // Android の getLoopbackAddress() は ::1 を返すので、127.0.0.1 を明示する
        ss = new ServerSocket(0, 4, InetAddress.getByAddress(new byte[]{127, 0, 0, 1}));
        ss.setSoTimeout(30 * 60_000);
        Thread th = new Thread(this::loop, "fota-relay");
        th.setDaemon(true);
        th.start();
    }

    static synchronized String start(File f) throws Exception {
        stop();
        current = new LocalRelay(f);
        return "http://127.0.0.1:" + current.ss.getLocalPort() + "/" + current.token + "/ota.zip";
    }

    static synchronized void stop() {
        if (current != null) {
            current.open = false;
            try { current.ss.close(); } catch (Exception ignored) { }
            current = null;
        }
    }

    private void loop() {
        while (open) {
            try (Socket s = ss.accept()) {
                s.setSoTimeout(30_000);
                serve(s);
            } catch (Exception e) {
                if (open) Log.i(Fota.TAG, "relay: " + e.getClass().getSimpleName());
                if (ss.isClosed()) return;
                if (e instanceof java.net.SocketTimeoutException) { stop(); return; }
            }
        }
    }

    private static final Pattern RANGE = Pattern.compile("bytes=(\\d{1,15})-(\\d{0,15})");

    private void serve(Socket s) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.US_ASCII), 8192);
        String line = in.readLine();
        if (line == null || line.length() > 512) return;
        String[] parts = line.split(" ");
        String range = null;
        int headerBytes = 0;
        String h;
        while ((h = in.readLine()) != null && !h.isEmpty()) {
            headerBytes += h.length();
            if (headerBytes > 8192) return;
            if (h.regionMatches(true, 0, "Range:", 0, 6)) range = h.substring(6).trim();
        }
        OutputStream os = s.getOutputStream();
        boolean head = parts.length >= 2 && "HEAD".equals(parts[0]);
        if (parts.length < 2 || !(head || "GET".equals(parts[0])) || !("/" + token + "/ota.zip").equals(parts[1])) {
            os.write("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            return;
        }
        long size = file.length();
        long start = 0, end = size - 1;
        String status = "200 OK";
        if (range != null) {
            Matcher m = RANGE.matcher(range);
            if (!m.matches()) { os.write("HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII)); return; }
            start = Long.parseLong(m.group(1));
            if (!m.group(2).isEmpty()) end = Math.min(Long.parseLong(m.group(2)), size - 1);
            if (start > end) { os.write("HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII)); return; }
            status = "206 Partial Content";
        }
        long len = end - start + 1;
        StringBuilder sb = new StringBuilder("HTTP/1.1 ").append(status).append("\r\nContent-Type: application/octet-stream\r\nContent-Length: ")
                .append(len).append("\r\nAccept-Ranges: bytes\r\nConnection: close\r\n");
        if (range != null) sb.append("Content-Range: bytes ").append(start).append('-').append(end).append('/').append(size).append("\r\n");
        sb.append("\r\n");
        os.write(sb.toString().getBytes(StandardCharsets.US_ASCII));
        if (head) return;
        try (RandomAccessFile raf = new RandomAccessFile(file, "r")) {
            raf.seek(start);
            byte[] buf = new byte[256 * 1024];
            long left = len;
            while (left > 0) {
                int n = raf.read(buf, 0, (int) Math.min(buf.length, left));
                if (n <= 0) break;
                os.write(buf, 0, n);
                left -= n;
            }
        }
        os.flush();
    }
}
