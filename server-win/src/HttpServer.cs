// HTTPS の待ち受け。TLS は OS の Schannel（SslStream）に任せ、HTTP/1.1 の読み取りは最小限・厳格に行う。
//  - TLS 1.2 / 1.3 だけ。TLS 1.2 で CBC（MAC つき）の暗号スイートに決まった接続は、何も返さずに切る
//    （暗号スイートの一覧そのものは OS 全体の設定。構築スクリプトで CBC を無効にする）
//  - ヘッダは合わせて 8 KiB まで（超えたら 431）。Content-Length と chunked の両方、重複した Content-Length は 400
//  - 送信元ごとの接続数・全体の接続数・1 接続あたりの要求数・各段のタイムアウトに上限を設ける（REQ-FOTA-S30）
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Fota
{
    sealed class BodyError : Exception { public readonly int Status; public BodyError(int status) : base("body " + status) { Status = status; } }

    sealed class HttpRequest
    {
        public string Method, Target, Path, Query, Ip;
        public readonly Dictionary<string, string> Headers = new Dictionary<string, string>();
        internal Stream Stream;
        internal byte[] Leftover; internal int LeftoverPos, LeftoverLen;
        internal long ContentLength = -1;
        internal bool Chunked, BodyDone;

        public string Header(string name)
        {
            string v;
            return Headers.TryGetValue(name, out v) ? v : "";
        }

        public string QueryParam(string k)
        {
            foreach (var part in (Query ?? "").TrimStart('?').Split('&'))
            {
                int i = part.IndexOf('=');
                string name = i < 0 ? part : part.Substring(0, i);
                if (Uri.UnescapeDataString(name.Replace('+', ' ')) == k)
                    return i < 0 ? "" : Uri.UnescapeDataString(part.Substring(i + 1).Replace('+', ' '));
            }
            return null;
        }

        async Task<int> ReadRaw(byte[] buf, int off, int len)
        {
            if (LeftoverLen > 0)
            {
                int n = Math.Min(len, LeftoverLen);
                Buffer.BlockCopy(Leftover, LeftoverPos, buf, off, n);
                LeftoverPos += n; LeftoverLen -= n;
                return n;
            }
            // 本文の 1 回の読み取りは 30 秒まで（遅い送信で接続を占有させない）
            var t = Stream.ReadAsync(buf, off, len);
            if (await Task.WhenAny(t, Task.Delay(30000)) != t) throw new BodyError(408);
            return await t;
        }

        async Task<string> ReadLine(int max)
        {
            var sb = new StringBuilder();
            var one = new byte[1];
            while (true)
            {
                if (await ReadRaw(one, 0, 1) <= 0) throw new BodyError(400);
                if (one[0] == '\n') break;
                if (one[0] != '\r') sb.Append((char)one[0]);
                if (sb.Length > max) throw new BodyError(400);
            }
            return sb.ToString();
        }

        /// <summary>本文を読む。上限を超えたら 413</summary>
        public async Task<byte[]> ReadBody(int limit)
        {
            if (BodyDone) return new byte[0];
            BodyDone = true;
            var ms = new MemoryStream();
            var buf = new byte[65536];
            if (Chunked)
            {
                while (true)
                {
                    string line = await ReadLine(64);
                    int semi = line.IndexOf(';');
                    long n;
                    if (!long.TryParse((semi >= 0 ? line.Substring(0, semi) : line).Trim(), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out n) || n < 0) throw new BodyError(400);
                    if (n == 0)
                    {
                        int total = 0;
                        while (true) { string t = await ReadLine(8192); if (t.Length == 0) break; total += t.Length; if (total > 8192) throw new BodyError(431); }
                        break;
                    }
                    if (ms.Length + n > limit) throw new BodyError(413);
                    long left = n;
                    while (left > 0)
                    {
                        int r = await ReadRaw(buf, 0, (int)Math.Min(buf.Length, left));
                        if (r <= 0) throw new BodyError(400);
                        ms.Write(buf, 0, r); left -= r;
                    }
                    if ((await ReadLine(2)).Length != 0) throw new BodyError(400);
                }
            }
            else if (ContentLength > 0)
            {
                if (ContentLength > limit) throw new BodyError(413);
                long left = ContentLength;
                while (left > 0)
                {
                    int r = await ReadRaw(buf, 0, (int)Math.Min(buf.Length, left));
                    if (r <= 0) throw new BodyError(400);
                    ms.Write(buf, 0, r); left -= r;
                }
            }
            return ms.ToArray();
        }

        /// <summary>本文が残っていないか（残っていれば接続を続けられない）</summary>
        internal bool BodyPending { get { return !BodyDone && (Chunked || ContentLength > 0); } }
    }

    sealed class HttpResponse
    {
        public int Status = 200;
        public readonly List<KeyValuePair<string, string>> Headers = new List<KeyValuePair<string, string>>();
        public byte[] Body;
        public string FilePath; public long FileStart, FileLength;
        public bool Close;

        public HttpResponse Set(string k, string v) { Headers.RemoveAll(h => h.Key == k); Headers.Add(new KeyValuePair<string, string>(k, v)); return this; }
    }

    sealed class HttpServer
    {
        public static readonly Dictionary<int, string> Reasons = new Dictionary<int, string> {
            { 200, "OK" }, { 206, "Partial Content" }, { 302, "Found" }, { 400, "Bad Request" }, { 401, "Unauthorized" }, { 403, "Forbidden" },
            { 404, "Not Found" }, { 405, "Method Not Allowed" }, { 408, "Request Timeout" }, { 409, "Conflict" }, { 411, "Length Required" },
            { 413, "Payload Too Large" }, { 415, "Unsupported Media Type" }, { 416, "Range Not Satisfiable" }, { 422, "Unprocessable Entity" },
            { 429, "Too Many Requests" }, { 431, "Request Header Fields Too Large" }, { 500, "Internal Server Error" }, { 501, "Not Implemented" },
            { 503, "Service Unavailable" }, { 507, "Insufficient Storage" },
        };

        public sealed class Options
        {
            public IPAddress Bind; public int Port;
            public X509Certificate2 Certificate;
            public SslProtocols Protocols;
            public int MaxConnections, MaxConnectionsPerIp, MaxRequestsPerSocket, MaxHeaderBytes, IdleTimeoutMs;
        }

        readonly Options o;
        readonly Func<HttpRequest, Task<HttpResponse>> handler;
        readonly SecurityLog log;
        readonly Dictionary<string, int> perIp = new Dictionary<string, int>();
        int total;
        TcpListener listener;
        public int BoundPort { get { return ((IPEndPoint)listener.LocalEndpoint).Port; } }

        public HttpServer(Options o, Func<HttpRequest, Task<HttpResponse>> handler, SecurityLog log)
        {
            this.o = o; this.handler = handler; this.log = log;
        }

        public void Start()
        {
            listener = new TcpListener(o.Bind, o.Port);
            listener.Server.ExclusiveAddressUse = true; // 同じポートを横取りされない
            listener.Start(512);
            Task.Run(new Func<Task>(AcceptLoop));
        }

        public void Stop() { try { listener.Stop(); } catch (SocketException) { } }

        async Task AcceptLoop()
        {
            while (true)
            {
                TcpClient c;
                try { c = await listener.AcceptTcpClientAsync(); }
                catch (ObjectDisposedException) { return; }
                catch (SocketException) { continue; }
                string ip = ((IPEndPoint)c.Client.RemoteEndPoint).Address.ToString();
                if (ip.StartsWith("::ffff:")) ip = ip.Substring(7);
                bool ok;
                lock (perIp)
                {
                    int n;
                    perIp.TryGetValue(ip, out n);
                    ok = n < o.MaxConnectionsPerIp && total < o.MaxConnections;
                    if (ok) { perIp[ip] = n + 1; total++; }
                }
                if (!ok)
                {
                    log.Event("connection_limit", SecurityLog.F("ip", ip));
                    c.Client.LingerState = new LingerOption(true, 0);
                    c.Close();
                    continue;
                }
                var task = Serve(c, ip);
            }
        }

        static async Task<bool> Within(Task t, int ms)
        {
            var done = await Task.WhenAny(t, Task.Delay(ms));
            return done == t;
        }

        /// <summary>
        /// 読み切っていない本文を残したまま閉じると TCP が RST を送り、相手は直前の応答（413 など）を読めないことがある。
        /// 送信側だけ閉じて、届いている分を短い時間・量だけ読み捨ててから閉じる。
        /// </summary>
        static async Task Drain(TcpClient c)
        {
            try
            {
                var s = c.Client;
                s.Shutdown(SocketShutdown.Send);
                var ns = c.GetStream();
                var tmp = new byte[65536];
                long total = 0;
                var until = DateTime.UtcNow.AddSeconds(2);
                while (total < (4 << 20))
                {
                    var left = until - DateTime.UtcNow;
                    if (left <= TimeSpan.Zero) break;
                    var rd = ns.ReadAsync(tmp, 0, tmp.Length);
                    if (await Task.WhenAny(rd, Task.Delay(left)) != rd) break;
                    int n = await rd;
                    if (n <= 0) break;
                    total += n;
                }
            }
            catch (Exception) { }
        }

        async Task Serve(TcpClient c, string ip)
        {
            bool answered = false; // 応答を返して閉じる（残りの本文を読み捨ててから閉じる）
            try
            {
                c.NoDelay = true;
                var ssl = new SslStream(c.GetStream(), false);
                // 握手は 10 秒まで
                var hs = ssl.AuthenticateAsServerAsync(o.Certificate, false, o.Protocols, false);
                bool hsOk = false;
                try { hsOk = await Within(hs, 10000) && !hs.IsFaulted; }
                catch (Exception) { hsOk = false; }
                if (!hsOk)
                {
                    string reason = hs.IsFaulted && hs.Exception != null ? hs.Exception.InnerException.GetType().Name : "handshake_timeout";
                    log.Event("tls_handshake_failed", SecurityLog.F("ip", ip, "reason", reason));
                    return;
                }
                // TLS 1.2 の CBC（MAC つき）は使わない。AEAD（GCM）は HashStrength が 0 になる
                if (ssl.SslProtocol == SslProtocols.Tls12 && ssl.HashStrength != 0)
                {
                    log.Event("tls_weak_cipher_rejected", SecurityLog.F("ip", ip, "cipher", ssl.CipherAlgorithm + "/" + ssl.HashAlgorithm));
                    return;
                }
                var buf = new byte[o.MaxHeaderBytes + 4096];
                int have = 0;
                for (int served = 0; served < o.MaxRequestsPerSocket; served++)
                {
                    // ヘッダを読む: 最初の要求は 10 秒、つなぎっぱなしの次の要求は 5 秒まで待つ
                    int end;
                    var deadline = DateTime.UtcNow.AddMilliseconds(served == 0 ? 10000 : 5000);
                    while ((end = HeaderEnd(buf, have)) < 0)
                    {
                        if (have >= o.MaxHeaderBytes) { await WriteSimple(ssl, 431); answered = true; log.Event("client_error", SecurityLog.F("ip", ip, "reason", "header_too_large")); return; }
                        int left = (int)(deadline - DateTime.UtcNow).TotalMilliseconds;
                        if (left <= 0) return;
                        var rt = ssl.ReadAsync(buf, have, Math.Min(buf.Length - have, o.MaxHeaderBytes + 4 - have));
                        if (!await Within(rt, left)) return;
                        int n = await rt;
                        if (n <= 0) return;
                        have += n;
                    }
                    if (end > o.MaxHeaderBytes) { await WriteSimple(ssl, 431); answered = true; log.Event("client_error", SecurityLog.F("ip", ip, "reason", "header_too_large")); return; }
                    var req = Parse(buf, end, ip);
                    if (req == null) { await WriteSimple(ssl, 400); answered = true; log.Event("client_error", SecurityLog.F("ip", ip, "reason", "malformed_request")); return; }
                    req.Stream = ssl;
                    req.Leftover = buf; req.LeftoverPos = end; req.LeftoverLen = have - end;

                    HttpResponse res;
                    var work = HandleSafely(req);
                    if (!await Within(work, 30 * 60000)) return; // 取り込みの 32 MiB や OTA の検査を含めた上限
                    res = await work;
                    bool keep = !res.Close && !req.BodyPending && req.Header("connection").ToLowerInvariant() != "close" && served + 1 < o.MaxRequestsPerSocket;
                    await Write(ssl, req, res, keep);
                    if (!keep) { answered = true; return; }
                    // 読み過ぎた分（次の要求）を先頭へ寄せる
                    int rest = req.LeftoverLen;
                    if (rest > 0) Buffer.BlockCopy(buf, req.LeftoverPos, buf, 0, rest);
                    have = rest;
                }
            }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
            catch (SocketException) { }
            finally
            {
                // C# 5 は finally で await できないので、読み捨ては後ろで走らせて、終わったら閉じる
                if (answered) { var closing = Drain(c).ContinueWith(t => { try { c.Close(); } catch (Exception) { } }); GC.KeepAlive(closing); }
                else try { c.Close(); } catch (Exception) { }
                lock (perIp)
                {
                    int n;
                    if (perIp.TryGetValue(ip, out n)) { if (n <= 1) perIp.Remove(ip); else perIp[ip] = n - 1; }
                    total--;
                }
            }
        }

        async Task<HttpResponse> HandleSafely(HttpRequest req)
        {
            try
            {
                var t = handler(req);
                return await t;
            }
            catch (BodyError e) { var r = App.Error(e.Status); r.Close = true; return r; } // 本文の途中で止めたので接続は続けない
            catch (Exception e)
            {
                log.Event("internal_error", SecurityLog.F("reason", e.GetType().Name));
                var r = App.Error(500); r.Close = true; return r;
            }
        }

        static int HeaderEnd(byte[] b, int n)
        {
            for (int i = 3; i < n; i++) if (b[i] == '\n' && b[i - 1] == '\r' && b[i - 2] == '\n' && b[i - 3] == '\r') return i + 1;
            return -1;
        }

        static HttpRequest Parse(byte[] b, int end, string ip)
        {
            // ヘッダは ASCII だけを受ける（Latin-1 で読み、範囲外の文字は拒否）
            string head = Encoding.GetEncoding(28591).GetString(b, 0, end - 4);
            var lines = head.Split(new[] { "\r\n" }, StringSplitOptions.None);
            var rl = lines[0].Split(' ');
            if (rl.Length != 3 || (rl[2] != "HTTP/1.1" && rl[2] != "HTTP/1.0")) return null;
            foreach (char ch in rl[0]) if (ch < 'A' || ch > 'Z') return null;
            if (rl[0].Length == 0 || rl[0].Length > 16 || rl[1].Length == 0 || rl[1].Length > 4096 || rl[1][0] != '/') return null;
            foreach (char ch in rl[1]) if (ch <= 0x20 || ch >= 0x7f) return null;
            var req = new HttpRequest { Method = rl[0], Target = rl[1], Ip = ip };
            int q = rl[1].IndexOf('?');
            req.Path = q < 0 ? rl[1] : rl[1].Substring(0, q);
            req.Query = q < 0 ? "" : rl[1].Substring(q);
            for (int i = 1; i < lines.Length; i++)
            {
                string l = lines[i];
                if (l.Length == 0 || l[0] == ' ' || l[0] == '\t') return null; // 折り返し（obs-fold）は受けない
                int c = l.IndexOf(':');
                if (c <= 0) return null;
                string name = l.Substring(0, c).ToLowerInvariant();
                foreach (char ch in name) if (!(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_')) return null;
                string val = l.Substring(c + 1).Trim();
                foreach (char ch in val) if ((ch < 0x20 && ch != '\t') || ch == 0x7f) return null;
                string prev;
                if (req.Headers.TryGetValue(name, out prev))
                {
                    if (name == "content-length" || name == "host" || name == "transfer-encoding") return null;
                    req.Headers[name] = name == "cookie" ? prev + "; " + val : prev + ", " + val;
                }
                else req.Headers[name] = val;
            }
            string te = req.Header("transfer-encoding"), cl = req.Header("content-length");
            if (te.Length > 0 && cl.Length > 0) return null;
            if (te.Length > 0) { if (te.ToLowerInvariant() != "chunked") return null; req.Chunked = true; }
            if (cl.Length > 0)
            {
                long n;
                if (cl.Length > 15 || !long.TryParse(cl, NumberStyles.None, CultureInfo.InvariantCulture, out n)) return null;
                req.ContentLength = n;
            }
            return req;
        }

        static async Task WriteSimple(Stream s, int code)
        {
            string r = "HTTP/1.1 " + code + " " + Reasons[code] + "\r\nconnection: close\r\ncontent-length: 0\r\n\r\n";
            var b = Encoding.ASCII.GetBytes(r);
            await s.WriteAsync(b, 0, b.Length);
        }

        static async Task Write(Stream s, HttpRequest req, HttpResponse res, bool keep)
        {
            string reason;
            if (!Reasons.TryGetValue(res.Status, out reason)) reason = "Status";
            long len = res.FilePath != null ? res.FileLength : (res.Body == null ? 0 : res.Body.Length);
            var sb = new StringBuilder();
            sb.Append("HTTP/1.1 ").Append(res.Status).Append(' ').Append(reason).Append("\r\n");
            foreach (var h in res.Headers)
            {
                if (h.Key == "content-length" || h.Key == "connection") continue;
                sb.Append(h.Key).Append(": ").Append(h.Value).Append("\r\n");
            }
            sb.Append("content-length: ").Append(len).Append("\r\n");
            sb.Append("connection: ").Append(keep ? "keep-alive" : "close").Append("\r\n\r\n");
            var hb = Encoding.UTF8.GetBytes(sb.ToString());
            await s.WriteAsync(hb, 0, hb.Length);
            if (req.Method == "HEAD") { await s.FlushAsync(); return; }
            if (res.FilePath != null)
            {
                using (var f = new FileStream(res.FilePath, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20, FileOptions.SequentialScan | FileOptions.Asynchronous))
                {
                    f.Position = res.FileStart;
                    var buf = new byte[1 << 20];
                    long left = res.FileLength;
                    while (left > 0)
                    {
                        int n = await f.ReadAsync(buf, 0, (int)Math.Min(buf.Length, left));
                        if (n <= 0) break;
                        await s.WriteAsync(buf, 0, n);
                        left -= n;
                    }
                }
            }
            else if (res.Body != null && res.Body.Length > 0) await s.WriteAsync(res.Body, 0, res.Body.Length);
            await s.FlushAsync();
        }
    }
}
