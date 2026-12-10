// セキュリティの部品: セキュリティログ、流量制限、ログインの総当たり対策、管理者の認証、端末の署名検証
// 暗号は OS の CNG（System.Security.Cryptography）を呼ぶだけで、自分では実装しない。
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Fota
{
    /// <summary>
    /// セキュリティログ（REQ-FOTA-S40〜S43）。1 行 1 件の JSON。改行・制御文字は除き、値は 200 文字まで。
    /// 受信した本文・Cookie・パスワードは記録しない。1 MiB で回転して 3 世代、90 日より古い世代は起動時に消す。
    /// 同じ事象（種類＋送信元）が 10 秒以内に続いたら間引く。止めた・再開した操作は止めていても必ず記録する。
    /// </summary>
    sealed class SecurityLog
    {
        const long MaxBytes = 1024 * 1024;
        const int Keep = 3;
        static readonly TimeSpan MaxAge = TimeSpan.FromDays(90);
        const long ThinMs = 10000;

        readonly string file;
        readonly object gate = new object();
        readonly Dictionary<string, long[]> thin = new Dictionary<string, long[]>(); // key -> [last, suppressed]
        public bool Enabled;

        public SecurityLog(string file, bool enabled)
        {
            this.file = file;
            Enabled = enabled;
            Directory.CreateDirectory(Path.GetDirectoryName(file));
            for (int i = 1; i <= Keep + 5; i++)
            {
                string f = file + "." + i;
                try { if (File.Exists(f) && (i > Keep || DateTime.UtcNow - File.GetLastWriteTimeUtc(f) > MaxAge)) File.Delete(f); }
                catch (IOException) { }
            }
        }

        void Rotate()
        {
            var fi = new FileInfo(file);
            if (!fi.Exists || fi.Length < MaxBytes) return;
            for (int i = Keep - 1; i >= 1; i--)
            {
                string a = file + "." + i, b = file + "." + (i + 1);
                if (File.Exists(a)) { if (File.Exists(b)) File.Delete(b); File.Move(a, b); }
            }
            string one = file + ".1";
            if (File.Exists(one)) File.Delete(one);
            File.Move(file, one);
        }

        /// <param name="fields">付随情報（ip, device, reason など）。null の値は書かない</param>
        public void Event(string type, Dictionary<string, object> fields, bool force = false)
        {
            lock (gate)
            {
                if (!Enabled && !force) return;
                object ip = null;
                if (fields != null) fields.TryGetValue("ip", out ip);
                string key = type + "|" + (ip ?? "");
                long now = U.NowMs();
                long[] t;
                if (thin.TryGetValue(key, out t) && now - t[0] < ThinMs && !force) { t[1]++; return; }
                var rec = new Dictionary<string, object>();
                rec["ts"] = U.IsoNow();
                rec["type"] = U.Clean(type);
                if (fields != null)
                    foreach (var kv in fields)
                    {
                        var c = U.Clean(kv.Value);
                        if (c != null) rec[U.Clean(kv.Key)] = c;
                    }
                if (t != null && t[1] > 0) rec["suppressed"] = t[1];
                thin[key] = new long[] { now, 0 };
                if (thin.Count > 10000) thin.Clear();
                try
                {
                    Rotate();
                    File.AppendAllText(file, Json.Write(rec) + "\n", new UTF8Encoding(false));
                }
                catch (IOException) { /* ログが書けなくても処理は止めない */ }
            }
        }

        public void Event(string type) { Event(type, null); }

        public void SetEnabled(bool on, string actor)
        {
            Event(on ? "logging_enabled" : "logging_disabled", F("actor", actor), true);
            Enabled = on;
        }

        public List<Dictionary<string, object>> List(int limit)
        {
            string txt;
            lock (gate)
            {
                try { txt = File.ReadAllText(file, Encoding.UTF8); }
                catch (FileNotFoundException) { return new List<Dictionary<string, object>>(); }
            }
            var lines = txt.Split('\n').Where(l => l.Trim().Length > 0).ToList();
            var outp = new List<Dictionary<string, object>>();
            for (int i = lines.Count - 1; i >= 0 && outp.Count < limit; i--)
            {
                try { outp.Add(Json.ReadObject(lines[i])); }
                catch (Exception) { outp.Add(new Dictionary<string, object> { { "type", "unreadable" } }); }
            }
            return outp;
        }

        public void Clear(string actor)
        {
            lock (gate)
            {
                for (int i = 0; i <= Keep; i++)
                {
                    string f = i == 0 ? file : file + "." + i;
                    if (File.Exists(f)) File.Delete(f);
                }
            }
            Event("logs_cleared", F("actor", actor), true);
        }

        /// <summary>付随情報を作る小物: F("ip", ip, "reason", r)</summary>
        public static Dictionary<string, object> F(params object[] kv)
        {
            var d = new Dictionary<string, object>();
            for (int i = 0; i + 1 < kv.Length; i += 2) if (kv[i + 1] != null) d[(string)kv[i]] = kv[i + 1];
            return d;
        }
    }

    /// <summary>送信元ごとの流量制限（トークンバケット）（REQ-FOTA-S30）</summary>
    sealed class RateLimiter
    {
        readonly double rate, burst;
        readonly Dictionary<string, double[]> buckets = new Dictionary<string, double[]>(); // [tokens, atMs]

        public RateLimiter(double rate, double burst) { this.rate = rate; this.burst = burst; }

        public bool Take(string key)
        {
            lock (buckets)
            {
                double now = U.NowMs();
                double[] b;
                if (!buckets.TryGetValue(key, out b)) { b = new double[] { burst, now }; buckets[key] = b; }
                b[0] = Math.Min(burst, b[0] + (now - b[1]) / 1000.0 * rate);
                b[1] = now;
                if (buckets.Count > 50000) buckets.Clear();
                if (b[0] < 1) return false;
                b[0] -= 1;
                return true;
            }
        }
    }

    /// <summary>5 分間に 10 回失敗したら 15 分止める（REQ-FOTA-S22）</summary>
    sealed class Lockout
    {
        const long WindowMs = 5 * 60000, BlockMs = 15 * 60000;
        const int MaxFailures = 10;
        readonly Dictionary<string, List<long>> fails = new Dictionary<string, List<long>>();
        readonly Dictionary<string, long> blockedUntil = new Dictionary<string, long>();

        public bool Blocked(string key)
        {
            lock (fails)
            {
                long u;
                return blockedUntil.TryGetValue(key, out u) && u > U.NowMs();
            }
        }

        /// <returns>この失敗で止めに入ったか</returns>
        public bool Fail(string key)
        {
            lock (fails)
            {
                long now = U.NowMs();
                List<long> l;
                if (!fails.TryGetValue(key, out l)) { l = new List<long>(); fails[key] = l; }
                l.RemoveAll(t => now - t >= WindowMs);
                l.Add(now);
                if (l.Count >= MaxFailures)
                {
                    blockedUntil[key] = now + BlockMs;
                    l.Clear();
                    return true;
                }
                return false;
            }
        }

        public void Success(string key)
        {
            lock (fails) { fails.Remove(key); blockedUntil.Remove(key); }
        }
    }

    /// <summary>
    /// 管理者の認証とセッション（REQ-FOTA-S20〜S24）。初期パスワードは無い。
    /// PBKDF2-HMAC-SHA256・60 万回・16 バイトのソルト。比較は定数時間。セッションは 32 バイトの乱数、無操作 15 分・最長 8 時間。
    /// Node.js 版の data/admin.json をそのまま読める。
    /// </summary>
    sealed class AdminAuth
    {
        public const int Iterations = 600000;
        public const string Cookie = "__Host-fota_sid";
        const long IdleMs = 15 * 60000, AbsMs = 8 * 3600000L;
        static readonly HashSet<string> Common = new HashSet<string> { "password1234", "123456789012", "qwertyuiop12", "administrator", "passwordpassword", "changeme1234" };

        readonly string file;
        readonly Dictionary<string, long[]> sessions = new Dictionary<string, long[]>(); // sid -> [created, last]

        public AdminAuth(string file) { this.file = file; }

        Dictionary<string, object> Record() { try { return Json.ReadFile(file); } catch (Exception) { return null; } }

        public bool Configured() { return Record() != null; }

        public static string CheckPolicy(string pw)
        {
            if (pw == null || pw.Length < 12) return "too_short";
            if (pw.Length > 256) return "too_long";
            if (Common.Contains(pw.ToLowerInvariant())) return "too_common";
            if (Regex.IsMatch(pw, "^(.)\\1+$")) return "repetitive";
            return null;
        }

        static byte[] Derive(string pw, byte[] salt, int iterations)
        {
            using (var k = new Rfc2898DeriveBytes(Encoding.UTF8.GetBytes(pw), salt, iterations, HashAlgorithmName.SHA256))
                return k.GetBytes(32);
        }

        public static Dictionary<string, object> HashPassword(string pw)
        {
            var salt = U.Random(16);
            return new Dictionary<string, object> {
                { "algo", "pbkdf2-sha256" }, { "iterations", Iterations },
                { "salt", Convert.ToBase64String(salt) }, { "hash", Convert.ToBase64String(Derive(pw, salt, Iterations)) },
            };
        }

        public void Save(Dictionary<string, object> rec)
        {
            Json.WriteFile(file, rec);
            lock (sessions) sessions.Clear();
        }

        public bool Verify(string pw)
        {
            var r = Record();
            if (r == null || pw == null || pw.Length > 256) return false;
            try
            {
                var want = Convert.FromBase64String(Json.Str(r, "hash"));
                int it = (int)Json.ToNumber(Json.Get(r, "iterations"));
                if (it < 1 || it > 10000000) return false;
                return U.FixedEquals(Derive(pw, Convert.FromBase64String(Json.Str(r, "salt")), it), want);
            }
            catch (FormatException) { return false; }
        }

        public string CreateSession()
        {
            string sid = U.B64Url(U.Random(32));
            long now = U.NowMs();
            lock (sessions) sessions[sid] = new long[] { now, now };
            return sid;
        }

        public string Session(string cookieHeader)
        {
            string sid;
            if (!ParseCookie(cookieHeader).TryGetValue(Cookie, out sid) || sid.Length == 0) return null;
            lock (sessions)
            {
                long[] s;
                long now = U.NowMs();
                if (!sessions.TryGetValue(sid, out s) || now - s[1] > IdleMs || now - s[0] > AbsMs)
                {
                    sessions.Remove(sid);
                    return null;
                }
                s[1] = now;
                return sid;
            }
        }

        public void Destroy(string sid) { lock (sessions) sessions.Remove(sid); }

        public static Dictionary<string, string> ParseCookie(string h)
        {
            var o = new Dictionary<string, string>();
            foreach (var part in (h ?? "").Split(';'))
            {
                int i = part.IndexOf('=');
                if (i > 0) o[part.Substring(0, i).Trim()] = part.Substring(i + 1).Trim();
            }
            return o;
        }

        public static string SessionCookie(string sid) { return Cookie + "=" + sid + "; Path=/; Secure; HttpOnly; SameSite=Strict"; }
        public static string ClearCookie() { return Cookie + "=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"; }
    }

    /// <summary>
    /// 端末の登録と、署名つき要求の検証（REQ-FOTA-S10, S11, C10）。
    /// 署名する文字列: "FOTA1\n" + METHOD + "\n" + PATH(クエリ込み) + "\n" + TIMESTAMP(ms) + "\n" + NONCE + "\n" + SHA256(本文, hex)
    /// 時刻のずれは ±5 分まで。ナンスは 10 分間覚えて再送を拒否する。登録は本文の公開鍵そのもので確かめる。
    /// </summary>
    sealed class DeviceRegistry
    {
        const long SkewMs = 5 * 60000, NonceTtl = 10 * 60000;
        static readonly Regex IdRe = new Regex("^[0-9a-f]{16,64}$"), TsRe = new Regex("^\\d{10,16}$"), NonceRe = new Regex("^[0-9a-f]{32}$");

        readonly string file;
        readonly Dictionary<string, Dictionary<string, object>> devices = new Dictionary<string, Dictionary<string, object>>();
        readonly Dictionary<string, long> nonces = new Dictionary<string, long>();
        public readonly object Gate = new object();

        public DeviceRegistry(string file)
        {
            this.file = file;
            var o = Json.ReadFile(file);
            if (o != null)
                foreach (var kv in o)
                {
                    var d = kv.Value as Dictionary<string, object>;
                    if (d != null) devices[kv.Key] = d;
                }
        }

        void Save() { Json.WriteFile(file, devices); }

        public Dictionary<string, object> Get(string id)
        {
            lock (Gate)
            {
                Dictionary<string, object> d;
                return id != null && devices.TryGetValue(id, out d) ? d : null;
            }
        }

        /// <summary>写しの一覧（呼び出し側で書き換えても元は変わらない）</summary>
        public List<Dictionary<string, object>> List()
        {
            lock (Gate) return devices.Values.Select(d => new Dictionary<string, object>(d)).ToList();
        }

        /// <returns>(ok, created, status または reason)</returns>
        public Tuple<bool, bool, string> Enroll(string id, string spki, Dictionary<string, object> info)
        {
            lock (Gate)
            {
                Dictionary<string, object> cur;
                if (devices.TryGetValue(id, out cur))
                {
                    if (Json.Str(cur, "publicKey") != spki) return Tuple.Create(false, false, "key_mismatch");
                    if (Json.Str(cur, "status") == "revoked") return Tuple.Create(false, false, "revoked");
                    return Tuple.Create(true, false, Json.Str(cur, "status"));
                }
                if (devices.Count >= 10000) return Tuple.Create(false, false, "registry_full");
                var d = new Dictionary<string, object> { { "id", id }, { "publicKey", spki }, { "status", "pending" }, { "enrolledAt", U.IsoNow() } };
                foreach (var kv in info) if (kv.Value != null) d[kv.Key] = kv.Value;
                devices[id] = d;
                Save();
                return Tuple.Create(true, true, "pending");
            }
        }

        public bool SetStatus(string id, string status)
        {
            lock (Gate)
            {
                Dictionary<string, object> d;
                if (!devices.TryGetValue(id, out d)) return false;
                d["status"] = status;
                d["statusChangedAt"] = U.IsoNow();
                Save();
                return true;
            }
        }

        public bool Remove(string id)
        {
            lock (Gate)
            {
                if (!devices.Remove(id)) return false;
                Save();
                return true;
            }
        }

        /// <summary>値が null の項目は消す（Node.js 版の undefined と同じ扱い）</summary>
        public void Update(string id, Dictionary<string, object> fields)
        {
            lock (Gate)
            {
                Dictionary<string, object> d;
                if (!devices.TryGetValue(id, out d)) return;
                foreach (var kv in fields) { if (kv.Value == null) d.Remove(kv.Key); else d[kv.Key] = kv.Value; }
                Save();
            }
        }

        /// <summary>署名を確かめる。成功なら reason が null</summary>
        public Tuple<string, string> Verify(HttpRequest req, string pathWithQuery, byte[] body, string spkiOverride)
        {
            string id = req.Header("x-fota-device"), ts = req.Header("x-fota-timestamp"), nonce = req.Header("x-fota-nonce"), sig = req.Header("x-fota-signature");
            if (!IdRe.IsMatch(id) || !TsRe.IsMatch(ts) || !NonceRe.IsMatch(nonce) || sig.Length == 0 || sig.Length > 200)
                return Tuple.Create("missing_or_malformed_headers", (string)null);
            if (Math.Abs(U.NowMs() - long.Parse(ts)) > SkewMs) return Tuple.Create("timestamp_out_of_window", id);
            string spki = spkiOverride;
            if (spki == null) { var d = Get(id); spki = d == null ? null : Json.Str(d, "publicKey"); }
            if (string.IsNullOrEmpty(spki)) return Tuple.Create("unknown_device", id);
            string msg = "FOTA1\n" + req.Method + "\n" + pathWithQuery + "\n" + ts + "\n" + nonce + "\n" + U.Sha256Hex(body ?? new byte[0]);
            bool good;
            try
            {
                var pub = Ec.FromSpki(Convert.FromBase64String(spki));
                if (pub == null) return Tuple.Create("unsupported_key", id);
                var raw = Ec.DerToRaw(Convert.FromBase64String(sig));
                using (var ec = ECDsa.Create(pub.Value))
                    good = raw != null && ec.VerifyData(Encoding.UTF8.GetBytes(msg), raw, HashAlgorithmName.SHA256);
            }
            catch (FormatException) { good = false; }
            catch (CryptographicException) { good = false; }
            if (!good) return Tuple.Create("bad_signature", id);
            // 署名が正しいことを確かめてからナンスを記録する（他人のナンスを潰されないように）
            lock (nonces)
            {
                long now = U.NowMs();
                foreach (var k in nonces.Where(kv => now - kv.Value > NonceTtl).Select(kv => kv.Key).ToList()) nonces.Remove(k);
                string nk = id + ":" + nonce;
                if (nonces.ContainsKey(nk)) return Tuple.Create("replayed_nonce", id);
                nonces[nk] = now;
            }
            return Tuple.Create((string)null, id);
        }
    }

    /// <summary>P-256 の公開鍵と ECDSA 署名の形式の変換（.NET Framework には SPKI と DER 署名の読み込みが無い）</summary>
    static class Ec
    {
        // SubjectPublicKeyInfo の前置き: SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING 00 04 ... }
        static readonly byte[] P256Prefix = {
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
            0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04 };

        /// <summary>P-256 の SPKI（91 バイト）だけを受ける。それ以外は null</summary>
        public static ECParameters? FromSpki(byte[] spki)
        {
            if (spki.Length != P256Prefix.Length + 64) return null;
            for (int i = 0; i < P256Prefix.Length; i++) if (spki[i] != P256Prefix[i]) return null;
            var x = new byte[32]; var y = new byte[32];
            Buffer.BlockCopy(spki, P256Prefix.Length, x, 0, 32);
            Buffer.BlockCopy(spki, P256Prefix.Length + 32, y, 0, 32);
            return new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = x, Y = y } };
        }

        /// <summary>DER の ECDSA 署名 SEQUENCE { INTEGER r, INTEGER s } を r‖s（64 バイト）にする。形式が違えば null</summary>
        public static byte[] DerToRaw(byte[] der)
        {
            int p = 0;
            if (der.Length < 8 || der[p++] != 0x30) return null;
            int len = der[p++];
            if (len > 0x7f || p + len != der.Length) return null; // P-256 の署名は 72 バイト以下なので長い形式は来ない
            var outp = new byte[64];
            for (int k = 0; k < 2; k++)
            {
                if (p + 2 > der.Length || der[p++] != 0x02) return null;
                int n = der[p++];
                if (n < 1 || n > 33 || p + n > der.Length) return null;
                int start = p, cnt = n;
                if (n == 33) { if (der[p] != 0) return null; start++; cnt--; }
                else if (n > 1 && der[p] == 0 && (der[p + 1] & 0x80) == 0) return null; // 余分な 0 は不正な DER
                if ((der[start] & 0x80) != 0 && n != 33) return null; // 負の整数
                Buffer.BlockCopy(der, start, outp, k * 32 + (32 - cnt), cnt);
                p += n;
            }
            return p == der.Length ? outp : null;
        }
    }
}
