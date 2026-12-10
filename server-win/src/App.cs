// FOTA サーバ（Windows 版）の処理。Node.js 版 server.mjs と同じエンドポイント・同じ応答を返す。
//
// 公開（ログイン不要）: GET /health /.well-known/security.txt /security-info /sbom/server.cdx.json /login /static/*、POST /api/admin/login
// 端末（署名つき要求）: POST /api/v1/enroll /check /report /selftest、GET /api/v1/ota/<id>
// 管理者（セッション＋CSRF 対策）: /admin、/api/admin/*（状態・端末・リリース・段階配信・取り込み・ログ・自己試験）
// デバッグ用のエンドポイントは持たない（REQ-FOTA-S34）。
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace Fota
{
    sealed partial class App
    {
        static readonly Dictionary<int, string> Errors = new Dictionary<int, string> {
            { 400, "bad_request" }, { 401, "unauthorized" }, { 403, "forbidden" }, { 404, "not_found" }, { 405, "method_not_allowed" },
            { 408, "request_timeout" }, { 409, "conflict" }, { 413, "payload_too_large" }, { 415, "unsupported_media_type" },
            { 416, "range_not_satisfiable" }, { 422, "unprocessable" }, { 429, "too_many_requests" }, { 431, "header_too_large" },
            { 500, "internal_error" }, { 503, "setup_required" }, { 507, "insufficient_storage" },
        };

        static readonly string[][] SecurityHeaders = {
            new[] { "content-security-policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'" },
            new[] { "x-frame-options", "DENY" }, new[] { "x-content-type-options", "nosniff" }, new[] { "referrer-policy", "same-origin" },
            new[] { "strict-transport-security", "max-age=31536000" }, new[] { "cross-origin-opener-policy", "same-origin" },
            new[] { "cross-origin-resource-policy", "same-origin" }, new[] { "permissions-policy", "camera=(), microphone=(), geolocation=()" },
        };

        static readonly string[][] Static = {
            new[] { "/static/style.css", "style.css", "text/css; charset=utf-8" },
            new[] { "/static/login.js", "login.js", "text/javascript; charset=utf-8" },
            new[] { "/static/admin.js", "admin.js", "text/javascript; charset=utf-8" },
            new[] { "/static/logo.svg", "logo.svg", "image/svg+xml" },
        };

        static readonly Regex Traversal = new Regex("(^|/)\\.\\.(/|$)|%2e|%2f|%5c|\\\\|%00", RegexOptions.IgnoreCase);
        static readonly Regex RelIdRe = new Regex("^[A-Za-z0-9._-]{1,64}$");
        static readonly Regex FailRe = new Regex("FAIL|REJECT|MISMATCH|ROLLED_BACK");

        readonly Config cfg;
        readonly SecurityLog seclog;
        readonly AdminAuth admin;
        readonly DeviceRegistry devices;
        readonly Rollout rollout;
        readonly Importer importer;
        readonly RateLimiter generalLimit;
        readonly Lockout loginLimit = new Lockout();
        readonly Dictionary<string, object> settings;
        readonly object releasesGate = new object();

        public App(Config cfg)
        {
            this.cfg = cfg;
            Directory.CreateDirectory(cfg.DataDir);
            settings = Json.ReadFile(Path.Combine(cfg.DataDir, "settings.json")) ?? new Dictionary<string, object>();
            if (!settings.ContainsKey("logging")) settings["logging"] = true;
            if (Json.Obj(settings, "releaseOverrides") == null) settings["releaseOverrides"] = new Dictionary<string, object>();
            seclog = new SecurityLog(Path.Combine(cfg.DataDir, "security.log"), Json.True(settings, "logging"));
            admin = new AdminAuth(Path.Combine(cfg.DataDir, "admin.json"));
            devices = new DeviceRegistry(Path.Combine(cfg.DataDir, "devices.json"));
            rollout = new Rollout(Path.Combine(cfg.DataDir, "rollout.json"));
            Directory.CreateDirectory(cfg.ReleasesDir);
            importer = new Importer(cfg.ReleasesDir, cfg.ReleasesJson);
            generalLimit = new RateLimiter(cfg.RatePerSec, cfg.Burst);
        }

        public SecurityLog Log { get { return seclog; } }
        public AdminAuth Admin { get { return admin; } }

        void SaveSettings() { lock (settings) Json.WriteFile(Path.Combine(cfg.DataDir, "settings.json"), settings); }

        // ---------------- 応答 ----------------

        public static HttpResponse Send(int code, byte[] body, string type)
        {
            var r = new HttpResponse { Status = code, Body = body };
            foreach (var h in SecurityHeaders) r.Set(h[0], h[1]);
            if (type != null) r.Set("content-type", type);
            return r;
        }

        public static HttpResponse Text(int code, string s, string type) { return Send(code, Encoding.UTF8.GetBytes(s), type); }

        public static HttpResponse JsonRes(int code, object o)
        {
            return Text(code, Json.Write(o), "application/json; charset=utf-8").Set("cache-control", "no-store");
        }

        /// <summary>内部の情報を含まない定型のエラー</summary>
        public static HttpResponse Error(int code, Dictionary<string, object> extra = null)
        {
            string e;
            var o = new Dictionary<string, object> { { "error", Errors.TryGetValue(code, out e) ? e : "error" } };
            if (extra != null) foreach (var kv in extra) o[kv.Key] = kv.Value;
            return JsonRes(code, o);
        }

        static Dictionary<string, object> D(params object[] kv)
        {
            var d = new Dictionary<string, object>();
            for (int i = 0; i + 1 < kv.Length; i += 2) d[(string)kv[i]] = kv[i + 1];
            return d;
        }

        static Dictionary<string, object> ParseJson(byte[] b)
        {
            try { return Json.ReadObject(Encoding.UTF8.GetString(b)); }
            catch (Exception) { throw new BodyError(400); }
        }

        byte[] PublicFile(string name) { return File.ReadAllBytes(Path.Combine(cfg.PublicDir, name)); }

        // ---------------- リリース ----------------

        sealed class Rel
        {
            public string Id, File, Problem;
            public bool Enabled, Valid;
            public Dictionary<string, object> Raw;
            public OtaInfo Info;
        }

        List<Dictionary<string, object>> ReleaseList()
        {
            var o = Json.ReadFile(cfg.ReleasesJson);
            var a = Json.Arr(o, "releases");
            return a == null ? new List<Dictionary<string, object>>() : a.OfType<Dictionary<string, object>>().ToList();
        }

        List<Rel> LoadReleases()
        {
            var overrides = Json.Obj(settings, "releaseOverrides");
            var outp = new List<Rel>();
            foreach (var r in ReleaseList())
            {
                var rel = new Rel { Raw = r, Id = Json.Str(r, "id") };
                object ov;
                lock (settings) ov = Json.Get(overrides, rel.Id);
                rel.Enabled = ov is bool ? (bool)ov : !(Json.Get(r, "enabled") is bool && !(bool)Json.Get(r, "enabled"));
                if (!RelIdRe.IsMatch(rel.Id)) { rel.Problem = "invalid_id"; outp.Add(rel); continue; }
                rel.File = Path.Combine(cfg.ReleasesDir, Path.GetFileName(Json.Str(r, "file")));
                try { rel.Info = Ota.Inspect(rel.File); rel.Valid = true; }
                catch (OtaError e) { rel.Problem = Regex.IsMatch(e.Message, "^[a-z0-9_]+$") ? e.Message : "unreadable"; }
                catch (IOException) { rel.Problem = "unreadable"; }
                catch (UnauthorizedAccessException) { rel.Problem = "unreadable"; }
                outp.Add(rel);
            }
            return outp;
        }

        void AddRelease(Dictionary<string, object> rec)
        {
            lock (releasesGate)
            {
                var all = Json.ReadFile(cfg.ReleasesJson) ?? new Dictionary<string, object>();
                var list = (Json.Arr(all, "releases") ?? new object[0]).ToList();
                list.Add(rec);
                all["releases"] = list.ToArray();
                Json.WriteFile(cfg.ReleasesJson, all);
            }
        }

        sealed class Dev { public string Id, Device, Fingerprint, Group; public long BuildUtc; }

        /// <summary>同じ版の入れ直し: reinstall: true を付けたリリースだけ、版が完全に一致し、まだ入れ終えていない端末へ</summary>
        bool IsReinstallFor(Rel r, Dev d)
        {
            return Json.True(r.Raw, "reinstall") && r.Info.PostTimestamp == d.BuildUtc && r.Info.PostBuild.Length > 0
                && r.Info.PostBuild == d.Fingerprint && rollout.Outcome(r.Id, d.Id) != "UPDATED";
        }

        /// <summary>端末に配る版を選ぶ。ダウングレード・別機種・差分の元が違うものは配らない（C21, C22）</summary>
        Rel PickRelease(List<Rel> rels, Dev d)
        {
            return rels.Where(r => r.Enabled && r.Valid && rollout.Eligible(r.Id, d.Id, d.Group)
                    && r.Info.PreDevice.Contains(d.Device)
                    && (r.Info.PostTimestamp > d.BuildUtc || IsReinstallFor(r, d))
                    && (r.Info.PreBuild == null || r.Info.PreBuild.Contains(d.Fingerprint)))
                .OrderByDescending(r => Json.Str(r.Raw, "type") == "security" ? 1 : 0)
                .ThenByDescending(r => r.Info.PostTimestamp)
                .FirstOrDefault();
        }

        static Dictionary<string, object> ReleaseView(Rel r)
        {
            var i18n = new Dictionary<string, object>();
            var src = Json.Obj(r.Raw, "i18n");
            if (src != null)
                foreach (var kv in src.Where(kv => Regex.IsMatch(kv.Key, "^[a-z]{2}$")).Take(10))
                {
                    var v = kv.Value as Dictionary<string, object>;
                    var o = new Dictionary<string, object>();
                    string t = U.Clean(Json.Get(v, "title")), n = U.Cut(Json.Str(v, "notes"), 2000);
                    if (!string.IsNullOrEmpty(t)) o["title"] = t;
                    if (n.Length > 0) o["notes"] = n;
                    i18n[kv.Key] = o;
                }
            var cves = (Json.Arr(r.Raw, "cves") ?? new object[0]).Select(c => (object)U.Clean(c)).Take(50).ToArray();
            string title = U.Clean(Json.Get(r.Raw, "title"));
            string sev = U.Clean(Json.Get(r.Raw, "severity"));
            return D("id", r.Id, "title", string.IsNullOrEmpty(title) ? r.Id : title, "type", Json.Str(r.Raw, "type") == "security" ? "security" : "feature",
                "cves", cves, "severity", string.IsNullOrEmpty(sev) ? null : sev, "notes", U.Cut(Json.Str(r.Raw, "notes"), 2000), "i18n", i18n,
                "url", "/api/v1/ota/" + Uri.EscapeDataString(r.Id), "size", r.Info.Size, "sha256", r.Info.Sha256,
                "payloadOffset", r.Info.PayloadOffset, "payloadSize", r.Info.PayloadSize, "headers", r.Info.Headers,
                "preDevice", r.Info.PreDevice, "postTimestamp", r.Info.PostTimestamp, "postBuild", r.Info.PostBuild,
                "reinstall", Json.True(r.Raw, "reinstall"));
        }

        // ---------------- ルーティング ----------------

        /// <summary>CSRF: Sec-Fetch-Site を優先し、無ければ Origin と Host を比べる（S24）</summary>
        static bool SameOrigin(HttpRequest req)
        {
            string sfs = req.Header("sec-fetch-site");
            if (sfs.Length > 0) return sfs == "same-origin" || sfs == "none";
            string origin = req.Header("origin");
            return origin.Length > 0 && origin == "https://" + req.Header("host");
        }

        public async Task<HttpResponse> Handle(HttpRequest req)
        {
            string ip = req.Ip;
            if (!generalLimit.Take(ip)) { seclog.Event("rate_limited", SecurityLog.F("ip", ip)); return Error(429); }
            string p = req.Path;
            // パスの検査: 生の値に .. や符号化した区切り、バックスラッシュがあれば拒否（S35）
            if (Traversal.IsMatch(p)) { seclog.Event("path_rejected", SecurityLog.F("ip", ip, "reason", "traversal_pattern")); return Error(400); }
            string m = req.Method;
            Func<string[], HttpResponse> only = ms =>
            {
                if (ms.Contains(m)) return null;
                seclog.Event("method_rejected", SecurityLog.F("ip", ip, "method", m, "path", U.Cut(p, 64)));
                return Error(405);
            };
            HttpResponse no;

            // ---- 公開 ----
            if (p == "/health") return only(new[] { "GET", "HEAD" }) ?? JsonRes(200, D("ok", true));
            if (p == "/.well-known/security.txt") return only(new[] { "GET" }) ?? Text(200, SecurityTxt(), "text/plain; charset=utf-8");
            if (p == "/security-info") return only(new[] { "GET" }) ?? Text(200, SecurityInfoPage(), "text/html; charset=utf-8");
            if (p == "/sbom/server.cdx.json")
            {
                if ((no = only(new[] { "GET" })) != null) return no;
                string f = Path.Combine(cfg.BaseDir, "sbom", "server.cdx.json");
                return File.Exists(f) ? Send(200, File.ReadAllBytes(f), "application/vnd.cyclonedx+json") : Error(404);
            }
            foreach (var s in Static)
                if (p == s[0])
                {
                    if ((no = only(new[] { "GET" })) != null) return no;
                    return Send(200, PublicFile(s[1]), s[2]).Set("cache-control", "no-cache");
                }
            if (p == "/" || p == "/login")
            {
                if ((no = only(new[] { "GET" })) != null) return no;
                if (p == "/" && admin.Session(req.Header("cookie")) != null) return Send(302, new byte[0], null).Set("location", "/admin");
                return Send(200, PublicFile("login.html"), "text/html; charset=utf-8").Set("cache-control", "no-store");
            }
            if (p == "/api/admin/login")
            {
                if ((no = only(new[] { "POST" })) != null) return no;
                if (!SameOrigin(req)) { seclog.Event("csrf_rejected", SecurityLog.F("ip", ip, "path", p)); return Error(403); }
                if (!admin.Configured()) return Error(503);
                if (loginLimit.Blocked(ip)) { seclog.Event("admin_login_blocked", SecurityLog.F("ip", ip)); return Error(429); }
                var body = ParseJson(await req.ReadBody(4096));
                bool ok = await Task.Run(() => admin.Verify(Json.Get(body, "password") as string));
                if (!ok)
                {
                    bool nowBlocked = loginLimit.Fail(ip);
                    seclog.Event(nowBlocked ? "admin_lockout_started" : "admin_login_failed", SecurityLog.F("ip", ip));
                    return Error(401);
                }
                loginLimit.Success(ip);
                string sid = admin.CreateSession();
                seclog.Event("admin_login_succeeded", SecurityLog.F("ip", ip));
                return JsonRes(200, D("ok", true)).Set("set-cookie", AdminAuth.SessionCookie(sid));
            }

            // ---- 端末 ----
            if (p.StartsWith("/api/v1/")) return await HandleDevice(req, ip, only);

            // ---- 管理者 ----
            if (p == "/admin" || p.StartsWith("/api/admin/"))
            {
                if (!admin.Configured()) return Error(503);
                string sid = admin.Session(req.Header("cookie"));
                if (sid == null)
                {
                    seclog.Event("admin_unauthenticated", SecurityLog.F("ip", ip, "path", U.Cut(p, 64)));
                    return p == "/admin" ? Send(302, new byte[0], null).Set("location", "/login") : Error(401);
                }
                if (m != "GET" && !SameOrigin(req)) { seclog.Event("csrf_rejected", SecurityLog.F("ip", ip, "path", U.Cut(p, 64))); return Error(403); }
                return await HandleAdmin(req, ip, sid, only);
            }
            return Error(404);
        }

        async Task<HttpResponse> HandleDevice(HttpRequest req, string ip, Func<string[], HttpResponse> only)
        {
            string p = req.Path, pq = req.Target;
            bool isOta = p.StartsWith("/api/v1/ota/");
            HttpResponse no = only(isOta ? new[] { "GET" } : new[] { "POST" });
            if (no != null) return no;
            if (!isOta && !Regex.IsMatch(req.Header("content-type"), "^application/json\\b")) return Error(415);
            byte[] raw = isOta ? new byte[0] : await req.ReadBody(16 * 1024);
            var body = isOta ? new Dictionary<string, object>() : ParseJson(raw);

            if (p == "/api/v1/enroll")
            {
                var spki = Json.Get(body, "publicKey") as string;
                if (spki == null || spki.Length >= 400) return Error(400);
                var v = devices.Verify(req, pq, raw, spki);
                if (v.Item1 != null) { seclog.Event("device_auth_failed", SecurityLog.F("ip", ip, "device", v.Item2, "reason", v.Item1, "path", p)); return Error(401); }
                // 端末 ID は公開鍵から導く（他の端末の ID を名乗れない）
                string expect;
                try { expect = U.Sha256Hex(Convert.FromBase64String(spki)).Substring(0, 32); }
                catch (FormatException) { return Error(400); }
                if (v.Item2 != expect) { seclog.Event("device_auth_failed", SecurityLog.F("ip", ip, "device", v.Item2, "reason", "id_key_mismatch")); return Error(401); }
                var r = devices.Enroll(v.Item2, spki, D("model", U.Clean(Json.Get(body, "model")), "device", U.Clean(Json.Get(body, "device")), "fingerprint", U.Clean(Json.Get(body, "fingerprint"))));
                if (!r.Item1) { seclog.Event("device_enroll_rejected", SecurityLog.F("ip", ip, "device", v.Item2, "reason", r.Item3)); return Error(403, D("reason", r.Item3)); }
                if (r.Item2) seclog.Event("device_enrolled", SecurityLog.F("ip", ip, "device", v.Item2));
                return JsonRes(200, D("status", r.Item3));
            }

            var vv = devices.Verify(req, pq, raw, null);
            if (vv.Item1 != null) { seclog.Event("device_auth_failed", SecurityLog.F("ip", ip, "device", vv.Item2, "reason", vv.Item1, "path", U.Cut(p, 64))); return Error(401); }
            string id = vv.Item2;
            var dev = devices.Get(id);
            string status = Json.Str(dev, "status");
            if (status != "approved")
            {
                seclog.Event("device_not_approved", SecurityLog.F("ip", ip, "device", id, "status", status));
                return Error(403, D("status", status));
            }

            if (p == "/api/v1/check")
            {
                double bu = Json.ToNumber(Json.Get(body, "buildUtc"));
                var d = new Dev {
                    Id = id, Group = Json.Str(dev, "group"),
                    Fingerprint = U.Cut(Json.Get(body, "fingerprint") as string ?? "", 200),
                    Device = U.Cut(Json.Get(body, "device") as string ?? "", 64),
                    BuildUtc = double.IsNaN(bu) || double.IsInfinity(bu) ? 0 : (long)bu,
                };
                devices.Update(id, D("fingerprint", U.Clean(d.Fingerprint), "device", U.Clean(d.Device), "lastCheck", U.IsoNow()));
                var rel = PickRelease(LoadReleases(), d);
                if (rel == null) return JsonRes(200, D("update", false, "checkedAt", U.NowMs()));
                return JsonRes(200, D("update", true, "checkedAt", U.NowMs(), "release", ReleaseView(rel)));
            }
            if (p == "/api/v1/report")
            {
                string st = U.Clean(Json.Get(body, "status"));
                double pct = Json.ToNumber(Json.Get(body, "percent"));
                devices.Update(id, D("lastStatus", st, "lastPercent", double.IsNaN(pct) ? 0 : pct, "lastError", U.Clean(Json.Get(body, "error")),
                    "lastReleaseId", U.Clean(Json.Get(body, "releaseId")), "lastReportAt", U.IsoNow()));
                if (FailRe.IsMatch(st ?? "")) seclog.Event("device_update_failed", SecurityLog.F("device", id, "status", st, "reason", Json.Get(body, "error")));
                string relId = U.Clean(Json.Get(body, "releaseId"));
                string halted = rollout.Record(relId, id, st);
                if (halted != null) seclog.Event("release_auto_halted", SecurityLog.F("release", relId, "reason", "failure_rate"), true);
                return JsonRes(200, D("ok", true));
            }
            if (p == "/api/v1/selftest")
            {
                string dir = Path.Combine(cfg.DataDir, "selftest");
                Directory.CreateDirectory(dir);
                var rec = new Dictionary<string, object> { { "receivedAt", U.IsoNow() } };
                foreach (var kv in body) rec[kv.Key] = kv.Value;
                File.WriteAllText(Path.Combine(dir, id + ".json"), Json.Write(rec), new UTF8Encoding(false));
                devices.Update(id, D("lastSelfTestAt", U.IsoNow(), "lastSelfTestSummary", U.Clean(Json.Get(body, "summary"))));
                return JsonRes(200, D("ok", true));
            }
            if (isOta)
            {
                string rid = Uri.UnescapeDataString(p.Substring("/api/v1/ota/".Length));
                var r = LoadReleases().FirstOrDefault(x => x.Id == rid && x.Enabled && x.Valid);
                if (r == null) return Error(404);
                return ServeFile(req, r, id);
            }
            return Error(404);
        }

        static readonly Regex RangeRe = new Regex("^bytes=(\\d{1,15})-(\\d{0,15})$");

        HttpResponse ServeFile(HttpRequest req, Rel r, string deviceId)
        {
            long size = r.Info.Size, start = 0, end = size - 1;
            int code = 200;
            string range = req.Header("range");
            if (range.Length > 0)
            {
                var mm = RangeRe.Match(range.Trim());
                if (!mm.Success) return Error(416);
                start = long.Parse(mm.Groups[1].Value);
                if (mm.Groups[2].Value.Length > 0) end = Math.Min(long.Parse(mm.Groups[2].Value), size - 1);
                if (start > end || start >= size) return Error(416);
                code = 206;
            }
            var res = Send(code, null, "application/octet-stream").Set("accept-ranges", "bytes").Set("cache-control", "no-store");
            res.FilePath = r.File; res.FileStart = start; res.FileLength = end - start + 1;
            if (code == 206) res.Set("content-range", "bytes " + start + "-" + end + "/" + size);
            if (start == 0) seclog.Event("ota_download", SecurityLog.F("device", deviceId, "file", Path.GetFileName(r.File)));
            return res;
        }
    }
}
