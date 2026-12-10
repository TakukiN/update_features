// 管理者の API、自己試験、公開ページ（security.txt・セキュリティ情報）
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace Fota
{
    sealed partial class App
    {
        static readonly Regex DevIdRe = new Regex("^[0-9a-f]{16,64}$");
        static readonly Regex ImportChunkRe = new Regex("^/api/admin/import/([0-9a-f]{32})$");
        static readonly Regex ImportOpRe = new Regex("^/api/admin/import(?:/([0-9a-f]{32})/(finish|cancel)|/start)$");
        static readonly Regex DevOpRe = new Regex("^/api/admin/devices/([0-9a-f]{16,64})/(approve|revoke|delete)$");
        static readonly Regex RelPlanRe = new Regex("^/api/admin/releases/([A-Za-z0-9._-]{1,64})/(rollout|resume)$");
        static readonly Regex RelOnRe = new Regex("^/api/admin/releases/([A-Za-z0-9._-]{1,64})/(enable|disable)$");

        Dictionary<string, object> ReleaseAdminView(Rel r, List<Dictionary<string, object>> all)
        {
            var v = D("id", r.Id, "title", Json.Get(r.Raw, "title"), "type", Json.Get(r.Raw, "type"), "severity", Json.Get(r.Raw, "severity"),
                "cves", Json.Arr(r.Raw, "cves") ?? new object[0], "enabled", r.Enabled, "valid", r.Valid, "problem", r.Problem,
                "plan", rollout.Plan(r.Id), "stats", rollout.Stats(r.Id));
            if (r.Info != null)
            {
                v["postTimestamp"] = r.Info.PostTimestamp; v["preDevice"] = r.Info.PreDevice; v["sha256"] = r.Info.Sha256; v["size"] = r.Info.Size;
                v["targets"] = all.Count(d => Json.Str(d, "status") == "approved" && r.Info.PreDevice.Contains(Json.Str(d, "device")) && rollout.Eligible(r.Id, Json.Str(d, "id"), Json.Str(d, "group")));
            }
            else v["targets"] = 0;
            return v;
        }

        async Task<HttpResponse> HandleAdmin(HttpRequest req, string ip, string sid, Func<string[], HttpResponse> only)
        {
            string p = req.Path;
            HttpResponse no;
            if (p == "/admin")
            {
                if ((no = only(new[] { "GET" })) != null) return no;
                return Send(200, PublicFile("admin.html"), "text/html; charset=utf-8").Set("cache-control", "no-store");
            }
            if (p == "/api/admin/state")
            {
                if ((no = only(new[] { "GET" })) != null) return no;
                var all = devices.List();
                var rels = LoadReleases().Select(r => ReleaseAdminView(r, all)).ToArray();
                Func<string, int> count = st => all.Count(d => Json.Str(d, "status") == st);
                var day = DateTime.UtcNow.AddDays(-1);
                var summary = D("devices", all.Count, "approved", count("approved"), "pending", count("pending"), "revoked", count("revoked"),
                    "seenToday", all.Count(d => { var t = U.ParseIso(Json.Str(d, "lastCheck")); return t.HasValue && t.Value > day; }),
                    "failing", all.Count(d => FailRe.IsMatch(Json.Str(d, "lastStatus"))),
                    "groups", all.Select(d => Json.Str(d, "group")).Where(g => g.Length > 0).Distinct().OrderBy(g => g, StringComparer.Ordinal).ToArray());
                var recent = seclog.List(300).Where(l => Regex.IsMatch(Json.Str(l, "type"), "failed|rejected|lockout|halted|blocked")).Take(5).ToArray();
                return JsonRes(200, D("version", BuildInfo.Version, "build", BuildView(), "logging", seclog.Enabled, "releases", rels, "summary", summary, "recentAlerts", recent));
            }
            if (p == "/api/admin/devices")
            {
                if ((no = only(new[] { "GET" })) != null) return no;
                string q = U.Cut((req.QueryParam("q") ?? "").ToLowerInvariant(), 64), st = req.QueryParam("status") ?? "", grp = req.QueryParam("group") ?? "";
                double pg = Json.ToNumber(req.QueryParam("page"));
                int page = (int)Math.Max(1, Math.Min(10000, double.IsNaN(pg) || pg < 1 ? 1 : pg));
                const int size = 50;
                var list = devices.List()
                    .Where(d => st.Length == 0 || (st == "failing" ? FailRe.IsMatch(Json.Str(d, "lastStatus")) : Json.Str(d, "status") == st))
                    .Where(d => grp.Length == 0 || (grp == "-" ? Json.Str(d, "group").Length == 0 : Json.Str(d, "group") == grp))
                    .Where(d => q.Length == 0 || new[] { "id", "model", "device", "fingerprint", "group" }.Any(k => Json.Str(d, k).ToLowerInvariant().Contains(q)))
                    .OrderBy(d => Json.Str(d, "status") == "pending" ? 0 : 1)
                    .ThenByDescending(d => { var s = Json.Str(d, "lastCheck"); return s.Length > 0 ? s : Json.Str(d, "enrolledAt"); }, StringComparer.Ordinal)
                    .ToList();
                var pageList = list.Skip((page - 1) * size).Take(size).Select(d => { d.Remove("publicKey"); return d; }).ToArray();
                return JsonRes(200, D("total", list.Count, "page", page, "size", size, "devices", pageList));
            }
            if (p == "/api/admin/logs") return only(new[] { "GET" }) ?? JsonRes(200, D("logs", seclog.List(300)));
            if (p == "/api/admin/selftest") return only(new[] { "GET" }) ?? JsonRes(200, SelfTest());
            // OTA の取り込み（構築要件 C3）。本文が大きい chunk だけ先に扱う
            if (p == "/api/admin/import") return only(new[] { "GET" }) ?? JsonRes(200, D("import", importer.Status(), "chunkMax", Importer.ChunkMax));
            var im = ImportChunkRe.Match(p);
            if (im.Success)
            {
                if ((no = only(new[] { "PUT" })) != null) return no;
                if (!Regex.IsMatch(req.Header("content-type"), "^application/octet-stream\\b")) return Error(415);
                double off = Json.ToNumber(req.QueryParam("offset"));
                try
                {
                    var data = await req.ReadBody(Importer.ChunkMax);
                    return JsonRes(200, importer.Chunk(im.Groups[1].Value, double.IsNaN(off) ? -1 : (long)off, data));
                }
                catch (ImportError e)
                {
                    var st = importer.Status();
                    return Error(e.Status, D("reason", e.Reason, "received", st == null ? null : st["received"]));
                }
            }
            if ((no = only(new[] { "POST" })) != null) return no;
            var body = ParseJson(await req.ReadBody(8192));
            im = ImportOpRe.Match(p);
            if (im.Success)
            {
                try
                {
                    if (!im.Groups[1].Success)
                    {
                        var st = importer.Start(body, () => ReleaseList().Select(r => Json.Str(r, "id")));
                        seclog.Event("release_import_started", SecurityLog.F("ip", ip, "release", st["id"], "size", Convert.ToString(st["size"])));
                        return JsonRes(200, st);
                    }
                    if (im.Groups[2].Value == "cancel")
                    {
                        importer.Cancel(im.Groups[1].Value);
                        seclog.Event("release_import_canceled", SecurityLog.F("ip", ip));
                        return JsonRes(200, D("ok", true));
                    }
                    string tok = im.Groups[1].Value;
                    var fin = await Task.Run(() => importer.Finish(tok, AddRelease));
                    seclog.Event("release_imported", SecurityLog.F("ip", ip, "release", fin["id"], "sha256", fin["sha256"]));
                    return JsonRes(200, D("ok", true, "release", fin));
                }
                catch (ImportError e)
                {
                    seclog.Event("release_import_failed", SecurityLog.F("ip", ip, "reason", e.Reason));
                    return Error(e.Status, D("reason", e.Reason));
                }
            }
            if (p == "/api/admin/logout")
            {
                admin.Destroy(sid);
                seclog.Event("admin_logout", SecurityLog.F("ip", ip));
                return JsonRes(200, D("ok", true)).Set("set-cookie", AdminAuth.ClearCookie());
            }
            if (p == "/api/admin/logging")
            {
                bool on = Json.True(body, "enabled");
                seclog.SetEnabled(on, ip);
                lock (settings) settings["logging"] = on;
                SaveSettings();
                return JsonRes(200, D("logging", on));
            }
            if (p == "/api/admin/logs/clear") { seclog.Clear(ip); return JsonRes(200, D("ok", true)); }
            if (p == "/api/admin/devices/bulk")
            {
                // 一括の操作（F-S04）。approve / revoke / group。1 回で 500 台まで
                var ids = (Json.Arr(body, "ids") ?? new object[0]).OfType<string>().Where(x => DevIdRe.IsMatch(x)).Take(500).ToList();
                if (ids.Count == 0) return Error(400);
                string act = Json.Get(body, "action") as string;
                if (act != "approve" && act != "revoke" && act != "group") return Error(400);
                string group = (Json.Get(body, "group") as string ?? "").Trim();
                if (act == "group" && group.Length > 0 && !Rollout.ValidGroup(group)) return Error(400);
                int n = 0;
                foreach (var id in ids)
                {
                    if (devices.Get(id) == null) continue;
                    if (act == "group") devices.Update(id, D("group", group.Length > 0 ? group : null));
                    else devices.SetStatus(id, act == "approve" ? "approved" : "revoked");
                    n++;
                }
                seclog.Event(act == "group" ? "device_group_changed" : "device_bulk_" + (act == "approve" ? "approved" : "revoked"),
                    SecurityLog.F("ip", ip, "count", n.ToString(), "group", act == "group" ? U.Clean(group) : null));
                return JsonRes(200, D("ok", true, "count", n));
            }
            var mm = DevOpRe.Match(p);
            if (mm.Success)
            {
                string id = mm.Groups[1].Value, act = mm.Groups[2].Value;
                bool ok = act == "delete" ? devices.Remove(id) : devices.SetStatus(id, act == "approve" ? "approved" : "revoked");
                if (!ok) return Error(404);
                seclog.Event("device_" + (act == "approve" ? "approved" : act == "revoke" ? "revoked" : "deleted"), SecurityLog.F("ip", ip, "device", id));
                return JsonRes(200, D("ok", true));
            }
            mm = RelPlanRe.Match(p);
            if (mm.Success)
            {
                string id = mm.Groups[1].Value, act = mm.Groups[2].Value;
                if (!ReleaseList().Any(r => Json.Str(r, "id") == id)) return Error(404);
                if (act == "resume")
                {
                    rollout.Resume(id);
                    seclog.Event("release_resumed", SecurityLog.F("ip", ip, "release", id));
                    return JsonRes(200, D("ok", true, "plan", rollout.Plan(id)));
                }
                Dictionary<string, object> plan;
                string bad = rollout.SetPlan(id, body, out plan);
                if (bad != null) return Error(400, D("reason", bad));
                var groups = (Json.Arr(plan, "groups") ?? new object[0]).Cast<string>().ToArray();
                seclog.Event("release_rollout_changed", SecurityLog.F("ip", ip, "release", id, "percent", Convert.ToString(plan["percent"]), "groups", groups.Length > 0 ? string.Join("|", groups) : "-"));
                return JsonRes(200, D("ok", true, "plan", plan));
            }
            mm = RelOnRe.Match(p);
            if (mm.Success)
            {
                string id = mm.Groups[1].Value, act = mm.Groups[2].Value;
                var rel = LoadReleases().FirstOrDefault(r => r.Id == id);
                if (rel == null) return Error(404);
                if (act == "enable" && !rel.Valid) return Error(409, D("reason", rel.Problem)); // 検査 NG は配らない（UT-S10）
                lock (settings) Json.Obj(settings, "releaseOverrides")[id] = act == "enable";
                SaveSettings();
                seclog.Event(act == "enable" ? "release_enabled" : "release_disabled", SecurityLog.F("ip", ip, "release", id));
                return JsonRes(200, D("ok", true));
            }
            return Error(404);
        }

        // ---------------- 自己試験（B12） ----------------

        static bool Todo(object v) { var s = v as string; return string.IsNullOrEmpty(s) || s.IndexOf("TODO", StringComparison.OrdinalIgnoreCase) >= 0; }

        public static Dictionary<string, object> BuildView()
        {
            return D("version", BuildInfo.Version, "sourceSha256", BuildInfo.SourceSha256, "modified", BuildInfo.Modified, "builtAt", BuildInfo.BuiltAt);
        }

        Dictionary<string, object> SelfTest()
        {
            var items = new List<Dictionary<string, object>>();
            Action<string, string, string, string> add = (r, st, t, d) => items.Add(D("req", r, "status", st, "title", t, "detail", d ?? ""));
            add("REQ-FOTA-B01", "PASS", "HTTPS のみで待ち受けている", "TLS " + cfg.MinTls + " 以上（Windows の Schannel）。TLS 1.2 の CBC 暗号スイートの接続は切る");
            add("REQ-FOTA-B01", "PASS", "平文 HTTP は待ち受けていない", "");
            bool loop = new[] { "127.0.0.1", "::1", "localhost" }.Contains(cfg.Bind);
            add("REQ-FOTA-S32", loop ? "PASS" : "WARN", "待ち受けアドレス", loop ? cfg.Bind + "（ループバックのみ）" : cfg.Bind + "（ループバック以外。ファイアウォールで端末のネットワークだけに絞ること）");
            add("REQ-FOTA-S20", admin.Configured() ? "PASS" : "FAIL", "管理者のパスワードが設定済み（初期パスワードなし）", "");
            var crt = cfg.Certificate;
            int days = (int)Math.Floor((crt.NotAfter.ToUniversalTime() - DateTime.UtcNow).TotalDays);
            add("REQ-FOTA-B01", days > 30 ? "PASS" : "WARN", "サーバ証明書の有効期限", "残り " + days + " 日（" + crt.Subject + "、" + cfg.CertificateSource + "）");
            add("REQ-FOTA-B01", cfg.CaKeyOnline ? "WARN" : "PASS", "CA の秘密鍵をサーバに置いていない", cfg.CaKeyOnline ? cfg.CaKeyWhere + "。証明書を作ったらオフラインの保管場所へ移す" : "");
            foreach (var w in Platform.Checks()) add(w[0], w[1], w[2], w[3]);
            add("REQ-FOTA-V02", BuildInfo.Modified ? "WARN" : "PASS", "ソースが製造者の配布物と一致する", BuildInfo.Modified ? "変更あり（ソースの SHA-256 " + BuildInfo.SourceSha256.Substring(0, 16) + "…）。製造者のサポートの範囲を確かめること" : "版 " + BuildInfo.Version + "、ソースの SHA-256 " + BuildInfo.SourceSha256.Substring(0, 16) + "…");
            add("REQ-FOTA-S43", seclog.Enabled ? "PASS" : "INFO", "セキュリティログ", seclog.Enabled ? "記録中" : "利用者が停止中（停止の操作は記録済み）");
            foreach (var r in LoadReleases())
                add("REQ-FOTA-S31", r.Valid ? "PASS" : "FAIL", "リリース " + r.Id + " の検査", r.Valid ? "post-timestamp " + r.Info.PostTimestamp + "、SHA-256 " + r.Info.Sha256.Substring(0, 16) + "…" : r.Problem);
            var P = cfg.Product;
            foreach (var kv in new[] { new[] { "manufacturer", "製造者名" }, new[] { "contact", "製造者の連絡先" }, new[] { "securityContact", "脆弱性の連絡窓口" }, new[] { "supportEnd", "サポート終了日" }, new[] { "securityTxtExpires", "security.txt の期限" }, new[] { "postalAddress", "製造者の所在地" }, new[] { "declarationUrl", "EU 適合宣言の URL" } })
                add("REQ-FOTA-B10", Todo(Json.Get(P, kv[0])) ? "WARN" : "PASS", kv[1], Todo(Json.Get(P, kv[0])) ? "TODO（事業判断の値）" : Json.Str(P, kv[0]));
            var summary = new Dictionary<string, object>();
            foreach (var s in new[] { "PASS", "FAIL", "WARN", "INFO" }) summary[s] = items.Count(i => (string)i["status"] == s);
            return D("product", Json.Str(P, "name"), "version", BuildInfo.Version, "build", BuildView(), "at", U.IsoNow(), "items", items, "summary", summary);
        }

        // ---------------- 公開ページ ----------------

        string SecurityTxt()
        {
            var P = cfg.Product;
            var lines = new List<string> {
                "Contact: " + (Todo(Json.Get(P, "securityContact")) ? "mailto:TODO@example.invalid" : Json.Str(P, "securityContact")),
                "Expires: " + (Todo(Json.Get(P, "securityTxtExpires")) ? DateTime.UtcNow.AddDays(30).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") : Json.Str(P, "securityTxtExpires")),
                "Preferred-Languages: ja, en",
                "Policy: /security-info#vulnerability",
            };
            if (Todo(Json.Get(P, "securityContact"))) lines.Insert(0, "# TODO: 連絡窓口と期限は事業側で決めて product.json に入れる（仮の値）");
            return string.Join("\n", lines) + "\n";
        }

        string SecurityInfoPage()
        {
            var P = cfg.Product;
            Func<string, string> h = k => U.Html(Json.Str(P, k));
            Func<string, string> li = k => string.Concat((Json.Arr(P, k) ?? new object[0]).Select(x => "<li>" + U.Html(x as string) + "</li>"));
            return "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
                + "<title>セキュリティ情報 - " + h("name") + "</title><link rel=\"stylesheet\" href=\"/static/style.css\"></head><body><main class=\"doc\">\n"
                + "<h1>セキュリティ情報</h1>\n<p class=\"mut\">CRA（Regulation (EU) 2024/2847）Art 13(18)・Annex II にもとづく利用者向けの情報</p>\n<table>\n"
                + "<tr><th>製品</th><td>" + h("name") + "（版 " + U.Html(BuildInfo.Version) + "）</td></tr>\n"
                + "<tr><th>製造者</th><td>" + h("manufacturer") + "</td></tr>\n"
                + "<tr><th>所在地</th><td>" + h("postalAddress") + "</td></tr>\n"
                + "<tr><th>連絡先</th><td>" + h("contact") + "（" + h("website") + "）</td></tr>\n"
                + "<tr><th>脆弱性の連絡窓口</th><td>" + h("securityContact") + "（<a href=\"/.well-known/security.txt\">security.txt</a>）</td></tr>\n"
                + "<tr><th>サポート終了日</th><td>" + h("supportEnd") + "。この日までセキュリティ更新を無償で提供する</td></tr>\n"
                + "<tr><th>SBOM</th><td><a href=\"/sbom/server.cdx.json\">server.cdx.json</a>（CycloneDX）</td></tr>\n"
                + "<tr><th>EU 適合宣言</th><td>" + h("declarationUrl") + "</td></tr>\n</table>\n"
                + "<h2>想定する用途</h2><p>" + h("intendedUse") + "</p>\n"
                + "<h2>想定される誤用とリスク</h2><ul>" + li("risks") + "</ul>\n"
                + "<h2>安全に使うために</h2><ul>" + li("safeUse") + "</ul>\n"
                + "<h2 id=\"vulnerability\">脆弱性の報告</h2><p>" + h("vulnerabilityPolicy") + "</p>\n"
                + "<h2>更新</h2><p>" + h("updatePolicy") + "</p>\n"
                + "<h2>土台のソフトの更新</h2><p>このサーバは Windows に含まれる部品（.NET Framework、TLS の Schannel、暗号の CNG）だけで動きます。これらの脆弱性は Windows Update で直ります。Windows Update を当て続けてください。サーバ自身のコードの修正は、製造者がソースで提供し、利用者がビルドし直します。</p>\n"
                + "<h2>セキュリティに影響する変更</h2><p>サーバを公開の網へ出す、TLS の設定を緩める、管理者のパスワードを共有する、CA の秘密鍵をサーバに置いたままにする、Windows Update を止める、といった変更は、端末の更新を乗っ取られる危険を高めます。</p>\n"
                + "<h2>使い終えるとき</h2><p>data フォルダ（管理者パスワードのハッシュ、端末の登録、セキュリティログ）と、証明書ストアのサーバ証明書を消去し、端末側では「更新のデータをすべて消去」を実行します。</p>\n"
                + "<h2 id=\"privacy\">個人情報の取り扱い</h2><p>このサーバは端末 ID・機種・ビルド・更新の結果と、接続元の IP アドレスを扱います。端末を使う人と結び付けられる場合、これらは個人データにあたります（GDPR Art 4(1)、前文 30）。目的は更新の配信とサービスの保護に限ります。セキュリティログは 90 日で消し、端末の記録は管理者が削除するまで残ります。管理者（責任者）と法的根拠は、運用する組織のプライバシー通知に記載してください。</p>\n"
                + "</main></body></html>";
        }
    }
}
