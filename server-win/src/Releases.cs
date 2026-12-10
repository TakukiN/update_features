// リリース: OTA zip の検査、段階配信と自動停止、管理画面からの取り込み
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace Fota
{
    sealed class OtaInfo
    {
        public long Size, PayloadOffset, PayloadSize, PostTimestamp;
        public string Sha256, PostBuild;
        public string[] Headers, PreDevice, PreBuild;
    }

    sealed class OtaError : Exception { public OtaError(string reason) : base(reason) { } }

    /// <summary>
    /// OTA zip の検査（REQ-FOTA-S31）。A/B 方式であること（payload.bin は無圧縮、payload_properties.txt、META-INF/com/android/metadata）。
    /// metadata から ota-type・pre-device・post-timestamp・post-build・pre-build を読む。zip 全体の SHA-256 を計算する。8 GiB まで。
    /// payload.bin の位置（端末の update_engine に渡す）が要るので、zip の中央ディレクトリは自分で読む（ZIP64 対応）。
    /// </summary>
    static class Ota
    {
        public const long MaxBytes = 8L * 1024 * 1024 * 1024;
        sealed class Entry { public string Name; public int Method; public long CompSize, UncompSize, DataOffset; }
        sealed class Cached { public DateTime Mtime; public long Size; public OtaInfo Info; }
        static readonly Dictionary<string, Cached> Cache = new Dictionary<string, Cached>();

        static byte[] ReadAt(FileStream f, long pos, int len)
        {
            var b = new byte[len];
            f.Position = pos;
            int n = 0;
            while (n < len) { int r = f.Read(b, n, len - n); if (r <= 0) break; n += r; }
            if (n < len) Array.Resize(ref b, n);
            return b;
        }

        static uint U32(byte[] b, int i) { return BitConverter.ToUInt32(b, i); }
        static ushort U16(byte[] b, int i) { return BitConverter.ToUInt16(b, i); }
        static long U64(byte[] b, int i) { ulong v = BitConverter.ToUInt64(b, i); if (v > long.MaxValue) throw new OtaError("zip_value_out_of_range"); return (long)v; }

        static List<Entry> ListZip(FileStream f, long size)
        {
            int tailLen = (int)Math.Min(size, 65557);
            var tail = ReadAt(f, size - tailLen, tailLen);
            int eocd = -1;
            for (int i = tail.Length - 22; i >= 0; i--) if (U32(tail, i) == 0x06054b50) { eocd = i; break; }
            if (eocd < 0) throw new OtaError("zip_eocd_not_found");
            long cdSize = U32(tail, eocd + 12), cdOffset = U32(tail, eocd + 16);
            if (cdOffset == 0xffffffff || cdSize == 0xffffffff)
            {
                int loc = eocd - 20;
                if (loc < 0 || U32(tail, loc) != 0x07064b50) throw new OtaError("zip64_locator_not_found");
                var z64 = ReadAt(f, U64(tail, loc + 8), 56);
                if (z64.Length < 56) throw new OtaError("zip64_record_invalid");
                cdSize = U64(z64, 40);
                cdOffset = U64(z64, 48);
            }
            if (cdSize > 64 * 1024 * 1024 || cdOffset + cdSize > size) throw new OtaError("zip_central_directory_invalid");
            var cd = ReadAt(f, cdOffset, (int)cdSize);
            var entries = new List<Entry>();
            int p = 0;
            while (p + 46 <= cd.Length && U32(cd, p) == 0x02014b50)
            {
                int method = U16(cd, p + 10);
                long comp = U32(cd, p + 20), uncomp = U32(cd, p + 24);
                int nameLen = U16(cd, p + 28), extraLen = U16(cd, p + 30), commentLen = U16(cd, p + 32);
                long lho = U32(cd, p + 42);
                if (p + 46 + nameLen + extraLen > cd.Length) throw new OtaError("zip_central_directory_invalid");
                string name = Encoding.UTF8.GetString(cd, p + 46, nameLen);
                int e = p + 46 + nameLen, eEnd = e + extraLen;
                while (e + 4 <= eEnd)
                {
                    int id = U16(cd, e), len = U16(cd, e + 2);
                    if (id == 0x0001)
                    {
                        int q = e + 4;
                        if (uncomp == 0xffffffff && q + 8 <= eEnd) { uncomp = U64(cd, q); q += 8; }
                        if (comp == 0xffffffff && q + 8 <= eEnd) { comp = U64(cd, q); q += 8; }
                        if (lho == 0xffffffff && q + 8 <= eEnd) lho = U64(cd, q);
                    }
                    e += 4 + len;
                }
                var lh = ReadAt(f, lho, 30);
                if (lh.Length < 30 || U32(lh, 0) != 0x04034b50) throw new OtaError("zip_local_header_invalid");
                long dataOffset = lho + 30 + U16(lh, 26) + U16(lh, 28);
                if (dataOffset + comp > size) throw new OtaError("zip_entry_out_of_range");
                entries.Add(new Entry { Name = name, Method = method, CompSize = comp, UncompSize = uncomp, DataOffset = dataOffset });
                p += 46 + nameLen + extraLen + commentLen;
            }
            return entries;
        }

        static string ReadText(FileStream f, Entry e)
        {
            const int limit = 64 * 1024;
            if (e.UncompSize > limit || e.CompSize > limit) throw new OtaError("zip_entry_too_large");
            var raw = ReadAt(f, e.DataOffset, (int)e.CompSize);
            if (e.Method == 0) return Encoding.UTF8.GetString(raw);
            if (e.Method != 8) throw new OtaError("zip_method_unsupported");
            using (var ds = new DeflateStream(new MemoryStream(raw), CompressionMode.Decompress))
            {
                var ms = new MemoryStream();
                var buf = new byte[8192];
                int n;
                while ((n = ds.Read(buf, 0, buf.Length)) > 0) { ms.Write(buf, 0, n); if (ms.Length > limit) throw new OtaError("zip_entry_too_large"); }
                return Encoding.UTF8.GetString(ms.ToArray());
            }
        }

        static readonly Regex HeaderRe = new Regex("^[A-Z_]+=[A-Za-z0-9+/=._-]*$");

        /// <summary>OTA zip を検査する。問題があれば OtaError（理由コード）</summary>
        public static OtaInfo Inspect(string file)
        {
            var fi = new FileInfo(file);
            if (!fi.Exists) throw new OtaError("file_missing");
            lock (Cache)
            {
                Cached c;
                if (Cache.TryGetValue(file, out c) && c.Mtime == fi.LastWriteTimeUtc && c.Size == fi.Length) return c.Info;
            }
            if (fi.Length > MaxBytes) throw new OtaError("ota_too_large");
            var info = new OtaInfo { Size = fi.Length };
            using (var f = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                var entries = ListZip(f, fi.Length);
                Func<string, Entry> get = n => entries.FirstOrDefault(x => x.Name == n);
                var payload = get("payload.bin");
                var props = get("payload_properties.txt");
                var meta = get("META-INF/com/android/metadata");
                if (payload == null) throw new OtaError("payload_missing");
                if (payload.Method != 0) throw new OtaError("payload_compressed");
                if (props == null) throw new OtaError("payload_properties_missing");
                if (meta == null) throw new OtaError("metadata_missing");
                info.Headers = ReadText(f, props).Split('\n').Select(s => s.Trim()).Where(s => s.Length > 0).ToArray();
                foreach (var h in info.Headers) if (!HeaderRe.IsMatch(h)) throw new OtaError("payload_properties_invalid");
                var m = new Dictionary<string, string>();
                foreach (var line in ReadText(f, meta).Split('\n'))
                {
                    int i = line.IndexOf('=');
                    if (i > 0) m[line.Substring(0, i).Trim()] = line.Substring(i + 1).Trim();
                }
                string v;
                if (!m.TryGetValue("ota-type", out v) || v != "AB") throw new OtaError("not_ab_ota");
                if (!m.TryGetValue("pre-device", out v) || v.Length == 0) throw new OtaError("pre_device_missing");
                info.PreDevice = v.Split(',');
                long ts;
                if (!m.TryGetValue("post-timestamp", out v) || !long.TryParse(v, out ts) || ts <= 0) throw new OtaError("post_timestamp_missing");
                info.PostTimestamp = ts;
                info.PreBuild = m.TryGetValue("pre-build", out v) && v.Length > 0 ? v.Split('|') : null; // 差分 OTA のときだけ
                info.PostBuild = m.TryGetValue("post-build", out v) ? v : "";
                info.PayloadOffset = payload.DataOffset;
                info.PayloadSize = payload.CompSize;
            }
            info.Sha256 = U.Sha256File(file);
            lock (Cache) Cache[file] = new Cached { Mtime = fi.LastWriteTimeUtc, Size = fi.Length, Info = info };
            return info;
        }
    }

    /// <summary>
    /// 段階配信と自動停止（F-S01, F-S02）。配信の対象は、対象グループが空か端末のグループが含まれ、
    /// sha256(releaseId:deviceId) から決まる 0〜99 の値が割合より小さく、自動停止していない端末。
    /// 結果が minSamples 件以上たまり、失敗の割合が failThreshold% 以上になったら止める。
    /// </summary>
    sealed class Rollout
    {
        static readonly HashSet<string> FailS = new HashSet<string> { "FAILED", "HASH_MISMATCH", "REJECTED", "ROLLED_BACK" };
        static readonly HashSet<string> DoneS = new HashSet<string> { "UPDATED", "APPLIED" };
        static readonly HashSet<string> ActiveS = new HashSet<string> { "DOWNLOADING", "APPLY_REQUESTED" };
        static readonly Regex GroupRe = new Regex("^[\\p{L}\\p{N}._ -]{1,32}$");
        static readonly Regex RelRe = new Regex("^[A-Za-z0-9._-]{1,64}$");

        readonly string file;
        readonly Dictionary<string, object> data;
        readonly object gate = new object();

        public Rollout(string file)
        {
            this.file = file;
            data = Json.ReadFile(file) ?? new Dictionary<string, object>();
            if (Json.Obj(data, "plans") == null) data["plans"] = new Dictionary<string, object>();
            if (Json.Obj(data, "outcomes") == null) data["outcomes"] = new Dictionary<string, object>();
        }

        Dictionary<string, object> Plans { get { return Json.Obj(data, "plans"); } }
        Dictionary<string, object> Outcomes { get { return Json.Obj(data, "outcomes"); } }

        void Save() { Json.WriteFile(file, data); }

        public static int Bucket(string deviceId, string releaseId)
        {
            var h = U.Sha256(Encoding.UTF8.GetBytes(releaseId + ":" + deviceId));
            return ((h[0] << 8) | h[1]) % 100;
        }

        public static bool ValidGroup(string g) { return GroupRe.IsMatch(g); }

        /// <summary>既定値を補った写し</summary>
        public Dictionary<string, object> Plan(string id)
        {
            lock (gate)
            {
                var p = new Dictionary<string, object> { { "percent", 100 }, { "groups", new object[0] }, { "failThreshold", 20 }, { "minSamples", 3 }, { "halted", false } };
                var cur = Json.Obj(Plans, id);
                if (cur != null) foreach (var kv in cur) p[kv.Key] = kv.Value;
                return p;
            }
        }

        static bool IsInt(object v, int lo, int hi, out int n)
        {
            double d = Json.ToNumber(v);
            n = 0;
            if (double.IsNaN(d) || d != Math.Floor(d) || d < lo || d > hi) return false;
            n = (int)d;
            return true;
        }

        /// <summary>配信の計画を変える。値は検査してから入れる。失敗なら理由</summary>
        public string SetPlan(string id, Dictionary<string, object> b, out Dictionary<string, object> plan)
        {
            lock (gate)
            {
                var p = Plan(id);
                plan = p;
                int n;
                if (b.ContainsKey("percent")) { if (!IsInt(b["percent"], 0, 100, out n)) return "bad_percent"; p["percent"] = n; }
                if (b.ContainsKey("groups"))
                {
                    var g = Json.Arr(b, "groups");
                    if (g == null || g.Length > 20 || !g.All(x => x is string && GroupRe.IsMatch((string)x))) return "bad_groups";
                    p["groups"] = g.Select(x => ((string)x).Trim()).Where(x => x.Length > 0).Distinct().Cast<object>().ToArray();
                }
                if (b.ContainsKey("failThreshold")) { if (!IsInt(b["failThreshold"], 1, 100, out n)) return "bad_threshold"; p["failThreshold"] = n; }
                if (b.ContainsKey("minSamples")) { if (!IsInt(b["minSamples"], 1, 10000, out n)) return "bad_min_samples"; p["minSamples"] = n; }
                Plans[id] = p;
                Save();
                return null;
            }
        }

        public void Resume(string id)
        {
            lock (gate)
            {
                var p = Plan(id);
                p["halted"] = false;
                p.Remove("haltReason");
                p.Remove("haltedAt");
                Plans[id] = p;
                // 再開の前の失敗は数え直さない（原因を直したので、新しい結果で判断する）
                var o = Json.Obj(Outcomes, id);
                if (o != null) Outcomes[id] = o.Where(kv => !FailS.Contains(kv.Value as string ?? "")).ToDictionary(kv => kv.Key, kv => kv.Value);
                Save();
            }
        }

        public bool Eligible(string releaseId, string deviceId, string group)
        {
            var p = Plan(releaseId);
            if (Json.True(p, "halted")) return false;
            var groups = (Json.Arr(p, "groups") ?? new object[0]).Cast<string>().ToList();
            if (groups.Count > 0 && !groups.Contains(group ?? "")) return false;
            return Bucket(deviceId, releaseId) < (int)Json.ToNumber(p["percent"]);
        }

        /// <summary>端末からの報告を記録し、自動停止を判断する。止めたら理由を返す</summary>
        public string Record(string releaseId, string deviceId, string status)
        {
            if (string.IsNullOrEmpty(releaseId) || !RelRe.IsMatch(releaseId)) return null;
            lock (gate)
            {
                var o = Json.Obj(Outcomes, releaseId);
                if (o == null) { o = new Dictionary<string, object>(); Outcomes[releaseId] = o; }
                o[deviceId] = status;
                string halted = null;
                var s = Stats(releaseId);
                var p = Plan(releaseId);
                int failed = (int)s["failed"], done = (int)s["done"];
                int th = (int)Json.ToNumber(p["failThreshold"]), min = (int)Json.ToNumber(p["minSamples"]);
                if (!Json.True(p, "halted") && failed + done >= min && failed * 100.0 / (failed + done) >= th)
                {
                    p["halted"] = true;
                    p["haltedAt"] = U.IsoNow();
                    p["haltReason"] = "失敗 " + failed + " 件 / 結果 " + (failed + done) + " 件（" + Math.Round(failed * 100.0 / (failed + done)) + "%）がしきい値 " + th + "% 以上";
                    Plans[releaseId] = p;
                    halted = (string)p["haltReason"];
                }
                Save();
                return halted;
            }
        }

        public string Outcome(string releaseId, string deviceId)
        {
            lock (gate) { var o = Json.Obj(Outcomes, releaseId); return o == null ? null : Json.Get(o, deviceId) as string; }
        }

        public Dictionary<string, object> Stats(string releaseId)
        {
            lock (gate)
            {
                var o = Json.Obj(Outcomes, releaseId) ?? new Dictionary<string, object>();
                var v = o.Values.Select(x => x as string ?? "").ToList();
                return new Dictionary<string, object> {
                    { "done", v.Count(DoneS.Contains) }, { "failed", v.Count(FailS.Contains) },
                    { "active", v.Count(ActiveS.Contains) }, { "total", v.Count },
                };
            }
        }
    }

    sealed class ImportError : Exception
    {
        public readonly int Status;
        public readonly string Reason;
        public ImportError(int status, string reason) : base(reason) { Status = status; Reason = reason; }
    }

    /// <summary>
    /// 管理画面からの OTA の取り込み（構築要件 C3）。32 MiB ずつ順に受け取り、途切れても受け取った位置から続けられる。
    /// 最後に全体の SHA-256 を製造者の公表値と照合し、検査に通ったら releases/ へ置いて releases.json に「無効」で登録する。
    /// 同時に 1 件まで。ID とファイル名はサーバが決め、利用者の入力をパスに使わない。
    /// </summary>
    sealed class Importer
    {
        public const int ChunkMax = 32 * 1024 * 1024;
        static readonly TimeSpan Stale = TimeSpan.FromHours(24);
        static readonly Regex IdRe = new Regex("^[A-Za-z0-9._-]{1,64}$");
        static readonly Regex CveRe = new Regex("^CVE-\\d{4}-\\d{4,}$");
        static readonly Regex Ctl = new Regex("[\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f\\u007f]");

        sealed class Session
        {
            public string Token, Part, Sha256, StartedAt;
            public long Size, Received;
            public DateTime Touched;
            public Dictionary<string, object> Meta;
        }

        readonly string dir, json, incoming;
        readonly object gate = new object();
        Session s;

        public Importer(string releasesDir, string releasesJson)
        {
            dir = releasesDir; json = releasesJson;
            incoming = Path.Combine(dir, ".incoming");
            Directory.CreateDirectory(incoming);
            foreach (var f in Directory.GetFiles(incoming)) File.Delete(f); // 前回の取り込みの残り
        }

        static string Text(object v, int max)
        {
            string t = v == null ? "" : (v as string ?? Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture));
            t = Ctl.Replace(t, "").Trim();
            return U.Cut(t, max);
        }

        public Dictionary<string, object> Status()
        {
            lock (gate)
            {
                if (s == null) return null;
                return new Dictionary<string, object> { { "token", s.Token }, { "id", s.Meta["id"] }, { "size", s.Size }, { "received", s.Received }, { "startedAt", s.StartedAt } };
            }
        }

        public Dictionary<string, object> Start(Dictionary<string, object> b, Func<IEnumerable<string>> existingIds)
        {
            lock (gate)
            {
                if (s != null && DateTime.UtcNow - s.Touched < Stale) throw new ImportError(409, "import_in_progress");
                if (s != null) { TryDelete(s.Part); s = null; }
                string id = Text(Json.Get(b, "id"), 64);
                if (!IdRe.IsMatch(id)) throw new ImportError(400, "invalid_id");
                if (existingIds().Contains(id)) throw new ImportError(409, "id_exists");
                string file = id + ".zip";
                if (File.Exists(Path.Combine(dir, file))) throw new ImportError(409, "file_exists");
                double size = Json.ToNumber(Json.Get(b, "size"));
                if (double.IsNaN(size) || size != Math.Floor(size) || size <= 0 || size > Ota.MaxBytes) throw new ImportError(400, "size_out_of_range");
                string sha = Json.Str(b, "sha256").ToLowerInvariant();
                if (!Regex.IsMatch(sha, "^[0-9a-f]{64}$")) throw new ImportError(400, "sha256_required"); // 製造者の公表値が必須
                string type = Json.Str(b, "type") == "feature" ? "feature" : "security";
                string sev = Json.Str(b, "severity");
                object severity = new[] { "low", "medium", "high", "critical" }.Contains(sev) ? sev : null;
                string title = Text(Json.Get(b, "title"), 120);
                if (title.Length == 0) throw new ImportError(400, "title_required");
                var cvesRaw = Json.Arr(b, "cves");
                IEnumerable<string> cveSrc = cvesRaw != null ? cvesRaw.Select(x => x as string ?? "") : Regex.Split(Json.Str(b, "cves"), "[\\s,]+");
                var cves = cveSrc.Select(c => Text(c, 40)).Where(c => CveRe.IsMatch(c)).Take(50).Cast<object>().ToArray();
                string notes = Text(Json.Get(b, "notes"), 2000);
                var i18n = new Dictionary<string, object> { { "ja", new Dictionary<string, object> { { "title", title }, { "notes", notes } } } };
                string titleEn = Text(Json.Get(b, "titleEn"), 120);
                if (titleEn.Length > 0) i18n["en"] = new Dictionary<string, object> { { "title", titleEn }, { "notes", Text(Json.Get(b, "notesEn"), 2000) } };
                var meta = new Dictionary<string, object> {
                    { "id", id }, { "file", file }, { "type", type }, { "severity", severity }, { "cves", cves },
                    { "title", title }, { "notes", notes }, { "i18n", i18n },
                };
                // 空き容量: OTA ＋ 1 GiB の余裕
                try
                {
                    var drive = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(dir)));
                    if (drive.AvailableFreeSpace < (long)size + 1024L * 1024 * 1024) throw new ImportError(507, "insufficient_storage");
                }
                catch (ArgumentException) { /* ネットワークのパスなどで調べられない */ }
                string token = U.Hex(U.Random(16));
                string part = Path.Combine(incoming, token + ".part");
                File.WriteAllBytes(part, new byte[0]);
                s = new Session { Token = token, Part = part, Size = (long)size, Sha256 = sha, Meta = meta, StartedAt = U.IsoNow(), Touched = DateTime.UtcNow };
                return Status();
            }
        }

        Session Get(string token)
        {
            if (s == null || s.Token != token) throw new ImportError(404, "no_such_import");
            return s;
        }

        public Dictionary<string, object> Chunk(string token, long offset, byte[] buf)
        {
            lock (gate)
            {
                var c = Get(token);
                if (offset != c.Received) throw new ImportError(409, "offset_mismatch"); // 続きの位置を返す
                if (buf.Length == 0 || buf.Length > ChunkMax) throw new ImportError(400, "bad_chunk");
                if (c.Received + buf.Length > c.Size) throw new ImportError(400, "too_much_data");
                using (var f = new FileStream(c.Part, FileMode.Append, FileAccess.Write)) f.Write(buf, 0, buf.Length);
                c.Received += buf.Length;
                c.Touched = DateTime.UtcNow;
                return Status();
            }
        }

        /// <summary>照合と検査。releases.json への追記は呼び出し側の register で行う</summary>
        public Dictionary<string, object> Finish(string token, Action<Dictionary<string, object>> register)
        {
            Session c;
            lock (gate)
            {
                c = Get(token);
                if (c.Received != c.Size) throw new ImportError(409, "incomplete");
            }
            string got = U.Sha256File(c.Part);
            if (got != c.Sha256) { Cancel(token); throw new ImportError(422, "sha256_mismatch"); }
            string dest = Path.Combine(dir, (string)c.Meta["file"]);
            lock (gate)
            {
                if (File.Exists(dest)) { TryDelete(c.Part); s = null; throw new ImportError(409, "file_exists"); }
                File.Move(c.Part, dest);
            }
            OtaInfo info;
            try { info = Ota.Inspect(dest); }
            catch (OtaError e)
            {
                TryDelete(dest);
                lock (gate) s = null;
                throw new ImportError(422, Regex.IsMatch(e.Message, "^[a-z0-9_]+$") ? e.Message : "invalid_ota");
            }
            var rec = new Dictionary<string, object>(c.Meta);
            rec["enabled"] = false;
            rec["importedAt"] = U.IsoNow();
            rec["sha256"] = got;
            register(rec);
            lock (gate) s = null;
            return new Dictionary<string, object> {
                { "id", c.Meta["id"] }, { "size", c.Size }, { "sha256", got }, { "postTimestamp", info.PostTimestamp },
                { "preDevice", info.PreDevice }, { "postBuild", info.PostBuild },
            };
        }

        public void Cancel(string token)
        {
            lock (gate)
            {
                var c = Get(token);
                TryDelete(c.Part);
                s = null;
            }
        }

        static void TryDelete(string f) { try { if (File.Exists(f)) File.Delete(f); } catch (IOException) { } }
    }
}
