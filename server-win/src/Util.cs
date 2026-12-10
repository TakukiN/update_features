// 共通の小物: JSON、時刻、乱数、16 進、ファイルの安全な書き込み
// .NET Framework 4.8 に同梱の部品だけを使う（System.Web.Extensions の JavaScriptSerializer）。C# 5 の文法で書く。
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace Fota
{
    /// <summary>JSON の値は Dictionary&lt;string, object&gt; / object[] / string / 数 / bool / null で扱う</summary>
    static class Json
    {
        static JavaScriptSerializer New()
        {
            var s = new JavaScriptSerializer();
            s.MaxJsonLength = int.MaxValue;
            s.RecursionLimit = 64;
            return s;
        }

        public static string Write(object v) { return New().Serialize(v); }

        /// <summary>オブジェクトとして読む。オブジェクトでなければ例外</summary>
        public static Dictionary<string, object> ReadObject(string text)
        {
            var o = New().DeserializeObject(string.IsNullOrEmpty(text) ? "{}" : text) as Dictionary<string, object>;
            if (o == null) throw new FormatException("not_object");
            return o;
        }

        public static Dictionary<string, object> ReadFile(string path)
        {
            try { return ReadObject(File.ReadAllText(path, Encoding.UTF8)); }
            catch (FileNotFoundException) { return null; }
            catch (DirectoryNotFoundException) { return null; }
        }

        /// <summary>一時ファイルに書いてから置き換える（書き込み中の停電で壊さない）</summary>
        public static void WriteFile(string path, object v)
        {
            string tmp = path + ".tmp";
            File.WriteAllText(tmp, Write(v), new UTF8Encoding(false));
            if (File.Exists(path)) File.Replace(tmp, path, null);
            else File.Move(tmp, path);
        }

        public static object Get(Dictionary<string, object> o, string k)
        {
            object v;
            return o != null && o.TryGetValue(k, out v) ? v : null;
        }

        public static string Str(Dictionary<string, object> o, string k)
        {
            var v = Get(o, k) as string;
            return v ?? "";
        }

        public static Dictionary<string, object> Obj(Dictionary<string, object> o, string k)
        {
            return Get(o, k) as Dictionary<string, object>;
        }

        public static object[] Arr(Dictionary<string, object> o, string k)
        {
            var v = Get(o, k);
            var a = v as object[];
            if (a != null) return a;
            var l = v as ArrayList;
            return l != null ? l.ToArray() : null;
        }

        public static bool IsNumber(object v)
        {
            return v is int || v is long || v is decimal || v is double;
        }

        /// <summary>数として読む。数でなければ null</summary>
        public static double? Num(object v)
        {
            if (v is int) return (int)v;
            if (v is long) return (long)v;
            if (v is decimal) return (double)(decimal)v;
            if (v is double) return (double)v;
            return null;
        }

        /// <summary>JavaScript の Number(x) に近い変換（文字列の数も受ける）。変換できなければ NaN</summary>
        public static double ToNumber(object v)
        {
            var n = Num(v);
            if (n.HasValue) return n.Value;
            var s = v as string;
            double d;
            if (s != null && double.TryParse(s.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out d)) return d;
            if (v is bool) return (bool)v ? 1 : 0;
            return double.NaN;
        }

        public static bool True(Dictionary<string, object> o, string k)
        {
            var v = Get(o, k);
            return v is bool && (bool)v;
        }
    }

    static class U
    {
        static readonly RandomNumberGenerator Rng = RandomNumberGenerator.Create();

        public static byte[] Random(int n)
        {
            var b = new byte[n];
            lock (Rng) Rng.GetBytes(b);
            return b;
        }

        public static string Hex(byte[] b)
        {
            var sb = new StringBuilder(b.Length * 2);
            foreach (var x in b) sb.Append(x.ToString("x2"));
            return sb.ToString();
        }

        public static string B64Url(byte[] b)
        {
            return Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        public static byte[] Sha256(byte[] b)
        {
            using (var h = SHA256.Create()) return h.ComputeHash(b);
        }

        public static string Sha256Hex(byte[] b) { return Hex(Sha256(b)); }

        public static string Sha256File(string path)
        {
            using (var h = SHA256.Create())
            using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20, FileOptions.SequentialScan))
                return Hex(h.ComputeHash(f));
        }

        public static long NowMs() { return (long)(DateTime.UtcNow - Epoch).TotalMilliseconds; }

        public static readonly DateTime Epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        public static string Iso(DateTime t) { return t.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture); }

        public static string IsoNow() { return Iso(DateTime.UtcNow); }

        public static DateTime? ParseIso(string s)
        {
            DateTime t;
            if (DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out t)) return t;
            return null;
        }

        /// <summary>長さに依らず同じ時間で比べる</summary>
        public static bool FixedEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int d = 0;
            for (int i = 0; i < a.Length; i++) d |= a[i] ^ b[i];
            return d == 0;
        }

        // C0・DEL・C1 の制御文字と、行区切りに使われる U+2028/U+2029
        static readonly Regex Control = new Regex("[\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029]", RegexOptions.Compiled);

        /// <summary>ログや表示に入れる値を無害にする。null は null のまま。200 文字まで</summary>
        public static string Clean(object v)
        {
            if (v == null) return null;
            var s = v as string ?? Json.Write(v);
            s = Control.Replace(s, "");
            return s.Length > 200 ? s.Substring(0, 200) : s;
        }

        public static string Cut(string s, int max)
        {
            if (s == null) return "";
            return s.Length > max ? s.Substring(0, max) : s;
        }

        public static string Html(string s)
        {
            if (s == null) return "";
            return s.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;").Replace("'", "&#39;");
        }
    }
}
