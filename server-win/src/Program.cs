// FOTA サーバ（Windows 版）の入口。設定の読み込み、証明書、Windows サービス、管理者パスワードの設定。
//
//   FotaServer.exe                       コンソールで動かす（Ctrl+C で止める）
//   FotaServer.exe service               Windows サービスとして動く（install.ps1 が登録する）
//   FotaServer.exe set-password          管理者パスワードを設定する（入力は画面に出さない）
//   FotaServer.exe generate-password F   試験用: 乱数のパスワードを作り、ファイル F にだけ書く
//   FotaServer.exe version               版とソースの SHA-256 を表示する
//
// 環境変数（試験用）: FOTA_HOME FOTA_DATA_DIR FOTA_CONFIG FOTA_RELEASES FOTA_PORT FOTA_BIND
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.ServiceProcess;
using System.Text;
using System.Threading;

namespace Fota
{
    sealed class Config
    {
        public string BaseDir, PublicDir, DataDir, ReleasesJson, ReleasesDir, Bind, MinTls, CertificateSource, CaKeyWhere;
        public int Port, MaxConnections, MaxConnectionsPerIp, MaxRequestsPerSocket, MaxHeaderBytes, IdleTimeoutMs;
        public double RatePerSec, Burst;
        public bool CaKeyOnline;
        public X509Certificate2 Certificate;
        public Dictionary<string, object> Product;

        static string Env(string k) { var v = Environment.GetEnvironmentVariable(k); return string.IsNullOrEmpty(v) ? null : v; }

        public static Config Load()
        {
            var c = new Config();
            string exeDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
            c.BaseDir = Env("FOTA_HOME") ?? (File.Exists(Path.Combine(exeDir, "config.json")) ? exeDir : Path.GetDirectoryName(exeDir));
            c.PublicDir = Path.Combine(c.BaseDir, "public");
            c.DataDir = Env("FOTA_DATA_DIR") ?? Path.Combine(c.BaseDir, "data");
            c.ReleasesJson = Env("FOTA_RELEASES") ?? Path.Combine(c.BaseDir, "releases.json");
            c.ReleasesDir = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(c.ReleasesJson)), "releases");
            var j = Json.ReadFile(Env("FOTA_CONFIG") ?? Path.Combine(c.BaseDir, "config.json"));
            if (j == null) throw new InvalidOperationException("config.json が無い");
            c.Product = Json.ReadFile(Path.Combine(c.BaseDir, "product.json")) ?? new Dictionary<string, object>();
            c.Bind = Env("FOTA_BIND") ?? Json.Str(j, "bind");
            c.Port = (int)Json.ToNumber(Env("FOTA_PORT") ?? Json.Get(j, "port"));
            var tls = Json.Obj(j, "tls");
            c.MinTls = Json.Str(tls, "minVersion");
            if (c.MinTls != "TLSv1.2" && c.MinTls != "TLSv1.3") throw new InvalidOperationException("tls.minVersion は TLSv1.2 か TLSv1.3");
            var l = Json.Obj(j, "limits");
            Func<string, double> L = k => Json.ToNumber(Json.Get(l, k));
            c.RatePerSec = L("ratePerSec"); c.Burst = L("burst");
            c.MaxConnections = (int)L("maxConnections"); c.MaxConnectionsPerIp = (int)L("maxConnectionsPerIp");
            c.MaxRequestsPerSocket = (int)L("maxRequestsPerSocket"); c.MaxHeaderBytes = (int)L("maxHeaderBytes"); c.IdleTimeoutMs = (int)L("idleTimeoutMs");
            Pki.LoadInto(c, Json.Obj(j, "certificate"));
            return c;
        }

        public SslProtocols Protocols
        {
            // SslProtocols.Tls13 は .NET Framework 4.8 で 12288
            get { return MinTls == "TLSv1.3" ? (SslProtocols)12288 : SslProtocols.Tls12 | (SslProtocols)12288; }
        }
    }

    /// <summary>
    /// サーバ証明書を読む。既定は Windows の証明書ストア（構築スクリプトが New-SelfSignedCertificate で作る。秘密鍵は CNG が保護）。
    /// config.json に certificate.thumbprint が無ければ、移行用に data/pki/server.crt と server.key（PEM）を読む。
    /// </summary>
    static class Pki
    {
        public static void LoadInto(Config c, Dictionary<string, object> certCfg)
        {
            string thumb = Json.Str(certCfg, "thumbprint").Replace(" ", "").ToUpperInvariant();
            if (thumb.Length > 0)
            {
                var loc = Json.Str(certCfg, "store") == "CurrentUser" ? StoreLocation.CurrentUser : StoreLocation.LocalMachine;
                using (var st = new X509Store(StoreName.My, loc))
                {
                    st.Open(OpenFlags.ReadOnly);
                    var found = st.Certificates.Find(X509FindType.FindByThumbprint, thumb, false);
                    if (found.Count != 1 || !found[0].HasPrivateKey) throw new InvalidOperationException("証明書ストアにサーバ証明書（秘密鍵つき）が無い: " + loc + "\\My " + thumb);
                    c.Certificate = found[0];
                    c.CertificateSource = "証明書ストア " + loc + "\\My";
                    // 発行元の CA の秘密鍵が同じストアに残っていないか
                    var ca = st.Certificates.Find(X509FindType.FindBySubjectDistinguishedName, c.Certificate.Issuer, false);
                    c.CaKeyOnline = ca.Cast<X509Certificate2>().Any(x => x.HasPrivateKey && x.Thumbprint != c.Certificate.Thumbprint);
                    c.CaKeyWhere = "CA の秘密鍵が " + loc + "\\My にある";
                }
                return;
            }
            string pki = Path.Combine(c.DataDir, "pki");
            var cert = new X509Certificate2(Pem(File.ReadAllText(Path.Combine(pki, "server.crt")), "CERTIFICATE"));
            var d = EcPrivateKeyD(Pem(File.ReadAllText(Path.Combine(pki, "server.key")), "PRIVATE KEY"));
            var q = cert.GetPublicKey();
            if (q.Length != 65 || q[0] != 4) throw new InvalidOperationException("server.crt は P-256 の証明書であること");
            var qx = new byte[32]; var qy = new byte[32];
            Buffer.BlockCopy(q, 1, qx, 0, 32); Buffer.BlockCopy(q, 33, qy, 0, 32);
            using (var ec = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, D = d, Q = new ECPoint { X = qx, Y = qy } }))
            {
                // Schannel は一時的な鍵を使えないので、PFX を経由して鍵の入れ物に入れる（パスワードはその場の乱数）
                string pw = U.Hex(U.Random(16));
                var pfx = cert.CopyWithPrivateKey(ec).Export(X509ContentType.Pfx, pw);
                c.Certificate = new X509Certificate2(pfx, pw, X509KeyStorageFlags.UserKeySet);
                Array.Clear(pfx, 0, pfx.Length);
            }
            Array.Clear(d, 0, d.Length);
            c.CertificateSource = "PEM（" + pki + "）";
            c.CaKeyOnline = File.Exists(Path.Combine(pki, "ca.key"));
            c.CaKeyWhere = Path.Combine(pki, "ca.key") + " がある";
        }

        public static byte[] Pem(string text, string label)
        {
            string b = "-----BEGIN " + label + "-----", e = "-----END " + label + "-----";
            int i = text.IndexOf(b), k = text.IndexOf(e);
            if (i < 0 || k < i) throw new InvalidOperationException("PEM に " + label + " が無い");
            i += b.Length;
            return Convert.FromBase64String(new string(text.Substring(i, k - i).Where(ch => !char.IsWhiteSpace(ch)).ToArray()));
        }

        /// <summary>PKCS#8 の P-256 秘密鍵から D（32 バイト）を取り出す。形は ECPrivateKey { INTEGER 1, OCTET STRING(32) d, ... }</summary>
        static byte[] EcPrivateKeyD(byte[] p8)
        {
            // id-ecPublicKey と prime256v1 の OID が入っていることを確かめる
            byte[] ecOid = { 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
            byte[] p256 = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
            if (Find(p8, ecOid, 0) < 0 || Find(p8, p256, 0) < 0) throw new InvalidOperationException("server.key は P-256 の PKCS#8 であること");
            int at = Find(p8, new byte[] { 0x02, 0x01, 0x01, 0x04, 0x20 }, 0);
            if (at < 0 || at + 5 + 32 > p8.Length) throw new InvalidOperationException("server.key を読めない");
            var d = new byte[32];
            Buffer.BlockCopy(p8, at + 5, d, 0, 32);
            return d;
        }

        static int Find(byte[] hay, byte[] needle, int from)
        {
            for (int i = from; i + needle.Length <= hay.Length; i++)
            {
                int k = 0;
                while (k < needle.Length && hay[i + k] == needle[k]) k++;
                if (k == needle.Length) return i;
            }
            return -1;
        }
    }

    sealed class Host
    {
        public App App;
        HttpServer server;

        public void Start()
        {
            var cfg = Config.Load();
            App = new App(cfg);
            IPAddress bind;
            if (!IPAddress.TryParse(cfg.Bind == "localhost" ? "127.0.0.1" : cfg.Bind, out bind)) throw new InvalidOperationException("bind は IP アドレスで書く");
            server = new HttpServer(new HttpServer.Options {
                Bind = bind, Port = cfg.Port, Certificate = cfg.Certificate, Protocols = cfg.Protocols,
                MaxConnections = cfg.MaxConnections, MaxConnectionsPerIp = cfg.MaxConnectionsPerIp,
                MaxRequestsPerSocket = cfg.MaxRequestsPerSocket, MaxHeaderBytes = cfg.MaxHeaderBytes, IdleTimeoutMs = cfg.IdleTimeoutMs,
            }, App.Handle, App.Log);
            server.Start();
            App.Log.Event("server_started", SecurityLog.F("version", BuildInfo.Version, "bind", cfg.Bind, "port", server.BoundPort.ToString(), "source", BuildInfo.SourceSha256.Substring(0, 16)), true);
            Console.WriteLine("FOTA server " + BuildInfo.Version + " (Windows) listening on https://" + cfg.Bind + ":" + server.BoundPort + "/");
            if (!App.Admin.Configured()) Console.WriteLine("管理者のパスワードが未設定: FotaServer.exe set-password を実行するまで管理機能は使えない");
            if (BuildInfo.Modified) Console.WriteLine("注意: ソースが製造者の配布物と一致しない（変更あり）");
        }

        public void Stop()
        {
            if (server != null) server.Stop();
            if (App != null) App.Log.Event("server_stopped", null, true);
        }
    }

    sealed class FotaService : ServiceBase
    {
        readonly Host host = new Host();
        public FotaService() { ServiceName = "FotaServer"; CanStop = true; CanShutdown = true; }
        protected override void OnStart(string[] args) { host.Start(); }
        protected override void OnStop() { host.Stop(); }
        protected override void OnShutdown() { host.Stop(); }
    }

    static class Program
    {
        static int Main(string[] args)
        {
            try { Console.OutputEncoding = new UTF8Encoding(false); } catch (IOException) { } // サービスにはコンソールが無い
            string cmd = args.Length > 0 ? args[0] : "run";
            try
            {
                switch (cmd)
                {
                    case "service":
                        ServiceBase.Run(new FotaService());
                        return 0;
                    case "version":
                        Console.WriteLine("FOTA server " + BuildInfo.Version + "\nsource sha256 " + BuildInfo.SourceSha256 + "\nmodified " + BuildInfo.Modified + "\nbuilt " + BuildInfo.BuiltAt);
                        return 0;
                    case "set-password":
                        return SetPassword(null);
                    case "generate-password":
                        if (args.Length < 2) { Console.Error.WriteLine("usage: FotaServer.exe generate-password <file>"); return 2; }
                        return SetPassword(args[1]);
                    case "run":
                        var host = new Host();
                        host.Start();
                        var quit = new ManualResetEvent(false);
                        Console.CancelKeyPress += (s, e) => { e.Cancel = true; quit.Set(); };
                        quit.WaitOne();
                        host.Stop();
                        return 0;
                    default:
                        Console.Error.WriteLine("usage: FotaServer.exe [run|service|set-password|generate-password <file>|version]");
                        return 2;
                }
            }
            catch (Exception e)
            {
                Console.Error.WriteLine("起動できない: " + e.Message);
                return 1;
            }
        }

        static string ReadHidden(string prompt)
        {
            Console.Write(prompt);
            var sb = new StringBuilder();
            while (true)
            {
                var k = Console.ReadKey(true);
                if (k.Key == ConsoleKey.Enter) break;
                if (k.Key == ConsoleKey.Backspace) { if (sb.Length > 0) sb.Length--; continue; }
                if (!char.IsControl(k.KeyChar)) sb.Append(k.KeyChar);
            }
            Console.WriteLine();
            return sb.ToString();
        }

        /// <param name="genFile">試験用。乱数のパスワードを作ってこのファイルにだけ書く</param>
        static int SetPassword(string genFile)
        {
            string pw;
            if (genFile != null)
            {
                pw = U.B64Url(U.Random(18));
                File.WriteAllText(genFile, pw + "\n", new UTF8Encoding(false));
            }
            else
            {
                pw = ReadHidden("新しい管理者パスワード（12 文字以上）: ");
                if (ReadHidden("もう一度: ") != pw) { Console.Error.WriteLine("一致しない"); return 1; }
            }
            string bad = AdminAuth.CheckPolicy(pw);
            if (bad != null)
            {
                var why = new Dictionary<string, string> {
                    { "too_short", "12 文字以上にする" }, { "too_long", "256 文字以下にする" },
                    { "too_common", "よく使われるパスワードの一覧に入っている。推測されにくいものにする" },
                    { "repetitive", "同じ文字の繰り返しは使えない" },
                };
                string msg;
                Console.Error.WriteLine("このパスワードは使えない: " + (why.TryGetValue(bad, out msg) ? msg : bad) + "（何も保存していない）");
                return 1;
            }
            var cfgDir = Environment.GetEnvironmentVariable("FOTA_DATA_DIR");
            string exeDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
            string home = Environment.GetEnvironmentVariable("FOTA_HOME") ?? (File.Exists(Path.Combine(exeDir, "config.json")) ? exeDir : Path.GetDirectoryName(exeDir));
            string data = string.IsNullOrEmpty(cfgDir) ? Path.Combine(home, "data") : cfgDir;
            Directory.CreateDirectory(data);
            new AdminAuth(Path.Combine(data, "admin.json")).Save(AdminAuth.HashPassword(pw));
            new SecurityLog(Path.Combine(data, "security.log"), true).Event("admin_password_set", SecurityLog.F("by", Environment.UserName), true);
            Console.WriteLine("管理者パスワードを設定した（動いているサーバは再起動すると確実に反映される）");
            return 0;
        }
    }
}
