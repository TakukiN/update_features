// 土台（Windows と .NET Framework）の点検。サーバの安全は Windows Update に依存するので、自己試験で見えるようにする。
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Management;
using Microsoft.Win32;

namespace Fota
{
    static class Platform
    {
        const int UpdateWarnDays = 45; // 月例の更新を 1 回取りこぼすと超える

        static object Reg(string key, string name)
        {
            using (var k = Registry.LocalMachine.OpenSubKey(key))
                return k == null ? null : k.GetValue(name);
        }

        /// <summary>[要件 ID, 判定, 題名, 詳細] の並び</summary>
        public static List<string[]> Checks()
        {
            var o = new List<string[]>();
            // OS の版
            string nt = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
            string product = Convert.ToString(Reg(nt, "ProductName")), disp = Convert.ToString(Reg(nt, "DisplayVersion"));
            string build = Convert.ToString(Reg(nt, "CurrentBuild")), ubr = Convert.ToString(Reg(nt, "UBR"));
            int b;
            int.TryParse(build, out b);
            // ProductName は Windows 11 でも "Windows 10" と書かれていることがあるので、ビルド番号も出す
            o.Add(new[] { "REQ-FOTA-S04", "INFO", "Windows の版", product + " " + disp + "（ビルド " + build + "." + ubr + (b >= 22000 ? "、Windows 11 / Server 2022 以降" : "") + "）" });
            // .NET Framework
            var rel = Reg("SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full", "Release");
            int r = rel is int ? (int)rel : 0;
            o.Add(new[] { "REQ-FOTA-S04", r >= 528040 ? "PASS" : "FAIL", ".NET Framework 4.8 以降（Windows Update で更新される）", "Release " + r });
            // 最後に更新プログラムを入れた日
            try
            {
                DateTime last = DateTime.MinValue;
                string lastId = "";
                using (var s = new ManagementObjectSearcher("SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering"))
                    foreach (ManagementObject m in s.Get())
                    {
                        DateTime t;
                        string v = Convert.ToString(m["InstalledOn"]);
                        if (DateTime.TryParse(v, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out t) || DateTime.TryParse(v, out t))
                            if (t > last) { last = t; lastId = Convert.ToString(m["HotFixID"]); }
                    }
                if (last == DateTime.MinValue) o.Add(new[] { "REQ-FOTA-S04", "WARN", "Windows Update の適用", "更新プログラムの記録を読めない" });
                else
                {
                    int days = (int)(DateTime.Now - last).TotalDays;
                    o.Add(new[] { "REQ-FOTA-S04", days <= UpdateWarnDays ? "PASS" : "WARN", "Windows Update の適用（" + UpdateWarnDays + " 日以内）",
                        "最後の適用 " + last.ToString("yyyy-MM-dd") + "（" + lastId + "、" + days + " 日前）" + (days > UpdateWarnDays ? "。TLS・暗号の修正が入っていない可能性がある" : "") });
                }
            }
            catch (Exception e)
            {
                o.Add(new[] { "REQ-FOTA-S04", "WARN", "Windows Update の適用", "確かめられない（" + e.GetType().Name + "）" });
            }
            // OS 全体の TLS の設定（古い版はアプリ側でも受けないが、OS でも止めておく）
            foreach (var v in new[] { "TLS 1.0", "TLS 1.1" })
            {
                var en = Reg("SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\" + v + "\\Server", "Enabled");
                bool off = en is int && (int)en == 0;
                o.Add(new[] { "REQ-FOTA-B01", off ? "PASS" : "INFO", "OS 全体で " + v + " を無効化", off ? "無効" : "OS の既定のまま（このサーバは " + v + " を受けない。構築スクリプトで OS でも無効にできる）" });
            }
            return o;
        }
    }
}
