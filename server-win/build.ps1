# FOTA サーバ（Windows 版）をビルドする。Windows に同梱の C# コンパイラ（.NET Framework 4.8 の csc.exe）だけを使う。
#
#   powershell -ExecutionPolicy Bypass -File build.ps1            利用者のビルド
#   powershell -ExecutionPolicy Bypass -File build.ps1 -Publish   製造者: 配布するソースの SHA-256 を SOURCE-SHA256.txt に書く
#
# ソース（src\*.cs と public\*）の SHA-256 を exe に埋め込む。SOURCE-SHA256.txt（製造者の配布物の値）と違えば
# 「変更あり」として、自己試験と管理画面に表示する。改行の違い（CRLF / LF）は同じ内容として扱う。
param([switch]$Publish)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot

$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { throw ".NET Framework 4.8 の csc.exe が無い: $csc" }
$rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
if ($rel -lt 528040) { throw ".NET Framework 4.8 以降が要る（Release $rel）。Windows Update を当てる" }

# ---- ソースの SHA-256 ----
$files = @(Get-ChildItem (Join-Path $here 'src') -Filter *.cs) + @(Get-ChildItem (Join-Path $here 'public') -File) |
  Sort-Object { $_.FullName.Substring($here.Length).Replace('\', '/').ToLowerInvariant() }
$sha = [System.Security.Cryptography.SHA256]::Create()
$sb = New-Object System.Text.StringBuilder
foreach ($f in $files) {
  $rel = $f.FullName.Substring($here.Length + 1).Replace('\', '/')
  $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
  $text = [System.Text.Encoding]::UTF8.GetString($bytes).Replace("`r`n", "`n")
  $h = ($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($text)) | ForEach-Object { $_.ToString('x2') }) -join ''
  [void]$sb.Append("$h  $rel`n")
}
$manifest = $sb.ToString()
$sourceSha = ($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($manifest)) | ForEach-Object { $_.ToString('x2') }) -join ''

$official = Join-Path $here 'SOURCE-SHA256.txt'
if ($Publish) {
  [System.IO.File]::WriteAllText($official, "$sourceSha`n`n$manifest", (New-Object System.Text.UTF8Encoding $false))
  Write-Output "SOURCE-SHA256.txt を書いた: $sourceSha"
}
$modified = $true
if (Test-Path $official) { $modified = ((Get-Content $official -TotalCount 1).Trim() -ne $sourceSha) }

$product = Get-Content (Join-Path $here 'product.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$version = $product.version
if ($version -notmatch '^[0-9A-Za-z.+-]{1,32}$') { throw "product.json の version が不正: $version" }

$obj = Join-Path $here 'obj'
New-Item -ItemType Directory -Force $obj, (Join-Path $here 'bin') | Out-Null
$builtAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$info = @"
// ビルドのたびに build.ps1 が作る。手で直さない
namespace Fota {
    static class BuildInfo {
        public const string Version = "$version";
        public const string SourceSha256 = "$sourceSha";
        public static readonly bool Modified = $(if ($modified) { 'true' } else { 'false' });
        public const string BuiltAt = "$builtAt";
    }
}
"@
[System.IO.File]::WriteAllText((Join-Path $obj 'BuildInfo.g.cs'), $info, (New-Object System.Text.UTF8Encoding $false))

$fw = Split-Path $csc
$refs = 'System.dll', 'System.Core.dll', 'System.Web.Extensions.dll', 'System.ServiceProcess.dll', 'System.Management.dll', 'System.Numerics.dll' |
  ForEach-Object { "/reference:" + (Join-Path $fw $_) }
$src = @(Get-ChildItem (Join-Path $here 'src') -Filter *.cs | ForEach-Object FullName) + (Join-Path $obj 'BuildInfo.g.cs')
$out = Join-Path $here 'bin\FotaServer.exe'
& $csc /nologo /target:exe /platform:anycpu /optimize+ /warn:4 /warnaserror+ /utf8output "/out:$out" @refs @src
if ($LASTEXITCODE -ne 0) { throw "csc がエラーで終わった ($LASTEXITCODE)" }

Write-Output "built $out"
Write-Output "version $version  source sha256 $sourceSha  $(if ($modified) { '（変更あり: SOURCE-SHA256.txt と一致しない）' } else { '（製造者の配布物と一致）' })"
