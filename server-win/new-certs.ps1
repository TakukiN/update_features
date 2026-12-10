# FOTA サーバの CA とサーバ証明書を、Windows の標準機能（New-SelfSignedCertificate・証明書ストア・CNG）で作る。
#
#   新しく作る:  .\new-certs.ps1 -San 192.168.10.5,fota.example.local -CaPfx D:\offline\fota-ca.pfx
#   毎年の更新:  .\new-certs.ps1 -San 192.168.10.5,fota.example.local -CaPfx D:\offline\fota-ca.pfx -Renew
#
#   -Store LocalMachine（既定。サービスとして動かすとき。管理者で実行）/ CurrentUser（試験用）
#
# 作るもの:
#   CA（10 年、P-256）       … 秘密鍵ごと -CaPfx（パスワードで保護）へ書き出し、証明書ストアからは消す。オフラインで保管する
#   サーバ証明書（397 日、P-256、SAN に -San の値）… 証明書ストアに置く。秘密鍵はエクスポート不可（CNG が保護）
#   ca\fota-ca.pem            … 端末に渡す CA（端末はこの CA だけを信頼する）
#   config.json の certificate … サーバ証明書の拇印
# 更新（-Renew）では、保管していた CA でサーバ証明書だけを作り直す。端末の CA は変わらない。
param(
  [Parameter(Mandatory = $true)][string[]]$San,
  [Parameter(Mandatory = $true)][string]$CaPfx,
  [ValidateSet('LocalMachine', 'CurrentUser')][string]$Store = 'LocalMachine',
  [switch]$Renew,
  [string]$Organization = 'FOTA',
  [SecureString]$CaPassword  # 省略時は入力を求める（画面に出さない）
)
$ErrorActionPreference = 'Stop'
if ($Store -eq 'LocalMachine') {
  $me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'LocalMachine のストアに作るには管理者の PowerShell で実行する（試験だけなら -Store CurrentUser）'
  }
}
$here = $PSScriptRoot
$san = @($San | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if (-not $san.Count) { throw '-San にサーバのアドレス（端末が使う IP または名前）を入れる' }

$ext = ($san | ForEach-Object {
  $ip = $null
  if ([System.Net.IPAddress]::TryParse($_, [ref]$ip)) { "IPAddress=$_" } else { "DNS=$_" }
}) -join '&'

$pw = if ($CaPassword) { $CaPassword } else { Read-Host -AsSecureString 'CA の PFX のパスワード（オフライン保管用。12 文字以上）' }
if ((New-Object System.Net.NetworkCredential('', $pw)).Password.Length -lt 12) { throw 'パスワードは 12 文字以上' }

$myStore = "Cert:\$Store\My"
if ($Renew) {
  if (-not (Test-Path $CaPfx)) { throw "CA の PFX が無い: $CaPfx" }
  $ca = Import-PfxCertificate -FilePath $CaPfx -CertStoreLocation $myStore -Password $pw -Exportable:$false
} else {
  if (Test-Path $CaPfx) { throw "すでに CA の PFX がある（更新なら -Renew）: $CaPfx" }
  $ca = New-SelfSignedCertificate -Subject "CN=FOTA Root CA, O=$Organization" -KeyAlgorithm ECDSA_nistP256 -HashAlgorithm SHA256 `
    -KeyUsage CertSign, CRLSign, DigitalSignature -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(10) `
    -TextExtension @('2.5.29.19={critical}{text}ca=true&pathlength=0') -CertStoreLocation $myStore
}

try {
  $srv = New-SelfSignedCertificate -Subject "CN=$($san[0]), O=$Organization" -Signer $ca -KeyAlgorithm ECDSA_nistP256 -HashAlgorithm SHA256 `
    -KeyUsage DigitalSignature -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(397) `
    -TextExtension @("2.5.29.17={text}$ext", '2.5.29.37={text}1.3.6.1.5.5.7.3.1', '2.5.29.19={critical}{text}ca=false') `
    -CertStoreLocation $myStore

  # 端末に渡す CA（PEM）
  New-Item -ItemType Directory -Force (Join-Path $here 'ca') | Out-Null
  $pem = "-----BEGIN CERTIFICATE-----`n" + [Convert]::ToBase64String($ca.RawData, 'InsertLineBreaks').Replace("`r`n", "`n") + "`n-----END CERTIFICATE-----`n"
  [System.IO.File]::WriteAllText((Join-Path $here 'ca\fota-ca.pem'), $pem, (New-Object System.Text.UTF8Encoding $false))

  if (-not $Renew) {
    Export-PfxCertificate -Cert $ca -FilePath $CaPfx -Password $pw -CryptoAlgorithmOption AES256_SHA256 | Out-Null
  }
} finally {
  # CA の秘密鍵はサーバに残さない
  Remove-Item -Path (Join-Path $myStore $ca.Thumbprint) -DeleteKey -ErrorAction SilentlyContinue
}

# config.json にサーバ証明書の拇印を書く
$cfgFile = Join-Path $here 'config.json'
$cfg = Get-Content $cfgFile -Raw -Encoding UTF8 | ConvertFrom-Json
$old = if ($cfg.certificate) { [string]$cfg.certificate.thumbprint } else { '' }
$cfg | Add-Member -NotePropertyName certificate -NotePropertyValue ([pscustomobject]@{ store = $Store; thumbprint = $srv.Thumbprint }) -Force
[System.IO.File]::WriteAllText($cfgFile, ($cfg | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding $false))
# 古いサーバ証明書は消す（サーバを再起動するまで使われているので、先に新しい拇印を書いてから）
if ($old -and $old -ne $srv.Thumbprint -and (Test-Path (Join-Path $myStore $old))) {
  Remove-Item -Path (Join-Path $myStore $old) -DeleteKey
  Write-Output "古いサーバ証明書を消した: $old"
}

$fp = ([System.Security.Cryptography.SHA256]::Create().ComputeHash($ca.RawData) | ForEach-Object { $_.ToString('x2') }) -join ':'
Write-Output "CA      : $($ca.Subject)  SHA-256 $fp"
Write-Output "server  : $($srv.Subject)  SAN $($san -join ', ')  期限 $($srv.NotAfter.ToString('yyyy-MM-dd'))  拇印 $($srv.Thumbprint)（$myStore）"
Write-Output "端末に渡す CA: $(Join-Path $here 'ca\fota-ca.pem')"
if (-not $Renew) { Write-Output "CA の PFX: $CaPfx  ← サーバから外し、オフラインで保管する（毎年の更新で使う）" }
Write-Output '動いているサーバは再起動すると新しい証明書を使う'
