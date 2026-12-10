# FOTA サーバを Windows サービスとして登録する（管理者の PowerShell で実行）。
#
#   .\install.ps1 -DeviceNetwork 192.168.10.0/24            端末のネットワークからだけ 8765/TCP を許可
#   .\install.ps1 -DeviceNetwork 192.168.10.0/24 -HardenTls  OS 全体でも TLS 1.0/1.1 と CBC の暗号スイートを止める（再起動が要る）
#
# 前提: build.ps1 でビルド済み、new-certs.ps1 -Store LocalMachine で証明書を作成済み、config.json の bind を LAN 側のアドレスにしてある。
# サービスは専用の仮想アカウント（NT SERVICE\FotaServer）で動かし、必要な場所にだけ権限を与える。
param(
  [Parameter(Mandatory = $true)][string[]]$DeviceNetwork,
  [string[]]$AdminAddress = @(),
  [switch]$HardenTls
)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw '管理者の PowerShell で実行する' }

$exe = Join-Path $here 'bin\FotaServer.exe'
if (-not (Test-Path $exe)) { throw '先に build.ps1 でビルドする' }
$cfg = Get-Content (Join-Path $here 'config.json') -Raw -Encoding UTF8 | ConvertFrom-Json
if (-not $cfg.certificate.thumbprint -or $cfg.certificate.store -ne 'LocalMachine') { throw '先に new-certs.ps1 -Store LocalMachine で証明書を作る' }
$svc = 'FotaServer'
$account = "NT SERVICE\$svc"

# ---- サービスの登録 ----
if (Get-Service $svc -ErrorAction SilentlyContinue) { throw "サービス $svc はすでにある（作り直すなら uninstall.ps1）" }
New-Service -Name $svc -BinaryPathName "`"$exe`" service" -DisplayName 'FOTA Server' -StartupType Automatic `
  -Description '端末の OS 更新を配る FOTA サーバ（Windows 標準機能のみ）' | Out-Null
& sc.exe config $svc obj= $account | Out-Null
& sc.exe failure $svc reset= 86400 actions= restart/60000/restart/60000// | Out-Null   # 落ちたら 1 分後に再起動（2 回まで）

# ---- 権限: data と releases は書ける、ほかは読むだけ ----
foreach ($d in 'data', 'releases') { New-Item -ItemType Directory -Force (Join-Path $here $d) | Out-Null }
& icacls (Join-Path $here 'data') /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "${account}:(OI)(CI)M" | Out-Null
& icacls (Join-Path $here 'releases') /grant "${account}:(OI)(CI)M" | Out-Null
$rj = Join-Path $here 'releases.json'
if (-not (Test-Path $rj)) { [System.IO.File]::WriteAllText($rj, "{ `"releases`": [] }`n", (New-Object System.Text.UTF8Encoding $false)) }
& icacls $rj /grant "${account}:M" | Out-Null
& icacls $here /grant "${account}:(OI)(CI)RX" | Out-Null

# ---- サーバ証明書の秘密鍵を、このサービスだけに読ませる ----
$cert = Get-Item "Cert:\LocalMachine\My\$($cfg.certificate.thumbprint)"
$key = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($cert)
$keyFile = Join-Path $env:ProgramData "Microsoft\Crypto\Keys\$($key.Key.UniqueName)"
if (-not (Test-Path $keyFile)) { throw "秘密鍵のファイルが見つからない: $keyFile" }
& icacls $keyFile /grant "${account}:R" | Out-Null

# ---- ファイアウォール: 端末のネットワーク（と管理者の PC）からだけ ----
$port = [int]$cfg.port
Get-NetFirewallRule -DisplayName 'FOTA Server*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'FOTA Server (devices)' -Direction Inbound -Action Allow -Protocol TCP -LocalPort $port `
  -RemoteAddress ($DeviceNetwork + $AdminAddress) -Program $exe -Profile Domain, Private | Out-Null

# ---- 任意: OS 全体の TLS を固くする ----
if ($HardenTls) {
  foreach ($v in 'TLS 1.0', 'TLS 1.1') {
    $k = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$v\Server"
    New-Item -Force $k | Out-Null
    New-ItemProperty $k -Name Enabled -Value 0 -PropertyType DWord -Force | Out-Null
    New-ItemProperty $k -Name DisabledByDefault -Value 1 -PropertyType DWord -Force | Out-Null
  }
  Get-TlsCipherSuite | Where-Object { $_.Name -match '_CBC_' } | ForEach-Object { Disable-TlsCipherSuite -Name $_.Name }
  Write-Output 'OS 全体で TLS 1.0/1.1 と CBC の暗号スイートを止めた。反映には Windows の再起動が要る'
}

Start-Service $svc
Start-Sleep -Seconds 2
Get-Service $svc | Format-Table -AutoSize Name, Status, StartType
Write-Output "https://$($cfg.bind):$port/ で待ち受け。管理者パスワードが未設定なら: bin\FotaServer.exe set-password"
