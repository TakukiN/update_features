# FOTA サーバを切り離して起動し、PID を server.pid に書く。
# 端末からは adb reverse で 127.0.0.1:8765 を PC へ転送して使う。
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$port = 8765
$pidFile = Join-Path $here 'server.pid'

if (Test-Path $pidFile) {
  $old = Get-Content $pidFile
  if (Get-Process -Id $old -ErrorAction SilentlyContinue) { Write-Output "already running (PID $old)"; exit 0 }
}
if (-not (Test-Path (Join-Path $here 'data\pki\server.crt'))) {
  Write-Output '証明書が無い: node tools\gen-certs.mjs を先に実行する'; exit 1
}

$p = Start-Process -FilePath 'node' -ArgumentList "`"$here\server.mjs`"" -WorkingDirectory $here `
  -WindowStyle Hidden -PassThru `
  -RedirectStandardOutput (Join-Path $here 'stdout.log') -RedirectStandardError (Join-Path $here 'stderr.log')
Set-Content -Path $pidFile -Value $p.Id -Encoding ascii

$ok = $false
for ($i = 0; $i -lt 20; $i++) {
  Start-Sleep -Milliseconds 300
  & node "$here\tools\health.mjs" $port
  if ($LASTEXITCODE -eq 0) { $ok = $true; break }
}
if (-not $ok) { Write-Output 'health check failed (stderr.log を確認)'; exit 1 }
Write-Output "FOTA server running (PID $($p.Id)) https://127.0.0.1:$port/"

# 端末が複数あるときは、先に $env:ANDROID_SERIAL で指定しておく
$ErrorActionPreference = 'Continue'
try { adb reverse tcp:$port tcp:$port 2>$null | Out-Null } catch { }
if ($LASTEXITCODE -eq 0) { Write-Output "adb reverse tcp:$port -> PC:$port" }
else { Write-Output "端末が見つからないため adb reverse は張っていない。繋いだら: adb reverse tcp:$port tcp:$port" }
