$pidFile = Join-Path $PSScriptRoot 'server.pid'
if (-not (Test-Path $pidFile)) { Write-Output 'not running'; exit 0 }
$id = Get-Content $pidFile
try { Stop-Process -Id $id -ErrorAction Stop; Write-Output "stopped PID $id" } catch { Write-Output "PID $id not found" }
Remove-Item $pidFile
