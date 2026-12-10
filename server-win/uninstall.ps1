# FOTA サーバのサービスとファイアウォールの規則を外す（管理者の PowerShell で実行）。data と証明書は消さない。
$ErrorActionPreference = 'Stop'
$svc = 'FotaServer'
if (Get-Service $svc -ErrorAction SilentlyContinue) {
  Stop-Service $svc -ErrorAction SilentlyContinue
  & sc.exe delete $svc | Out-Null
}
Get-NetFirewallRule -DisplayName 'FOTA Server*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
Write-Output 'サービスとファイアウォールの規則を外した。data フォルダと証明書ストアのサーバ証明書は残してある'
