# FOTA サーバ（Windows 版）— ビルドと構築の手順

Windows に最初から入っている部品（.NET Framework 4.8、TLS の Schannel、暗号の CNG、証明書ストア）だけで動く FOTA サーバです。
追加でインストールするソフトはありません。土台の脆弱性は **Windows Update** で直ります。サーバ自身のコードの修正は、製造者がソースで提供し、利用者がビルドし直します。

## 必要なもの

- Windows 10 1903 以降／Windows 11／Windows Server 2022 以降（TLS 1.3 は Windows 11・Server 2022 以降。それ以前は TLS 1.2）
- .NET Framework 4.8 以降（Windows Update で入る。`build.ps1` が確かめる）
- 管理者の PowerShell（証明書の作成とサービスの登録のとき）

## 1. ビルド

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

`bin\FotaServer.exe` ができます。使うのは OS 同梱の `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe` だけです。
ソース（`src\*.cs` と `public\*`）の SHA-256 が exe に入り、製造者の配布物の値（`SOURCE-SHA256.txt`）と違えば、
自己試験と管理画面に「変更あり」と出ます。ソースを変えた場合のサポートの範囲は製造者に確かめてください。

## 2. 証明書を作る（管理者の PowerShell）

```powershell
.\new-certs.ps1 -San 192.168.10.5,fota.example.local -CaPfx E:\offline\fota-ca.pfx
```

- `-San` は端末がサーバに使うアドレス（IP か名前）。
- CA の秘密鍵は `-CaPfx` にパスワード付きで書き出し、証明書ストアからは消します。**USB メモリなどに移してオフラインで保管**してください。
- `ca\fota-ca.pem` を端末に渡します（端末はこの CA だけを信頼します）。
- サーバ証明書の期限は 397 日です。毎年、保管していた CA で更新します: `.\new-certs.ps1 -San ... -CaPfx E:\offline\fota-ca.pfx -Renew`

## 3. 設定

`config.json` の `bind` を、端末のネットワーク側のアドレスにします（既定の `127.0.0.1` は自分の PC からしかつながりません）。`port` の既定は 8765 です。

## 4. 管理者パスワードとサービスの登録（管理者の PowerShell）

```powershell
.\bin\FotaServer.exe set-password
.\install.ps1 -DeviceNetwork 192.168.10.0/24 -AdminAddress 192.168.20.15
```

- サービス `FotaServer` を仮想アカウント `NT SERVICE\FotaServer` で登録し、`data`・`releases` にだけ書き込みを許します。
- ファイアウォールは、端末のネットワークと管理者の PC からだけ `port` を開けます。
- `-HardenTls` を付けると、OS 全体でも TLS 1.0/1.1 と CBC の暗号スイートを止めます（再起動が要る。同じ PC のほかのソフトにも効きます）。

外すとき: `.\uninstall.ps1`（data と証明書は残ります）。

## 5. 動作の確認

ブラウザで `https://<bind>:<port>/login` を開き、管理画面の「自己試験」を見ます。FAIL が 0 で、WARN が事業判断の TODO だけになれば構築は完了です。
自己試験は Windows Update の最終適用日（45 日を超えると WARN）、.NET の版、OS の TLS 設定、証明書の期限、CA の鍵がサーバに残っていないかも確かめます。

## 運用で守ること

- **Windows Update を止めない。** オフラインの網では WSUS か更新プログラムの媒体で毎月持ち込みます。
- サーバ自身の修正版が出たら、`Stop-Service FotaServer` で止めてから（動いている間は exe を上書きできない）ソースを入れ替えて `build.ps1` を実行し、サービスを起動し直します（`data` はそのまま引き継げます）。
- 管理者パスワードを共有しない。CA の PFX をサーバに置かない。サーバを公開の網へ出さない。

## Node.js 版からの移行

`data` フォルダ（端末の登録・管理者パスワード・PKI）と `releases.json`・`releases\` はそのまま使えます。
`config.json` に `certificate` が無い間は、移行用に `data\pki\server.crt`・`server.key`（PEM）を読みます。端末側の CA を変えずに切り替えられます。
