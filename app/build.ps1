# Gradle を使わず SDK の道具だけで APK を作り、platform 鍵で署名する。
#   出力: out\fota-client.apk
#
# 署名鍵（-KeyDir）は Git 管理の外に置く（REQ-FOTA-C44）。
# AOSP 公開のテスト鍵で署名した場合は、最後に警告を出す（出荷してはいけない）。
param(
  [string]$Sdk = "$env:LOCALAPPDATA\Android\Sdk",
  [string]$BuildTools = '35.0.0',
  [string]$Platform = 'android-36',
  [string]$KeyDir = $(if ($env:FOTA_KEY_DIR) { $env:FOTA_KEY_DIR } else { "$env:USERPROFILE\fota-keys" })
)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$bt = Join-Path $Sdk "build-tools\$BuildTools"
$androidJar = Join-Path $Sdk "platforms\$Platform\android.jar"
$out = Join-Path $here 'out'
$AOSP_TEST_PLATFORM_SHA256 = 'c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8'

if (-not (Test-Path "$here\assets\fota-ca.pem")) { throw 'assets\fota-ca.pem が無い: server で node tools\gen-certs.mjs を実行する' }
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Force "$out\stubs", "$out\classes", "$out\dex" | Out-Null

function Invoke-Step($name, [scriptblock]$block) {
  Write-Output "== $name"
  & $block
  if ($LASTEXITCODE -ne 0) { throw "$name failed ($LASTEXITCODE)" }
}

Invoke-Step 'SBOM' { & node "$here\tools\gen-sbom.mjs" $BuildTools $Platform }

Invoke-Step 'icons' { & node "$here\tools\gen-icons.mjs" }
New-Item -ItemType Directory -Force "$out\gen" | Out-Null
Invoke-Step 'aapt2 compile' { & "$bt\aapt2.exe" compile --dir "$here\res" -o "$out\res.zip" }
Invoke-Step 'aapt2 link' {
  # R.java（文言・アイコンの ID）を out\gen に作る
  & "$bt\aapt2.exe" link -o "$out\unsigned.apk" -I $androidJar --manifest "$here\AndroidManifest.xml" `
    -A "$here\assets" --min-sdk-version 31 --target-sdk-version 36 --java "$out\gen" "$out\res.zip"
}

$stubSrc = @(Get-ChildItem -Recurse "$here\stubs" -Filter *.java | ForEach-Object FullName)
Invoke-Step 'javac stubs' {
  & javac -encoding UTF-8 -source 8 -target 8 -nowarn -bootclasspath $androidJar -d "$out\stubs" @stubSrc
}

$src = @(Get-ChildItem -Recurse "$here\src", "$out\gen" -Filter *.java | ForEach-Object FullName)
Invoke-Step 'javac app' {
  # java.* は JDK 側（ラムダ用の LambdaMetafactory を含む）、android.* は android.jar から取る。ラムダは d8 が脱糖する
  & javac -encoding UTF-8 --release 8 -Xlint:all -Xlint:-options -cp "$out\stubs;$androidJar" -d "$out\classes" @src
}

$classFiles = @(Get-ChildItem -Recurse "$out\classes" -Filter *.class | ForEach-Object FullName)
Invoke-Step 'd8' {
  & "$bt\d8.bat" --release --min-api 31 --lib $androidJar --classpath "$out\stubs" --output "$out\dex" @classFiles
}

Write-Output '== add classes.dex'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::Open("$out\unsigned.apk", 'Update')
[System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, "$out\dex\classes.dex", 'classes.dex') | Out-Null
$zip.Dispose()

Invoke-Step 'zipalign' { & "$bt\zipalign.exe" -f -p 4 "$out\unsigned.apk" "$out\aligned.apk" }

Invoke-Step 'apksigner sign (platform key)' {
  & "$bt\apksigner.bat" sign --key "$KeyDir\platform.pk8" --cert "$KeyDir\platform.x509.pem" `
    --out "$out\fota-client.apk" "$out\aligned.apk"
}
Invoke-Step 'apksigner verify' { & "$bt\apksigner.bat" verify "$out\fota-client.apk" }
$certs = & "$bt\apksigner.bat" verify --print-certs "$out\fota-client.apk" | Out-String
Write-Output "OK: $out\fota-client.apk"
if ($certs -match $AOSP_TEST_PLATFORM_SHA256) {
  Write-Output 'WARN: AOSP 公開のテスト用 platform 鍵で署名した。試作専用で、出荷してはいけない（REQ-FOTA-C44 / P01）'
}
