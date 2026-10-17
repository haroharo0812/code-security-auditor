<#
.SYNOPSIS
    インストーラー（package\CodeSecAudit_Setup_v<版>.exe）を作ります。

.DESCRIPTION
    1. アプリを .NET ランタイム同梱（self-contained・win-x64）で発行する
    2. db\01_schema.sql・README・利用手順書と一緒に payload.zip へ詰める
    3. payload に秘密情報や開発機の設定が混ざっていないかを確かめる（見つかったら止める）
    4. .NET Framework 4.8 のセットアップ本体（installer\setup）に payload.zip を埋め込んでビルドする

    出力の package\ と obj\setup\ は git の管理外です。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File installer\build-setup.ps1
#>
[CmdletBinding()]
param(
    [string]$Version = '1.0.0'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$work = Join-Path $root 'obj\setup'
$publish = Join-Path $work 'publish'
$stage = Join-Path $work 'payload'
$zip = Join-Path $work 'payload.zip'
$package = Join-Path $root 'package'

Write-Host '[1/4] アプリを発行しています（.NET ランタイム同梱）…'
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item -ItemType Directory -Force $publish, $stage, $package | Out-Null
& dotnet publish (Join-Path $root 'src\CodeSecAudit.App\CodeSecAudit.App.csproj') -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=false -p:DebugType=none -p:GenerateDocumentationFile=false -o $publish --nologo -v q
if ($LASTEXITCODE -ne 0) { throw "発行に失敗しました（終了コード $LASTEXITCODE）。" }

Write-Host '[2/4] 配布物を詰めています…'
Copy-Item "$publish\*" $stage -Recurse
New-Item -ItemType Directory -Force (Join-Path $stage 'db'), (Join-Path $stage 'docs') | Out-Null
Copy-Item (Join-Path $root 'db\01_schema.sql') (Join-Path $stage 'db')
Copy-Item (Join-Path $root 'README.md') $stage
Copy-Item (Join-Path $root 'docs\利用手順書.md') (Join-Path $stage 'docs')

Write-Host '[3/4] 秘密情報・開発機の設定が混ざっていないか確かめています…'
$forbidden = Get-ChildItem $stage -Recurse -File | Where-Object { $_.Name -match '\.(pfx|pem|key|snk|user)$|^\.env' }
if ($forbidden) { throw "配布物に入れてはいけないファイルがあります: $($forbidden.Name -join ', ')" }
$textFiles = Get-ChildItem $stage -Recurse -File -Include *.json, *.config, *.md, *.sql, *.txt, *.xml
$patterns = @(
    'Password\s*=\s*[^;"\s$][^;"]{2,}',       # 接続文字列のパスワード
    'ghp_[A-Za-z0-9]{20,}', 'AKIA[0-9A-Z]{16}', '[A-Za-z0-9_~.\-]{3}8Q~[A-Za-z0-9_~.\-]{20,}',
    '-----BEGIN [A-Z ]*PRIVATE KEY-----',
    'NVD_API_KEY\s*[=:]\s*[0-9a-f\-]{20,}'
)
foreach ($file in $textFiles) {
    $text = Get-Content $file.FullName -Raw -Encoding UTF8
    foreach ($pattern in $patterns) {
        if ($text -match $pattern) { throw "秘密情報らしい文字列があります: $($file.FullName)（$pattern）" }
    }
}
# 接続文字列は Windows 認証の既定値だけ（JSON として読めることも確かめる）
$settings = Get-Content (Join-Path $stage 'appsettings.json') -Raw -Encoding UTF8
$json = ($settings -split "`n" | Where-Object { $_ -notmatch '^\s*//' }) -join "`n" | ConvertFrom-Json
if ($json.ConnectionStrings.CodeSecAudit -notmatch 'Trusted_Connection=True') { throw 'appsettings.json の接続文字列が Windows 認証ではありません。' }
Compress-Archive -Path "$stage\*" -DestinationPath $zip -CompressionLevel Optimal

Write-Host '[4/4] セットアップをビルドしています…'
$setupProject = Join-Path $root 'installer\setup\CodeSecAudit.Setup.csproj'
& dotnet build $setupProject -c Release --nologo -v q "-p:PayloadPath=$zip" "-p:Version=$Version"
if ($LASTEXITCODE -ne 0) { throw "セットアップのビルドに失敗しました（終了コード $LASTEXITCODE）。" }
$built = Join-Path $root 'installer\setup\bin\Release\net48\CodeSecAudit_Setup.exe'
$output = Join-Path $package "CodeSecAudit_Setup_v$Version.exe"
Copy-Item $built $output -Force

$hash = (Get-FileHash $output -Algorithm SHA256).Hash
$size = (Get-Item $output).Length / 1MB
Write-Host ''
Write-Host ("作成しました: {0}（{1:N1} MB）" -f $output, $size) -ForegroundColor Green
Write-Host "SHA-256: $hash"
Set-Content -Path "$output.sha256" -Value "$hash  $(Split-Path -Leaf $output)" -Encoding ASCII
