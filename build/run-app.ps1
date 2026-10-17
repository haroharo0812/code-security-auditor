<#
.SYNOPSIS
    アプリをビルドして起動します。

.DESCRIPTION
    Visual Studio を使わずに動作を確認したいときに使います。
    データベースがまだ無い場合は build\setup-database.ps1 を先に実行してください。

.PARAMETER Configuration
    Debug（既定）または Release。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File build\run-app.ps1
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Debug'
)

$ErrorActionPreference = 'Stop'

$repositoryRoot = Split-Path -Parent $PSScriptRoot
$project = Join-Path $repositoryRoot 'src\CodeSecAudit.App\CodeSecAudit.App.csproj'

Write-Host "ビルド中 ($Configuration)…"
& dotnet build $project -c $Configuration --nologo -v q
if ($LASTEXITCODE -ne 0) {
    throw "ビルドに失敗しました（終了コード $LASTEXITCODE）。"
}

$exe = Join-Path $repositoryRoot "src\CodeSecAudit.App\bin\$Configuration\net10.0-windows\CodeSecAudit.App.exe"
if (-not (Test-Path $exe)) {
    throw "実行ファイルが見つかりません: $exe"
}

Write-Host "起動します: $exe"
Start-Process -FilePath $exe
