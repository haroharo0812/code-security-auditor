<#
.SYNOPSIS
    デスクトップに起動用ショートカットを作成します。

.DESCRIPTION
    必要ならビルドしてから、実行ファイルを指すショートカット（.lnk）をデスクトップに置きます。
    すでに同名のショートカットがある場合は上書きします。

.PARAMETER Configuration
    Release（既定）または Debug。

.PARAMETER Name
    ショートカットの名前（拡張子なし）。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File build\create-shortcut.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File build\create-shortcut.ps1 -Configuration Debug
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    [string]$Name = 'コードセキュリティ検証'
)

$ErrorActionPreference = 'Stop'

# param の既定値では $PSScriptRoot が入らない環境があるため、本文で決める
$repositoryRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$project = Join-Path $repositoryRoot 'src\CodeSecAudit.App\CodeSecAudit.App.csproj'
$exe = Join-Path $repositoryRoot "src\CodeSecAudit.App\bin\$Configuration\net10.0-windows\CodeSecAudit.App.exe"

if (-not (Test-Path $exe)) {
    Write-Host "実行ファイルが無いのでビルドします（$Configuration）…"
    & dotnet build $project -c $Configuration --nologo -v q
    if ($LASTEXITCODE -ne 0) {
        throw "ビルドに失敗しました（終了コード $LASTEXITCODE）。"
    }
}

if (-not (Test-Path $exe)) {
    throw "実行ファイルが見つかりません: $exe"
}

# OneDrive にリダイレクトされている場合もあるので、既知のフォルダーから求める
$desktop = [Environment]::GetFolderPath('Desktop')
$linkPath = Join-Path $desktop "$Name.lnk"

$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($linkPath)
$shortcut.TargetPath = $exe
$shortcut.WorkingDirectory = Split-Path -Parent $exe
$shortcut.IconLocation = "$exe,0"
$shortcut.Description = 'C# WinForms + SQL Server のプログラムを最新のセキュリティトレンドで検証し、担保レポートと AI 修正指示を作ります。'
$shortcut.WindowStyle = 1
$shortcut.Save()

[System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell) | Out-Null

Write-Host ''
Write-Host "ショートカットを作成しました。" -ForegroundColor Green
Write-Host "  場所        : $linkPath"
Write-Host "  起動する対象: $exe"
Write-Host ''
Write-Host 'データベースがまだの場合は、先に build\setup-database.ps1 を実行してください。'
