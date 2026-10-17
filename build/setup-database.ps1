<#
.SYNOPSIS
    CodeSecAuditDb（コードセキュリティ検証システムのデータベース）を作成します。

.DESCRIPTION
    db\01_schema.sql を sqlcmd で実行し、テーブルを作ります。「すでにある場合は作らない」書き方なので、何度実行しても安全です。
    検証ルール・トレンドの取得元・設定の初期データは、アプリの初回起動時に自動で入ります（同梱の BuiltInCatalog）。

    ファイルは BOM 無し UTF-8 で保存されているため、必ず -f 65001 を付けて実行します。

.PARAMETER Server
    接続先。既定は localhost\SQLEXPRESS。

.PARAMETER Database
    作成するデータベース名。既定は CodeSecAuditDb。テスト用に別名を作るときに使います。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File build\setup-database.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File build\setup-database.ps1 -Database CodeSecAuditDb_Test
#>
[CmdletBinding()]
param(
    [string]$Server = 'localhost\SQLEXPRESS',
    [string]$Database = 'CodeSecAuditDb'
)

$ErrorActionPreference = 'Stop'

$repositoryRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$script = Join-Path $repositoryRoot 'db\01_schema.sql'
if (-not (Test-Path $script)) {
    throw "スクリプトが見つかりません: $script"
}

if (-not (Get-Command sqlcmd -ErrorAction SilentlyContinue)) {
    throw 'sqlcmd が見つかりません。SQL Server Command Line Utilities（または SSMS）を入れてください。'
}

Write-Host "接続先       : $Server"
Write-Host "データベース : $Database"
Write-Host ''

$target = $script
$temporary = $null
if ($Database -ne 'CodeSecAuditDb') {
    # 別名のデータベースを作る場合は、スクリプト内の名前を置き換えてから流す
    $temporary = [System.IO.Path]::GetTempFileName() + '.sql'
    $text = [System.IO.File]::ReadAllText($script).Replace('CodeSecAuditDb', $Database)
    [System.IO.File]::WriteAllText($temporary, $text, (New-Object System.Text.UTF8Encoding $false))
    $target = $temporary
}

try {
    & sqlcmd -S $Server -E -f 65001 -b -i $target
    if ($LASTEXITCODE -ne 0) {
        throw "スクリプトの実行に失敗しました（終了コード $LASTEXITCODE）"
    }
}
finally {
    if ($temporary) { Remove-Item $temporary -ErrorAction SilentlyContinue }
}

Write-Host ''
Write-Host '作成された表:'
& sqlcmd -S $Server -d $Database -E -f 65001 -h -1 -W -Q "SET NOCOUNT ON; SELECT name FROM sys.tables ORDER BY name;"

Write-Host ''
Write-Host '完了しました。アプリを起動すると、初期の検証ルール・取得元・設定が自動で入ります。' -ForegroundColor Green
Write-Host '起動: powershell -ExecutionPolicy Bypass -File build\run-app.ps1'
