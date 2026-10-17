# コードセキュリティ検証（CodeSecAudit）

AI が作ったものを含む **C# WinForms + SQL Server のプログラム**を、
**最新のセキュリティトレンドに基づくルール**で検証し、

- セキュリティ確認結果レポート（HTML / Markdown）
- **セキュリティ担保報告書**（ビルド後の EXE / DLL の SHA-256 付き・承認欄つき）
- **AI 修正指示ファイル**（Claude Code / GitHub Copilot などにそのまま渡せる Markdown）

を作る Windows フォーム アプリです。

- C# / .NET 10 / Windows フォーム
- SQL Server 2022 Express（`CodeSecAuditDb`、23 表）
- テスト 546 件（`dotnet test`。本物の SQL Server と本物の `dotnet build` を使う通しのテストを含む）
- 参考にしたプログラム: `Desktop\Calude\source-tutorial-generator`（ソース解析・公式からの定義取り込み・タブで進む画面の作り）

## なぜ作ったか

AI で作ったプログラムは「セキュリティ上問題無いか」を問われます。
しかもセキュリティの傾向は変わり続けるので、作った時点のチェックリストでは足りません。
このアプリは、**信頼できる発行者の最新データを取り込んで検証方式（ルール）を見直し**、
そのルールでソース・ビルド・成果物・依存パッケージを調べ、
「どの基準で・何を・どこまで確かめたか」を担保報告書として残します。

## 対応している言語・データベース・OS

| 対象 | 検査 | 仕様の最新化 |
| --- | --- | --- |
| C# | ソース（コメント・文字列・補間・生文字列を見分ける）とビルド時の解析 | dotnet/csharplang の版の一覧で新しい C# を検知し「言語仕様の確認」の見直し案を出す |
| .NET の API | セキュリティ上の理由で廃止された API（SYSLIB）の使用 | .NET の廃止 API の一覧から、セキュリティ関連の新しい SYSLIB を検出ルールに足す案を出す |
| SQL Server（T-SQL） | 動的 SQL・xp_cmdshell・危険なサーバー機能・権限・弱いハッシュ・mssql.conf・接続文字列 | 各 RDBMS のサポート期限の一覧（endoflife.date）で新しい版を検知 |
| Oracle Database（PL/SQL） | EXECUTE IMMEDIATE / DBMS_SQL の連結・DBA / ANY 権限・ネットワーク ACL・DBMS_CRYPTO の弱い方式・sqlnet.ora・TCPS でない接続 | 同上 |
| PostgreSQL | EXECUTE の連結・COPY PROGRAM・信頼されない言語・SUPERUSER・SECURITY DEFINER と search_path・pg_hba.conf・postgresql.conf・SSL Mode | 同上 |
| MySQL / MariaDB | PREPARE の連結・LOAD DATA LOCAL / INTO OUTFILE・過剰な権限・UDF・DEFINER=root・my.cnf・AllowPublicKeyRetrieval | 同上 |
| SQLite | 拡張機能の読み込み | 同上 |
| IBM Db2 | 動的 SQL の連結・管理権限の付与 | 同上 |
| 稼働環境（Windows / Windows Server / RHEL 系 / Ubuntu / Debian / SLES / Amazon Linux） | サポート期限・最新パッチ・NVD の CVE（KEV に載れば緊急）・OS ごとの確認ポイント（TLS・SMBv1・Defender・BitLocker・SSH・SELinux など） | endoflife.date と NVD CVE API 2.0 から差分で取り込む |
| コンテナー・Windows 固有 | DB の管理者パスワードの直書き・認証なし起動・イメージの版の未固定／requireAdministrator・DPAPI のマシン単位・HKLM への書き込み | － |

## 進め方（① → ⑦）

| タブ | やること |
| --- | --- |
| ① トレンドの取り込み | 11 の取得元から最新情報を取得し（STEP 1）、ルールの見直し案から反映するものを選ぶ（STEP 2） |
| ② 検証ルールの定義 | ルールの確認・編集・追加（その場でフォルダーに当てて試せる）、判定基準の設定、変更履歴 |
| ③ 検証の実行 | ソース → セキュリティ解析を有効にしたビルド → ビルド成果物 → 依存パッケージ の順に検証 |
| ④ 検証結果 | 指摘の確認。誤検知・リスク受容は理由と承認者と期限を付けて例外に（判定がその場で変わる） |
| ⑤ レポート・AI 修正指示 | 確認結果レポート・担保報告書・AI 修正指示を書き出す（ファイルの SHA-256 を記録） |
| ⑥ 履歴と例外 | 過去の検証との比較（新規・解消）、登録済みの例外の一覧と取り消し |
| ⑦ 稼働環境 | 動かす OS・DB・.NET の版とバージョンを登録（フォルダーから DB を見つけて候補に）、サポート期限・CVE の照合結果、OS・DB の確認ポイントの結果を記録 |

**AI で直す流れ**: ③ 検証 → ⑤ AI 修正指示を書き出す → AI に渡して直させる → 差分を確認 → ③ 再検証 → 合格したら ⑤ 担保報告書 → 承認

## トレンドの取得元（どれも HTTPS・認証不要・2026-10-17 に取得を確認）

| 取得元 | 発行者 | 使い方 |
| --- | --- | --- |
| Known Exploited Vulnerabilities（KEV） | 米国 CISA | 直近 1 年に実際に悪用された脆弱性の CWE を数え、上位の CWE のルールを重くする案を出す |
| CWE Top 25（2025） | MITRE | 順位が上位の CWE のルールを重くする案を出す |
| OWASP Top 10:2025 | OWASP Foundation | 各分類に対応する CWE から、ルールの分類を最新に合わせる |
| .NET コード分析のセキュリティ規則 | Microsoft（dotnet/docs） | 公式の CA ルール 94 件のうち、まだ個別ルールが無いものを追加する案を出す |
| .NET のリリースとサポート期限 | Microsoft | 対象プログラムのフレームワークがサポート切れ（間近）かを判定する |
| NuGet 既知の脆弱性フィード | nuget.org / GitHub Advisory Database | 依存パッケージ（推移的な依存も含む）の脆弱性を照合する（取り込んで保存し、検証時は通信しない） |
| Security-Focused Guide for AI Code Assistant Instructions | OpenSSF | 更新を検知し、AI 生成コード向けのルールの見直しを促す |
| OS・RDBMS・ランタイムのサポート期限と最新版 | endoflife.date（各ベンダーの公式発表を集約、MIT） | 18 製品のサイクル・サポート終了日・最新バージョン（SQL Server は GDR の最新も）。稼働環境の照合と SQL 方言の新しい版の検知 |
| NVD CVE API 2.0 | 米国 NIST | ⑦ に登録した製品の CVE だけを CPE で差分取り込み（初回は全件、OS は直近 365 日）。KEV に載る CVE は「実際に悪用」の印。API キーは環境変数 `NVD_API_KEY`（任意・保存しない） |
| C# の言語バージョンの歴史 | Microsoft（dotnet/csharplang） | 新しい C# の版と機能を検知 |
| .NET の廃止 API（SYSLIB）の一覧 | Microsoft（dotnet/docs） | セキュリティ関連の廃止 API を検出ルールに足す |

**ルールを変えるのは STEP 2 で人が選んだ案だけ**です。変更はすべて履歴に残ります。

## 検証の 5 段階

| 段階 | 何を見るか |
| --- | --- |
| ① ソースコード | C#（コメントと文字列を見分けて解析）・設定ファイル・SQL スクリプト・プロジェクトファイルに、正規表現のルールと組み込み解析器（SQL インジェクション・秘密情報・パスワード欄・PBKDF2・サポート期限・TODO・空の catch）を当てる |
| ② ビルド解析 | `dotnet build` を `AnalysisModeSecurity=All`（Microsoft のセキュリティ規則を全部有効）・`NuGetAuditMode=all` で実行し、CA2100 / CA3001〜 / CA5350〜 / NU1901〜 / SYSLIB などを拾う。成果物と obj は一時フォルダーに出し、対象を汚さない |
| ③ ビルド成果物 | 全ファイルの SHA-256 を記録し、自分のアセンブリが参照している API（BinaryFormatter・MD5 など）と埋め込み文字列（パスワード入りの接続文字列など）を、メタデータから読む（アセンブリは実行しない）。Debug ビルド・署名の有無も見る |
| ④ 依存パッケージ | 直接参照と推移的な依存を NuGet 脆弱性フィードと照合。nuget.org に存在しないパッケージ名（AI が作り出した架空の名前・綴り違い）も調べる |
| ⑤ 稼働環境 | 登録した OS・DB・.NET を、取り込んだサポート期限・CVE と通信せずに照合し、確認ポイントの結果を載せる（既定では合格の必須条件にしない） |

## 判定

| 判定 | 条件 |
| --- | --- |
| 不合格 | 不合格の閾値（既定: 高）以上の未対応が 1 件でもある |
| 判定保留 | 必須の段階（既定: ビルド解析・成果物・依存）を実施できていない ＝ 担保できない |
| 条件付き合格 | 注意の閾値（既定: 中）以上の未対応、またはリスク受容がある |
| 合格 | 上のどれにも当たらない（低・情報の未対応は残ってよい） |

担保報告書は、**合格・条件付き合格のときだけ担保を宣言**し、それ以外は「担保できない理由」を書きます。
どのレポートにも「この検証で分からないこと」（静的検証の限界）を必ず載せます。

## 同梱のルール（125 本）と確認ポイント（31 件）

インジェクション（SQL・OS コマンド・接続文字列・パス）、危険なデシリアライズ（BinaryFormatter・TypeNameHandling ほか）、
弱い暗号（MD5/SHA-1・DES/3DES・ECB・固定の鍵・System.Random・PBKDF2 の反復回数・高速ハッシュでのパスワード保存・短い RSA）、
通信（証明書検証の無効化・古い TLS・http://・Encrypt=False・TrustServerCertificate・sa 接続）、
秘密情報（ソース・設定・SQL・成果物への直書き、Properties.Settings への保存、ログ出力、平文パスワードの照合、伏せ字でないパスワード欄）、
SQL Server（xp_cmdshell・public への GRANT・TRUSTWORTHY・db_owner・パスワードポリシー無効）、
例外・ログ（スタックトレースの表示・空の catch・セキュリティの TODO）、警告の抑止（#pragma・SuppressMessage・NoWarn）、
サプライチェーン（サポート切れの .NET・NuGetAudit 無効・非推奨・脆弱・存在しないパッケージ）、
ビルド診断（CA2100・CA3001・CA3003・CA3006・CA23xx・CA3075/3077・CA5359・SYSLIB・NU190x・その他の CA）、
成果物（危険なシリアライザー・弱い暗号・証明書検証の差し替え・埋め込まれた秘密・Debug ビルド・署名なし）、
主要な RDBMS（上の表）・コンテナー・Windows 固有の書き方、稼働環境（サポート終了・最新パッチ未適用・既知の CVE・確認ポイントの要対応）。

確認ポイントは、Windows 9・Linux 6・SQL Server 3・Oracle 3・PostgreSQL 4・MySQL / MariaDB 3・SQLite 1・Db2 1・.NET 1 件。
それぞれ確認コマンド・期待値・公式文書の出典を持ちます（根拠は `docs/事前調査メモ_RDBMS・OS.md`）。

各ルールに CWE・OWASP Top 10:2025・対応する Microsoft の CA 番号・直し方・AI への修正指示・参考 URL を持たせています。

## はじめかた

### インストーラーで入れる（おすすめ）

`package\CodeSecAudit_Setup_v1.0.0.exe` を実行して［インストール］を押すだけです（作り方は下の「インストーラーを作る」）。

| 段階 | 内容 |
| --- | --- |
| 環境の確認 | Windows・空き容量・SQL Server（SQLEXPRESS）・.NET SDK 10・インターネット接続を調べ、何を自動で入れるかを表示 |
| 前提の導入 | **SQL Server Express**（無ければ Microsoft 公式のブートストラッパーでダウンロードして無人インストール。停止中なら開始）と **.NET SDK 10**（ビルド解析に使用。公式のリリース情報から最新版を取得）。ダウンロードは HTTPS のみ、実行前に **Microsoft の Authenticode 署名（失効確認つき）** と、SDK は **公式の SHA-512** を確かめる。管理者権限が要る導入だけを 1 回の昇格でまとめて行い、管理者しか書けない `%SystemRoot%\Temp` に写して署名を確かめ直してから実行する |
| 配置 | `%LOCALAPPDATA%\Programs\CodeSecAudit`（管理者権限不要）。.NET ランタイムは同梱。以前の `appsettings.json` は残す |
| データベース | `db\01_schema.sql` を流して `CodeSecAuditDb` を作る（既存のデータは消さない） |
| 登録 | スタートメニュー・デスクトップのショートカット、「設定 → アプリ」からのアンインストール（DB は残す） |
| 起動確認 | アプリの `--selftest`（DB 接続・初期データ・.NET SDK）と、画面を実際に起動してメインのウィンドウが出ることを確かめる |

無人インストール: `CodeSecAudit_Setup_v1.0.0.exe --quiet [--dir フォルダー] [--server 接続先] [--no-sql] [--no-sdk] [--no-desktop] [--no-launch] [--close-after-check] [--log ファイル]`（終了コード 0 = 成功）。
`--download-only` は必要なものをダウンロードして署名・ハッシュを確かめるだけで、何も入れません。記録は `%LOCALAPPDATA%\CodeSecAudit\SetupCache` に残ります。

SQL Server Express は 2026-10 時点の公式リンク（`go.microsoft.com/fwlink/p/?linkid=2216019`）が配る **SQL Server 2025 Express** を、
照合順序 Japanese_CI_AS・TCP/IP と名前付きパイプは無効（同じ PC から共有メモリで接続）・sysadmin は Administrators とセットアップを実行した人で入れます。

### インストーラーを作る

```powershell
powershell -ExecutionPolicy Bypass -File installer\build-setup.ps1
```

アプリを .NET ランタイム同梱で発行し、DB スクリプト・README・利用手順書と一緒に payload.zip にして、.NET Framework 4.8 のセットアップ本体（`installer\setup`）に埋め込みます。
詰める前に、秘密情報らしい文字列（接続文字列のパスワード・トークン・秘密鍵・Entra のシークレット）や鍵ファイルが無いか、接続文字列が Windows 認証かを確かめ、見つかれば止めます。

### 開発用に手で入れる

```powershell
powershell -ExecutionPolicy Bypass -File build\setup-database.ps1
powershell -ExecutionPolicy Bypass -File build\create-shortcut.ps1
```

デスクトップに「コードセキュリティ検証」のショートカットができます。初回起動で同梱のルール・取得元・設定が入ります。
まず ① の［STEP 1］で最新のトレンドを取り込んでください（NuGet の脆弱性データもここで入ります）。

## コマンドでの使い方（ビルドの後工程・CI）

```powershell
& .\CodeSecAudit.App.exe --update-trends --apply-all | Out-Default
& .\CodeSecAudit.App.exe --scan C:\src\MyApp --out C:\reports --exclude samples | Out-Default
```

終了コード: 0=合格 / 1=条件付き合格 / 2=判定保留 / 3=不合格 / 9=実行できなかった。
オプション: `--name 名前` `--no-build` `--bin 成果物フォルダー` `--offline` `--exclude-tests` `--exclude a;b` `--env 製品:サイクル:バージョン;…`（例: `windows-server:2022:10.0.20348.4052;postgresql:17:17.6`）

## 実際に検証した結果（samples/）

| 対象 | 判定 | 内容 |
| --- | --- | --- |
| `samples/VulnerableWinFormsApp`（AI がよく書く危険な形を集めたサンプル） | **不合格** | 緊急 14 / 高 16 / 中 17 / 低 9。SQL インジェクション・パスワード直書き・BinaryFormatter・証明書検証の無効化・脆弱なパッケージ など |
| `samples/SecureWinFormsApp`（上を AI 修正指示どおりに直したもの） | **条件付き合格** | コードの指摘は情報 1 件（署名なし）だけ。中 1 件・低 1 件は稼働環境の確認ポイント（この PC の TLS 1.0 / 1.1 が既定のまま・ASR ルール未設定） |
| このアプリ自身（samples・テストを除く配布範囲） | **条件付き合格**（例外 1 件） | 低 4 件（例外メッセージの表示）・稼働環境の確認ポイント 2 件。新しいルールで見つかった一時フォルダー名の予測可能性（CWE-377）は Directory.CreateTempSubdirectory に直した |

稼働環境は、検証した PC の実際の構成（Windows 11 Pro 26H2 10.0.26300.9711・SQL Server 2022 Express 16.0.1210.3（GDR）・.NET 10.0.13）を登録し、
2026-10-17 に endoflife.date と NVD から取り込んだデータで照合しました（Windows 26H2 の CVE 282 件・SQL Server 2022 の 209 件・.NET の 150 件のうち、当てはまるものは 0 件）。
確認ポイントは読み取り専用のコマンドで確かめた 13 件を記録し、管理者権限が要る BitLocker は「未確認」のままです。

レポートの実物は `samples/reports/` にあります。

## 注意

- ビルド段階は、対象プロジェクトの MSBuild 処理（独自のターゲット・パッケージのスクリプト）を実行します。出どころの分からないソースではビルドを切ってください。
- 静的検証です。業務ロジックや権限設計の誤り、実行時にしか出ない問題は対象外です（レポートにも明記しています）。
- 稼働環境の CVE は NVD の影響範囲（CPE）で照合します。NVD がまだ分析していない新しい CVE や、ディストリビューションのバックポート修正は区別できません。
- 全機能の仕様（スクリーンショット 51 枚・64 頁）は `docs/コードセキュリティ検証_機能仕様書.pdf`。作り直しは `python docs/仕様書/build_spec.py`（画面は `CodeSecAudit.App.exe --shots <フォルダー>` で実際に操作して撮影）。
- 事前調査の根拠と出典は `docs/事前調査メモ.md`・`docs/事前調査メモ_RDBMS・OS.md`・`docs/事前調査メモ_CVE・ライフサイクル・言語仕様.md` にあります。
