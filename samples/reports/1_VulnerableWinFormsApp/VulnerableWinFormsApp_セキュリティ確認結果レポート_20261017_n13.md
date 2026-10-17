# セキュリティ確認結果レポート: VulnerableWinFormsApp

- 検証: #13　2026-10-17 14:48　実施者 HideoA（コマンド）　CodeSecAudit 1.0.0
- **判定: 不合格**
  - 高以上の未対応の指摘が 30 件あります（緊急 14 / 高 16）。修正するか、正当な理由がある場合のみ例外として登録してください。

## 検証の範囲と方法

| 段階 | 状態 | 内容 |
|---|---|---|
| ① ソースコード | 実施済み | 9 ファイル・309 行 |
| ② ビルド解析 | 実施済み | VulnerableWinFormsApp.csproj を Release でビルド（5 秒）。警告 9 件のうちセキュリティ関連 9 件。 |
| ③ ビルド成果物 | 実施済み | 13 ファイルの SHA-256 を記録し、自分のアセンブリ 1 個（VulnerableWinFormsApp）の参照 API と埋め込み文字列を検査しました。成果物一式の指紋: 1be60529268158f2… |
| ④ 依存パッケージ | 実施済み | パッケージ 10 件（直接 2 件）を、2026-10-17 14:39 取得の NuGet 脆弱性フィード（7,256 件）と照合。脆弱性あり 2 件。 nuget.org で実在を確認（存在しない名前 0 件）。 |
| ⑤ 稼働環境（OS・DB） | 未実施 | 3 製品（Windows（クライアント） 10.0.26300.9711、Microsoft SQL Server 16.0.1210.3、.NET ランタイム 10.0.13）のサポート期限・最新パッチ・CVE を照合。確認ポイント 13 件（問題なし 8 / 要対応 2 / 対象外 2 / 未確認 1）。 |

- 検証ルール 125 本（指紋 `a4597678da33bb6da866496e460fc06a48beea077fb62d86edf8d8ca99000e8e`）
- トレンドの基準日: 2026-10-17 14:39
  - CISA Known Exploited Vulnerabilities（KEV）（米国 CISA（サイバーセキュリティ・インフラセキュリティ庁））: 2026-10-17 14:39
  - CWE Top 25 Most Dangerous Software Weaknesses（2025）（MITRE（CWE 運営））: 2026-10-17 14:39
  - OWASP Top 10:2025（OWASP Foundation）: 2026-10-17 14:39
  - .NET コード分析のセキュリティ規則（Microsoft（dotnet/docs））: 2026-10-17 14:39
  - .NET のリリースとサポート期限（Microsoft（.NET チーム））: 2026-10-17 14:39
  - NuGet 既知の脆弱性フィード（Microsoft（nuget.org / GitHub Advisory Database））: 2026-10-17 14:39
  - Security-Focused Guide for AI Code Assistant Instructions（OpenSSF（Linux Foundation））: 2026-10-17 14:39
  - OS・RDBMS・ランタイムのサポート期限と最新版（endoflife.date（各ベンダーの公式発表を集約するオープンデータ））: 2026-10-17 14:39
  - NVD CVE API 2.0（稼働環境の製品の CVE）（米国 NIST（National Vulnerability Database））: 2026-10-17 14:39
  - C# の言語バージョンの歴史（Microsoft（dotnet/csharplang））: 2026-10-17 14:39
  - .NET の廃止 API（SYSLIB）の一覧（Microsoft（dotnet/docs））: 2026-10-17 14:39

## 結果の概要（未対応）

| 緊急 | 高 | 中 | 低 | 情報 | 例外 |
|---|---|---|---|---|---|
| 14 | 16 | 17 | 9 | 2 | 0 |

## 未対応の指摘

| # | 重大度 | ルール | 場所 | 内容 |
|---|---|---|---|---|
| 1 | 緊急 | CSA-BIN-001 | `VulnerableWinFormsApp.dll` | VulnerableWinFormsApp.dll が参照しています: System.Runtime.Serialization.Formatters.Binary.BinaryFormatter, System.Runtime.Serialization.Formatters.Binary.BinaryFormatter::.ctor, System.Runtime.Serialization.Formatters.Binary.BinaryFormatter::Serialize |
| 2 | 緊急 | CSA-BLD-2100 | `Data\Db.cs:30` | CA2100: 'Login' の 'SqlCommand.SqlCommand(string cmdText, SqlConnection connection)' に渡されたクエリ文字列が任意のユーザー入力を受け入れるかどうかを確認してください (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca2100) |
| 3 | 緊急 | CSA-BLD-2100 | `Data\Db.cs:37` | CA2100: 'SearchCustomers' の 'SqlDataAdapter.SqlDataAdapter(string selectCommandText, SqlConnection selectConnection)' に渡されたクエリ文字列が任意のユーザー入力を受け入れるかどうかを確認してください (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca2100) |
| 4 | 緊急 | CSA-BLD-2100 | `Data\Db.cs:47` | CA2100: 'DeleteCustomer' の 'string SqlCommand.CommandText' に渡されたクエリ文字列が任意のユーザー入力を受け入れるかどうかを確認してください (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca2100) |
| 5 | 緊急 | CSA-BLD-DES | `Data\Db.cs:77` | CA2326: None 以外の TypeNameHandling 値を使用する場合の JSON の逆シリアル化は、安全でない可能性があります。 (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca2326) |
| 6 | 緊急 | CSA-BLD-DES | `Data\Db.cs:78` | CA2327: 信頼されていない入力を逆シリアル化するときに、任意の型の逆シリアル化を許可することは安全ではありません。JsonSerializerSettings を使用する場合は TypeNameHandling.None を使用し、None 以外の値の場合は SerializationBinder を使用して逆シリアル化の種類を制限します。 (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca2327) |
| 7 | 緊急 | CSA-CMD-001 | `CustomerForm.cs:42` | 外部プロセスの起動引数を、文字列の連結・補間で作っています。 |
| 8 | 緊急 | CSA-DES-001 | `Data\Db.cs:71` | 型情報付きで復元する危険なシリアライザーを使っています。 |
| 9 | 緊急 | CSA-DES-002 | `Data\Db.cs:77` | TypeNameHandling を None 以外にしています。 |
| 10 | 緊急 | CSA-SQL-001 | `Data\Db.cs:30` | 変数 sql（29 行目で代入）をさかのぼると: SQL を文字列連結（+）で組み立てています（連結している値: userName, HashPassword(password)）。値は SqlParameter で渡してください。 |
| 11 | 緊急 | CSA-SQL-001 | `Data\Db.cs:37` | SQL を補間文字列（$"…{式}"）で組み立てています（37 行目、穴 1 個）。値は SqlParameter で渡してください。 |
| 12 | 緊急 | CSA-SQL-001 | `Data\Db.cs:47` | SQL を string.Format / Concat / Join で組み立てています。値は SqlParameter で渡してください。 |
| 13 | 緊急 | CSA-SQL-002 | `Data\schema.sql:14` | 動的 SQL を EXEC(@変数) で実行しています。 |
| 14 | 緊急 | CSA-SQL-003 | `Data\schema.sql:13` | 引数を文字列連結して SQL 文を作っています。 |
| 15 | 高 | CSA-BIN-004 | `VulnerableWinFormsApp.dll` | VulnerableWinFormsApp.dll が参照しています: System.Net.ServicePointManager::set_ServerCertificateValidationCallback |
| 16 | 高 | CSA-BIN-010 | `VulnerableWinFormsApp.dll` | VulnerableWinFormsApp.dll に埋め込まれた文字列: Server=192.168.10.5;Database=CustomerDb;User ID=sa;Password=P@********;Encrypt=False; |
| 17 | 高 | CSA-BLD-CERT | `Data\Db.cs:84` | CA5359: ServerCertificateValidationCallback は、常時 true を返すことによってあらゆるサーバー証明書を受け入れる関数に設定されます。要求を受信するサーバーの ID を確認するサーバー証明書が検証されるようにします。 (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca5359) |
| 18 | 高 | CSA-CMD-002 | `CustomerForm.cs:42` | cmd.exe /c を経由してコマンドを実行しています。 |
| 19 | 高 | CSA-CON-003 | `App.config:4` | 接続ユーザーに sa を使っています。 |
| 20 | 高 | CSA-CON-003 | `Data\Db.cs:16` | 接続ユーザーに sa を使っています。 |
| 21 | 高 | CSA-CRY-007 | `Data\Db.cs:55` | パスワードを SHA-256 などの高速なハッシュで処理しています。 |
| 22 | 高 | CSA-DEP-001 | `VulnerableWinFormsApp.csproj:19` | Newtonsoft.Json 12.0.1 に既知の脆弱性 1 件: GHSA-5crp-9r3c-p9vr（高）。13.0.1 以上に更新してください。 |
| 23 | 高 | CSA-DEP-001 | `VulnerableWinFormsApp.csproj:20` | System.Data.SqlClient 4.8.5 に既知の脆弱性 1 件: GHSA-98g6-xh36-x2p7（高）。4.8.6 以上に更新してください。 |
| 24 | 高 | CSA-NET-001 | `Data\Db.cs:84` | 証明書の検証を常に成功させています。 |
| 25 | 高 | CSA-PTH-001 | `CustomerForm.cs:38` | テキストボックスの入力値をファイルパスに使っています。 |
| 26 | 高 | CSA-SEC-001 | `App.config:4` | 接続文字列にパスワードが書き込まれています（P@********）。 |
| 27 | 高 | CSA-SEC-001 | `App.config:7` | 設定「ApiKey」に秘密情報が平文で書かれています（9f********）。 |
| 28 | 高 | CSA-SEC-001 | `Data\Db.cs:16` | 接続文字列にパスワードが書き込まれています（P@********）。 |
| 29 | 高 | CSA-SQL-005 | `Data\schema.sql:7` | public または guest に権限を付与しています。 |
| 30 | 高 | CSA-SQL-008 | `Data\schema.sql:2` | CREATE / ALTER LOGIN にパスワードを直書きしています。 |
| 31 | 中 | CSA-BIN-002 | `VulnerableWinFormsApp.dll` | VulnerableWinFormsApp.dll が参照しています: System.Security.Cryptography.MD5, System.Security.Cryptography.MD5::Create |
| 32 | 中 | CSA-BLD-OTHER | `Data\Db.cs:54` | CA5351: HashPassword が、破られた暗号アルゴリズム MD5 を使用します (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca5351) |
| 33 | 中 | CSA-BLD-OTHER | `Data\Db.cs:63` | CA5394: Random は安全でない乱数ジェネレーターです。セキュリティにランダム度が必要な場合に、暗号化によってセキュリティで保護された乱数ジェネレーターを使用します。 (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca5394) |
| 34 | 中 | CSA-BLD-OTHER | `Data\Db.cs:85` | CA5364: 非推奨のセキュリティ プロトコル Tls のハードコーディングされた使用 (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca5364) |
| 35 | 中 | CSA-CON-001 | `Data\Db.cs:16` | 接続文字列で Encrypt=False（または Optional）を指定しています。 |
| 36 | 中 | CSA-CRY-001 | `Data\Db.cs:54` | MD5 / SHA-1 を使っています。 |
| 37 | 中 | CSA-DEP-002 | `VulnerableWinFormsApp.csproj:20` | System.Data.SqlClient は非推奨です: Microsoft.Data.SqlClient へ移行（Microsoft が非推奨化） |
| 38 | 中 | CSA-ENV-004 | `確認ポイント WIN-02` | 確認ポイント「TLS 1.0 / 1.1 が無効になっている」が要対応です。メモ: SCHANNEL の TLS 1.0 / 1.1（Server・Client）のキーが無く既定のまま。既定の表では有効なので、明示的に無効にする必要あり |
| 39 | 中 | CSA-ERR-001 | `LoginForm.cs:30` | 例外の ToString() / StackTrace を MessageBox で表示しています。 |
| 40 | 中 | CSA-NET-002 | `Data\Db.cs:85` | SSL3 / TLS1.0 / TLS1.1 を指定しています。 |
| 41 | 中 | CSA-PRJ-001 | `VulnerableWinFormsApp.csproj:15` | NoWarn にセキュリティ系の警告・脆弱性警告を入れています。 |
| 42 | 中 | CSA-PRJ-003 | `VulnerableWinFormsApp.csproj:11` | net8.0-windows（.NET 8.0）のサポート終了（2026-11-10）まで残り 24 日です。移行の計画が必要です（根拠: .NET のリリース情報（2026-10-17 12:36 取り込み））。 |
| 43 | 中 | CSA-SEC-002 | `LoginForm.cs:19` | Properties.Settings にパスワード・トークンを保存しています。 |
| 44 | 中 | CSA-SEC-003 | `LoginForm.cs:18` | ログ出力の引数にパスワード・トークンらしい値が含まれています。 |
| 45 | 中 | CSA-SEC-005 | `LoginForm.Designer.cs:56` | 入力欄 txtPassword が伏せ字になっていません。肩越しののぞき見・画面共有・スクリーンショットで漏れます。 |
| 46 | 中 | CSA-SQL-009 | `Data\schema.sql:2` | CHECK_POLICY / CHECK_EXPIRATION を OFF にしています。 |
| 47 | 中 | CSA-SUP-001 | `Data\Db.cs:70` | #pragma warning disable でセキュリティ系の警告を止めています。 |
| 48 | 低 | CSA-BIN-003 | `VulnerableWinFormsApp.dll` | VulnerableWinFormsApp.dll が参照しています: System.Data.SqlClient.SqlCommand, System.Data.SqlClient.SqlConnection, System.Data.SqlClient.SqlDataAdapter, System.Data.SqlClient.SqlCommand::.ctor, System.Data.SqlClient.SqlConnection::.ctor ほか 2 件 |
| 49 | 低 | CSA-CON-002 | `App.config:4` | TrustServerCertificate=True を指定しています。 |
| 50 | 低 | CSA-CRY-005 | `Data\Db.cs:62` | System.Random を使っています。トークン・パスワード・ソルトなどに使っていないか確認してください。 |
| 51 | 低 | CSA-ENV-004 | `確認ポイント WIN-05` | 確認ポイント「攻撃面の縮小（ASR）ルールの標準保護が有効」が要対応です。メモ: Get-MpPreference: ASR ルールは 1 件・動作の値なし。標準保護ルールのブロックが未設定 |
| 52 | 低 | CSA-ERR-002 | `CustomerForm.cs:32` | 例外の Message をそのまま表示しています。 |
| 53 | 低 | CSA-ERR-003 | `CustomerForm.cs:44` | catch ブロックが空で、続行してよい理由のコメントもありません。例外が黙って捨てられます。 |
| 54 | 低 | CSA-ERR-004 | `Data\Db.cs:90` | セキュリティの対応が未完了のまま残っています: // TODO: 認証を追加する |
| 55 | 低 | CSA-NET-003 | `Data\Db.cs:92` | http:// の URL を使っています。 |
| 56 | 低 | CSA-SQLC-001 | `Data\Db.cs:2` | System.Data.SqlClient を使っています。 |
| 57 | 情報 | CSA-BIN-005 | `VulnerableWinFormsApp.dll` | VulnerableWinFormsApp.dll が参照しています: System.Diagnostics.Process::Start |
| 58 | 情報 | CSA-BIN-021 | `VulnerableWinFormsApp.exe` | VulnerableWinFormsApp.exe に Authenticode 署名がありません。 |

## 例外（リスク受容・誤検知）

なし

## 検証したビルド成果物（このソースから作られたもの）

成果物一式の指紋: `1be60529268158f2fcc0e05e251ce86bfec42e9f37793bda0a0421f714bd2938`

| ファイル | SHA-256 |
|---|---|
| `VulnerableWinFormsApp\release\VulnerableWinFormsApp.dll` | `db9854f36fd0f6e2c95bec31e522c3a551caf88476481df8b79555c2212e38e2` |
| `VulnerableWinFormsApp\release\VulnerableWinFormsApp.exe` | `50ab4c706afb5de6504c788bd21f99779a47f6470dc476b4cdca0905fc4ec06b` |

## 稼働環境（OS・DB・.NET）

| 製品 | 版 | バージョン | サポート期限 | 最新 | CVE |
|---|---|---|---|---|---|
| Windows（クライアント） | 11-26h2-w | 10.0.26300.9711 | 2028-10-10 | 10.0.26300 | 当てはまる CVE なし |
| Microsoft SQL Server | 16.0 | 16.0.1210.3 | 2033-01-11 | 16.0.1210.3（GDR）／16.0.4305.5（CU） | 当てはまる CVE なし |
| .NET ランタイム | 10 | 10.0.13 | 2028-11-14 | 10.0.13 | 当てはまる CVE なし |

| 範囲 | 確認ポイント | 結果 | メモ | 確認者 |
|---|---|---|---|---|
| dotnet | NET-01 .NET ランタイムが最新のセキュリティ更新版 | 問題なし | dotnet --list-runtimes: Microsoft.NETCore.App / WindowsDesktop.App 10.0.13（.NET 10 の最新） | HideoA（読み取り専用のコマンドで確認） |
| sqlserver | MSS-01 SQL Server への接続が暗号化されている | 対象外 | sys.dm_exec_connections: 接続は Shared memory のみ（同じ PC 内）。ネットワーク経由の接続が無いため対象外 | HideoA（読み取り専用のコマンドで確認） |
| sqlserver | MSS-02 xp_cmdshell・OLE オートメーション・アドホック分散クエリが無効 | 問題なし | sys.configurations: xp_cmdshell / Ole Automation Procedures / Ad Hoc Distributed Queries / clr enabled = 0、clr strict security = 1 | HideoA（読み取り専用のコマンドで確認） |
| sqlserver | MSS-03 sa を使っていない（Windows 認証を優先） | 問題なし | sa は is_disabled = 1。認証モードは混合（IsIntegratedSecurityOnly = 0）。アプリは Windows 認証で接続 | HideoA（読み取り専用のコマンドで確認） |
| windows | WIN-01 最新の累積更新プログラムが適用されている | 問題なし | Get-HotFix: 2026-10-14 に KB5127648 ほかを適用（2026-10 の月例）。OS ビルド 10.0.26300.9711 | HideoA（読み取り専用のコマンドで確認） |
| windows | WIN-02 TLS 1.0 / 1.1 が無効になっている | 要対応 | SCHANNEL の TLS 1.0 / 1.1（Server・Client）のキーが無く既定のまま。既定の表では有効なので、明示的に無効にする必要あり | HideoA（読み取り専用のコマンドで確認） |
| windows | WIN-03 SMBv1 が無効（未インストール） | 問題なし | Get-SmbServerConfiguration: EnableSMB1Protocol = False（SMB1Protocol 機能の状態は管理者権限が必要なため未取得） | HideoA（読み取り専用のコマンドで確認） |
| windows | WIN-04 Microsoft Defender のリアルタイム保護が有効で、定義が新しい | 問題なし | Get-MpComputerStatus: AntivirusEnabled / RealTimeProtectionEnabled = True、定義 2026-10-17 08:06 | HideoA（読み取り専用のコマンドで確認） |
| windows | WIN-05 攻撃面の縮小（ASR）ルールの標準保護が有効 | 要対応 | Get-MpPreference: ASR ルールは 1 件・動作の値なし。標準保護ルールのブロックが未設定 | HideoA（読み取り専用のコマンドで確認） |
| windows | WIN-06 Windows ファイアウォールがすべてのプロファイルで有効 | 問題なし | Get-NetFirewallProfile: Domain / Private / Public すべて Enabled = True | HideoA（読み取り専用のコマンドで確認） |
| windows | WIN-07 UAC が有効で、アプリを標準ユーザーで動かしている | 問題なし | EnableLUA = 1、ConsentPromptBehaviorAdmin = 2。利用者は Administrators グループではない | HideoA（読み取り専用のコマンドで確認） |
| windows | WIN-08 ローカル管理者のパスワードが端末ごとに異なり管理されている（LAPS） | 対象外 | ドメイン・Microsoft Entra ID に参加していない単独の PC のため対象外 | HideoA（読み取り専用のコマンドで確認） |
| windows-client | WIN-09 ディスクが BitLocker で暗号化されている | 未確認 | Get-BitLockerVolume は管理者権限が必要（アクセス拒否）。管理者で確認すること | HideoA（読み取り専用のコマンドで確認） |

## この検証で分からないこと

- このツールは静的な検証（ソース・ビルド時の解析・成果物のメタデータ・依存パッケージの照合）を行います。実行時にしか現れない問題（業務ロジックの誤り・権限設計の不備・競合状態など）は対象外です。
- 画面の表示・非表示だけで権限を制御している、といった設計上の問題は、規則では見分けられません。権限・認証の設計は人によるレビューが必要です。
- 規則に当たらない書き方の問題は検出できません（見逃しはゼロではありません）。逆に、規則に当たっても安全な書き方は誤検知になることがあり、その扱いは例外一覧に理由付きで記録しています。
- 依存パッケージの検査は、取り込んだ時点の NuGet 脆弱性フィードに基づきます。その後に公開された脆弱性は含みません。定期的な再検証が必要です。
- 担保の対象は、成果物一覧に SHA-256 を記載したファイルだけです。ハッシュが一致しないファイルは、この検証の対象ではありません。
- 稼働環境（OS・DB・.NET）の CVE の照合は、登録されたバージョンと NVD の影響範囲（CPE）に基づきます。NVD の分析が済んでいない CVE（影響範囲が未登録のもの）は照合できず、ベンダー独自の修正版（バックポート）も区別できません。確認ポイントは人が確かめた結果をそのまま記録しています。
