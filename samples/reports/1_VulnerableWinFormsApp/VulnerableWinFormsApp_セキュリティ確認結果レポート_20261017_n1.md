# セキュリティ確認結果レポート: VulnerableWinFormsApp

- 検証: #1　2026-10-17 12:36　実施者 HideoA（コマンド）　CodeSecAudit 1.0.0
- **判定: 不合格**
  - 高以上の未対応の指摘が 30 件あります（緊急 14 / 高 16）。修正するか、正当な理由がある場合のみ例外として登録してください。

## 検証の範囲と方法

| 段階 | 状態 | 内容 |
|---|---|---|
| ① ソースコード | 実施済み | 9 ファイル・309 行 |
| ② ビルド解析 | 実施済み | VulnerableWinFormsApp.csproj を Release でビルド（5 秒）。警告 9 件のうちセキュリティ関連 9 件。 |
| ③ ビルド成果物 | 実施済み | 13 ファイルの SHA-256 を記録し、自分のアセンブリ 1 個（VulnerableWinFormsApp）の参照 API と埋め込み文字列を検査しました。成果物一式の指紋: 5726c829c4e0bdde… |
| ④ 依存パッケージ | 実施済み | パッケージ 10 件（直接 2 件）を、2026-10-17 12:36 取得の NuGet 脆弱性フィード（7,256 件）と照合。脆弱性あり 2 件。 nuget.org で実在を確認（存在しない名前 0 件）。 |

- 検証ルール 77 本（指紋 `204d389607618852bb833783ca1fbd4970f132436624185d0f65a29e83892bfa`）
- トレンドの基準日: 2026-10-17 12:36
  - CISA Known Exploited Vulnerabilities（KEV）（米国 CISA（サイバーセキュリティ・インフラセキュリティ庁））: 2026-10-17 12:36
  - CWE Top 25 Most Dangerous Software Weaknesses（2025）（MITRE（CWE 運営））: 2026-10-17 12:36
  - OWASP Top 10:2025（OWASP Foundation）: 2026-10-17 12:36
  - .NET コード分析のセキュリティ規則（Microsoft（dotnet/docs））: 2026-10-17 12:36
  - .NET のリリースとサポート期限（Microsoft（.NET チーム））: 2026-10-17 12:36
  - NuGet 既知の脆弱性フィード（Microsoft（nuget.org / GitHub Advisory Database））: 2026-10-17 12:36
  - Security-Focused Guide for AI Code Assistant Instructions（OpenSSF（Linux Foundation））: 2026-10-17 12:36

## 結果の概要（未対応）

| 緊急 | 高 | 中 | 低 | 情報 | 例外 |
|---|---|---|---|---|---|
| 14 | 16 | 16 | 8 | 2 | 0 |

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
| 38 | 中 | CSA-ERR-001 | `LoginForm.cs:30` | 例外の ToString() / StackTrace を MessageBox で表示しています。 |
| 39 | 中 | CSA-NET-002 | `Data\Db.cs:85` | SSL3 / TLS1.0 / TLS1.1 を指定しています。 |
| 40 | 中 | CSA-PRJ-001 | `VulnerableWinFormsApp.csproj:15` | NoWarn にセキュリティ系の警告・脆弱性警告を入れています。 |
| 41 | 中 | CSA-PRJ-003 | `VulnerableWinFormsApp.csproj:11` | net8.0-windows（.NET 8.0）のサポート終了（2026-11-10）まで残り 24 日です。移行の計画が必要です（根拠: .NET のリリース情報（2026-10-17 12:36 取り込み））。 |
| 42 | 中 | CSA-SEC-002 | `LoginForm.cs:19` | Properties.Settings にパスワード・トークンを保存しています。 |
| 43 | 中 | CSA-SEC-003 | `LoginForm.cs:18` | ログ出力の引数にパスワード・トークンらしい値が含まれています。 |
| 44 | 中 | CSA-SEC-005 | `LoginForm.Designer.cs:56` | 入力欄 txtPassword が伏せ字になっていません。肩越しののぞき見・画面共有・スクリーンショットで漏れます。 |
| 45 | 中 | CSA-SQL-009 | `Data\schema.sql:2` | CHECK_POLICY / CHECK_EXPIRATION を OFF にしています。 |
| 46 | 中 | CSA-SUP-001 | `Data\Db.cs:70` | #pragma warning disable でセキュリティ系の警告を止めています。 |
| 47 | 低 | CSA-BIN-003 | `VulnerableWinFormsApp.dll` | VulnerableWinFormsApp.dll が参照しています: System.Data.SqlClient.SqlCommand, System.Data.SqlClient.SqlConnection, System.Data.SqlClient.SqlDataAdapter, System.Data.SqlClient.SqlCommand::.ctor, System.Data.SqlClient.SqlConnection::.ctor ほか 2 件 |
| 48 | 低 | CSA-CON-002 | `App.config:4` | TrustServerCertificate=True を指定しています。 |
| 49 | 低 | CSA-CRY-005 | `Data\Db.cs:62` | System.Random を使っています。トークン・パスワード・ソルトなどに使っていないか確認してください。 |
| 50 | 低 | CSA-ERR-002 | `CustomerForm.cs:32` | 例外の Message をそのまま表示しています。 |
| 51 | 低 | CSA-ERR-003 | `CustomerForm.cs:44` | catch ブロックが空で、続行してよい理由のコメントもありません。例外が黙って捨てられます。 |
| 52 | 低 | CSA-ERR-004 | `Data\Db.cs:90` | セキュリティの対応が未完了のまま残っています: // TODO: 認証を追加する |
| 53 | 低 | CSA-NET-003 | `Data\Db.cs:92` | http:// の URL を使っています。 |
| 54 | 低 | CSA-SQLC-001 | `Data\Db.cs:2` | System.Data.SqlClient を使っています。 |
| 55 | 情報 | CSA-BIN-005 | `VulnerableWinFormsApp.dll` | VulnerableWinFormsApp.dll が参照しています: System.Diagnostics.Process::Start |
| 56 | 情報 | CSA-BIN-021 | `VulnerableWinFormsApp.exe` | VulnerableWinFormsApp.exe に Authenticode 署名がありません。 |

## 例外（リスク受容・誤検知）

なし

## 検証したビルド成果物（このソースから作られたもの）

成果物一式の指紋: `5726c829c4e0bdde64fe4d23d5d3e23a23f9e4abe4d610fc461dd0ab01be19aa`

| ファイル | SHA-256 |
|---|---|
| `VulnerableWinFormsApp\release\VulnerableWinFormsApp.dll` | `b90f3bc92f02a95d51e3a6a11c07db7fe05a89086fc391b90d10bb8e88b20692` |
| `VulnerableWinFormsApp\release\VulnerableWinFormsApp.exe` | `17b81def12bf9858d2d3f59b3dc936e4a074a9afccb88b9211ef345f6b7a399d` |

## この検証で分からないこと

- このツールは静的な検証（ソース・ビルド時の解析・成果物のメタデータ・依存パッケージの照合）を行います。実行時にしか現れない問題（業務ロジックの誤り・権限設計の不備・競合状態など）は対象外です。
- 画面の表示・非表示だけで権限を制御している、といった設計上の問題は、規則では見分けられません。権限・認証の設計は人によるレビューが必要です。
- 規則に当たらない書き方の問題は検出できません（見逃しはゼロではありません）。逆に、規則に当たっても安全な書き方は誤検知になることがあり、その扱いは例外一覧に理由付きで記録しています。
- 依存パッケージの検査は、取り込んだ時点の NuGet 脆弱性フィードに基づきます。その後に公開された脆弱性は含みません。定期的な再検証が必要です。
- 担保の対象は、成果物一覧に SHA-256 を記載したファイルだけです。ハッシュが一致しないファイルは、この検証の対象ではありません。
