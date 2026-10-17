# セキュリティ修正指示（AI 向け）: VulnerableWinFormsApp

- 検証: #21（2026-10-17 15:38、CodeSecAudit 1.0.0）
- 判定: **不合格**（未対応 緊急 14 / 高 16 / 中 17 / 低 9）
- 対象フォルダー: `C:\Users\HideoA\Desktop\Calude\.claude\worktrees\csharp-winform-security-audit-d3e40c\code-security-auditor\samples\VulnerableWinFormsApp`
- この指示書に載せた指摘: 56 件（低以上の未対応。例外として登録済みのものは除外）

## あなた（AI）への依頼

このリポジトリに対してセキュリティ検証を行い、以下の問題が見つかりました。
**優先度の高い順に**、各項目の「修正方法」に従ってソースコードを修正してください。

### 必ず守ること

1. 指摘された箇所の**セキュリティ上の問題だけ**を直し、画面の動作・入出力・データの形式は変えないこと。
2. 警告や指摘を**隠して消さない**こと（`#pragma warning disable`・`[SuppressMessage]`・`<NoWarn>`・空の catch・ルールの無効化はすべて禁止）。誤検知だと判断した項目は、修正せずに理由を報告すること（例外の登録は人が判断します）。
3. 秘密情報（パスワード・キー・トークン）はソースと設定ファイルから削除し、**その値を回答・コミットメッセージ・コメントに書かない**こと。
4. パッケージを追加・更新する場合は、**nuget.org に実在する公式のパッケージとバージョンだけ**を使うこと（存在しない名前を作らない）。
5. 暗号・認証は自作せず、.NET 標準の API（`RandomNumberGenerator`・`Rfc2898DeriveBytes.Pbkdf2`・`AesGcm`・`ProtectedData` など）を使うこと。
6. SQL は必ずパラメーター化（`SqlParameter`）し、文字列の連結・補間で SQL を作らないこと。
7. 修正後に `dotnet build` が通り、既存のテストが成功することを確認すること。
8. 最後に、項目ごとに「何を・どのファイルで・どう変えたか」と、直せなかった項目とその理由を一覧で報告すること。

## 修正一覧（優先順）

| # | 重大度 | ルール | 件数 | 内容 |
|---|---|---|---|---|
| 1 | 緊急 | CSA-BLD-2100 | 3 | [ビルド] SQL クエリのセキュリティ確認（CA2100） |
| 2 | 緊急 | CSA-SQL-001 | 3 | SQL を文字列の連結・補間で組み立てている |
| 3 | 緊急 | CSA-BLD-DES | 2 | [ビルド] 危険なデシリアライズ（CA23xx） |
| 4 | 緊急 | CSA-BIN-001 | 1 | [成果物] 危険なシリアライザーが組み込まれている |
| 5 | 緊急 | CSA-CMD-001 | 1 | 外部プロセスの引数を連結・補間で組み立てている |
| 6 | 緊急 | CSA-DES-001 | 1 | 危険なシリアライザー（BinaryFormatter など）を使っている |
| 7 | 緊急 | CSA-DES-002 | 1 | Json.NET の TypeNameHandling を有効にしている |
| 8 | 緊急 | CSA-SQL-002 | 1 | ストアド/スクリプト内で動的 SQL を EXEC(@変数) で実行している |
| 9 | 緊急 | CSA-SQL-003 | 1 | スクリプト内で引数を連結して SQL 文を作っている |
| 10 | 高 | CSA-SEC-001 | 3 | パスワード・API キーなどの秘密情報を書き込んでいる |
| 11 | 高 | CSA-CON-003 | 2 | SQL Server に sa（最高権限）で接続している |
| 12 | 高 | CSA-DEP-001 | 2 | 既知の脆弱性があるパッケージを使っている |
| 13 | 高 | CSA-BIN-004 | 1 | [成果物] 証明書の検証を無効にする API を使っている |
| 14 | 高 | CSA-BIN-010 | 1 | [成果物] 秘密情報が埋め込まれている |
| 15 | 高 | CSA-BLD-CERT | 1 | [ビルド] 証明書の検証を無効にしている（CA5359） |
| 16 | 高 | CSA-CMD-002 | 1 | cmd.exe /c を経由してコマンドを実行している |
| 17 | 高 | CSA-CRY-007 | 1 | パスワードを高速なハッシュでそのまま保存している |
| 18 | 高 | CSA-NET-001 | 1 | サーバー証明書の検証を無効にしている |
| 19 | 高 | CSA-PTH-001 | 1 | 画面の入力値をそのままファイルパスに使っている |
| 20 | 高 | CSA-SQL-005 | 1 | public / guest に権限を付与している |
| 21 | 高 | CSA-SQL-008 | 1 | SQL スクリプトにログインのパスワードを書き込んでいる |
| 22 | 中 | CSA-BLD-OTHER | 3 | [ビルド] その他のセキュリティ警告（CA21xx / CA23xx / CA3xxx / CA5xxx） |
| 23 | 中 | CSA-ENV-004 | 2 | [稼働環境] OS・DB の確認ポイントが要対応 |
| 24 | 中 | CSA-BIN-002 | 1 | [成果物] 弱い暗号・ハッシュのクラスを使っている |
| 25 | 中 | CSA-CON-001 | 1 | SQL Server への接続を暗号化していない（Encrypt=False） |
| 26 | 中 | CSA-CRY-001 | 1 | 弱いハッシュ（MD5 / SHA-1）を使っている |
| 27 | 中 | CSA-DEP-002 | 1 | 非推奨のパッケージを使っている |
| 28 | 中 | CSA-ERR-001 | 1 | 例外の詳細（スタックトレース）を画面に表示している |
| 29 | 中 | CSA-NET-002 | 1 | 古い TLS / SSL を指定している |
| 30 | 中 | CSA-PRJ-001 | 1 | プロジェクト設定でセキュリティ警告を無効にしている（NoWarn） |
| 31 | 中 | CSA-PRJ-003 | 1 | サポートが終了した（または間もなく終了する）.NET を使っている |
| 32 | 中 | CSA-SEC-002 | 1 | 設定（Properties.Settings）にパスワードを保存している |
| 33 | 中 | CSA-SEC-003 | 1 | ログ・コンソールに秘密情報を出力している |
| 34 | 中 | CSA-SEC-005 | 1 | パスワード入力欄が伏せ字になっていない |
| 35 | 中 | CSA-SQL-009 | 1 | パスワードポリシーを無効にしてログインを作っている |
| 36 | 中 | CSA-SUP-001 | 1 | #pragma でセキュリティ警告を抑止している |
| 37 | 低 | CSA-BIN-003 | 1 | [成果物] 非推奨の System.Data.SqlClient を組み込んでいる |
| 38 | 低 | CSA-CON-002 | 1 | サーバー証明書を検証せずに接続している（TrustServerCertificate=True） |
| 39 | 低 | CSA-CRY-005 | 1 | 暗号用途に使えない乱数（System.Random）を使っている |
| 40 | 低 | CSA-ERR-002 | 1 | 例外メッセージをそのまま画面に表示している |
| 41 | 低 | CSA-ERR-003 | 1 | 例外を握りつぶしている（空の catch） |
| 42 | 低 | CSA-ERR-004 | 1 | セキュリティ対応の TODO が残っている |
| 43 | 低 | CSA-NET-003 | 1 | 平文の http:// で通信している |
| 44 | 低 | CSA-SQLC-001 | 1 | 非推奨の System.Data.SqlClient を使っている |

### 1. [緊急] CSA-BLD-2100 [ビルド] SQL クエリのセキュリティ確認（CA2100）（3 箇所）

**問題:** コンパイラーの解析で、SQL コマンドの文字列が外部入力から作られている可能性を検出しました。 Microsoft のルール CA2100。既定では無効なので、普段のビルドでは出ません。

**修正方法:** CA2100 の警告箇所を、SqlParameter を使うパラメーター化クエリに書き換えてください。

**参考:** CWE-89 / OWASP A05:2025 / Microsoft CA2100 / https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca2100

**対象箇所:**

- `Data\Db.cs:30`（緊急・ビルド解析）— CA2100: 'Login' の 'SqlCommand.SqlCommand(string cmdText, SqlConnection connection)' に渡されたクエリ文字列が任意のユーザー入力を受け入れるかどうかを確認してください (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca2100)

  ```csharp
      27 |     {
      28 |         using var connection = Open();
      29 |         var sql = "SELECT COUNT(*) FROM Users WHERE UserName = '" + userName + "' AND Password = + ********";
  >   30 |         using var command = new SqlCommand(sql, connection);
      31 |         return (int)command.ExecuteScalar() > 0;
      32 |     }
      33 | 
  ```
- `Data\Db.cs:37`（緊急・ビルド解析）— CA2100: 'SearchCustomers' の 'SqlDataAdapter.SqlDataAdapter(string selectCommandText, SqlConnection selectConnection)' に渡されたクエリ文字列が任意のユーザー入力を受け入れるかどうかを確認してください (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca2100)

  ```csharp
      34 |     public static DataTable SearchCustomers(string keyword)
      35 |     {
      36 |         using var connection = Open();
  >   37 |         using var adapter = new SqlDataAdapter($"SELECT * FROM Customers WHERE Name LIKE '%{keyword}%' ORDER BY Name", connection);
      38 |         var table = new DataTable();
      39 |         adapter.Fill(table);
      40 |         return table;
  ```
- `Data\Db.cs:47`（緊急・ビルド解析）— CA2100: 'DeleteCustomer' の 'string SqlCommand.CommandText' に渡されたクエリ文字列が任意のユーザー入力を受け入れるかどうかを確認してください (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca2100)

  ```csharp
      44 |     {
      45 |         using var connection = Open();
      46 |         using var command = connection.CreateCommand();
  >   47 |         command.CommandText = string.Format("DELETE FROM Customers WHERE Id = {0}", id);
      48 |         command.ExecuteNonQuery();
      49 |     }
      50 | 
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 2. [緊急] CSA-SQL-001 SQL を文字列の連結・補間で組み立てている（3 箇所）

**問題:** SQL を文字列の連結・補間で組み立てて実行しています。 画面の入力値がそのまま SQL 文になるため、' OR 1=1 -- のような入力で全件取得・改ざん・削除ができてしまいます（SQL インジェクション）。CWE Top 25 で 2 位、AI 生成コードで最も多い弱点の一つです。

**修正方法:** この SQL を、値を SqlParameter で渡すパラメーター化クエリに書き換えてください。SQL 文字列には @パラメーター名だけを書き、文字列連結・補間（$"…{x}"）・string.Format は使わないこと。パラメーターは型と長さを明示して追加（例: cmd.Parameters.Add("@name", SqlDbType.NVarChar, 100).Value = name）。動作（取得する列・並び順・件数）は変えないこと。

**参考:** CWE-89 / OWASP A05:2025 / Microsoft CA2100;CA3001 / https://cwe.mitre.org/data/definitions/89.html

**対象箇所:**

- `Data\Db.cs:30`（緊急・ソースコード）— 変数 sql（29 行目で代入）をさかのぼると: SQL を文字列連結（+）で組み立てています（連結している値: userName, HashPassword(password)）。値は SqlParameter で渡してください。

  ```csharp
      27 |     {
      28 |         using var connection = Open();
      29 |         var sql = "SELECT COUNT(*) FROM Users WHERE UserName = '" + userName + "' AND Password = + ********";
  >   30 |         using var command = new SqlCommand(sql, connection);
      31 |         return (int)command.ExecuteScalar() > 0;
      32 |     }
      33 | 
  ```
- `Data\Db.cs:37`（緊急・ソースコード）— SQL を補間文字列（$"…{式}"）で組み立てています（37 行目、穴 1 個）。値は SqlParameter で渡してください。

  ```csharp
      34 |     public static DataTable SearchCustomers(string keyword)
      35 |     {
      36 |         using var connection = Open();
  >   37 |         using var adapter = new SqlDataAdapter($"SELECT * FROM Customers WHERE Name LIKE '%{keyword}%' ORDER BY Name", connection);
      38 |         var table = new DataTable();
      39 |         adapter.Fill(table);
      40 |         return table;
  ```
- `Data\Db.cs:47`（緊急・ソースコード）— SQL を string.Format / Concat / Join で組み立てています。値は SqlParameter で渡してください。

  ```csharp
      44 |     {
      45 |         using var connection = Open();
      46 |         using var command = connection.CreateCommand();
  >   47 |         command.CommandText = string.Format("DELETE FROM Customers WHERE Id = {0}", id);
      48 |         command.ExecuteNonQuery();
      49 |     }
      50 | 
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 3. [緊急] CSA-BLD-DES [ビルド] 危険なデシリアライズ（CA23xx）（2 箇所）

**問題:** デシリアライズに関するセキュリティ警告です。 Microsoft のルール CA2300〜CA2362。

**修正方法:** この CA23xx の警告箇所を、System.Text.Json で具体的な型に復元する形に書き換えてください。

**参考:** CWE-502 / OWASP A08:2025 / Microsoft CA2300;CA2326;CA2350 / https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca2300

**対象箇所:**

- `Data\Db.cs:77`（緊急・ビルド解析）— CA2326: None 以外の TypeNameHandling 値を使用する場合の JSON の逆シリアル化は、安全でない可能性があります。 (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca2326)

  ```csharp
      74 | 
      75 |     public static object LoadSettings(string json)
      76 |     {
  >   77 |         var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
      78 |         return JsonConvert.DeserializeObject(json, settings);
      79 |     }
      80 | 
  ```
- `Data\Db.cs:78`（緊急・ビルド解析）— CA2327: 信頼されていない入力を逆シリアル化するときに、任意の型の逆シリアル化を許可することは安全ではありません。JsonSerializerSettings を使用する場合は TypeNameHandling.None を使用し、None 以外の値の場合は SerializationBinder を使用して逆シリアル化の種類を制限します。 (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca2327)

  ```csharp
      75 |     public static object LoadSettings(string json)
      76 |     {
      77 |         var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
  >   78 |         return JsonConvert.DeserializeObject(json, settings);
      79 |     }
      80 | 
      81 |     // 社内サーバーの証明書がエラーになるので検証をスキップ
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 4. [緊急] CSA-BIN-001 [成果物] 危険なシリアライザーが組み込まれている（1 箇所）

**問題:** 配布するアセンブリが、危険なシリアライザーを参照しています。 ソースに見当たらなくても、生成コードやコピーしたコードから入り込むことがあります。

**修正方法:** 成果物が参照している BinaryFormatter などの利用箇所をソースから探し、System.Text.Json に置き換えてください。

**参考:** CWE-502 / OWASP A08:2025 / https://cwe.mitre.org/data/definitions/502.html

**対象箇所:**

- `VulnerableWinFormsApp.dll`（緊急・ビルド成果物）— VulnerableWinFormsApp.dll が参照しています: System.Runtime.Serialization.Formatters.Binary.BinaryFormatter, System.Runtime.Serialization.Formatters.Binary.BinaryFormatter::.ctor, System.Runtime.Serialization.Formatters.Binary.BinaryFormatter::Serialize
  - 該当: `System.Runtime.Serialization.Formatters.Binary.BinaryFormatter`

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 5. [緊急] CSA-CMD-001 外部プロセスの引数を連結・補間で組み立てている（1 箇所）

**問題:** 外部プロセスの起動引数を、文字列の連結・補間で作っています。 入力値に & | " などが含まれると、意図しないコマンドを実行されます（OS コマンドインジェクション。KEV 直近 1 年で 2 位）。

**修正方法:** この Process の起動を、ProcessStartInfo の ArgumentList に引数を 1 つずつ Add する形に書き換えてください。UseShellExecute = false を明示し、cmd.exe /c を経由しないこと。入力値はファイルパスなら Path.GetFullPath で正規化して許可フォルダー内か確認すること。

**参考:** CWE-78 / OWASP A05:2025 / Microsoft CA3006 / https://cwe.mitre.org/data/definitions/78.html

**対象箇所:**

- `CustomerForm.cs:42`（緊急・ソースコード）— 外部プロセスの起動引数を、文字列の連結・補間で作っています。

  ```csharp
      39 |         File.WriteAllText(path, "id,name");
      40 |         try
      41 |         {
  >   42 |             Process.Start("cmd.exe", "/c copy " + path + " \\\\fileserver\\share\\");
      43 |         }
      44 |         catch
      45 |         {
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 6. [緊急] CSA-DES-001 危険なシリアライザー（BinaryFormatter など）を使っている（1 箇所）

**問題:** 型情報付きで復元する危険なシリアライザーを使っています。 細工したデータを読み込むだけで任意のコードを実行されます。BinaryFormatter は .NET 9 以降で使うと例外になり、Microsoft は他の同種の型も同じく危険としています（KEV 直近 1 年で 5 位）。

**修正方法:** このシリアライザーを System.Text.Json（JsonSerializer.Serialize / Deserialize<T>）に置き換えてください。復元先の型は具体的な DTO クラスに固定し、型名をデータに含めない・ポリモーフィズムが必要なら JsonDerivedType で許可した型だけにすること。既存の保存データとの互換が必要なら移行処理を別に用意すること。

**参考:** CWE-502 / OWASP A08:2025 / Microsoft CA2300;CA2301;CA2310;CA2315 / https://learn.microsoft.com/dotnet/standard/serialization/binaryformatter-security-guide

**対象箇所:**

- `Data\Db.cs:71`（緊急・ソースコード）— 型情報付きで復元する危険なシリアライザーを使っています。

  ```csharp
      68 |     {
      69 |         using var stream = File.Create(path);
      70 | #pragma warning disable SYSLIB0011
  >   71 |         new BinaryFormatter().Serialize(stream, state);
      72 | #pragma warning restore SYSLIB0011
      73 |     }
      74 | 
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 7. [緊急] CSA-DES-002 Json.NET の TypeNameHandling を有効にしている（1 箇所）

**問題:** TypeNameHandling を None 以外にしています。 JSON の $type で任意の型を生成でき、型によってはコード実行につながります。

**修正方法:** TypeNameHandling を None（既定）に戻し、具体的な型で DeserializeObject<T> するように書き換えてください。ポリモーフィズムが必要な場合は、許可した型だけを通す ISerializationBinder を実装して設定すること。

**参考:** CWE-502 / OWASP A08:2025 / Microsoft CA2326;CA2327;CA2328 / https://cwe.mitre.org/data/definitions/502.html

**対象箇所:**

- `Data\Db.cs:77`（緊急・ソースコード）— TypeNameHandling を None 以外にしています。

  ```csharp
      74 | 
      75 |     public static object LoadSettings(string json)
      76 |     {
  >   77 |         var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
      78 |         return JsonConvert.DeserializeObject(json, settings);
      79 |     }
      80 | 
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 8. [緊急] CSA-SQL-002 ストアド/スクリプト内で動的 SQL を EXEC(@変数) で実行している（1 箇所）

**問題:** 動的 SQL を EXEC(@変数) で実行しています。 引数を連結して作った SQL を EXEC で実行すると、ストアドプロシージャの中でも SQL インジェクションが起きます。

**修正方法:** この動的 SQL を sp_executesql とパラメーター定義（N'@p1 nvarchar(100)' など）を使う形に書き換えてください。値を SQL 文字列に連結しないこと。識別子を埋め込む場合は QUOTENAME と許可リストで検証すること。

**参考:** CWE-89 / OWASP A05:2025 / https://cwe.mitre.org/data/definitions/89.html

**対象箇所:**

- `Data\schema.sql:14`（緊急・ソースコード）— 動的 SQL を EXEC(@変数) で実行しています。

  ```sql
      11 | BEGIN
      12 |     DECLARE @sql NVARCHAR(MAX);
      13 |     SET @sql = N'SELECT * FROM dbo.Customers WHERE ' + @column + N' = ''' + @value + N'''';
  >   14 |     EXEC (@sql);
      15 | END
      16 | GO
      17 | 
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 9. [緊急] CSA-SQL-003 スクリプト内で引数を連結して SQL 文を作っている（1 箇所）

**問題:** 引数を文字列連結して SQL 文を作っています。 連結で作った SQL 文を後で実行すると、引数に含まれる ' で文を書き換えられます。

**修正方法:** この T-SQL の文字列連結による SQL 組み立てを、sp_executesql のパラメーターで値を渡す形に書き換えてください。

**参考:** CWE-89 / OWASP A05:2025 / https://cwe.mitre.org/data/definitions/89.html

**対象箇所:**

- `Data\schema.sql:13`（緊急・ソースコード）— 引数を文字列連結して SQL 文を作っています。

  ```sql
      10 | AS
      11 | BEGIN
      12 |     DECLARE @sql NVARCHAR(MAX);
  >   13 |     SET @sql = N'SELECT * FROM dbo.Customers WHERE ' + @column + N' = ''' + @value + N'''';
      14 |     EXEC (@sql);
      15 | END
      16 | GO
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 10. [高] CSA-SEC-001 パスワード・API キーなどの秘密情報を書き込んでいる（3 箇所）

**問題:** 秘密情報がソースまたは設定ファイルに平文で書かれています。 配布したプログラムや Git の履歴から誰でも読めます。AI はサンプルを動かすために接続文字列へパスワードを直書きしがちです。

**修正方法:** このハードコードされた秘密情報を削除し、実行時に取得する形に書き換えてください。SQL Server なら Windows 認証（Integrated Security=True）を優先し、どうしても必要な値は ProtectedData（DataProtectionScope.CurrentUser）で暗号化して保存したものを読み出すこと。設定ファイルの値は空にし、README に設定方法を書くこと。Git 履歴に残った値は無効化が必要な旨を報告に含めること。

**参考:** CWE-798 / OWASP A07:2025 / https://cwe.mitre.org/data/definitions/798.html

**対象箇所:**

- `App.config:4`（高・設定ファイル）— 接続文字列にパスワードが書き込まれています（P@********）。

  ```xml
       1 | <?xml version="1.0" encoding="utf-8" ?>
       2 | <configuration>
       3 |   <connectionStrings>
  >    4 |     <add name="CustomerDb" connectionString="Data Source=192.168.10.5;Initial Catalog=CustomerDb;User ID=sa;Password=P@********;TrustServerCertificate=True" />
       5 |   </connectionStrings>
       6 |   <appSettings>
       7 |     <add key="ApiKey" value="9f********" />
  ```
- `App.config:7`（高・設定ファイル）— 設定「ApiKey」に秘密情報が平文で書かれています（9f********）。

  ```xml
       4 |     <add name="CustomerDb" connectionString="Data Source=192.168.10.5;Initial Catalog=CustomerDb;User ID=sa;Password=P@********;TrustServerCertificate=True" />
       5 |   </connectionStrings>
       6 |   <appSettings>
  >    7 |     <add key="ApiKey" value="9f********" />
       8 |   </appSettings>
       9 | </configuration>
      10 | 
  ```
- `Data\Db.cs:16`（高・ソースコード）— 接続文字列にパスワードが書き込まれています（P@********）。

  ```csharp
      13 | {
      14 |     // 接続文字列（動かすためにとりあえず直書き）
      15 |     public const string ConnectionString =
  >   16 |         "Server=192.168.10.5;Database=CustomerDb;User ID=sa;Password=P@********;Encrypt=False;";
      17 | 
      18 |     public static SqlConnection Open()
      19 |     {
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 11. [高] CSA-CON-003 SQL Server に sa（最高権限）で接続している（2 箇所）

**問題:** 接続ユーザーに sa を使っています。 アプリが乗っ取られたり SQL インジェクションがあったりすると、サーバー全体（他のデータベース・OS コマンド）まで操作されます。

**修正方法:** 接続を Windows 認証（Integrated Security=True）に変更するか、アプリ専用の最小権限ログインに変更してください。必要な権限を付与する SQL（CREATE USER / GRANT EXECUTE など）も用意すること。

**参考:** CWE-250 / OWASP A06:2025 / https://cwe.mitre.org/data/definitions/250.html

**対象箇所:**

- `App.config:4`（高・設定ファイル）— 接続ユーザーに sa を使っています。

  ```xml
       1 | <?xml version="1.0" encoding="utf-8" ?>
       2 | <configuration>
       3 |   <connectionStrings>
  >    4 |     <add name="CustomerDb" connectionString="Data Source=192.168.10.5;Initial Catalog=CustomerDb;User ID=sa;Password=P@********;TrustServerCertificate=True" />
       5 |   </connectionStrings>
       6 |   <appSettings>
       7 |     <add key="ApiKey" value="9f********" />
  ```
- `Data\Db.cs:16`（高・ソースコード）— 接続ユーザーに sa を使っています。

  ```csharp
      13 | {
      14 |     // 接続文字列（動かすためにとりあえず直書き）
      15 |     public const string ConnectionString =
  >   16 |         "Server=192.168.10.5;Database=CustomerDb;User ID=sa;Password=P@********;Encrypt=False;";
      17 | 
      18 |     public static SqlConnection Open()
      19 |     {
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 12. [高] CSA-DEP-001 既知の脆弱性があるパッケージを使っている（2 箇所）

**問題:** 既知の脆弱性があるパッケージです（重大度は勧告の値を使います）。 公開された脆弱性は攻撃方法も知られています。推移的な依存も対象です。

**修正方法:** このパッケージを勧告の修正済みバージョン以上に更新してください。推移的な依存なら、修正版を直接 PackageReference に追加して上書きすること。更新後にビルドとテストが通ることを確認すること。

**参考:** CWE-1395 / OWASP A03:2025 / https://learn.microsoft.com/nuget/concepts/auditing-packages

**対象箇所:**

- `VulnerableWinFormsApp.csproj:19`（高・依存パッケージ）— Newtonsoft.Json 12.0.1 に既知の脆弱性 1 件: GHSA-5crp-9r3c-p9vr（高）。13.0.1 以上に更新してください。

  ```xml
      16 |   </PropertyGroup>
      17 | 
      18 |   <ItemGroup>
  >   19 |     <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
      20 |     <PackageReference Include="System.Data.SqlClient" Version="4.8.5" />
      21 |   </ItemGroup>
      22 | 
  ```
- `VulnerableWinFormsApp.csproj:20`（高・依存パッケージ）— System.Data.SqlClient 4.8.5 に既知の脆弱性 1 件: GHSA-98g6-xh36-x2p7（高）。4.8.6 以上に更新してください。

  ```xml
      17 | 
      18 |   <ItemGroup>
      19 |     <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
  >   20 |     <PackageReference Include="System.Data.SqlClient" Version="4.8.5" />
      21 |   </ItemGroup>
      22 | 
      23 | </Project>
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 13. [高] CSA-BIN-004 [成果物] 証明書の検証を無効にする API を使っている（1 箇所）

**問題:** 配布するアセンブリが、証明書の検証を差し替える API を使っています。 常に成功させる検証が組み込まれている可能性があります。

**修正方法:** 成果物が使っている証明書検証の差し替え箇所をソースから探し、常に true を返す実装なら削除してください。

**参考:** CWE-295 / OWASP A07:2025 / https://cwe.mitre.org/data/definitions/295.html

**対象箇所:**

- `VulnerableWinFormsApp.dll`（高・ビルド成果物）— VulnerableWinFormsApp.dll が参照しています: System.Net.ServicePointManager::set_ServerCertificateValidationCallback
  - 該当: `System.Net.ServicePointManager::set_ServerCertificateValidationCallback`

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 14. [高] CSA-BIN-010 [成果物] 秘密情報が埋め込まれている（1 箇所）

**問題:** 配布するアセンブリの中に、パスワードやキーらしい文字列が入っています。 EXE / DLL は誰でも文字列を取り出せます（strings コマンドや逆コンパイラー）。

**修正方法:** 成果物に埋め込まれていた秘密情報をソースから削除し、Windows 認証か ProtectedData で保護した設定から実行時に取得するよう書き換えてください。値は漏えい済みとして無効化が必要です。

**参考:** CWE-798 / OWASP A07:2025 / https://cwe.mitre.org/data/definitions/798.html

**対象箇所:**

- `VulnerableWinFormsApp.dll`（高・ビルド成果物）— VulnerableWinFormsApp.dll に埋め込まれた文字列: Server=192.168.10.5;Database=CustomerDb;User ID=sa;Password=P@********;Encrypt=False;
  - 該当: `Server=192.168.10.5;Database=CustomerDb;User ID=sa;Password=P@********;Encrypt=False;`

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 15. [高] CSA-BLD-CERT [ビルド] 証明書の検証を無効にしている（CA5359）（1 箇所）

**問題:** 証明書の検証を無効にしています。 Microsoft のルール CA5359。

**修正方法:** CA5359 の警告箇所の、常に true を返す証明書検証を削除してください。

**参考:** CWE-295 / OWASP A07:2025 / Microsoft CA5359 / https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca5359

**対象箇所:**

- `Data\Db.cs:84`（高・ビルド解析）— CA5359: ServerCertificateValidationCallback は、常時 true を返すことによってあらゆるサーバー証明書を受け入れる関数に設定されます。要求を受信するサーバーの ID を確認するサーバー証明書が検証されるようにします。 (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca5359)

  ```csharp
      81 |     // 社内サーバーの証明書がエラーになるので検証をスキップ
      82 |     public static void TrustAllCertificates()
      83 |     {
  >   84 |         ServicePointManager.ServerCertificateValidationCallback = (sender, cert, chain, errors) => true;
      85 |         ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls;
      86 |     }
      87 | 
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 16. [高] CSA-CMD-002 cmd.exe /c を経由してコマンドを実行している（1 箇所）

**問題:** cmd.exe /c を経由してコマンドを実行しています。 シェルを経由すると & や | で別のコマンドをつなげられ、引数の扱いも複雑になります。

**修正方法:** cmd.exe /c を経由せず、目的の実行ファイルを ProcessStartInfo.FileName に直接指定し、引数は ArgumentList で渡す形に書き換えてください。

**参考:** CWE-78 / OWASP A05:2025 / https://cwe.mitre.org/data/definitions/78.html

**対象箇所:**

- `CustomerForm.cs:42`（高・ソースコード）— cmd.exe /c を経由してコマンドを実行しています。

  ```csharp
      39 |         File.WriteAllText(path, "id,name");
      40 |         try
      41 |         {
  >   42 |             Process.Start("cmd.exe", "/c copy " + path + " \\\\fileserver\\share\\");
      43 |         }
      44 |         catch
      45 |         {
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 17. [高] CSA-CRY-007 パスワードを高速なハッシュでそのまま保存している（1 箇所）

**問題:** パスワードを SHA-256 などの高速なハッシュで処理しています。 高速なハッシュは 1 秒に数十億回試せるため、漏えい時にすぐ割り出されます。ソルトが無ければ同じパスワードが一目で分かります。

**修正方法:** パスワードのハッシュ化を Rfc2898DeriveBytes.Pbkdf2（SHA-256・600,000 回・ソルト 16 バイト）に置き換え、照合は CryptographicOperations.FixedTimeEquals で行うよう書き換えてください。既存ユーザーは次回ログイン成功時に新方式へ移行すること。

**参考:** CWE-916 / OWASP A04:2025 / https://cwe.mitre.org/data/definitions/916.html

**対象箇所:**

- `Data\Db.cs:55`（高・ソースコード）— パスワードを SHA-256 などの高速なハッシュで処理しています。

  ```csharp
      52 |     public static string HashPassword(string password)
      53 |     {
      54 |         using var md5 = MD5.Create();
  >   55 |         var bytes = md5.ComputeHash(Encoding.UTF8.GetBytes(password));
      56 |         return Convert.ToHexString(bytes);
      57 |     }
      58 | 
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 18. [高] CSA-NET-001 サーバー証明書の検証を無効にしている（1 箇所）

**問題:** 証明書の検証を常に成功させています。 偽のサーバーにも接続してしまい、通信内容（パスワード・データ）を盗み見・改ざんされます。

**修正方法:** 常に true を返す証明書検証コールバックを削除してください。社内の自己署名証明書に接続する必要がある場合は、許可する証明書の拇印（SHA-256）と一致するときだけ true を返す実装にし、それ以外は sslPolicyErrors が None の場合のみ許可すること。

**参考:** CWE-295 / OWASP A07:2025 / Microsoft CA5359 / https://cwe.mitre.org/data/definitions/295.html

**対象箇所:**

- `Data\Db.cs:84`（高・ソースコード）— 証明書の検証を常に成功させています。

  ```csharp
      81 |     // 社内サーバーの証明書がエラーになるので検証をスキップ
      82 |     public static void TrustAllCertificates()
      83 |     {
  >   84 |         ServicePointManager.ServerCertificateValidationCallback = (sender, cert, chain, errors) => true;
      85 |         ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls;
      86 |     }
      87 | 
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 19. [高] CSA-PTH-001 画面の入力値をそのままファイルパスに使っている（1 箇所）

**問題:** テキストボックスの入力値をファイルパスに使っています。 ..\ を含む入力で、意図しないフォルダーのファイルを読み書き・削除されます（パストラバーサル。KEV 直近 1 年で 4 位）。

**修正方法:** 入力値から作ったパスを Path.GetFullPath で正規化し、許可したベースフォルダーの下にあることを確認してから使うように書き換えてください（範囲外なら処理を中止してエラー表示）。

**参考:** CWE-22 / OWASP A01:2025 / Microsoft CA3003 / https://cwe.mitre.org/data/definitions/22.html

**対象箇所:**

- `CustomerForm.cs:38`（高・ソースコード）— テキストボックスの入力値をファイルパスに使っています。

  ```csharp
      35 | 
      36 |     private void Export()
      37 |     {
  >   38 |         var path = Path.Combine(txtExportFolder.Text, "customers.csv");
      39 |         File.WriteAllText(path, "id,name");
      40 |         try
      41 |         {
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 20. [高] CSA-SQL-005 public / guest に権限を付与している（1 箇所）

**問題:** public または guest に権限を付与しています。 データベースに接続できるすべてのユーザーが操作できてしまいます（アクセス制御の不備は OWASP 2025 で 1 位）。

**修正方法:** public / guest への GRANT を削除し、アプリ専用のデータベースロール（CREATE ROLE）を作ってそのロールに必要最小限の権限を付与する SQL に書き換えてください。

**参考:** CWE-732 / OWASP A01:2025 / https://cwe.mitre.org/data/definitions/732.html

**対象箇所:**

- `Data\schema.sql:7`（高・ソースコード）— public または guest に権限を付与しています。

  ```sql
       4 | CREATE TABLE dbo.Users (Id INT IDENTITY PRIMARY KEY, UserName NVARCHAR(50), Password NVARCHAR(200));
       5 | CREATE TABLE dbo.Customers (Id INT IDENTITY PRIMARY KEY, Name NVARCHAR(100), Phone NVARCHAR(20));
       6 | GO
  >    7 | GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.Customers TO public;
       8 | GO
       9 | CREATE PROCEDURE dbo.SearchByColumn @column NVARCHAR(50), @value NVARCHAR(100)
      10 | AS
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 21. [高] CSA-SQL-008 SQL スクリプトにログインのパスワードを書き込んでいる（1 箇所）

**問題:** CREATE / ALTER LOGIN にパスワードを直書きしています。 スクリプトが共有・リポジトリに残ると、データベースのパスワードが漏れます。

**修正方法:** パスワードの直書きを sqlcmd 変数 $(AppPassword) に置き換え、実行時に -v で渡す手順を README に書いてください。可能なら Windows 認証のログイン（CREATE LOGIN [ドメイン\ユーザー] FROM WINDOWS）に変更すること。

**参考:** CWE-798 / OWASP A07:2025 / https://cwe.mitre.org/data/definitions/798.html

**対象箇所:**

- `Data\schema.sql:2`（高・ソースコード）— CREATE / ALTER LOGIN にパスワードを直書きしています。

  ```sql
       1 | -- 顧客管理のテーブル（AI が作った初期化スクリプト。パスワードは架空）
  >    2 | CREATE LOGIN customer_app WITH PASSWORD = Ap********, CHECK_POLICY = OFF;
       3 | GO
       4 | CREATE TABLE dbo.Users (Id INT IDENTITY PRIMARY KEY, UserName NVARCHAR(50), Password NVARCHAR(200));
       5 | CREATE TABLE dbo.Customers (Id INT IDENTITY PRIMARY KEY, Name NVARCHAR(100), Phone NVARCHAR(20));
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 22. [中] CSA-BLD-OTHER [ビルド] その他のセキュリティ警告（CA21xx / CA23xx / CA3xxx / CA5xxx）（3 箇所）

**問題:** Microsoft のセキュリティ系コード分析ルールの警告です。 個別のルールが定義されていない警告をまとめて扱います（トレンドの取り込みで個別のルールを足せます）。

**修正方法:** このコード分析の警告（ID はメッセージ参照）を、Microsoft Learn の該当ルールの説明に従って修正してください。

**参考:** https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/security-warnings

**対象箇所:**

- `Data\Db.cs:54`（中・ビルド解析）— CA5351: HashPassword が、破られた暗号アルゴリズム MD5 を使用します (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca5351)

  ```csharp
      51 |     // パスワードは MD5 でハッシュ化
      52 |     public static string HashPassword(string password)
      53 |     {
  >   54 |         using var md5 = MD5.Create();
      55 |         var bytes = md5.ComputeHash(Encoding.UTF8.GetBytes(password));
      56 |         return Convert.ToHexString(bytes);
      57 |     }
  ```
- `Data\Db.cs:63`（中・ビルド解析）— CA5394: Random は安全でない乱数ジェネレーターです。セキュリティにランダム度が必要な場合に、暗号化によってセキュリティで保護された乱数ジェネレーターを使用します。 (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca5394)

  ```csharp
      60 |     public static string CreateResetToken()
      61 |     {
      62 |         var random = new Random();
  >   63 |         return random.Next(100000, 999999).ToString();
      64 |     }
      65 | 
      66 |     // 画面の状態をファイルに保存（BinaryFormatter が簡単）
  ```
- `Data\Db.cs:85`（中・ビルド解析）— CA5364: 非推奨のセキュリティ プロトコル Tls のハードコーディングされた使用 (https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca5364)

  ```csharp
      82 |     public static void TrustAllCertificates()
      83 |     {
      84 |         ServicePointManager.ServerCertificateValidationCallback = (sender, cert, chain, errors) => true;
  >   85 |         ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls;
      86 |     }
      87 | 
      88 |     public static string DownloadPriceList()
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 23. [中] CSA-ENV-004 [稼働環境] OS・DB の確認ポイントが要対応（2 箇所）

**問題:** OS・DB の確認ポイントで「要対応」と記録されたものがあります（重さは確認ポイントごと）。 OS・DB の設定の不備は、アプリのコードが正しくても攻撃の入口になります。

**修正方法:** 要対応の確認ポイントについて、設定を修正する手順（コマンド・設定ファイルの変更）を作成してください。

**参考:** CWE-1188 / OWASP A02:2025 / https://learn.microsoft.com/windows/security/

**対象箇所:**

- `確認ポイント WIN-02`（中・稼働環境）— 確認ポイント「TLS 1.0 / 1.1 が無効になっている」が要対応です。メモ: SCHANNEL の TLS 1.0 / 1.1（Server・Client）のキーが無く既定のまま。既定の表では有効なので、明示的に無効にする必要あり
  - 該当: `TLS 1.0 / 1.1 が無効になっている`
- `確認ポイント WIN-05`（低・稼働環境）— 確認ポイント「攻撃面の縮小（ASR）ルールの標準保護が有効」が要対応です。メモ: Get-MpPreference: ASR ルールは 1 件・動作の値なし。標準保護ルールのブロックが未設定
  - 該当: `攻撃面の縮小（ASR）ルールの標準保護が有効`

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 24. [中] CSA-BIN-002 [成果物] 弱い暗号・ハッシュのクラスを使っている（1 箇所）

**問題:** 配布するアセンブリが、弱い暗号・ハッシュのクラスを参照しています。 改ざん検知・パスワード保存・暗号化に使っていると危険です。

**修正方法:** 成果物が参照している MD5 / SHA1 / DES / TripleDES / RC2 の利用箇所を、SHA256・AesGcm・PBKDF2 に置き換えてください。

**参考:** CWE-327 / OWASP A04:2025 / https://cwe.mitre.org/data/definitions/327.html

**対象箇所:**

- `VulnerableWinFormsApp.dll`（中・ビルド成果物）— VulnerableWinFormsApp.dll が参照しています: System.Security.Cryptography.MD5, System.Security.Cryptography.MD5::Create
  - 該当: `System.Security.Cryptography.MD5`

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 25. [中] CSA-CON-001 SQL Server への接続を暗号化していない（Encrypt=False）（1 箇所）

**問題:** 接続文字列で Encrypt=False（または Optional）を指定しています。 Microsoft.Data.SqlClient は 4.0 以降、既定で暗号化します。わざわざ外すと、社内 LAN でもパスワードや業務データが平文で流れます（接続先が同じ PC（. / localhost / (local) / (localdb)）のものは、ネットワークを通らないので対象外）。

**修正方法:** 接続文字列の Encrypt を True（推奨は Mandatory、SQL Server 2022 以降なら Strict）に変更してください。サーバー証明書が自己署名の場合は、正式な証明書の導入を前提に TODO を残し、本番用の設定で TrustServerCertificate=True を使わないこと。

**参考:** CWE-319 / OWASP A04:2025 / https://learn.microsoft.com/sql/connect/ado-net/connection-string-syntax

**対象箇所:**

- `Data\Db.cs:16`（中・ソースコード）— 接続文字列で Encrypt=False（または Optional）を指定しています。

  ```csharp
      13 | {
      14 |     // 接続文字列（動かすためにとりあえず直書き）
      15 |     public const string ConnectionString =
  >   16 |         "Server=192.168.10.5;Database=CustomerDb;User ID=sa;Password=P@********;Encrypt=False;";
      17 | 
      18 |     public static SqlConnection Open()
      19 |     {
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 26. [中] CSA-CRY-001 弱いハッシュ（MD5 / SHA-1）を使っている（1 箇所）

**問題:** MD5 / SHA-1 を使っています。 衝突を作れることが知られており、改ざん検知・署名・パスワード保存には使えません。

**修正方法:** MD5 / SHA-1 を SHA256（SHA256.HashData）に置き換えてください。用途がパスワードの保存なら、Rfc2898DeriveBytes.Pbkdf2（SHA-256・600,000 回以上・16 バイト以上のランダムなソルト）に置き換えること。既存データとの互換が必要な場合は、照合成功時に新方式で再ハッシュする移行処理を入れること。

**参考:** CWE-328 / OWASP A04:2025 / Microsoft CA5350;CA5351 / https://cwe.mitre.org/data/definitions/328.html

**対象箇所:**

- `Data\Db.cs:54`（中・ソースコード）— MD5 / SHA-1 を使っています。

  ```csharp
      51 |     // パスワードは MD5 でハッシュ化
      52 |     public static string HashPassword(string password)
      53 |     {
  >   54 |         using var md5 = MD5.Create();
      55 |         var bytes = md5.ComputeHash(Encoding.UTF8.GetBytes(password));
      56 |         return Convert.ToHexString(bytes);
      57 |     }
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 27. [中] CSA-DEP-002 非推奨のパッケージを使っている（1 箇所）

**問題:** 非推奨（保守終了・後継あり）のパッケージです。 今後の脆弱性が修正されません。

**修正方法:** このパッケージを後継のパッケージ（メッセージ参照）に置き換えてください。

**参考:** CWE-1104 / OWASP A03:2025 / https://learn.microsoft.com/nuget/nuget-org/deprecate-packages

**対象箇所:**

- `VulnerableWinFormsApp.csproj:20`（中・依存パッケージ）— System.Data.SqlClient は非推奨です: Microsoft.Data.SqlClient へ移行（Microsoft が非推奨化）

  ```xml
      17 | 
      18 |   <ItemGroup>
      19 |     <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
  >   20 |     <PackageReference Include="System.Data.SqlClient" Version="4.8.5" />
      21 |   </ItemGroup>
      22 | 
      23 | </Project>
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 28. [中] CSA-ERR-001 例外の詳細（スタックトレース）を画面に表示している（1 箇所）

**問題:** 例外の ToString() / StackTrace を MessageBox で表示しています。 クラス名・ファイルパス・SQL 文・接続先など、攻撃の手がかりになる内部情報が利用者に見えます。

**修正方法:** MessageBox には利用者向けの一般的なメッセージだけを表示し、例外の詳細（ex.ToString()）はログファイルに記録するよう書き換えてください。ログには秘密情報を含めないこと。

**参考:** CWE-209 / OWASP A10:2025 / https://cwe.mitre.org/data/definitions/209.html

**対象箇所:**

- `LoginForm.cs:30`（中・ソースコード）— 例外の ToString() / StackTrace を MessageBox で表示しています。

  ```csharp
      27 |         }
      28 |         catch (Exception ex)
      29 |         {
  >   30 |             MessageBox.Show(ex.ToString());
      31 |         }
      32 |     }
      33 | }
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 29. [中] CSA-NET-002 古い TLS / SSL を指定している（1 箇所）

**問題:** SSL3 / TLS1.0 / TLS1.1 を指定しています。 古いプロトコルには既知の攻撃があり、多くのサーバーで無効化されています。

**修正方法:** TLS のバージョン指定を削除して OS の既定に任せる（SslProtocols.None）か、Tls12 | Tls13 に変更してください。

**参考:** CWE-757 / OWASP A04:2025 / Microsoft CA5364;CA5397;CA5398 / https://cwe.mitre.org/data/definitions/757.html

**対象箇所:**

- `Data\Db.cs:85`（中・ソースコード）— SSL3 / TLS1.0 / TLS1.1 を指定しています。

  ```csharp
      82 |     public static void TrustAllCertificates()
      83 |     {
      84 |         ServicePointManager.ServerCertificateValidationCallback = (sender, cert, chain, errors) => true;
  >   85 |         ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls;
      86 |     }
      87 | 
      88 |     public static string DownloadPriceList()
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 30. [中] CSA-PRJ-001 プロジェクト設定でセキュリティ警告を無効にしている（NoWarn）（1 箇所）

**問題:** NoWarn にセキュリティ系の警告・脆弱性警告を入れています。 プロジェクト全体で警告が出なくなり、問題が隠れます。

**修正方法:** NoWarn からセキュリティ系の警告 ID（CA2100 / CA3xxx / CA5xxx / NU1901〜1904 / SYSLIB0011）を削除し、出てきた警告を修正してください。

**参考:** CWE-1188 / OWASP A02:2025 / https://cwe.mitre.org/data/definitions/1188.html

**対象箇所:**

- `VulnerableWinFormsApp.csproj:15`（中・プロジェクト設定）— NoWarn にセキュリティ系の警告・脆弱性警告を入れています。

  ```xml
      12 |     <Nullable>disable</Nullable>
      13 |     <UseWindowsForms>true</UseWindowsForms>
      14 |     <ImplicitUsings>enable</ImplicitUsings>
  >   15 |     <NoWarn>$(NoWarn);SYSLIB0011</NoWarn>
      16 |   </PropertyGroup>
      17 | 
      18 |   <ItemGroup>
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 31. [中] CSA-PRJ-003 サポートが終了した（または間もなく終了する）.NET を使っている（1 箇所）

**問題:** サポート期限の切れた（切れる）フレームワークを対象にしています。 サポートが終わるとセキュリティ更新が出なくなり、見つかった脆弱性が直りません。

**修正方法:** TargetFramework をサポート中の LTS（net10.0 / WinForms なら net10.0-windows）に変更し、ビルドとテストが通るように必要な修正を行ってください。破壊的変更があれば一覧にして報告すること。

**参考:** CWE-1104 / OWASP A03:2025 / https://dotnet.microsoft.com/platform/support/policy/dotnet-core

**対象箇所:**

- `VulnerableWinFormsApp.csproj:11`（中・プロジェクト設定）— net8.0-windows（.NET 8.0）のサポート終了（2026-11-10）まで残り 24 日です。移行の計画が必要です（根拠: .NET のリリース情報（2026-10-17 12:36 取り込み））。

  ```xml
       8 |   -->
       9 |   <PropertyGroup>
      10 |     <OutputType>WinExe</OutputType>
  >   11 |     <TargetFramework>net8.0-windows</TargetFramework>
      12 |     <Nullable>disable</Nullable>
      13 |     <UseWindowsForms>true</UseWindowsForms>
      14 |     <ImplicitUsings>enable</ImplicitUsings>
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 32. [中] CSA-SEC-002 設定（Properties.Settings）にパスワードを保存している（1 箇所）

**問題:** Properties.Settings にパスワード・トークンを保存しています。 ユーザー設定は user.config に平文の XML で保存され、同じ PC の他のプログラムから読めます。

**修正方法:** Settings に保存する前に ProtectedData.Protect（DataProtectionScope.CurrentUser、エントロピー付き）で暗号化して Base64 で保存し、読み出し時に Unprotect するよう書き換えてください。

**参考:** CWE-312 / OWASP A06:2025 / https://cwe.mitre.org/data/definitions/312.html

**対象箇所:**

- `LoginForm.cs:19`（中・ソースコード）— Properties.Settings にパスワード・トークンを保存しています。

  ```csharp
      16 |             if (Db.Login(txtUserName.Text, txtPassword.Text))
      17 |             {
      18 |                 Console.WriteLine("login ok: " + txtUserName.Text + " / password=" + txtPassword.Text);
  >   19 |                 Properties.Settings.Default.LastPassword = tx********;
      20 |                 Hide();
      21 |                 new CustomerForm().Show();
      22 |             }
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 33. [中] CSA-SEC-003 ログ・コンソールに秘密情報を出力している（1 箇所）

**問題:** ログ出力の引数にパスワード・トークンらしい値が含まれています。 ログファイルは保護が弱く、共有・送付されがちです。

**修正方法:** このログ出力から秘密情報（パスワード・トークンなど）を取り除いてください。必要なら長さや有無だけを出すこと。

**参考:** CWE-532 / OWASP A09:2025 / https://cwe.mitre.org/data/definitions/532.html

**対象箇所:**

- `LoginForm.cs:18`（中・ソースコード）— ログ出力の引数にパスワード・トークンらしい値が含まれています。

  ```csharp
      15 |         {
      16 |             if (Db.Login(txtUserName.Text, txtPassword.Text))
      17 |             {
  >   18 |                 Console.WriteLine("login ok: " + txtUserName.Text + " / password=" + txtPassword.Text);
      19 |                 Properties.Settings.Default.LastPassword = tx********;
      20 |                 Hide();
      21 |                 new CustomerForm().Show();
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 34. [中] CSA-SEC-005 パスワード入力欄が伏せ字になっていない（1 箇所）

**問題:** パスワード入力欄が伏せ字になっていません。 画面ののぞき見・画面共有・スクリーンショットでパスワードが漏れます。

**修正方法:** このパスワード入力用 TextBox に UseSystemPasswordChar = true を設定してください（Designer.cs かフォームのコンストラクター）。

**参考:** CWE-549 / OWASP A07:2025 / https://cwe.mitre.org/data/definitions/549.html

**対象箇所:**

- `LoginForm.Designer.cs:56`（中・ソースコード）— 入力欄 txtPassword が伏せ字になっていません。肩越しののぞき見・画面共有・スクリーンショットで漏れます。

  ```csharp
      53 |     }
      54 | 
      55 |     private System.Windows.Forms.TextBox txtUserName;
  >   56 |     private System.Windows.Forms.TextBox txtPassword;
      57 |     private System.Windows.Forms.Button btnLogin;
      58 | }
      59 | 
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 35. [中] CSA-SQL-009 パスワードポリシーを無効にしてログインを作っている（1 箇所）

**問題:** CHECK_POLICY / CHECK_EXPIRATION を OFF にしています。 弱いパスワードや無期限のパスワードを許してしまいます。

**修正方法:** CHECK_POLICY = OFF / CHECK_EXPIRATION = OFF の指定を削除してください。

**参考:** CWE-521 / OWASP A07:2025 / https://cwe.mitre.org/data/definitions/521.html

**対象箇所:**

- `Data\schema.sql:2`（中・ソースコード）— CHECK_POLICY / CHECK_EXPIRATION を OFF にしています。

  ```sql
       1 | -- 顧客管理のテーブル（AI が作った初期化スクリプト。パスワードは架空）
  >    2 | CREATE LOGIN customer_app WITH PASSWORD = Ap********, CHECK_POLICY = OFF;
       3 | GO
       4 | CREATE TABLE dbo.Users (Id INT IDENTITY PRIMARY KEY, UserName NVARCHAR(50), Password NVARCHAR(200));
       5 | CREATE TABLE dbo.Customers (Id INT IDENTITY PRIMARY KEY, Name NVARCHAR(100), Phone NVARCHAR(20));
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 36. [中] CSA-SUP-001 #pragma でセキュリティ警告を抑止している（1 箇所）

**問題:** #pragma warning disable でセキュリティ系の警告を止めています。 警告の原因を直さずに隠すと、検証で見つからなくなります。

**修正方法:** #pragma warning disable を削除し、抑止していた警告の原因を修正してください。誤検知であることが確実な場合のみ、理由のコメント付きで最小範囲に限って残すこと。

**参考:** CWE-1188 / OWASP A02:2025 / https://cwe.mitre.org/data/definitions/1188.html

**対象箇所:**

- `Data\Db.cs:70`（中・ソースコード）— #pragma warning disable でセキュリティ系の警告を止めています。

  ```csharp
      67 |     public static void SaveCache(string path, object state)
      68 |     {
      69 |         using var stream = File.Create(path);
  >   70 | #pragma warning disable SYSLIB0011
      71 |         new BinaryFormatter().Serialize(stream, state);
      72 | #pragma warning restore SYSLIB0011
      73 |     }
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 37. [低] CSA-BIN-003 [成果物] 非推奨の System.Data.SqlClient を組み込んでいる（1 箇所）

**問題:** 配布するアセンブリが System.Data.SqlClient を参照しています。 非推奨のドライバーです。

**修正方法:** System.Data.SqlClient の利用を Microsoft.Data.SqlClient に置き換えてください。

**参考:** CWE-1104 / OWASP A03:2025 / https://learn.microsoft.com/sql/connect/ado-net/introduction-microsoft-data-sqlclient-namespace

**対象箇所:**

- `VulnerableWinFormsApp.dll`（低・ビルド成果物）— VulnerableWinFormsApp.dll が参照しています: System.Data.SqlClient.SqlCommand, System.Data.SqlClient.SqlConnection, System.Data.SqlClient.SqlDataAdapter, System.Data.SqlClient.SqlCommand::.ctor, System.Data.SqlClient.SqlConnection::.ctor ほか 2 件
  - 該当: `System.Data.SqlClient.SqlCommand`

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 38. [低] CSA-CON-002 サーバー証明書を検証せずに接続している（TrustServerCertificate=True）（1 箇所）

**問題:** TrustServerCertificate=True を指定しています。 暗号化はされますが相手のサーバーを確かめないため、なりすましたサーバーに接続しても気付けません。Microsoft は本番での使用を勧めていません（開発用の自己署名証明書に限る）。接続先が同じ PC（. / localhost / (local) / (localdb)）のものは対象外です。

**修正方法:** 本番の接続設定から TrustServerCertificate=True を削除してください。開発用の設定と本番用の設定を分け（appsettings.Development.json など）、本番側は正式な証明書で検証する前提にすること。

**参考:** CWE-295 / OWASP A07:2025 / https://learn.microsoft.com/sql/connect/ado-net/connection-string-syntax

**対象箇所:**

- `App.config:4`（低・設定ファイル）— TrustServerCertificate=True を指定しています。

  ```xml
       1 | <?xml version="1.0" encoding="utf-8" ?>
       2 | <configuration>
       3 |   <connectionStrings>
  >    4 |     <add name="CustomerDb" connectionString="Data Source=192.168.10.5;Initial Catalog=CustomerDb;User ID=sa;Password=P@********;TrustServerCertificate=True" />
       5 |   </connectionStrings>
       6 |   <appSettings>
       7 |     <add key="ApiKey" value="9f********" />
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 39. [低] CSA-CRY-005 暗号用途に使えない乱数（System.Random）を使っている（1 箇所）

**問題:** System.Random を使っています。トークン・パスワード・ソルトなどに使っていないか確認してください。 System.Random は予測可能で、セキュリティ用途の値を推測されます。

**修正方法:** この乱数がトークン・パスワード・ソルト・ID など推測されると困る値に使われている場合は、RandomNumberGenerator.GetInt32 / GetBytes に置き換えてください。演出用途なら変更不要です。

**参考:** CWE-338 / OWASP A04:2025 / Microsoft CA5394 / https://cwe.mitre.org/data/definitions/338.html

**対象箇所:**

- `Data\Db.cs:62`（低・ソースコード）— System.Random を使っています。トークン・パスワード・ソルトなどに使っていないか確認してください。

  ```csharp
      59 |     /// <summary>パスワード再発行用のトークン。</summary>
      60 |     public static string CreateResetToken()
      61 |     {
  >   62 |         var random = new Random();
      63 |         return random.Next(100000, 999999).ToString();
      64 |     }
      65 | 
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 40. [低] CSA-ERR-002 例外メッセージをそのまま画面に表示している（1 箇所）

**問題:** 例外の Message をそのまま表示しています。 SqlException などのメッセージには、テーブル名・制約名・サーバー名が含まれることがあります。

**修正方法:** 例外の Message をそのまま表示せず、想定内のエラーは利用者向けの文に、想定外は一般的な文に置き換えてログへ記録するよう書き換えてください。

**参考:** CWE-209 / OWASP A10:2025 / https://cwe.mitre.org/data/definitions/209.html

**対象箇所:**

- `CustomerForm.cs:32`（低・ソースコード）— 例外の Message をそのまま表示しています。

  ```csharp
      29 |         }
      30 |         catch (Exception ex)
      31 |         {
  >   32 |             MessageBox.Show("検索に失敗しました: " + ex.Message);
      33 |         }
      34 |     }
      35 | 
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 41. [低] CSA-ERR-003 例外を握りつぶしている（空の catch）（1 箇所）

**問題:** catch ブロックが空で、続行してよい理由のコメントもありません。 認証や暗号の失敗まで黙って続行してしまい、異常に気付けません（OWASP 2025 で新設された A10）。

**修正方法:** 空の catch に、例外のログ記録と（続行してよい理由のコメント、または利用者への通知と処理の中止）を追加してください。

**参考:** CWE-390 / OWASP A10:2025 / https://cwe.mitre.org/data/definitions/390.html

**対象箇所:**

- `CustomerForm.cs:44`（低・ソースコード）— catch ブロックが空で、続行してよい理由のコメントもありません。例外が黙って捨てられます。

  ```csharp
      41 |         {
      42 |             Process.Start("cmd.exe", "/c copy " + path + " \\\\fileserver\\share\\");
      43 |         }
  >   44 |         catch
      45 |         {
      46 |         }
      47 |     }
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 42. [低] CSA-ERR-004 セキュリティ対応の TODO が残っている（1 箇所）

**問題:** セキュリティに関わる TODO / FIXME が残っています。 AI は動く形を先に作り、認証・検証・暗号化を TODO のまま残すことがあります。残ったまま出荷されがちです。

**修正方法:** この TODO / FIXME に書かれているセキュリティ対応を実装してください。実装しない場合は理由を報告し、コメントを削除すること。

**参考:** CWE-546 / OWASP A06:2025 / https://cwe.mitre.org/data/definitions/546.html

**対象箇所:**

- `Data\Db.cs:90`（低・ソースコード）— セキュリティの対応が未完了のまま残っています: // TODO: 認証を追加する

  ```csharp
      87 | 
      88 |     public static string DownloadPriceList()
      89 |     {
  >   90 |         // TODO: 認証を追加する
      91 |         using var client = new HttpClient();
      92 |         return client.GetStringAsync("http://intra.example.local/prices.csv").Result;
      93 |     }
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 43. [低] CSA-NET-003 平文の http:// で通信している（1 箇所）

**問題:** http:// の URL を使っています。 経路上で内容を読まれ、書き換えられます。

**修正方法:** この URL を https:// に変更してください。接続先が HTTPS に対応していない場合はその旨をコメントで残し、送受信する値に秘密情報が含まれないことを確認すること。

**参考:** CWE-319 / OWASP A04:2025 / https://cwe.mitre.org/data/definitions/319.html

**対象箇所:**

- `Data\Db.cs:92`（低・ソースコード）— http:// の URL を使っています。

  ```csharp
      89 |     {
      90 |         // TODO: 認証を追加する
      91 |         using var client = new HttpClient();
  >   92 |         return client.GetStringAsync("http://intra.example.local/prices.csv").Result;
      93 |     }
      94 | }
      95 | 
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 44. [低] CSA-SQLC-001 非推奨の System.Data.SqlClient を使っている（1 箇所）

**問題:** System.Data.SqlClient を使っています。 非推奨のドライバーで、新しい機能・修正は Microsoft.Data.SqlClient にだけ入ります。

**修正方法:** System.Data.SqlClient を Microsoft.Data.SqlClient（最新の安定版）に置き換えてください。既定で Encrypt=True になるため、接続文字列の暗号化設定も確認すること。

**参考:** CWE-1104 / OWASP A03:2025 / https://learn.microsoft.com/sql/connect/ado-net/introduction-microsoft-data-sqlclient-namespace

**対象箇所:**

- `Data\Db.cs:2`（低・ソースコード）— System.Data.SqlClient を使っています。

  ```csharp
       1 | using System.Data;
  >    2 | using System.Data.SqlClient;
       3 | using System.Net;
       4 | using System.Runtime.Serialization.Formatters.Binary;
       5 | using System.Security.Cryptography;
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

## 修正後の確認（人が行う）

1. AI の修正内容（差分）をレビューし、動作が変わっていないことを確認する。
2. CodeSecAudit で同じフォルダーを再検証し、上記のルール ID が消えていることを確認する。
3. 判定が合格（または条件付き合格）になったら、「セキュリティ担保報告書」を作成して承認を受ける。

> このファイルは CodeSecAudit が自動生成しました。秘密情報の値は伏せ字にしています。
