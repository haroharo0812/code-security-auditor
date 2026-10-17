# 事前調査メモ: RDBMS・OS の検査観点(CodeSecAudit 追加ルール用)

- 調査日: 2026-10-17
- 情報源: ベンダー公式文書のみ(Microsoft Learn / docs.oracle.com / postgresql.org / dev.mysql.com / mariadb.com / sqlite.org / ibm.com / npgsql.org / mysqlconnector.net / nuget.org / Red Hat / Ubuntu / Debian / SUSE / OpenBSD man)。Docker 公式イメージの説明は docker-library/docs(公式イメージの文書リポジトリ)を参照。
- 表記: 各事実の末尾に「実際に読んだ URL」を付けた。読んだページで確認できなかった事項は **未確認** と明記した。推測で埋めていない。
- CIS Benchmark は今回は参照していない(必要なら二次資料として後日追加)。

---

## 第1部 .NET データプロバイダーと接続文字列

### 1-1. Npgsql(PostgreSQL)

| 項目 | 確認した内容 | 出典 |
|---|---|---|
| 最新版 | Npgsql 10.0.3(NuGet の Last Updated 2026-05-27)。10.0.0 は 2025-11-22 | https://www.nuget.org/packages/Npgsql |
| EF Core | Npgsql.EntityFrameworkCore.PostgreSQL 10.0.3(2026-07-10)、11.0.0-rc.1.1 あり | https://www.nuget.org/packages/Npgsql.EntityFrameworkCore.PostgreSQL |
| `SSL Mode` | 既定 `Prefer`。値は `Disable` / `Allow` / `Prefer` / `Require` / `VerifyCA` / `VerifyFull` | https://www.npgsql.org/doc/connection-string-parameters.html / https://www.npgsql.org/doc/security.html |
| 証明書検証 | `Disable`=暗号化なし、`Allow`/`Prefer`=暗号化は状況次第で**証明書検証なし**、`Require`=暗号化するが**サーバー同一性を検証しない**、`VerifyCA`=CA 検証、`VerifyFull`=CA+ホスト名検証 | https://www.npgsql.org/doc/security.html |
| 既定値の変更 | 6.0 で既定が `Disable` → `Prefer` に変更 | https://www.npgsql.org/doc/release-notes/6.0.html |
| `Require` の意味変更 | 6.0/7.0 は `Require` に `Trust Server Certificate=true` の併記を必須化。8.0 でその要求を撤廃し、`Require` は標準 PostgreSQL 同様に**証明書を検証しない**。検証したいなら `VerifyCA`/`VerifyFull` | https://www.npgsql.org/doc/release-notes/8.0.html / https://www.npgsql.org/doc/release-notes/6.0.html |
| `Trust Server Certificate` | 既定 false。「サーバー証明書を検証せずに信頼する」。接続文字列一覧ページでは Obsolete 欄ではなく Security 欄に掲載(現行で廃止表記なし) | https://www.npgsql.org/doc/connection-string-parameters.html |
| `Include Error Detail` | 既定 false。true で `PostgresException.Detail` 等にサーバー側詳細が載り、**機微データを含みうる** | https://www.npgsql.org/doc/connection-string-parameters.html |
| `Log Parameters` | 既定 false。true でコマンド実行時にパラメーター値をログ出力 | https://www.npgsql.org/doc/connection-string-parameters.html |
| パラメーターログ API | `NpgsqlDataSourceBuilder.EnableParameterLogging()`、`AddNpgsqlDataSource(..., b => b.EnableParameterLogging())`、`NpgsqlLoggingConfiguration.InitializeLogging(loggerFactory, parameterLoggingEnabled: true)`。公式警告「本番で有効のままにしない」 | https://www.npgsql.org/doc/diagnostics/logging.html |
| `Persist Security Info` | 既定 false | https://www.npgsql.org/doc/connection-string-parameters.html |
| `Root Certificate` | 既定は環境変数 PGSSLROOTCERT | 同上 |
| `Check Certificate Revocation` | 既定 false | 同上 |
| `Channel Binding` | 既定 `Prefer`(8.0 で追加) | 同上 |
| コマンド系クラス | `NpgsqlDataSource`、`NpgsqlDataSourceBuilder`、`NpgsqlSlimDataSourceBuilder`、`NpgsqlCommand`、`NpgsqlConnection`、`NpgsqlBatch`/`NpgsqlBatchCommand`、`NpgsqlDataReader`、`NpgsqlParameter`/`NpgsqlParameter<T>`、`NpgsqlTransaction` | https://www.npgsql.org/doc/basic-usage.html |
| プレースホルダー | 位置指定 `$1, $2`(6.0 以降ネイティブ・推奨)、名前付き `@p1`(Npgsql が書き換え) | 同上 |

参考(libpq 側): `sslmode` 既定 `prefer`。`require` は「ルート CA ファイルがあれば verify-ca 相当で検証」。`disable`/`allow`/`prefer` は検証しない。`sslnegotiation=direct` は PostgreSQL 17 から。 https://www.postgresql.org/docs/current/libpq-connect.html

**ルール化メモ**: `SSL Mode\s*=\s*(Disable|Allow|Prefer|Require)`(検証なし)、`Trust Server Certificate\s*=\s*true`、`Include Error Detail\s*=\s*true`、`Log Parameters\s*=\s*true`、`EnableParameterLogging\(`、`parameterLoggingEnabled\s*:\s*true`。

### 1-2. MySqlConnector

| 項目 | 確認した内容 | 出典 |
|---|---|---|
| 最新版 | MySqlConnector 2.6.2(2026-08-11) | https://www.nuget.org/packages/MySqlConnector |
| `SslMode`(別名 `SSL Mode`) | 既定 `Preferred`。値 `Preferred` / `Disabled`(=`None`) / `Required` / `VerifyCA` / `VerifyFull`。`Required` は CA もホスト名も検証しない、`VerifyCA` は CA のみ、`VerifyFull` は両方 | https://mysqlconnector.net/connection-options/ |
| `AllowPublicKeyRetrieval`(別名 `Allow Public Key Retrieval`) | 既定 false。公式に「悪意あるプロキシによる MITM を許しうる」 | 同上 |
| `AllowLoadLocalInfile`(別名 `Allow Load Local Infile`) | 既定 false。`MySqlBulkLoader` の `Local=true` 利用に必要 | 同上 |
| `AllowUserVariables` | 既定 false | 同上 |
| `Persist Security Info` | 既定 false(true/false/yes/no) | 同上 |
| `TlsVersion` | 既定 null(OS 任せ推奨)。`TLS 1.0`〜`TLS 1.3` を列挙可 | 同上 |
| 証明書エラー無視系 | `IgnoreCertificateErrors` のようなオプションは**存在しない**。`SkipCertificateRevocationCheck`(既定 false、VerifyFull 時の失効確認のみ省略)と、`MySqlConnection.RemoteCertificateValidationCallback` による独自検証あり | 同上 |
| EF Core | Pomelo.EntityFrameworkCore.MySql 9.0.0(2025-08-17)、MySqlConnector (>= 2.4.0) に依存 | https://www.nuget.org/packages/Pomelo.EntityFrameworkCore.MySql |

### 1-3. MySql.Data(Oracle Connector/NET)

| 項目 | 確認した内容 | 出典 |
|---|---|---|
| 最新版 | MySql.Data 26.7.0(2026-07-29、所有者 MySQL) | https://www.nuget.org/packages/MySql.Data |
| EF Core | MySql.EntityFrameworkCore 10.0.9(2026-07-29)、MySql.Data (>= 26.7.0) に依存 | https://www.nuget.org/packages/MySql.EntityFrameworkCore |
| `SslMode`(別名 `Ssl Mode`/`Ssl-Mode`) | 既定: classic プロトコルは 8.0.13 以降 `Preferred`、X Protocol は `Required`。値 `Disabled` / `None`(8.0.29 で非推奨) / `Preferred` / `Required` / `VerifyCA` / `VerifyFull` | https://dev.mysql.com/doc/connector-net/en/connector-net-8-0-connection-options.html |
| `AllowPublicKeyRetrieval` | 既定 false(8.0.10 追加)。公式注意「MITM に弱い」 | 同上 |
| `AllowLoadLocalInfile` | 既定 false。true だと `AllowLoadLocalInfileInPath` を無視して**全場所から**アップロード可 | 同上 |
| `AllowLoadLocalInfileInPath` | 既定 null。指定フォルダ配下のみ許可(AllowLoadLocalInfile=false のとき有効) | 同上 |
| `PersistSecurityInfo` | 既定 false | 同上 |
| `TlsVersion` | 値 `TLSv1.3`、`TLSv1.2` のみ | 同上 |

**ルール化メモ**: `Ssl\s*-?\s*Mode\s*=\s*(None|Disabled|Preferred|Required)`、`AllowPublicKeyRetrieval\s*=\s*true`、`Allow\s*Load\s*Local\s*Infile\s*=\s*true`、`AllowUserVariables\s*=\s*true`(注意喚起レベル)。

### 1-4. Oracle ODP.NET(Oracle.ManagedDataAccess.Core)

| 項目 | 確認した内容 | 出典 |
|---|---|---|
| 最新版 | Oracle.ManagedDataAccess.Core 23.26.301(2026-09-08、所有者 Oracle)。EF Core は Oracle.EntityFrameworkCore | https://www.nuget.org/packages/Oracle.ManagedDataAccess.Core |
| `DBA Privilege` | 値 `SYSDBA` / `SYSASM` / `SYSOPER` / `SYSBACKUP` / `SYSDG` / `SYSKM` / `SYSRAC`、既定空 | https://docs.oracle.com/en/database/oracle/oracle-database/23/odpnt/featConnecting.html |
| `Persist Security Info` | 既定 false | 同上 |
| `Proxy User Id` / `Proxy Password` | 既定空 | 同上 |
| `User Id=/` | トークン認証(OAuth/IAM)で使う形として記載(パスワード空) | 同上 |
| `Wallet_Location` / `Wallet_Password` | ウォレット指定(Managed/Core) | 同上 |
| 暗号化の設定方法 | (1) 接続記述子で `PROTOCOL=tcps`、(2) Easy Connect Plus `tcps://host:port/service?wallet_location=...`、(3) sqlnet.ora の `wallet_location`、(4) `SSL_VERSION`(既定 any、ODP.NET は TLS 1.2/1.3 対応)、(5) `SSL_SERVER_DN_MATCH=True` で DN 照合、(6) TCPS 指定かつウォレット無しなら walletless 一方向 TLS | 同上 |
| ネイティブ暗号化 | ページに「Network Data Encryption and Integrity」節はあるが本文は取得範囲外 → **未確認**(サーバー側は第3部 sqlnet.ora 参照) | 同上 |

注: Oracle AI Database 26ai の sqlnet.ora では `TLS_VERSION`/`TLS_SERVER_DN_MATCH` が導入され、両方あると `SSL_VERSION`/`SSL_SERVER_DN_MATCH` は無視される旨の注記あり。 https://docs.oracle.com/en/database/oracle/oracle-database/26/netrf/parameters-for-the-sqlnet.ora.html

**ルール化メモ**: `DBA\s*Privilege\s*=\s*SYS(DBA|OPER|ASM|BACKUP|DG|KM|RAC)`(アプリから管理者特権接続)、`Persist\s*Security\s*Info\s*=\s*(true|yes)`、`Proxy\s*Password\s*=`(平文)、`PROTOCOL\s*=\s*tcp\b`(tcps でない)。

### 1-5. SQLite(Microsoft.Data.Sqlite / System.Data.SQLite)

| 項目 | 確認した内容 | 出典 |
|---|---|---|
| Microsoft.Data.Sqlite 最新 | 10.0.13(2026-10-13)。SQLitePCLRaw.bundle_e_sqlite3 に依存 | https://www.nuget.org/packages/Microsoft.Data.Sqlite |
| `Password` | 暗号鍵。指定すると接続直後に `PRAGMA key` を送る。**ネイティブ SQLite が暗号化非対応なら効果なし**(3.0 で追加) | https://learn.microsoft.com/en-us/dotnet/standard/data/sqlite/connection-strings |
| 暗号化の前提 | 既定の SQLite は暗号化非対応。SQLCipher 等が必要。手順: `Microsoft.Data.Sqlite` を外し `Microsoft.Data.Sqlite.Core` + `SQLitePCLRaw.bundle_e_sqlcipher` | https://learn.microsoft.com/en-us/dotnet/standard/data/sqlite/encryption |
| 鍵変更 | `PRAGMA rekey` はパラメーター不可 → `quote()` で値を作る公式例 | 同上 |
| 他キーワード | `Mode`(既定 ReadWriteCreate)、`Cache`、`Foreign Keys`、`Recursive Triggers`、`Default Timeout`(既定30)、`Pooling`(既定 True)、`Vfs`(10.0 追加) | https://learn.microsoft.com/en-us/dotnet/standard/data/sqlite/connection-strings |
| 拡張読み込み | `SqliteConnection.LoadExtension(...)`(3.0 追加)。Learn ページに `EnableExtensions` の記述は無し → `EnableExtensions` API の有無は**未確認** | https://learn.microsoft.com/en-us/dotnet/standard/data/sqlite/extensions |
| SQLite 本体の注意 | 拡張読み込みは既定オフ。`sqlite3_enable_load_extension()` は SQL 関数 `load_extension()` も有効にするため、公式は `SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION`(C API のみ有効)を推奨:「SQL インジェクションで拡張読み込みを悪用させないため」 | https://www.sqlite.org/c3ref/enable_load_extension.html |
| ATTACH | `ATTACH DATABASE expr AS schema-name`。ファイル名は任意の式(バインド変数可) | https://www.sqlite.org/lang_attach.html |
| 不信 SQL/DB 対策 | `SQLITE_DBCONFIG_DEFENSIVE`、`PRAGMA trusted_schema=OFF`、`sqlite3_set_authorizer()`、高セキュリティ時 `LIMIT_ATTACH` を 10→0 など | https://www.sqlite.org/security.html |
| System.Data.SQLite 最新 | NuGet 2.0.4(2026-08-04)。公式 news の最新記載は 2.0.3.0(2026-03-18)。2.0.x の記事に暗号化関連の記述なし | https://www.nuget.org/packages/System.Data.SQLite / https://system.data.sqlite.org/home/doc/trunk/www/news.md |
| SDS のパスワード系 | `HexPassword`(1.0.85.0)、`HidePassword` フラグ(1.0.110.0)、`TextPassword`(1.0.114.0, SEE 用)、`TextHexPassword`(1.0.118.0, SEE 用)。旧 CryptoAPI(RC4)コーデックは公式に「(unsupported) legacy」と表記。RC4 コーデック削除の有無・版は**未確認** | https://system.data.sqlite.org/home/doc/trunk/www/news.wiki |

**ルール化メモ**: `Password\s*=` を含む SQLite 接続文字列 + パッケージが `bundle_e_sqlcipher`/SEE でない場合は「暗号化されていない可能性」(要手動確認)。`\.LoadExtension\(`、SQL 文字列中の `load_extension\s*\(`、`ATTACH\s+(DATABASE\s+)?` に文字列連結。

### 1-6. IBM Db2 .NET プロバイダー

| 項目 | 確認した内容 | 出典 |
|---|---|---|
| パッケージ | Net.IBM.Data.Db2 10.0.0.300(2026-09-28、.NET 10 向け、CLI ドライバー 12.1.5.0)。Linux 用 Net.IBM.Data.Db2-lnx、macOS 用 Net.IBM.Data.Db2-osx、EF Core は IBM.EntityFrameworkCore | https://www.nuget.org/packages/Net.IBM.Data.Db2 |
| 名前空間 | NuGet ページは IBM.Data.DB2 系のクラス文書へリンク(名前空間 `IBM.Data.Db2`/`IBM.Data.DB2` の正確な綴りは**未確認**) | 同上 |
| コマンドクラス名 | `DB2Command` 等のクラス名は IBM Docs の該当ページを取得できず**未確認** | (取得失敗) https://www.ibm.com/docs/en/db2/12.1.0?topic=net-db2command-class |
| 接続文字列キーワード(索引で確認) | `Authentication`、`EnableSecurityInfoPersistence`、`SecurityTransportMode`、`securityMechanism`、`SSLClientHostnameValidation`、`SSLClientKeystoredb`、`SSLClientKeystash`、`SSLServerCertificate`、`sslVersion`、`TLSVersion`、`Password`、`UserID` ほか(値・既定は個別ページ未取得 → **未確認**) | https://www.ibm.com/docs/en/db2/12.1.0?topic=net-db2connectionconnectionstring-property |
| `Security=SSL` | CLI/ODBC の接続文字列例として `Security=ssl; SSLClientKeystoredb=...; SSLClientKeystash=...;` を確認。トピックは「CLI、CLP、.NET Data Provider」向けだが、.NET 接続文字列そのものの例は無し → .NET での綴りは**未確認** | https://www.ibm.com/support/knowledgecenter/SSEPGG_11.5.0/com.ibm.db2.luw.admin.sec.doc/doc/t_tls_nonjava_keystore.html |

### 1-7. 既定の特権アカウント名

| RDBMS | 既定アカウント | 出典 |
|---|---|---|
| SQL Server | `sa`(混合モード時は強いパスワード必須、Windows 認証モードでは作成されるが無効。「よく知られ標的になる」「空・弱いパスワード禁止」) | https://learn.microsoft.com/en-us/sql/relational-databases/security/choose-an-authentication-mode |
| Oracle | `SYS`、`SYSTEM`(DBCA は既定パスワード `CHANGE_ON_INSTALL`/`MANAGER` を拒否)。ほか `SYSMAN`、`DBSNMP`、`SCOTT` に言及 | https://docs.oracle.com/en/database/oracle/oracle-database/26/dbseg/guidelines-securing-passwords.html |
| PostgreSQL | ブートストラップ超ユーザーは「initdb を実行した OS ユーザー名」が既定(`-U` で変更)。Docker 公式イメージは `POSTGRES_USER` 未指定時 `postgres` | https://www.postgresql.org/docs/current/app-initdb.html / https://raw.githubusercontent.com/docker-library/docs/master/postgres/content.md |
| MySQL | `'root'@'localhost'`(全権限)。`--initialize-insecure` は**パスワードなし** | https://dev.mysql.com/doc/refman/8.4/en/default-privileges.html |
| MariaDB | `root`。Docker 公式イメージの `MARIADB_ROOT_HOST` 既定は `%` | https://mariadb.com/kb/en/mariadb-docker-environment-variables/ |
| Db2 | インスタンス所有者 `db2inst1` 等の既定名は IBM 現行文書で未確認(第三者 HOWTO にのみ記載) → **未確認** | — |

---

## 第2部 方言ごとの危険な SQL/手続き機能(.sql 走査用)

### 2-1. 文字列連結による動的 SQL

| 方言 | 危険パターン | 公式の推奨 | 出典 |
|---|---|---|---|
| Oracle PL/SQL | `EXECUTE IMMEDIATE` / `DBMS_SQL.PARSE` に `||` で入力を連結 | バインド変数(`USING`)、検証、`DBMS_ASSERT`(`ENQUOTE_NAME`/`ENQUOTE_LITERAL`/`SIMPLE_SQL_NAME`)、明示的書式モデル。手口として「文の改変」「文の注入」「NLS を使う型変換」の3種を明記 | https://docs.oracle.com/en/database/oracle/oracle-database/26/lnpls/sql-injection.html |
| PostgreSQL PL/pgSQL | `EXECUTE '...' || var` | `USING $1`、識別子は `quote_ident`/`format('%I')`、リテラルは `quote_literal`/`quote_nullable`/`format('%L')`。`format()+USING` が最良。ドル引用での変数埋め込みは「very bad idea」 | https://www.postgresql.org/docs/current/plpgsql-statements.html |
| MySQL/MariaDB | `SET @s = CONCAT('SELECT * FROM ', @t); PREPARE stmt FROM @s;` | `PREPARE ... FROM` は文字列リテラルかユーザー変数。`?` は値のみ保護(識別子は不可) | https://dev.mysql.com/doc/refman/8.4/en/sql-prepared-statements.html |
| Db2 | `EXECUTE IMMEDIATE` はパラメーターマーカー不可。値を渡すなら `PREPARE`+`?`/`:name` | IBM 公式からの SQL インジェクション記述は見つからず(仕様のみ確認)。仕様ページの本文は検索結果要約経由のため一次確認は**未確認** | https://www.ibm.com/support/knowledgecenter/SSEPGG_11.1.0/com.ibm.db2.luw.sql.ref.doc/doc/r0000975.html(検索結果) |

**正規表現の叩き台**: `EXECUTE\s+IMMEDIATE\s+[^;]*\|\|`、`DBMS_SQL\.PARSE\s*\([^;]*\|\|`、`\bEXECUTE\s+'[^']*'\s*\|\|`(PL/pgSQL)、`PREPARE\s+\w+\s+FROM\s+(@\w+|CONCAT\s*\()`、`SET\s+@\w+\s*=\s*CONCAT\s*\(`。

### 2-2. OS コマンド・ファイル・ネットワーク到達

#### PostgreSQL
- `COPY ... FROM/TO PROGRAM 'command'`: サーバー側でシェル経由で実行。ファイル/コマンド指定の COPY は超ユーザーか `pg_read_server_files`/`pg_write_server_files`/`pg_execute_server_program` 保持者のみ。公式:「固定コマンド文字列を使い、利用者入力を含めない」。 https://www.postgresql.org/docs/current/sql-copy.html
- 上記3ロール: 「DB レベルの権限確認をすべて迂回し、超ユーザー相当の権限取得に使われうる」。`pg_read_all_data`/`pg_write_all_data` も全表アクセス(RLS は迂回しない)。 https://www.postgresql.org/docs/current/predefined-roles.html
- 非信頼言語: `plpython3u` は untrusted のみ提供、関数作成は超ユーザーのみ。 https://www.postgresql.org/docs/current/plpython.html(`plperlu` は今回未取得 → **未確認**)
- サーバー側 `lo_import`/`lo_export`: 既定で超ユーザー限定。GRANT すると「設定ファイル書換えで超ユーザー化しうる」→ 超ユーザー同等に守ること。 https://www.postgresql.org/docs/current/lo-funcs.html

#### MySQL / MariaDB
- `LOAD DATA LOCAL INFILE`: 改ざんサーバーがクライアントの任意ファイルを要求しうる/Web 環境で Web サーバーが読めるファイルを読まれうる。MySQL 8.4 は `local_infile` 既定無効。サーバー・クライアント両方で許可が必要(ERROR 3950)。 https://dev.mysql.com/doc/refman/8.4/en/load-data-local-security.html
- `SELECT ... INTO OUTFILE/DUMPFILE`: サーバーホストにファイル作成、`FILE` 権限必須、既存ファイルは上書き不可、`secure_file_priv` が非空ならその配下のみ。 https://dev.mysql.com/doc/refman/8.4/en/select-into.html
- `CREATE [AGGREGATE] FUNCTION ... RETURNS ... SONAME 'lib'`: mysql スキーマへの INSERT 権限が必要、ライブラリは `plugin_dir` 内のみ。 https://dev.mysql.com/doc/refman/8.4/en/create-function-loadable.html
- MariaDB は `local_infile` 既定 **ON**(MySQL と逆)。 https://mariadb.com/docs/server/server-management/variables-and-modes/server-system-variables

#### Oracle
- `UTL_FILE`: アクセス範囲はディレクトリオブジェクトで決まり、公式警告「ディレクトリ内の全ファイルに読み書き可能」。`CREATE ANY DIRECTORY` は既定で SYS/SYSTEM のみ。公式サンプル自体が `USER_DIR` を PUBLIC に GRANT しているので注意。 https://docs.oracle.com/en/database/oracle/oracle-database/26/arpls/UTL_FILE.html
- `UTL_TCP`/`UTL_HTTP`/`UTL_SMTP`/`UTL_INADDR`(+`UTL_MAIL`)は ACL で制御。`DBMS_NETWORK_ACL_ADMIN.APPEND_HOST_ACE(host=>...)`。`host => '*'` は最も広い一致(全ホスト)。 https://docs.oracle.com/en/database/oracle/oracle-database/26/arpls/DBMS_NETWORK_ACL_ADMIN.html
- PUBLIC からの EXECUTE 剥奪(UTL_FILE 等)の現行公式記述は 26ai の該当ガイドに見当たらず **未確認**(10.2 系の旧文書と DISA STIG にのみ記載)。
- `CREATE ANY JOB`、`BECOME USER`、`EXP_FULL_DATABASE`、`IMP_FULL_DATABASE` は必要な人だけ。`CREATE EXTERNAL JOB` は既定で監査対象。 https://docs.oracle.com/en/database/oracle/oracle-database/26/dbseg/guidelines-securing-user-accounts-and-privileges.html
- DBMS_SCHEDULER の外部ジョブ詳細(資格情報等)は 26ai 公式未取得 → **未確認**。Java ストアドも未調査 → **未確認**。

#### SQL Server(既存ルールの補強)
- `xp_cmdshell`: 新規インストールで既定無効。「新規コードで使わない」「必要な間だけ有効化」。 https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/xp-cmdshell-server-configuration-option
- `Ole Automation Procedures`: 既定 0(無効)。有効時 `sp_OACreate` で OLE 実行環境が起動。 https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/ole-automation-procedures-server-configuration-option
- `Ad Hoc Distributed Queries`: 既定不許可。有効にすると `OPENROWSET`/`OPENDATASOURCE` で「認証済みの任意アカウントがプロバイダーにアクセス可能」。 https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/ad-hoc-distributed-queries-server-configuration-option
- `BULK INSERT`: `INSERT` + `ADMINISTER BULK OPERATIONS`(Azure SQL DB は `ADMINISTER DATABASE BULK OPERATIONS`)。Linux 版は SQL Server 2022 CU24 / 2025 CU3 から bulkadmin 対応。 https://learn.microsoft.com/en-us/sql/t-sql/statements/bulk-insert-transact-sql

#### SQLite
- `load_extension()` / `ATTACH` は第1部 1-5 参照。

**正規表現の叩き台**: `COPY\s+.*\b(FROM|TO)\s+PROGRAM\b`、`CREATE\s+(OR\s+REPLACE\s+)?(TRUSTED\s+)?(PROCEDURAL\s+)?LANGUAGE\s+\w+u\b`、`LANGUAGE\s+(plpython3u|plperlu|plpythonu)`、`GRANT\s+pg_(read|write)_server_files|pg_execute_server_program`、`\blo_(import|export)\s*\(`、`LOAD\s+DATA\s+LOCAL\s+INFILE`、`INTO\s+(OUTFILE|DUMPFILE)`、`SONAME\s+'`、`GRANT\s+(READ|WRITE).*ON\s+DIRECTORY\s+\w+\s+TO\s+PUBLIC`、`APPEND_HOST_ACE\s*\(\s*host\s*=>\s*'\*'`、`sp_configure\s+'(xp_cmdshell|Ole Automation Procedures|Ad Hoc Distributed Queries)'\s*,\s*1`、`sp_OACreate`、`OPENROWSET\s*\(`、`BULK\s+INSERT`。

### 2-3. 過剰権限

| 方言 | 危険パターン | 根拠 | 出典 |
|---|---|---|---|
| PostgreSQL | `CREATE/ALTER ROLE ... SUPERUSER`、`CREATEROLE`、`BYPASSRLS` | SUPERUSER「危険、本当に必要なときだけ」、既定は NOSUPERUSER/NOCREATEROLE/NOBYPASSRLS | https://www.postgresql.org/docs/current/sql-createrole.html |
| MySQL | `GRANT ALL ON *.*`、`WITH GRANT OPTION`、`FILE`、`PROCESS`、`SUPER`、`SHUTDOWN`、mysql スキーマへの権限 | 「Privilege-Granting Guidelines」: FILE はサーバー上の読めるファイルを全部表に取り込める、GRANT OPTION は権限合成、PROCESS はパスワード変更文を含む実行中 SQL を見られる。`SUPER` は非推奨 | https://dev.mysql.com/doc/refman/8.4/en/privileges-provided.html |
| MySQL | `'user'@'%'` / ホスト省略 | ホスト省略は `'user'@'%'` と同じ。`%` は任意ホスト。ホスト部のワイルドカードは非推奨 | https://dev.mysql.com/doc/refman/8.4/en/account-names.html |
| MySQL | `DEFINER` を高権限アカウントに | `SET_ANY_DEFINER` 保持者は任意 DEFINER 指定可(8.4 で `SET_USER_ID` は削除) | https://dev.mysql.com/doc/refman/8.4/en/stored-objects-security.html / https://dev.mysql.com/doc/refman/8.4/en/mysql-nutshell.html |
| Oracle | `GRANT DBA`、`... ANY ...`(例 `DROP ANY TABLE`、`CREATE ANY TABLE`)、`CREATE ANY JOB`、`BECOME USER` | 「不要な利用者から DBA ロールを外す」「ANY 権限の付与数を制限」 | https://docs.oracle.com/en/database/oracle/oracle-database/26/dbseg/guidelines-securing-user-accounts-and-privileges.html |
| Db2 | `GRANT DBADM/SECADM/ACCESSCTRL/DATAACCESS`、SYSADM 系グループ | 各権限の役割(SECADM は SECADM/DBADM/ACCESSCTRL/DATAACCESS の付与・剥奪に必要) | https://www.ibm.com/support/knowledgecenter/SSEPGG_11.5.0/com.ibm.db2.luw.admin.sec.doc/doc/c0055206.html |
| MariaDB | MySQL と同等構文。MariaDB 固有の権限一覧は今回未取得 → **未確認** | — | — |

**正規表現の叩き台**: `\b(CREATE|ALTER)\s+(ROLE|USER)\b[^;]*\b(SUPERUSER|CREATEROLE|BYPASSRLS)\b`、`GRANT\s+ALL(\s+PRIVILEGES)?\s+ON\s+\*\.\*`、`WITH\s+GRANT\s+OPTION`、`GRANT\s+[^;]*\bFILE\b[^;]*\bON\s+\*\.\*`、`'[^']+'@'%'`、`GRANT\s+DBA\s+TO`、`GRANT\s+\w+\s+ANY\s+\w+`、`TO\s+PUBLIC`、`GRANT\s+(DBADM|SECADM|ACCESSCTRL|DATAACCESS)\b`。

### 2-4. DDL への平文パスワード直書き

- PostgreSQL `CREATE/ALTER ROLE ... PASSWORD '...'`: 公式注意「平文でサーバーへ送られ、クライアント履歴やサーバーログに残りうる」。`createuser` は暗号化送信、`\password` を推奨。空文字は NULL 扱い(避ける)。MD5 形式のパスワードは非推奨・将来削除。 https://www.postgresql.org/docs/current/sql-createrole.html
- PostgreSQL `log_statement` を `ddl`/`mod`/`all` にすると「機微データや平文パスワードを含みうる」。 https://www.postgresql.org/docs/current/runtime-config-logging.html
- MySQL `IDENTIFIED BY '...'`: 公式例として `ALTER USER 'root'@'localhost' IDENTIFIED BY 'root-password'`。`PROCESS` 権限で実行中のパスワード設定文が見える。`log_raw` 既定 OFF(パスワードマスク)。 https://dev.mysql.com/doc/refman/8.4/en/default-privileges.html / https://dev.mysql.com/doc/refman/8.4/en/privileges-provided.html / https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html
- Oracle `IDENTIFIED BY`: 公式パスワード指針は「表に平文保存しない、外部パスワードストア(ウォレット)を使う」。スクリプト内直書きそのものへの言及は無し。数字や記号で始まるパスワードは二重引用符必須。 https://docs.oracle.com/en/database/oracle/oracle-database/26/dbseg/guidelines-securing-passwords.html
- MariaDB: MySQL と同構文(MariaDB 公式での確認は **未確認**)。

**正規表現の叩き台**: `\bPASSWORD\s+'[^']+'`(CREATE/ALTER ROLE|USER 内)、`IDENTIFIED\s+BY\s+('[^']+'|"[^"]+"|\w+)`(`IDENTIFIED BY VALUES` やプレースホルダーは除外)、`ENCRYPTED\s+PASSWORD\s+'md5`。

### 2-5. 定義者権限の落とし穴

- PostgreSQL `SECURITY DEFINER`: 公式節「Writing SECURITY DEFINER Functions Safely」— 信頼できないスキーマを除外した `SET search_path = admin, pg_temp`(pg_temp を最後)を付ける。新規関数の EXECUTE は既定で PUBLIC に付与されるので、同一トランザクションで `REVOKE ALL ... FROM PUBLIC` → 必要者へ GRANT。 https://www.postgresql.org/docs/current/sql-createfunction.html
- MySQL `SQL SECURITY`: 省略時は DEFINER コンテキスト、DEFINER 省略時は作成者。トリガー/イベントは常に定義者権限。指針「可能なら `SQL SECURITY INVOKER`」「高権限 DEFINER は本当に必要な時だけ」。孤立オブジェクト(存在しない DEFINER)は同名アカウント再作成で「乗っ取り」になりうる。 https://dev.mysql.com/doc/refman/8.4/en/stored-objects-security.html

**正規表現の叩き台**: `SECURITY\s+DEFINER`(同一 CREATE FUNCTION 文内に `SET\s+search_path` が無ければ指摘)、`DEFINER\s*=\s*` `root` `@`、`SQL\s+SECURITY\s+DEFINER`。

### 2-6. パスワード保存に使われがちな弱いハッシュ

| 関数 | 公式の位置付け | 出典 |
|---|---|---|
| MySQL `MD5()` / `SHA1()` | 「MD5 と SHA-1 は攻撃手法が知られている」。FIPS モードでは `MD5()` は NULL。`SHA2()` 推奨、鍵には KDF 推奨 | https://dev.mysql.com/doc/refman/8.4/en/encryption-functions.html |
| MySQL `PASSWORD()` | 上記ページに記載なし。8.0.11 で削除とされるが公式での確認は **未確認** | — |
| SQL Server `HASHBYTES('MD2'|'MD4'|'MD5'|'SHA'|'SHA1', ...)` | SQL Server 2016 以降 SHA2_256/SHA2_512 以外は非推奨(非推奨イベントを発生) | https://learn.microsoft.com/en-us/sql/t-sql/functions/hashbytes-transact-sql |
| Oracle `DBMS_CRYPTO.HASH_MD5`/`HMAC_MD5`/`HASH_SH1`/`HMAC_SH1`/`ENCRYPT_DES`/`ENCRYPT_3DES`/`ENCRYPT_3DES_2KEY` | 非推奨。MD4 は 26ai で非サポート | https://docs.oracle.com/en/database/oracle/oracle-database/26/arpls/DBMS_CRYPTO.html |
| Oracle `DBMS_OBFUSCATION_TOOLKIT` | DBMS_CRYPTO ページで「desupported」と表記、`DBMS_CRYPTO` が置換。削除された正確な版は公式で **未確認** | 同上 |
| PostgreSQL `md5()` | パスワード保存方式としては `password_encryption=md5` が非推奨・将来削除(関数 `md5()` 自体の注意は未取得) | https://www.postgresql.org/docs/current/runtime-config-connection.html |

**正規表現の叩き台**: `\b(MD5|SHA1|SHA)\s*\(`(パスワード系列名と同一文で重み付け)、`HASHBYTES\s*\(\s*'(MD2|MD4|MD5|SHA|SHA1)'`、`DBMS_OBFUSCATION_TOOLKIT`、`DBMS_CRYPTO\.(HASH_MD[45]|HASH_SH1|HMAC_MD5|HMAC_SH1|ENCRYPT_DES|ENCRYPT_3DES)`、`\bPASSWORD\s*\(`(MySQL 旧関数)。

---

## 第3部 DB サーバー設定ファイル

### 3-1. PostgreSQL

**pg_hba.conf**(出典 https://www.postgresql.org/docs/current/auth-pg-hba-conf.html)
- レコード種別: `local`、`host`(SSL 有無を問わない)、`hostssl`(SSL のみ)、`hostnossl`(非 SSL のみ)、`hostgssenc`、`hostnogssenc`。
- 認証方式: `trust`(**無条件許可。誰でも任意ユーザーで接続可**)、`reject`、`scram-sha-256`、`md5`(**非推奨・将来削除**)、`password`(**平文送信、不信ネットワークで使わない**)、`gss`、`sspi`、`ident`、`peer`、`ldap`、`radius`、`cert`、`pam`、`bsd`、`oauth`。
- 上から最初に一致した行が適用。確認ビュー `pg_hba_file_rules`(`error` 列で不正行検出)。
- 危険パターン: `\btrust\s*$`、`\b(password|md5)\s*$`、`^\s*host\s+.*\s+0\.0\.0\.0/0`(hostssl でない全開放)、`hostnossl`。

**postgresql.conf**(出典 https://www.postgresql.org/docs/current/runtime-config-connection.html / https://www.postgresql.org/docs/current/runtime-config-logging.html)
- `listen_addresses` 既定 `localhost`(`'*'` は全インターフェース)。
- `ssl` 既定 `off`。`ssl_min_protocol_version` 既定 `TLSv1.2`。`ssl_ciphers` 既定 `HIGH:MEDIUM:+3DES:!aNULL`。
- `password_encryption` 既定 `scram-sha-256`(`md5` は非推奨)。`md5_password_warnings` 既定 `on`。
- `log_statement` 既定 `none`(`ddl`/`mod`/`all` は平文パスワードが残りうる)。`log_connections` 既定 `''`(無効)。
- initdb: `-A/--auth` 既定 `trust`(「ローカル利用者全員を信頼できる場合以外使わない」)。データディレクトリは `0700`/ファイル `0600`(グループ読取許可時 `0750`/`0640`)。 https://www.postgresql.org/docs/current/app-initdb.html / https://www.postgresql.org/docs/current/creating-cluster.html

### 3-2. MySQL / MariaDB(my.cnf / my.ini)

| 設定 | MySQL 8.4 | MariaDB | 出典 |
|---|---|---|---|
| `bind_address` | 既定 `*`(全 IPv4/IPv6) | 既定空(全アドレス)。Debian/Ubuntu は設定で 127.0.0.1 | https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html / https://mariadb.com/docs/server/server-management/variables-and-modes/server-system-variables |
| `local_infile` | 既定 `OFF` | 既定 `ON` | 同上 |
| `require_secure_transport` | 既定 `OFF` | 既定 `OFF`(10.5.2 で追加) | 同上 |
| `secure_file_priv` | 既定はプラットフォーム依存(STANDALONE=空、DEB/RPM/SVR4=`/var/lib/mysql-files`)。**空は「安全でない設定」**、`NULL` で入出力無効 | 既定 None | 同上 |
| `skip_networking` | 既定 OFF | 既定 0 | 同上 |
| `--skip-grant-tables` | 既定 OFF。有効だと**全 DB に無制限アクセス**、自動で `skip_networking` も有効化 | (未取得) | https://dev.mysql.com/doc/refman/8.4/en/server-options.html |
| `default_authentication_plugin` | 8.0.27 で非推奨、**8.4.0 で削除**(`authentication_policy` を使う。既定 `*,,`、factor1 既定 caching_sha2_password) | — | https://dev.mysql.com/doc/refman/8.4/en/mysql-nutshell.html / https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html |
| `mysql_native_password` | 8.0.34 で非推奨、**8.4 で既定無効**(`mysql_native_password=ON` で有効化)、**9.0.0 で削除** | — | https://dev.mysql.com/doc/refman/8.4/en/native-pluggable-authentication.html |
| TLS 関連 | 8.4 で `--ssl`/`have_ssl` 等を削除、弱い暗号スイート指定を拒否 | 11.4 より前は既定で非暗号。11.3 以降クライアントはサーバー証明書を既定で検証(`disable-ssl-verify-server-cert` で無効化) | https://dev.mysql.com/doc/refman/8.4/en/mysql-nutshell.html / https://mariadb.com/docs/server/security/encryption/data-in-transit-encryption/secure-connections-overview |
| `old_passwords` | — | 既定 OFF | MariaDB 変数ページ |

危険パターン: `^\s*skip[-_]grant[-_]tables`、`^\s*local[-_]infile\s*=\s*(1|ON)`、`^\s*secure[-_]file[-_]priv\s*=\s*("")?\s*$`、`^\s*bind[-_]address\s*=\s*(0\.0\.0\.0|\*|::)`、`mysql[-_]native[-_]password\s*=\s*ON`、`default[-_]authentication[-_]plugin\s*=\s*mysql_native_password`、`^\s*require[-_]secure[-_]transport\s*=\s*(0|OFF)`、`disable[-_]ssl[-_]verify[-_]server[-_]cert`。

### 3-3. Oracle(sqlnet.ora / listener.ora)

出典: https://docs.oracle.com/en/database/oracle/oracle-database/26/netrf/parameters-for-the-sqlnet.ora.html
- `SQLNET.ENCRYPTION_SERVER` / `SQLNET.ENCRYPTION_CLIENT`: 値 `accepted`(既定)/`rejected`/`requested`/`required`。`required` で相手が非対応なら接続拒否。→ `rejected` は暗号化拒否、既定 `accepted` は相手任せ。
- `SQLNET.ENCRYPTION_TYPES_SERVER`: 既定は全アルゴリズム。承認値 `AES128`/`AES192`/`AES256`。非推奨 `3DES112`/`3DES168`/`DES`/`DES40`/`RC4_40`/`RC4_56`/`RC4_128`/`RC4_256`。
- `SQLNET.CRYPTO_CHECKSUM_SERVER`: 値 `accepted`(既定)/`rejected`/`requested`/`required`。
- `SQLNET.CRYPTO_CHECKSUM_TYPES_SERVER`: 既定全アルゴリズム。`MD5`(非推奨)、`SHA1`(非推奨)、`SHA256`/`SHA384`/`SHA512`。
- `SQLNET.ALLOWED_LOGON_VERSION_SERVER`: `12a`(12.1.0.2 以降の認証プロトコル、最強)、`12`(**既定かつ推奨**)。低い値ほど古い(弱い)パスワード検証子を許す。
- `SQLNET.ALLOW_WEAK_CRYPTO` / `SQLNET.ALLOW_WEAK_CRYPTO_CLIENTS`: 既定 `TRUE`、推奨 `FALSE`。
- `TCP.VALIDNODE_CHECKING`: 既定 `no`。`yes` で `TCP.INVITED_NODES`/`TCP.EXCLUDED_NODES` が有効。
- 26ai では `TLS_VERSION`/`TLS_SERVER_DN_MATCH` が優先され `SSL_VERSION`/`SSL_SERVER_DN_MATCH` は無視(両方設定時)。
- listener.ora: `ADMIN_RESTRICTIONS_LISTENER=ON`、リスナーパスワードは設定しない(非推奨)、管理は TCPS を先頭に。 https://docs.oracle.com/en/database/oracle/oracle-database/26/dbseg/guidelines-securing-network.html
- Windows: `SQLNET.NO_NTLM` は `AUTHENTICATION_SERVICES=NTS` のとき既定 TRUE、サーバー/クライアント双方で TRUE 推奨。 https://docs.oracle.com/en/database/oracle/oracle-database/26/dbseg/guidelines-securing-passwords.html

危険パターン: `SQLNET\.ENCRYPTION_(SERVER|CLIENT)\s*=\s*(rejected|accepted)`、`SQLNET\.CRYPTO_CHECKSUM_(SERVER|CLIENT)\s*=\s*(rejected|accepted)`、`ENCRYPTION_TYPES_(SERVER|CLIENT)\s*=.*\b(DES|DES40|3DES112|3DES168|RC4_\d+)\b`、`CRYPTO_CHECKSUM_TYPES_(SERVER|CLIENT)\s*=.*\b(MD5|SHA1)\b`、`ALLOWED_LOGON_VERSION_(SERVER|CLIENT)\s*=\s*([1-9]|1[01])\b`、`ALLOW_WEAK_CRYPTO(_CLIENTS)?\s*=\s*TRUE`、`ADMIN_RESTRICTIONS_\w+\s*=\s*OFF`、`PASSWORDS_\w+\s*=`。

### 3-4. SQL Server

- Linux `mssql.conf` `[network]`: `forceencryption` 既定 0(1 で全接続暗号化強制)、`forcestrict`(SQL Server 2025 以降、厳格暗号化)、`tlscert`/`tlskey`(chown mssql:mssql、chmod 400 推奨)、`tlsprotocols` 既定は対応する全プロトコル(1.2, 1.1, 1.0)— 公式は TLS 1.2 のみ許可を推奨。 https://learn.microsoft.com/en-us/sql/linux/sql-server-linux-configure-mssql-conf
- Windows: SQL Server 構成マネージャー > SQL Server ネットワーク構成 > プロトコルのプロパティ > [フラグ] タブ > **Force Encryption = Yes**(2022 以降 Force Strict Encryption も)。証明書未設定時は自己署名(フォールバック)証明書で、なりすまし対策にならない。 https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/configure-sql-server-encryption
- 危険パターン(mssql.conf): `forceencryption\s*=\s*0`、`tlsprotocols\s*=.*1\.[01]`。

### 3-5. Db2(要点)

- 認証種別(dbm cfg `AUTHENTICATION`): `SERVER`、`SERVER_ENCRYPT`、`CLIENT`、`DATA_ENCRYPT`、`DATA_ENCRYPT_CMP`、`KERBEROS`、`KRB_SERVER_ENCRYPT`、`GSSPLUGIN`、`GSS_SERVER_ENCRYPT`。`TRUST_ALLCLNTS` 既定 YES。 https://www.ibm.com/docs/SSEPGG_11.1.0/com.ibm.db2.luw.admin.sec.doc/doc/c0005435.html
- 現行版の注記: **Db2 12.1 では CLIENT 認証は設定不可**(必要なら `DB2AUTH=ENABLE_CLIENT_AUTHN`)。**SERVER_ENCRYPT は非推奨**、厳格 FIPS モードで無効。代替は SERVER 認証+TLS。 https://www.ibm.com/docs/en/SSFMBX/com.ibm.db2.luw.admin.sec.doc/doc/c0005435.html
- TLS 設定: `ssl_svr_keydb`、`ssl_svr_stash`、`ssl_svcename`、`db2set DB2COMM=SSL`、任意で `ssl_cipherspecs`。 https://www.ibm.com/support/knowledgecenter/SSEPGG_11.5.0/com.ibm.db2.luw.admin.sec.doc/doc/t0025241.html
- 既定値 `SERVER` は検索結果要約(旧版文書)のみで確認 → 現行の既定は **未確認**。

### 3-6. Docker 公式イメージの環境変数

| 変数 | 内容 | 出典 |
|---|---|---|
| `POSTGRES_PASSWORD` | 必須。超ユーザーのパスワード | https://raw.githubusercontent.com/docker-library/docs/master/postgres/content.md |
| `POSTGRES_HOST_AUTH_METHOD=trust` | 公式「推奨しない。パスワード設定済みでも誰でも接続可」 | 同上 |
| `POSTGRES_USER` | 省略時 `postgres` | 同上 |
| `*_FILE` | `POSTGRES_PASSWORD_FILE` 等で secrets から読込 | 同上 |
| `MYSQL_ROOT_PASSWORD` | 必須 | https://raw.githubusercontent.com/docker-library/docs/master/mysql/content.md |
| `MYSQL_ALLOW_EMPTY_PASSWORD` | 公式「完全に無防備、誰でも超ユーザー」 | 同上 |
| `MYSQL_RANDOM_ROOT_PASSWORD` / `MYSQL_ONETIME_PASSWORD` | 乱数生成(stdout に出力)/初回後に期限切れ | 同上 |
| `MARIADB_ROOT_PASSWORD` 等 | `MARIADB_RANDOM_ROOT_PASSWORD`/`MARIADB_ROOT_PASSWORD_HASH`/`MARIADB_ROOT_PASSWORD`/`MARIADB_ALLOW_EMPTY_ROOT_PASSWORD` のいずれか必須 | https://raw.githubusercontent.com/docker-library/docs/master/mariadb/content.md |
| `MARIADB_ALLOW_EMPTY_ROOT_PASSWORD` | 空パスワード許可(無防備) | https://mariadb.com/kb/en/mariadb-docker-environment-variables/ |
| `MARIADB_ROOT_HOST` | 既定 `%`(任意ホストから root) | 同上 |
| `MYSQL_*`(MariaDB) | 10.6 以降は `MARIADB_*` が優先、`MYSQL_*` は旧名 | 同上 |
| `ACCEPT_EULA` / `MSSQL_SA_PASSWORD` | EULA 同意(必須)/sa パスワード。**`SA_PASSWORD` は非推奨**。既定パスワードポリシーは8文字以上・4種中3種 | https://learn.microsoft.com/en-us/sql/linux/sql-server-linux-configure-environment-variables |
| `MSSQL_PID` | Developer/Evaluation 等の版指定(2025 は `StandardDeveloper`/`EnterpriseDeveloper`) | 同上 |
| `ORACLE_PWD`(Oracle 公式 docker-images) | SYS/SYSTEM/PDBADMIN のパスワード。省略時は自動生成 | https://raw.githubusercontent.com/oracle/docker-images/main/OracleDatabase/SingleInstance/README.md |
| `ORACLE_PASSWORD`(gvenzl/oci-oracle-free) | 初回起動時必須、SYS/SYSTEM のパスワード。**Oracle 公式イメージかどうかの記載は無い**(第三者) | https://raw.githubusercontent.com/gvenzl/oci-oracle-free/main/README.md |
| container-registry.oracle.com | Oracle docker-images README に言及なし → 環境変数仕様は **未確認** | — |

危険パターン(compose/Dockerfile/.env): `POSTGRES_HOST_AUTH_METHOD\s*[:=]\s*["']?trust`、`(MYSQL_ALLOW_EMPTY_PASSWORD|MARIADB_ALLOW_EMPTY_ROOT_PASSWORD)\s*[:=]\s*["']?(yes|1|true)`、`(POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|MARIADB_ROOT_PASSWORD|MSSQL_SA_PASSWORD|SA_PASSWORD|ORACLE_PWD|ORACLE_PASSWORD)\s*[:=]\s*["']?[^\s"'$]+`(`_FILE` 版や `${VAR}` 参照は除外)、`SA_PASSWORD\b`(非推奨名)、`MARIADB_ROOT_HOST` 未指定。

---

## 第4部 OS の検査観点(手動確認+確認コマンド)

### 4-1. Windows 10/11・Windows Server 2016/2019/2022/2025

| 観点 | 確認コマンド / 判定 | 根拠 | 出典 |
|---|---|---|---|
| サポート状況・累積更新 | `winver` / `Get-ComputerInfo -Property OsName,OsBuildNumber` 等でビルドを確認し、公式表の Latest build と比較。2026-10-13 時点: 26H2=26300.9711、25H2=26200.9711、24H2=26100.9711(KB5127648)。24H2 Home/Pro は更新終了、Enterprise は 2027-10-12 まで。23H2 Enterprise は 2026-11-10 まで | Windows 11 リリース情報 | https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information |
| Windows 10 | 2025-10-14 にサポート終了(ESU 継続端末のみ更新) | LAPS 概要内の記述 | https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview |
| Windows Server 2016 | 延長サポート終了 2027-01-13(PT) | ライフサイクル | https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2016 |
| TLS 1.0/1.1 無効化 | `Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server' -Name Enabled`(1.0/1.1 × Client/Server)。`Enabled=0` で無効、`1` で有効化 | Schannel のプロトコル既定表では Windows 11 24H2 / Server 2025 まで TLS 1.0/1.1 は **Enabled**。2024 年以降の Insider Preview から既定無効化、「出荷済み OS には影響しない」 | https://learn.microsoft.com/en-us/windows-server/security/tls/tls-registry-settings / https://learn.microsoft.com/en-us/windows/win32/secauthn/protocols-in-tls-ssl--schannel-ssp- / https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-10-11-deprecation-in-windows |
| TLS 1.3 | Windows 11 / Server 2022 以降対応。それ以前で有効化するのは安全な構成ではない | 同上 | https://learn.microsoft.com/en-us/windows/win32/secauthn/protocols-in-tls-ssl--schannel-ssp- |
| SMBv1 | `Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol` / `Get-SmbServerConfiguration \| Select EnableSMB1Protocol` / 監査 `Set-SmbServerConfiguration -AuditSmb1Access $true`(イベント 3000) | Windows 11 全エディション、Server 2019 以降は既定で未インストール。Windows 10 は Home/Pro 以外未インストール。Windows 11 24H2 / Server 2025 は SMB 署名必須が既定 | https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3 |
| Defender | `Get-MpComputerStatus`(`AMServiceEnabled`、`AntivirusEnabled`、`RealTimeProtectionEnabled`、`AntivirusSignatureLastUpdated` 等) | — | https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus |
| ASR | `Get-MpPreference` の `AttackSurfaceReductionRules_Ids`/`_Actions`。値 0=Disabled、1=Block、2=Audit、5=NotConfigured、6=Warn。標準保護ルール: 脆弱な署名付きドライバー `56a863a9-875e-4185-98a7-b882c64b5ce5`、LSASS 資格情報窃取 `9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2`、WMI 永続化 `e6db77e5-3df2-4cf1-b95a-636979351e5b`(これらは検証なしで Block/Warn 可とされる) | — | https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure / https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference |
| BitLocker | `Get-BitLockerVolume`(`VolumeStatus`=FullyEncrypted、`ProtectionStatus`=On、`EncryptionMethod`) | — | https://learn.microsoft.com/en-us/powershell/module/bitlocker/get-bitlockervolume |
| ファイアウォール | `Get-NetFirewallProfile -PolicyStore ActiveStore`(Domain/Private/Public の各 Enabled 等) | — | https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile |
| LAPS | Windows LAPS: Windows 11 23H2 以降、または 2023-04-11 更新適用の Win10/11・Server 2019/2022、Server 2025。旧 Microsoft LAPS は Windows 11 23H2 以降で非推奨・MSI インストールがブロック。PowerShell は LAPS モジュール(コマンド名の個別確認は **未確認**) | — | https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview |
| UAC / 標準ユーザー実行 | `Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` で `EnableLUA`(1=既定・有効)、`ConsentPromptBehaviorAdmin`(5=既定、0=プロンプトなし昇格=危険)、`ConsentPromptBehaviorUser`(3=既定)、`PromptOnSecureDesktop`(1=既定) | — | https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration |
| Credential Guard | Windows 11 22H2 / Server 2025 以降、要件を満たすドメイン参加・非 DC で既定有効(UEFI ロックなし)。Enterprise/Education のみ。確認方法(msinfo32 / Win32_DeviceGuard)はこのページに無く **未確認** | — | https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/ |

### 4-2. Linux(DB ホスト)

| 観点 | 確認コマンド | 根拠 | 出典 |
|---|---|---|---|
| SELinux(RHEL/Alma/Rocky) | `getenforce`(Enforcing/Permissive/Disabled)、`sestatus`、`/etc/selinux/config` の `SELINUX=` | 公式「性能重視等の特殊な場合以外は無効化しない」 | https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/changing-selinux-states-and-modes_using-selinux |
| AppArmor(Ubuntu) | `sudo aa-status` / `sudo apparmor_status`(enforce/complain) | Ubuntu では既定でインストール・ロード | https://ubuntu.com/server/docs/how-to/security/apparmor/ |
| SLES | SLES 16.0 は AppArmor を廃止し SELinux を enforcing 既定(SAP 向けは permissive) | SUSE 公式リリースノート(検索結果経由) | https://documentation.suse.com/releasenotes/sles/16.0/ |
| firewalld | `firewall-cmd --get-active-zones`、`firewall-cmd --zone=<zone> --list-all` | — | https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/configuring_firewalls_and_packet_filters/using-and-configuring-firewalld_firewall-packet-filters |
| ufw | `sudo ufw status verbose`(**ufw は既定で無効**) | — | https://ubuntu.com/server/docs/how-to/security/firewalls/ |
| nftables | 今回未取得 → **未確認**(`nft list ruleset` は一般知識のため記載保留) | — | — |
| セキュリティ更新(RHEL系) | `dnf updateinfo list updates security`(未適用)、`dnf updateinfo list security --installed`、`dnf updateinfo info <ID>` | — | https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/managing_and_monitoring_security_updates/identifying-security-updates_managing-and-monitoring-security-updates |
| セキュリティ更新(Ubuntu) | `cat /etc/apt/apt.conf.d/20auto-upgrades`(`APT::Periodic::Unattended-Upgrade "1";`)、`sudo unattended-upgrade -v --dry-run`、ログ `/var/log/unattended-upgrades/` | unattended-upgrades は既定でインストール・セキュリティ更新が自動 | https://ubuntu.com/server/docs/how-to/software/automatic-updates/ |
| セキュリティ更新(Debian) | `sudo dpkg-reconfigure unattended-upgrades`、設定 `/etc/apt/apt.conf.d/50unattended-upgrades` | 多くの版で控えめな設定で入るが、無効・未導入の場合あり | https://wiki.debian.org/UnattendedUpgrades |
| セキュリティ更新(SLES) | `zypper list-patches`、`zypper list-patches --cve`、`zypper patch`(`--category security` はページで確認できず **未確認**) | — | https://documentation.suse.com/sles/15-SP6/html/SLES-all/cha-sw-cl.html |
| SSH | `sshd -T \| grep -Ei 'permitrootlogin\|passwordauthentication\|permitemptypasswords'`(コマンドは一般的手順)。上流既定: `PermitRootLogin prohibit-password`、`PasswordAuthentication yes`、`PermitEmptyPasswords no`、`KbdInteractiveAuthentication yes` | ディストリ独自の既定は **未確認** | https://man.openbsd.org/sshd_config |
| 暗号ポリシー(RHEL) | `update-crypto-policies --show`(DEFAULT/LEGACY/FUTURE/FIPS)。DEFAULT は TLS 1.2/1.3、RSA/DH 2048bit 以上。`LEGACY` は弱い | — | https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/using-the-system-wide-cryptographic-policies_security-hardening |
| FIPS(RHEL 9) | `fips-mode-setup --check` →「FIPS mode is enabled.」。`/proc/sys/crypto/fips_enabled` が 1 で FIPS 実装のみ。RHEL 10 での手順は **未確認** | — | https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/switching-rhel-to-fips-mode_security-hardening |
| DB データディレクトリ権限 | PostgreSQL: `stat -c '%a %U' $PGDATA` → 0700(グループ読取時 0750)/ファイル 0600(0640)。MySQL/Oracle の推奨値は今回未取得(Oracle はインストール時 umask 022) | — | https://www.postgresql.org/docs/current/creating-cluster.html / https://docs.oracle.com/en/database/oracle/oracle-database/26/dbseg/guidelines-securing-database-installation-and-configuration.html |
| SQL Server on Linux 証明書 | `tlscert`/`tlskey` は `chown mssql:mssql`、`chmod 400` | — | https://learn.microsoft.com/en-us/sql/linux/sql-server-linux-configure-mssql-conf |

### 4-3. DB インスタンス内で実行する確認 SQL

| RDBMS | SQL | 判定 | 出典 |
|---|---|---|---|
| SQL Server | `SELECT DISTINCT encrypt_option FROM sys.dm_exec_connections WHERE net_transport <> 'Shared memory';` | TRUE なら暗号化 | https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/configure-sql-server-encryption |
| SQL Server | `EXECUTE sp_configure 'xp_cmdshell';` / `'Ole Automation Procedures'` / `'Ad Hoc Distributed Queries'`(要 `show advanced options`) | run_value 0 が既定・推奨 | 第2部 2-2 の各 URL |
| SQL Server | `sa` が有効か(`SELECT name, is_disabled FROM sys.sql_logins WHERE name='sa';` は一般的手順で公式ページ未確認) | 公式「必要でなければ有効にしない」 | https://learn.microsoft.com/en-us/sql/relational-databases/security/choose-an-authentication-mode |
| PostgreSQL | `SHOW ssl;` `SHOW password_encryption;` `SHOW listen_addresses;` `SHOW log_statement;` | ssl=on、scram-sha-256 | https://www.postgresql.org/docs/current/runtime-config-connection.html |
| PostgreSQL | `SELECT line_number, type, database, user_name, address, auth_method, error FROM pg_hba_file_rules;` | trust/password/md5、error 非 NULL を指摘 | https://www.postgresql.org/docs/current/auth-pg-hba-conf.html |
| PostgreSQL | `SELECT rolname FROM pg_roles WHERE rolsuper OR rolcreaterole OR rolbypassrls;`(列名は一般知識、公式ページ未確認) | 想定外の超ユーザー | https://www.postgresql.org/docs/current/sql-createrole.html |
| MySQL | `SHOW VARIABLES WHERE Variable_name IN ('require_secure_transport','local_infile','secure_file_priv','bind_address');` | require_secure_transport=ON、local_infile=OFF、secure_file_priv 非空 | https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html |
| MySQL | `SELECT user, host, plugin FROM mysql.user WHERE host='%' OR plugin='mysql_native_password';`(列名は一般知識) | host '%'、旧認証 | https://dev.mysql.com/doc/refman/8.4/en/account-names.html |
| MySQL | `SELECT DISTINCT DEFINER FROM INFORMATION_SCHEMA.ROUTINES;`(EVENTS/TRIGGERS/VIEWS も) | 高権限・孤立 DEFINER | https://dev.mysql.com/doc/refman/8.4/en/stored-objects-security.html |
| Oracle | `SELECT username, product FROM DBA_USERS_WITH_DEFPWD;`(CDB 共通ユーザーは CDB$ROOT で) | 1行でも出たら指摘 | https://docs.oracle.com/en/database/oracle/oracle-database/26/refrn/DBA_USERS_WITH_DEFPWD.html |
| Oracle | `SELECT privilege FROM DBA_SYS_PRIVS WHERE grantee='PUBLIC';` / `SELECT table_name FROM DBA_TAB_PRIVS WHERE grantee='PUBLIC' AND table_name IN ('UTL_FILE','UTL_HTTP','UTL_TCP','UTL_SMTP');`(ビュー列名の公式確認は **未確認**) | PUBLIC への付与 | — |
| Db2 | `db2 get dbm cfg \| grep -i authentication`(コマンド形は一般知識、**未確認**) | CLIENT/SERVER_ENCRYPT を指摘 | https://www.ibm.com/docs/en/SSFMBX/com.ibm.db2.luw.admin.sec.doc/doc/c0005435.html |

---

## 未確認事項の一覧(実装時に再確認すること)

1. Npgsql の `Trust Server Certificate` が将来 Obsolete になるか(現行ページでは廃止表記なし)。
2. Microsoft.Data.Sqlite の `EnableExtensions` API の有無。
3. System.Data.SQLite 2.0 系での暗号化(旧 RC4 コーデック、`Password`)の扱い。
4. IBM Db2 .NET: 名前空間の綴り、コマンドクラス名(`DB2Command` 等)、.NET 接続文字列での `Security=SSL` の可否と各キーワードの既定値。
5. Db2 の既定インスタンス所有者名、`AUTHENTICATION` の現行既定値。
6. Oracle: PUBLIC から UTL_* を剥奪する現行公式指針、DBMS_SCHEDULER 外部ジョブ、Java、DBMS_OBFUSCATION_TOOLKIT の削除版。
7. MySQL `PASSWORD()` 関数の削除版、MariaDB 固有の権限・認証既定・`skip-grant-tables` 挙動。
8. PostgreSQL `plperlu` の公式記述、`md5()` 関数の注意書き。
9. Credential Guard の確認コマンド、Windows LAPS の PowerShell コマンド名。
10. nftables 確認手順、SLES の `zypper ... --category security`、RHEL 10 の FIPS 確認手順、各ディストリの sshd 既定値。
11. container-registry.oracle.com のイメージの環境変数仕様。
