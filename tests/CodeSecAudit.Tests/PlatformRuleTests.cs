using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Rules.Analyzers;
using static CodeSecAudit.Tests.TestHelpers;

namespace CodeSecAudit.Tests;

/// <summary>主要な RDBMS・OS・コンテナーのルールの陽性と陰性。</summary>
public class PlatformRuleTests
{
    [Theory]
    [InlineData("CSA-DBC-001", "Host=db01;Database=app;Username=app;SSL Mode=Disable", true)]
    [InlineData("CSA-DBC-001", "Host=localhost;Database=app;Username=app;SSL Mode=Disable", false)]
    [InlineData("CSA-DBC-001", "Host=db01;Database=app;Username=app;SSL Mode=VerifyFull", false)]
    [InlineData("CSA-DBC-001", "Server=db01;Database=app;Uid=app;SslMode=None", true)]
    [InlineData("CSA-DBC-002", "Host=db01;Database=app;Username=app;SSL Mode=Require", true)]
    [InlineData("CSA-DBC-002", "Host=db01;Database=app;Username=app;SSL Mode=VerifyCA", false)]
    [InlineData("CSA-DBC-003", "Server=db01;Uid=app;AllowPublicKeyRetrieval=true", true)]
    [InlineData("CSA-DBC-003", "Server=db01;Uid=app;AllowPublicKeyRetrieval=false", false)]
    [InlineData("CSA-DBC-004", "Server=db01;Uid=app;AllowLoadLocalInfile=true", true)]
    [InlineData("CSA-DBC-005", "Host=db01;Username=app;Include Error Detail=true", true)]
    [InlineData("CSA-DBC-006", "Host=db01;Database=app;Username=postgres;Password=x", true)]
    [InlineData("CSA-DBC-006", "Server=db01;Uid=root;Pwd=x", true)]
    [InlineData("CSA-DBC-006", "Data Source=orcl;User Id=sys;DBA Privilege=SYSDBA", true)]
    [InlineData("CSA-DBC-006", "Host=db01;Database=app;Username=app_user;Password=x", false)]
    [InlineData("CSA-DBC-007", "Data Source=(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=db01)(PORT=1521)))", true)]
    [InlineData("CSA-DBC-007", "Data Source=(DESCRIPTION=(ADDRESS=(PROTOCOL=TCPS)(HOST=db01)(PORT=2484)))", false)]
    public void 接続文字列のルールの陽性と陰性(string ruleId, string connectionString, bool expected) =>
        Assert.Equal(expected, Run(ruleId, "Db.cs", $"const string C = \"{connectionString}\";").Count > 0);

    [Fact]
    public void 設定ファイルの接続文字列も見る() =>
        Assert.NotEmpty(Run("CSA-DBC-001", "appsettings.json", "{ \"ConnectionStrings\": { \"Main\": \"Host=db01;Database=app;SSL Mode=Disable\" } }"));

    [Theory]
    [InlineData("CSA-DBC-008", "connection.LoadExtension(\"mod_spatialite\");", true)]
    [InlineData("CSA-DBC-008", "connection.EnableExtensions(true);", true)]
    [InlineData("CSA-DBC-008", "connection.EnableExtensions(false);", false)]
    [InlineData("CSA-WIN-002", "var b = ProtectedData.Protect(data, null, DataProtectionScope.LocalMachine);", true)]
    [InlineData("CSA-WIN-002", "var b = ProtectedData.Protect(data, null, DataProtectionScope.CurrentUser);", false)]
    [InlineData("CSA-WIN-003", "var p = Path.Combine(Path.GetTempPath(), \"export.csv\");", true)]
    [InlineData("CSA-WIN-003", "var p = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());", false)]
    [InlineData("CSA-WIN-004", "using var k = Registry.LocalMachine.CreateSubKey(@\"SOFTWARE\\App\");", true)]
    [InlineData("CSA-WIN-004", "using var k = Registry.LocalMachine.OpenSubKey(@\"SOFTWARE\\App\");", false)]
    public void コードのルールの陽性と陰性(string ruleId, string code, bool expected) =>
        Assert.Equal(expected, Run(ruleId, "Sample.cs", code).Count > 0);

    [Theory]
    [InlineData("CSA-PG-001", "EXECUTE 'SELECT * FROM ' || tbl;", true)]
    [InlineData("CSA-PG-001", "EXECUTE 'SELECT * FROM ' || quote_ident(tbl);", false)]
    [InlineData("CSA-PG-001", "EXECUTE format('SELECT * FROM %I', tbl);", false)]
    [InlineData("CSA-PG-002", "COPY t FROM PROGRAM 'curl http://x';", true)]
    [InlineData("CSA-PG-002", "COPY t FROM '/data/t.csv';", false)]
    [InlineData("CSA-PG-003", "CREATE FUNCTION f() RETURNS int AS $$ return 1 $$ LANGUAGE plpython3u;", true)]
    [InlineData("CSA-PG-003", "CREATE FUNCTION f() RETURNS int AS $$ SELECT 1 $$ LANGUAGE sql;", false)]
    [InlineData("CSA-PG-004", "GRANT pg_read_server_files TO app;", true)]
    [InlineData("CSA-PG-004", "GRANT pg_read_all_data TO report;", false)]
    [InlineData("CSA-PG-005", "CREATE ROLE admin WITH LOGIN SUPERUSER;", true)]
    [InlineData("CSA-PG-005", "CREATE ROLE app WITH LOGIN NOSUPERUSER;", false)]
    [InlineData("CSA-MY-001", "SET @s = CONCAT('SELECT * FROM ', tbl); PREPARE st FROM @s;", true)]
    [InlineData("CSA-MY-001", "PREPARE st FROM 'SELECT * FROM t WHERE id = ?';", false)]
    [InlineData("CSA-MY-002", "LOAD DATA LOCAL INFILE 'a.csv' INTO TABLE t;", true)]
    [InlineData("CSA-MY-002", "SELECT * FROM t INTO OUTFILE '/tmp/t.csv';", true)]
    [InlineData("CSA-MY-002", "LOAD DATA INFILE 'a.csv' INTO TABLE t;", false)]
    [InlineData("CSA-MY-003", "GRANT ALL PRIVILEGES ON *.* TO 'app'@'10.0.0.%';", true)]
    [InlineData("CSA-MY-003", "CREATE USER 'app'@'%' IDENTIFIED BY 'x';", true)]
    [InlineData("CSA-MY-003", "GRANT SELECT, INSERT ON app.* TO 'app'@'10.0.0.5';", false)]
    [InlineData("CSA-MY-004", "CREATE FUNCTION sys_exec RETURNS INT SONAME 'lib_mysqludf_sys.so';", true)]
    [InlineData("CSA-MY-005", "CREATE DEFINER=`root`@`localhost` PROCEDURE p() BEGIN END;", true)]
    [InlineData("CSA-MY-005", "CREATE DEFINER=`app`@`localhost` PROCEDURE p() SQL SECURITY INVOKER BEGIN END;", false)]
    [InlineData("CSA-ORA-001", "EXECUTE IMMEDIATE 'DELETE FROM ' || p_table;", true)]
    [InlineData("CSA-ORA-001", "EXECUTE IMMEDIATE 'DELETE FROM t WHERE id = :1' USING p_id;", false)]
    [InlineData("CSA-ORA-002", "GRANT DBA TO app;", true)]
    [InlineData("CSA-ORA-002", "GRANT SELECT ANY TABLE TO report;", true)]
    [InlineData("CSA-ORA-002", "GRANT SELECT ON hr.emp TO report;", false)]
    [InlineData("CSA-ORA-003", "DBMS_NETWORK_ACL_ADMIN.APPEND_HOST_ACE(host => '*', ace => xs$ace_type(privilege_list => xs$name_list('connect')));", true)]
    [InlineData("CSA-ORA-003", "DBMS_NETWORK_ACL_ADMIN.APPEND_HOST_ACE(host => 'mail.example.com', ace => x);", false)]
    [InlineData("CSA-DB2-001", "GRANT DBADM ON DATABASE TO USER app;", true)]
    [InlineData("CSA-DB2-001", "GRANT CONNECT ON DATABASE TO USER app;", false)]
    [InlineData("CSA-MSS-001", "EXEC sp_configure 'Ole Automation Procedures', 1;", true)]
    [InlineData("CSA-MSS-001", "EXEC sp_configure 'clr strict security', 0;", true)]
    [InlineData("CSA-MSS-001", "EXEC sp_configure 'Ole Automation Procedures', 0;", false)]
    [InlineData("CSA-MSS-002", "EXEC sp_OACreate 'WScript.Shell', @o OUT;", true)]
    [InlineData("CSA-MSS-002", "SELECT * FROM OPENROWSET('SQLNCLI', 'Server=x;', 'SELECT 1');", true)]
    [InlineData("CSA-SQL-010", "SELECT HASHBYTES('MD5', @p);", true)]
    [InlineData("CSA-SQL-010", "SELECT md5(password) FROM users;", true)]
    [InlineData("CSA-SQL-010", "SELECT HASHBYTES('SHA2_256', @p);", false)]
    [InlineData("CSA-SQL-010", "v := DBMS_CRYPTO.HASH(src, DBMS_CRYPTO.HASH_SH256);", false)]
    public void SQLスクリプトのルールの陽性と陰性(string ruleId, string sql, bool expected) =>
        Assert.Equal(expected, Run(ruleId, "db/schema.sql", sql).Count > 0);

    [Fact]
    public void コメントの中のSQLは指摘しない() =>
        Assert.Empty(Run("CSA-PG-002", "db/schema.sql", "-- COPY t FROM PROGRAM 'curl http://x';\nSELECT 1;"));

    [Theory]
    [InlineData("CSA-PGCF-001", "pg_hba.conf", "host all all 10.0.0.0/8 trust", true)]
    [InlineData("CSA-PGCF-001", "pg_hba.conf", "# host all all 10.0.0.0/8 trust\nhostssl all all 10.0.0.0/8 scram-sha-256", false)]
    [InlineData("CSA-PGCF-002", "pg_hba.conf", "hostssl all all 10.0.0.0/8 md5", true)]
    [InlineData("CSA-PGCF-003", "pg_hba.conf", "host all all 0.0.0.0/0 scram-sha-256", true)]
    [InlineData("CSA-PGCF-003", "pg_hba.conf", "hostssl all all 0.0.0.0/0 scram-sha-256", false)]
    [InlineData("CSA-PGCF-004", "postgresql.conf", "ssl = off", true)]
    [InlineData("CSA-PGCF-004", "postgresql.conf", "listen_addresses = '*'", true)]
    [InlineData("CSA-PGCF-004", "postgresql.conf", "ssl = on\npassword_encryption = scram-sha-256\nlisten_addresses = 'localhost'", false)]
    [InlineData("CSA-MYCF-001", "my.cnf", "[mysqld]\nskip-grant-tables", true)]
    [InlineData("CSA-MYCF-001", "my.cnf", "[mysqld]\n# skip-grant-tables", false)]
    [InlineData("CSA-MYCF-002", "my.cnf", "[mysqld]\nlocal_infile=1", true)]
    [InlineData("CSA-MYCF-002", "my.ini", "[mysqld]\nsecure_file_priv=\"\"", true)]
    [InlineData("CSA-MYCF-002", "my.cnf", "[mysqld]\nlocal_infile=0\nsecure_file_priv=/var/lib/mysql-files", false)]
    [InlineData("CSA-MYCF-003", "my.cnf", "[mysqld]\nrequire_secure_transport=OFF", true)]
    [InlineData("CSA-MYCF-003", "my.cnf", "[mysqld]\nbind-address=0.0.0.0", true)]
    [InlineData("CSA-MYCF-003", "my.cnf", "[mysqld]\nrequire_secure_transport=ON\nbind-address=10.0.0.5", false)]
    [InlineData("CSA-MYCF-004", "my.cnf", "[mysqld]\nmysql_native_password=ON", true)]
    [InlineData("CSA-ORCF-001", "sqlnet.ora", "SQLNET.ENCRYPTION_SERVER = accepted", true)]
    [InlineData("CSA-ORCF-001", "sqlnet.ora", "SQLNET.ENCRYPTION_SERVER = required\nSQLNET.ENCRYPTION_TYPES_SERVER = (AES256)", false)]
    [InlineData("CSA-ORCF-001", "sqlnet.ora", "SQLNET.ENCRYPTION_TYPES_SERVER = (AES256, 3DES168)", true)]
    [InlineData("CSA-ORCF-002", "sqlnet.ora", "SQLNET.ALLOWED_LOGON_VERSION_SERVER = 8", true)]
    [InlineData("CSA-ORCF-002", "sqlnet.ora", "SQLNET.ALLOWED_LOGON_VERSION_SERVER = 12a", false)]
    [InlineData("CSA-MSCF-001", "mssql.conf", "[network]\nforceencryption = 0", true)]
    [InlineData("CSA-MSCF-001", "mssql.conf", "[network]\ntlsprotocols = 1.0,1.2", true)]
    [InlineData("CSA-MSCF-001", "mssql.conf", "[network]\nforceencryption = 1\ntlsprotocols = 1.2,1.3", false)]
    [InlineData("CSA-CTR-001", "docker-compose.yml", "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: Sup3rSecret", true)]
    [InlineData("CSA-CTR-001", "docker-compose.yml", "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}", false)]
    [InlineData("CSA-CTR-001", "Dockerfile", "FROM mcr.microsoft.com/mssql/server:2022-CU20-ubuntu-22.04\nENV MSSQL_SA_PASSWORD=Abc12345!", true)]
    [InlineData("CSA-CTR-002", "docker-compose.yml", "services:\n  db:\n    environment:\n      POSTGRES_HOST_AUTH_METHOD: trust", true)]
    [InlineData("CSA-CTR-002", "docker-compose.yml", "services:\n  db:\n    environment:\n      MYSQL_ALLOW_EMPTY_PASSWORD: \"yes\"", true)]
    [InlineData("CSA-CTR-003", "docker-compose.yml", "services:\n  db:\n    image: postgres:latest", true)]
    [InlineData("CSA-CTR-003", "docker-compose.yml", "services:\n  db:\n    image: postgres", true)]
    [InlineData("CSA-CTR-003", "docker-compose.yml", "services:\n  db:\n    image: postgres:17.6", false)]
    [InlineData("CSA-WIN-001", "app.manifest", "<requestedExecutionLevel level=\"requireAdministrator\" uiAccess=\"false\" />", true)]
    [InlineData("CSA-WIN-001", "app.manifest", "<requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\" />", false)]
    public void 設定ファイルのルールの陽性と陰性(string ruleId, string fileName, string text, bool expected) =>
        Assert.Equal(expected, Run(ruleId, fileName, text).Count > 0);

    [Fact]
    public void コンテナーのパスワードは指摘の抜粋に出さない()
    {
        var finding = Assert.Single(Run("CSA-CTR-001", "docker-compose.yml", "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: Sup3rSecret"));
        Assert.DoesNotContain("Sup3rSecret", finding.Snippet + finding.Message);
    }

    [Fact]
    public void SECURITYDEFINERの関数はsearch_pathの固定が無いものだけ指摘する()
    {
        const string sql = """
            CREATE FUNCTION a() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;
            CREATE FUNCTION b() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT 1 $$;
            CREATE FUNCTION c() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;
            """;
        var file = File("db/functions.sql", sql);
        var hit = Assert.Single(new PgSecurityDefinerAnalyzer().Analyze(file, Context(file)));
        Assert.True(hit.Index < sql.IndexOf("CREATE FUNCTION b", StringComparison.Ordinal));
        Assert.NotEmpty(Run("CSA-PG-006", "db/functions.sql", sql));
    }

    [Fact]
    public void 辞書の初期化で書いた秘密の値も見つける()
    {
        var code = "var settings = new Dictionary<string, string>\n{\n    { \"ApiKey\", \"Zx9q-internal-value-7781\" },\n};";
        Assert.NotEmpty(Run("CSA-SEC-001", "Config.cs", code));

        // 配列の要素どうしはキーと値ではない
        Assert.Empty(Run("CSA-SEC-001", "Config.cs", "var names = new[] { \"Password\", \"Zx9q-internal-value-7781\" };"));
    }

    [Fact]
    public void 環境変数ファイルやmycnfの秘密の値も見つける()
    {
        Assert.NotEmpty(Run("CSA-SEC-001", ".env", "DB_PASSWORD=Zx9q-internal-value-7781"));
        Assert.NotEmpty(Run("CSA-SEC-001", "my.cnf", "[client]\npassword = Zx9q-internal-value-7781"));
        Assert.Empty(Run("CSA-SEC-001", ".env", "DB_PASSWORD=${DB_PASSWORD}"));
    }
}
