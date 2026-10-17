using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Rules;
using static CodeSecAudit.Tests.TestHelpers;

namespace CodeSecAudit.Tests;

/// <summary>同梱のルールそのものの検査（書式・正規表現・陽性/陰性の例）。</summary>
public class RuleCatalogTests
{
    public static IEnumerable<object[]> AllRuleIds => BuiltInCatalog.Rules.Select(r => new object[] { r.RuleId });

    [Theory]
    [MemberData(nameof(AllRuleIds))]
    public void 同梱のルールはすべて実行できる形をしている(string ruleId)
    {
        var rule = Rule(ruleId);
        Assert.Null(RuleEngine.Validate(rule));
        Assert.False(string.IsNullOrWhiteSpace(rule.Message));
        Assert.False(string.IsNullOrWhiteSpace(rule.FixGuidance));
        Assert.False(string.IsNullOrWhiteSpace(rule.AiInstruction));
        Assert.StartsWith("https://", rule.ReferenceUrl);
        Assert.Equal(rule.Severity, rule.BaseSeverity);
    }

    [Fact]
    public void ルールIDは重複しない() =>
        Assert.Equal(BuiltInCatalog.Rules.Count, BuiltInCatalog.Rules.Select(r => r.RuleId).Distinct(StringComparer.OrdinalIgnoreCase).Count());

    [Fact]
    public void トレンドの取得元はすべてHTTPS() =>
        Assert.All(BuiltInCatalog.TrendSources, s => Assert.StartsWith("https://", s.Url));

    [Fact]
    public void OWASPの分類は2025年版の書式() =>
        Assert.All(BuiltInCatalog.Rules.Where(r => r.Owasp.Length > 0), r => Assert.Matches(@"^A(0[1-9]|10):2025$", r.Owasp));

    [Theory]
    [InlineData("CSA-CMD-001", "Process.Start(\"cmd.exe\", \"/c copy \" + path);", true)]
    [InlineData("CSA-CMD-001", "psi.Arguments = $\"/c del {file}\";", true)]
    [InlineData("CSA-CMD-001", "Process.Start(psi);", false)]
    [InlineData("CSA-CMD-002", "Process.Start(\"cmd.exe\", \"/c dir\");", true)]
    [InlineData("CSA-DES-001", "var f = new BinaryFormatter();", true)]
    [InlineData("CSA-DES-001", "// BinaryFormatter は使わない\nvar s = \"BinaryFormatter\";", false)]
    [InlineData("CSA-DES-002", "TypeNameHandling = TypeNameHandling.Auto", true)]
    [InlineData("CSA-DES-002", "TypeNameHandling = TypeNameHandling.None", false)]
    [InlineData("CSA-CRY-001", "using var h = MD5.Create();", true)]
    [InlineData("CSA-CRY-001", "var h = SHA256.HashData(data);", false)]
    [InlineData("CSA-CRY-002", "using var d = TripleDES.Create();", true)]
    [InlineData("CSA-CRY-003", "aes.Mode = CipherMode.ECB;", true)]
    [InlineData("CSA-CRY-004", "aes.Key = Encoding.UTF8.GetBytes(\"0123456789abcdef\");", true)]
    [InlineData("CSA-CRY-005", "var r = new Random();", true)]
    [InlineData("CSA-CRY-007", "var hash = SHA256.HashData(Encoding.UTF8.GetBytes(password));", true)]
    [InlineData("CSA-CRY-008", "using var rsa = new RSACryptoServiceProvider(1024);", true)]
    [InlineData("CSA-NET-001", "ServicePointManager.ServerCertificateValidationCallback = (s, c, ch, e) => true;", true)]
    [InlineData("CSA-NET-001", "handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;", true)]
    [InlineData("CSA-NET-001", "handler.ServerCertificateCustomValidationCallback = Validate;", false)]
    [InlineData("CSA-NET-002", "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11;", true)]
    [InlineData("CSA-NET-002", "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;", false)]
    [InlineData("CSA-NET-003", "var u = \"http://example.com/api\";", true)]
    [InlineData("CSA-NET-003", "var u = \"http://localhost:5000\";", false)]
    [InlineData("CSA-XML-001", "settings.DtdProcessing = DtdProcessing.Parse;", true)]
    [InlineData("CSA-XML-001", "settings.DtdProcessing = DtdProcessing.Prohibit;", false)]
    [InlineData("CSA-ERR-001", "MessageBox.Show(ex.ToString());", true)]
    [InlineData("CSA-ERR-002", "MessageBox.Show(\"失敗: \" + ex.Message);", true)]
    [InlineData("CSA-SEC-002", "Properties.Settings.Default.SavedPassword = txtPassword.Text;", true)]
    [InlineData("CSA-SEC-003", "Console.WriteLine(\"login: \" + txtPassword.Text);", true)]
    [InlineData("CSA-SEC-003", "_logger.LogInformation(\"token {Token}\", token);", true)]
    [InlineData("CSA-SEC-003", "public static bool Login(string userName, string password)", false)]
    [InlineData("CSA-SEC-003", "if (Db.Login(txtUserName.Text, txtPassword.Text))", false)]
    [InlineData("CSA-SEC-004", "var sql = \"SELECT 1 FROM Users WHERE Name = @n AND Password = @p\";", true)]
    [InlineData("CSA-CON-005", "var cs = \"Server=\" + txtServer.Text + \";Database=App\";", true)]
    [InlineData("CSA-CON-005", "var sql = \"SELECT 1 FROM U WHERE Password = '\" + x + \"'\";", false)]
    [InlineData("CSA-CON-005", "Console.WriteLine(\"user / password=\" + p);", false)]
    [InlineData("CSA-PTH-001", "var path = Path.Combine(txtFolder.Text, \"a.csv\");", true)]
    [InlineData("CSA-RFX-001", "var asm = Assembly.LoadFrom(path);", true)]
    [InlineData("CSA-DLL-001", "var h = LoadLibrary(\"helper.dll\");", true)]
    [InlineData("CSA-DLL-001", "var h = LoadLibrary(@\"C:\\Windows\\System32\\helper.dll\");", false)]
    [InlineData("CSA-RDS-001", "var r = new Regex(pattern);", true)]
    [InlineData("CSA-RDS-001", "var r = new Regex(pattern, RegexOptions.None, TimeSpan.FromSeconds(1));", false)]
    [InlineData("CSA-SUP-001", "#pragma warning disable CA2100\nvar x = 1;", true)]
    [InlineData("CSA-SUP-001", "#pragma warning disable CS8618\nvar x = 1;", false)]
    [InlineData("CSA-SUP-002", "[SuppressMessage(\"Security\", \"CA2100\")]\nvoid M() { }", true)]
    [InlineData("CSA-SQLC-001", "using System.Data.SqlClient;", true)]
    [InlineData("CSA-SQLC-001", "using Microsoft.Data.SqlClient;", false)]
    public void コードのルールの陽性と陰性(string ruleId, string code, bool expected) =>
        Assert.Equal(expected, Run(ruleId, "Sample.cs", code).Count > 0);

    [Theory]
    [InlineData("CSA-CON-001", "Server=10.0.0.5;Database=A;Integrated Security=True;Encrypt=False;", true)]
    [InlineData("CSA-CON-001", "Server=localhost\\SQLEXPRESS;Database=A;Trusted_Connection=True;Encrypt=False;", false)]
    [InlineData("CSA-CON-001", "Server=.\\SQLEXPRESS;Database=A;Encrypt=Optional", false)]
    [InlineData("CSA-CON-001", "Server=db01;Database=A;Encrypt=True;", false)]
    [InlineData("CSA-CON-002", "Data Source=db01;Initial Catalog=A;TrustServerCertificate=True", true)]
    [InlineData("CSA-CON-002", "Data Source=(localdb)\\MSSQLLocalDB;Initial Catalog=A;TrustServerCertificate=True", false)]
    [InlineData("CSA-CON-003", "Server=db01;User ID=sa;Password=x;", true)]
    [InlineData("CSA-CON-003", "Server=db01;User ID=sales;Password=x;", false)]
    [InlineData("CSA-CON-004", "Server=db01;User ID=app;Persist Security Info=True;", true)]
    public void 接続文字列のルールの陽性と陰性(string ruleId, string connectionString, bool expected)
    {
        Assert.Equal(expected, Run(ruleId, "Db.cs", $"const string C = @\"{connectionString}\";").Count > 0);
        Assert.Equal(expected, Run(ruleId, "appsettings.json", $"{{ \"ConnectionStrings\": {{ \"Db\": \"{connectionString.Replace("\\", "\\\\")}\" }} }}").Count > 0);
    }

    [Fact]
    public void 説明文の中の設定名は接続文字列として指摘しない() =>
        Assert.Empty(Run("CSA-CON-001", "Guide.cs", "var text = \"TrustServerCertificate=True / Encrypt=False は開発機の指定です。\";"));

    [Fact]
    public void 証明書や暗号化をプロパティで外す書き方も指摘する()
    {
        Assert.Single(Run("CSA-CON-001", "Db.cs", "var b = new SqlConnectionStringBuilder { DataSource = s }; b.Encrypt = false;"));
        Assert.Single(Run("CSA-CON-002", "Db.cs", "builder.TrustServerCertificate = true;"));
    }

    [Theory]
    [InlineData("CSA-SQL-002", "DECLARE @sql NVARCHAR(MAX) = N'SELECT 1'; EXEC (@sql);", true)]
    [InlineData("CSA-SQL-002", "EXEC sys.sp_executesql @sql, N'@v int', @v = 1;", false)]
    [InlineData("CSA-SQL-003", "SET @sql = N'SELECT * FROM T WHERE ' + @column;", true)]
    [InlineData("CSA-SQL-004", "EXEC xp_cmdshell 'dir';", true)]
    [InlineData("CSA-SQL-004", "-- EXEC xp_cmdshell 'dir';\nSELECT 1;", false)]
    [InlineData("CSA-SQL-005", "GRANT SELECT ON dbo.T TO public;", true)]
    [InlineData("CSA-SQL-005", "GRANT SELECT ON dbo.T TO app_role;", false)]
    [InlineData("CSA-SQL-006", "ALTER DATABASE A SET TRUSTWORTHY ON;", true)]
    [InlineData("CSA-SQL-007", "ALTER ROLE db_owner ADD MEMBER app;", true)]
    [InlineData("CSA-SQL-008", "CREATE LOGIN app WITH PASSWORD = 'Abc#12345';", true)]
    [InlineData("CSA-SQL-008", "CREATE LOGIN app WITH PASSWORD = '$(AppPassword)';", false)]
    [InlineData("CSA-SQL-008", "CREATE LOGIN [DOM\\app] FROM WINDOWS;", false)]
    [InlineData("CSA-SQL-009", "CREATE LOGIN app WITH PASSWORD = '$(P)', CHECK_POLICY = OFF;", true)]
    public void SQLスクリプトのルールの陽性と陰性(string ruleId, string sql, bool expected) =>
        Assert.Equal(expected, Run(ruleId, "schema.sql", sql).Count > 0);

    [Theory]
    [InlineData("CSA-PRJ-001", "<NoWarn>$(NoWarn);CA2100</NoWarn>", true)]
    [InlineData("CSA-PRJ-001", "<NoWarn>$(NoWarn);CS1591</NoWarn>", false)]
    [InlineData("CSA-PRJ-002", "<NuGetAudit>false</NuGetAudit>", true)]
    [InlineData("CSA-PRJ-004", "<AllowUnsafeBlocks>true</AllowUnsafeBlocks>", true)]
    [InlineData("CSA-PRJ-005", "<EnableUnsafeBinaryFormatterSerialization>true</EnableUnsafeBinaryFormatterSerialization>", true)]
    [InlineData("CSA-PRJ-006", "<PackageReference Include=\"System.Runtime.Serialization.Formatters\" Version=\"9.0.0\" />", true)]
    [InlineData("CSA-PRJ-007", "<EnableNETAnalyzers>false</EnableNETAnalyzers>", true)]
    public void プロジェクトファイルのルールの陽性と陰性(string ruleId, string xml, bool expected) =>
        Assert.Equal(expected, Run(ruleId, "App.csproj", $"<Project><PropertyGroup>{xml}</PropertyGroup></Project>").Count > 0);

    [Fact]
    public void テストを除外するルールはテストのフォルダーを見ない()
    {
        Assert.Single(Run("CSA-CRY-005", "src/A.cs", "var r = new Random();"));
        Assert.Empty(Run("CSA-CRY-005", "tests/A.Tests/A.cs", "var r = new Random();"));
    }
}

public class AppConfigTests
{
    [Fact]
    public void 同梱のappsettingsはJSONとして読めて接続文字列が使われる()
    {
        var directory = Path.Combine(TestHelpers.RepositoryRoot, "src", "CodeSecAudit.App");
        var config = CodeSecAudit.Core.Data.AppConfig.Load(directory);
        Assert.EndsWith("appsettings.json", config.SourceDescription);
        Assert.Contains(@"Server=localhost\SQLEXPRESS", config.ConnectionString);
        Assert.Contains("Trusted_Connection=True", config.ConnectionString);
    }
}
