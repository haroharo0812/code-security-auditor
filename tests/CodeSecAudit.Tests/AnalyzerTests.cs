using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Rules;
using CodeSecAudit.Core.Rules.Analyzers;
using static CodeSecAudit.Tests.TestHelpers;

namespace CodeSecAudit.Tests;

public class SqlInjectionAnalyzerTests
{
    private static List<AnalyzerHit> Analyze(string code) =>
        new SqlInjectionAnalyzer().Analyze(File("Db.cs", code), Context(File("Db.cs", code))).ToList();

    [Fact]
    public void 連結したSQLをSqlCommandに渡すと指摘する()
    {
        var hits = Analyze("var cmd = new SqlCommand(\"SELECT * FROM U WHERE Name = '\" + name + \"'\", conn);");
        var hit = Assert.Single(hits);
        Assert.Contains("文字列連結", hit.Detail);
        Assert.Contains("name", hit.Detail);
    }

    [Fact]
    public void 補間文字列のSQLを指摘する()
    {
        var hit = Assert.Single(Analyze("using var a = new SqlDataAdapter($\"SELECT * FROM C WHERE N LIKE '%{keyword}%'\", conn);"));
        Assert.Contains("補間文字列", hit.Detail);
    }

    [Fact]
    public void StringFormatでCommandTextを作ると指摘する()
    {
        var hit = Assert.Single(Analyze("cmd.CommandText = string.Format(\"DELETE FROM C WHERE Id = {0}\", id);"));
        Assert.Contains("string.Format", hit.Detail);
    }

    [Fact]
    public void 変数をさかのぼって連結を見つける()
    {
        var hit = Assert.Single(Analyze("var sql = \"SELECT * FROM U WHERE Id = \" + id;\nusing var cmd = new SqlCommand(sql, conn);"));
        Assert.Contains("変数 sql", hit.Detail);
    }

    [Fact]
    public void 安全な値で代入し直した変数は指摘しない()
    {
        Assert.Empty(Analyze("var sql = \"SELECT \" + x;\nsql = \"SELECT 1\";\nusing var cmd = new SqlCommand(sql, conn);"));
    }

    [Fact]
    public void StringBuilderにAppendした値を追う()
    {
        var code = "var sb = new StringBuilder();\nsb.Append(\"SELECT * FROM U WHERE N = '\");\nsb.Append(txtName.Text);\nvar sql = sb.ToString();\nvar cmd = new SqlCommand(sql, conn);";
        var hit = Assert.Single(Analyze(code));
        Assert.Contains("StringBuilder", hit.Detail);
    }

    [Fact]
    public void パラメーター化したSQLは指摘しない()
    {
        Assert.Empty(Analyze("var cmd = new SqlCommand(\"SELECT * FROM U WHERE Id = @id\", conn);\ncmd.Parameters.Add(\"@id\", SqlDbType.Int).Value = id;"));
    }

    [Fact]
    public void 補間の穴がconstだけなら指摘しない()
    {
        Assert.Empty(Analyze("private const string Columns = \"id, name\";\nvoid M() { var cmd = new SqlCommand($\"SELECT {Columns} FROM U WHERE Id = @id\", conn); }"));
    }

    [Fact]
    public void 固定の文字列だけを代入したローカル変数の穴は指摘しない()
    {
        var code = "var filter = onlyEnabled ? \"WHERE e = 1\" : string.Empty;\nreturn db.Query($\"SELECT * FROM T {filter}\", Map);\nvar c = new SqlCommand($\"SELECT * FROM T {filter}\", conn);";
        Assert.Empty(Analyze(code));
    }

    [Fact]
    public void FromSqlRawに補間を渡すと指摘しEFの書き方を案内する()
    {
        var hit = Assert.Single(Analyze("var users = db.Users.FromSqlRaw($\"SELECT * FROM Users WHERE Name = '{name}'\").ToList();"));
        Assert.Contains("FromSql", hit.Detail);
    }

    [Fact]
    public void Dapperの名前はSQLのキーワードがあるときだけ指摘する()
    {
        Assert.Single(Analyze("var rows = conn.Query<User>(\"SELECT * FROM Users WHERE Name = '\" + name + \"'\");"));
        Assert.Empty(Analyze("var r = runner.Execute(\"step-\" + number);"));
    }

    [Fact]
    public void コメントの中の危険な例は指摘しない()
    {
        Assert.Empty(Analyze("// new SqlCommand(\"SELECT \" + x, conn);\nvar ok = 1;"));
    }
}

public class HardcodedSecretAnalyzerTests
{
    private static List<AnalyzerHit> Analyze(string path, string text) =>
        new HardcodedSecretAnalyzer().Analyze(File(path, text), Context(File(path, text))).ToList();

    [Fact]
    public void 接続文字列のパスワードを指摘し値を伏せる()
    {
        var hit = Assert.Single(Analyze("Db.cs", "const string C = \"Server=db;User ID=app;Password=Sup3rSecret!;\";"));
        Assert.Contains("接続文字列にパスワード", hit.Detail);
        Assert.DoesNotContain("Sup3rSecret", hit.Detail);
    }

    [Fact]
    public void プレースホルダーやWindows認証は指摘しない()
    {
        Assert.Empty(Analyze("Db.cs", "const string A = \"Server=db;User ID=app;Password={0};\";\nconst string B = \"Server=db;Integrated Security=True;\";\nconst string C = \"Server=db;Password=;\";"));
    }

    [Fact]
    public void 秘密らしい名前の変数に入れた値を指摘する()
    {
        var hit = Assert.Single(Analyze("A.cs", "private static string apiKey = \"9f8e7d6c5b4a3928\";"));
        Assert.Contains("apiKey", hit.Detail);
    }

    [Fact]
    public void ラベルやキー名は指摘しない()
    {
        Assert.Empty(Analyze("A.cs", "label.Text = \"x\"; var passwordLabel = \"パスワード\"; const string PasswordKey = \"Password\"; var header = \"X-Api-Key\";"));
    }

    [Fact]
    public void 意味の広い名前は鍵らしい値のときだけ指摘する()
    {
        Assert.Empty(Analyze("A.cs", "DetectToken = \"zz_never_matching_token_zz\"; var tokenType = \"Bearer\";"));
        Assert.Single(Analyze("A.cs", "var accessToken = \"a1b2c3d4e5f6g7h8i9j0k1l2\";"));
    }

    [Fact]
    public void 配列の要素どうしを辞書のキーと値と取り違えない()
    {
        Assert.Empty(Analyze("A.cs", "var names = new[] { \"Lexer\", \"Tokenizer\", \"Scanner\" };\nstring[] b = [\"Parser\", \"Tokenizer\", \"Scanner\"];"));
    }

    [Fact]
    public void 辞書の初期化のキーと値は見る()
    {
        Assert.Single(Analyze("A.cs", "var map = new Dictionary<string, string> { { \"Password\", \"Pa55word!x\" } };"));
    }

    [Fact]
    public void 形の決まったトークンは緊急として指摘する()
    {
        var hit = Assert.Single(Analyze("A.cs", $"var t = \"{FakeGitHubToken()}\";"));
        Assert.Equal(Severity.Critical, hit.SeverityOverride);
        Assert.Contains("GitHub", hit.Detail);
        Assert.Single(Analyze("A.cs", $"var k = \"{FakeAwsKey()}\";"));
        Assert.Single(Analyze("A.cs", $"var p = \"{FakePrivateKeyHeader()}\\nMIIE...\";"));
    }

    [Fact]
    public void 設定ファイルのappSettingsと接続文字列を見る()
    {
        var xml = "<configuration>\n<connectionStrings><add name=\"Db\" connectionString=\"Data Source=s;User ID=u;Password=Xy9!abc\" /></connectionStrings>\n<appSettings><add key=\"ApiKey\" value=\"9f8e7d6c5b4a3928\" /><add key=\"Theme\" value=\"dark\" /></appSettings>\n</configuration>";
        var hits = Analyze("App.config", xml);
        Assert.Equal(2, hits.Count);
    }

    [Fact]
    public void JSONの秘密の値を見る()
    {
        var json = "{ \"ConnectionStrings\": { \"Db\": \"Server=s;Password=Xy9!abcd;\" }, \"ClientSecret\": \"abcDEF123456ghiJKL\", \"Logging\": { \"Level\": \"Info\" } }";
        Assert.Equal(2, Analyze("appsettings.json", json).Count);
    }

    [Fact]
    public void コメントアウトした設定は見ない()
    {
        Assert.Empty(Analyze("App.config", "<configuration><!-- <add key=\"Password\" value=\"OldPass123\" /> --></configuration>"));
    }

    [Theory]
    [InlineData("Server=s;Password=Sup3r!;", "Sup3r!")]
    [InlineData("var password = \"P@ssw0rd\";", "P@ssw0rd")]
    public void 行の中の秘密を伏せる(string line, string secret)
    {
        var redacted = SecretPatterns.RedactLine(line);
        Assert.DoesNotContain(secret, redacted);
        Assert.Contains("********", redacted);
    }
}

public class OtherAnalyzerTests
{
    [Fact]
    public void 伏せ字になっていないパスワード欄を指摘する()
    {
        var designer = File("LoginForm.Designer.cs", "partial class LoginForm { private System.Windows.Forms.TextBox txtPassword; private System.Windows.Forms.TextBox txtUser; }");
        var hits = new PasswordTextBoxAnalyzer().Analyze(designer, Context(designer)).ToList();
        Assert.Contains("txtPassword", Assert.Single(hits).Detail);
    }

    [Fact]
    public void 同じフォルダーのどこかで伏せ字にしていれば指摘しない()
    {
        var designer = File("LoginForm.Designer.cs", "partial class LoginForm { private System.Windows.Forms.TextBox txtPassword; }");
        var code = File("LoginForm.cs", "partial class LoginForm { public LoginForm() { txtPassword.UseSystemPasswordChar = true; } }");
        Assert.Empty(new PasswordTextBoxAnalyzer().Analyze(designer, Context(designer, code)));
        var star = File("LoginForm.cs", "partial class LoginForm { void M() { txtPassword.PasswordChar = '*'; } }");
        Assert.Empty(new PasswordTextBoxAnalyzer().Analyze(designer, Context(designer, star)));
    }

    [Theory]
    [InlineData("var k = new Rfc2898DeriveBytes(password, salt);", true)]
    [InlineData("var k = new Rfc2898DeriveBytes(password, salt, 10000, HashAlgorithmName.SHA256);", true)]
    [InlineData("var h = Rfc2898DeriveBytes.Pbkdf2(p, salt, 600_000, HashAlgorithmName.SHA256, 32);", false)]
    [InlineData("var h = Rfc2898DeriveBytes.Pbkdf2(p, salt, 210000, HashAlgorithmName.SHA512, 64);", false)]
    [InlineData("var h = Rfc2898DeriveBytes.Pbkdf2(p, salt, 600000, HashAlgorithmName.SHA1, 20);", true)]
    public void PBKDF2の反復回数とハッシュを確かめる(string code, bool expected)
    {
        var file = File("Hash.cs", code);
        Assert.Equal(expected, new Pbkdf2Analyzer().Analyze(file, Context(file)).Any());
    }

    [Fact]
    public void 反復回数の定数を読み取る()
    {
        var file = File("Hash.cs", "private const int Iterations = 1_000;\nvoid M() { Rfc2898DeriveBytes.Pbkdf2(p, s, Iterations, HashAlgorithmName.SHA256, 32); }");
        Assert.Contains("1,000", Assert.Single(new Pbkdf2Analyzer().Analyze(file, Context(file))).Detail);
    }

    [Theory]
    [InlineData("<TargetFramework>net6.0-windows</TargetFramework>", true, null)]
    [InlineData("<TargetFramework>net8.0-windows</TargetFramework>", true, Severity.Medium)]
    [InlineData("<TargetFramework>net10.0-windows</TargetFramework>", false, null)]
    [InlineData("<TargetFramework>net48</TargetFramework>", false, null)]
    [InlineData("<TargetFramework>net45</TargetFramework>", true, null)]
    [InlineData("<TargetFrameworks>net10.0;netcoreapp3.1</TargetFrameworks>", true, null)]
    public void フレームワークのサポート期限を確かめる(string xml, bool expected, Severity? severity)
    {
        var file = File("App.csproj", "<Project><PropertyGroup>" + xml + "</PropertyGroup></Project>");
        var hits = new FrameworkSupportAnalyzer().Analyze(file, Context(file)).ToList();
        Assert.Equal(expected, hits.Count > 0);
        if (expected)
        {
            Assert.Equal(severity, hits[0].SeverityOverride);
        }
    }

    [Fact]
    public void セキュリティのTODOはコメントの中だけ拾う()
    {
        var file = File("A.cs", "// TODO: 認証を追加する\nvar s = \"TODO: password\";\n/* FIXME validate input */");
        Assert.Equal(2, new SecurityTodoAnalyzer().Analyze(file, Context(file)).Count());
    }

    [Theory]
    [InlineData("try { X(); } catch { }", 1)]
    [InlineData("try { X(); } catch (Exception) { }", 1)]
    [InlineData("try { X(); } catch (IOException ex) when (ex.HResult == 5) { }", 1)]
    [InlineData("try { X(); } catch (Exception) { // 失敗しても続行してよい（任意の機能）\n }", 0)]
    [InlineData("try { X(); } catch (Exception ex) { Log(ex); }", 0)]
    public void 空のcatchは理由のコメントが無いときだけ指摘する(string code, int expected)
    {
        var file = File("A.cs", code);
        Assert.Equal(expected, new EmptyCatchAnalyzer().Analyze(file, Context(file)).Count());
    }
}

public class SelfAuditRegressionTests
{
    [Fact]
    public void ドキュメントコメントのTODOは拾わない()
    {
        var file = File("A.cs", "/// セキュリティの「やり残し」コメント（TODO: 認証を追加 など）。\nclass A { }");
        Assert.Empty(new SecurityTodoAnalyzer().Analyze(file, Context(file)));
    }

    [Fact]
    public void 正規表現の中のhttpは平文通信として指摘しない() =>
        Assert.Empty(Run("CSA-NET-003", "Rules.cs", "var p = @\"\"\"http://(?!localhost)[^\"\"\\s]+\";"));
}
