using CodeSecAudit.Core.Build;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Rules;
using CodeSecAudit.Core.Services;
using static CodeSecAudit.Tests.TestHelpers;

namespace CodeSecAudit.Tests;

public class RuleEngineTests
{
    [Fact]
    public void 指摘の1行は秘密を必ず伏せる()
    {
        // sa のルールは秘密情報のルールではないが、同じ行のパスワードは伏せる
        var finding = Assert.Single(Run("CSA-CON-003", "Db.cs", "const string C = \"Server=db;User ID=sa;Password=Sup3rSecret!;\";"));
        Assert.DoesNotContain("Sup3rSecret", finding.Snippet);
    }

    [Fact]
    public void 指紋は上に行が増えても変わらない()
    {
        var a = Run("CSA-CRY-001", "A.cs", "using var h = MD5.Create();");
        var b = Run("CSA-CRY-001", "A.cs", "// 追加した行\n\nusing var h = MD5.Create();");
        RuleEngine.AssignFingerprints(a);
        RuleEngine.AssignFingerprints(b);
        Assert.Equal(a[0].Fingerprint, b[0].Fingerprint);
        Assert.NotEqual(a[0].Line, b[0].Line);
    }

    [Fact]
    public void 同じ行が2つあれば指紋を分ける()
    {
        var findings = Run("CSA-CRY-001", "A.cs", "using var h = MD5.Create();\nusing var h = MD5.Create();");
        RuleEngine.AssignFingerprints(findings);
        Assert.Equal(2, findings.Select(f => f.Fingerprint).Distinct().Count());
    }

    [Fact]
    public void 正しくない定義は理由を返す()
    {
        var rule = Rule("CSA-CRY-001");
        rule.Pattern = "([unclosed";
        Assert.Contains("正規表現", RuleEngine.Validate(rule));
        rule = Rule("CSA-SQL-001");
        rule.Pattern = "NoSuchAnalyzer";
        Assert.Contains("組み込み解析器", RuleEngine.Validate(rule));
        rule = Rule("CSA-DEP-001");
        rule.Pattern = "x";
        Assert.NotNull(RuleEngine.Validate(rule));
        rule = Rule("CSA-CRY-001");
        rule.RuleId = "日本語";
        Assert.NotNull(RuleEngine.Validate(rule));
    }

    [Fact]
    public void 暴走する正規表現は時間切れで止まり例外にならない()
    {
        var rule = Rule("CSA-CRY-001");
        rule.Detector = DetectorKind.TextPattern;
        rule.Pattern = "(a+)+$";
        var file = File("A.cs", "var s = \"" + new string('a', 40000) + "!\";");
        var findings = new RuleEngine().RunRule(rule, Context(file)).ToList();
        Assert.Empty(findings);
    }

    [Fact]
    public void 無効なルールは実行しない()
    {
        var rule = Rule("CSA-CRY-001");
        rule.Enabled = false;
        Assert.Empty(new RuleEngine().Run(new[] { rule }, Context(File("A.cs", "MD5.Create();"))));
    }

    [Theory]
    [InlineData("*.cs", "src/a.cs", true)]
    [InlineData("*.cs;*.config", "App.config", true)]
    [InlineData("*.Designer.cs", "Form1.cs", false)]
    [InlineData("src/**/*.cs", "src/x/y/a.cs", true)]
    [InlineData("src/**/*.cs", "tests/a.cs", false)]
    public void 対象ファイルの絞り込み(string glob, string path, bool expected) =>
        Assert.Equal(expected, GlobMatcher.Create(glob).IsMatch(path));
}

public class BuildVerifierTests
{
    [Fact]
    public void 位置付きと位置なしの診断を読み取り重複を除く()
    {
        var log = string.Join('\n',
            @"C:\src\App\Db.cs(30,23): warning CA2100: Review SQL queries [C:\src\App\App.csproj]",
            @"C:\src\App\Db.cs(30,23): warning CA2100: Review SQL queries [C:\src\App\App.csproj]",
            @"C:\src\App\App.csproj : warning NU1903: Package 'Newtonsoft.Json' 12.0.1 has a known high severity vulnerability, https://github.com/advisories/GHSA-5crp-9r3c-p9vr",
            @"C:\src\App\Form1.cs(10,5): error CS0103: The name 'x' does not exist [C:\src\App\App.csproj]",
            "  App -> C:\\out\\App.dll");
        var diagnostics = BuildVerifier.ParseDiagnostics(log);
        Assert.Equal(3, diagnostics.Count);
        Assert.Contains(diagnostics, d => d.Id == "CA2100" && d.Line == 30 && d.Column == 23);
        Assert.Contains(diagnostics, d => d.Id == "NU1903" && d.Line == 0);
        Assert.Contains(diagnostics, d => d.Id == "CS0103" && d.Level == "error");
    }

    [Fact]
    public void 引数にはセキュリティ解析と脆弱性監査と一時フォルダーが入る()
    {
        var args = new BuildVerifier().BuildArguments("App.sln", @"C:\tmp\a").ToList();
        Assert.Contains("-p:AnalysisModeSecurity=All", args);
        Assert.Contains("-p:NuGetAuditMode=all", args);
        Assert.Contains("--artifacts-path", args);
        Assert.Contains("-p:TreatWarningsAsErrors=false", args);
    }

    [Fact]
    public void ビルドの対象はslnを優先する()
    {
        var root = Path.Combine(Path.GetTempPath(), "csa-target-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "src", "App"));
            System.IO.File.WriteAllText(Path.Combine(root, "src", "App", "App.csproj"), "<Project />");
            Assert.EndsWith("App.csproj", BuildVerifier.FindBuildTarget(root));
            System.IO.File.WriteAllText(Path.Combine(root, "All.sln"), string.Empty);
            Assert.EndsWith("All.sln", BuildVerifier.FindBuildTarget(root));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void ビルドの診断をルールに当てはめNU190xは番号で重さを決める()
    {
        var build = new BuildResult();
        build.Diagnostics.Add(new BuildDiagnostic("CA2100", "warning", @"C:\t\Db.cs", 3, 1, "Review SQL", "App"));
        build.Diagnostics.Add(new BuildDiagnostic("CA5394", "warning", @"C:\t\Db.cs", 4, 1, "Random", "App"));
        build.Diagnostics.Add(new BuildDiagnostic("NU1904", "warning", @"C:\t\App.csproj", 0, 0, "critical", "App"));
        build.Diagnostics.Add(new BuildDiagnostic("CS8618", "warning", @"C:\t\Db.cs", 5, 1, "nullable", "App"));
        var findings = AuditService.MapBuildDiagnostics(build, Core.Rules.BuiltInCatalog.Rules, @"C:\t", includeTests: true).ToList();
        Assert.Equal(3, findings.Count);
        Assert.Equal("CSA-BLD-2100", findings[0].RuleId);
        Assert.Equal("CSA-BLD-OTHER", findings[1].RuleId);
        Assert.Equal(Severity.Critical, findings[2].Severity);
        Assert.Equal("Db.cs", findings[0].FilePath);
    }

    [Theory]
    [InlineData("CA2100", true)]
    [InlineData("CA5394", true)]
    [InlineData("NU1903", true)]
    [InlineData("SYSLIB0011", true)]
    [InlineData("CS8618", false)]
    [InlineData("CA1822", false)]
    public void セキュリティの診断を見分ける(string id, bool expected) => Assert.Equal(expected, AuditService.IsSecurityDiagnostic(id));
}
