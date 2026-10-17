using CodeSecAudit.Core.Binary;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Reporting;
using CodeSecAudit.Core.Rules;
using CodeSecAudit.Core.Services;

namespace CodeSecAudit.Tests;

public class VerdictEvaluatorTests
{
    private static ScanRun AllDone() => new()
    {
        BuildCheck = CheckState.Done,
        BinaryCheck = CheckState.Done,
        DependencyCheck = CheckState.Done,
    };

    private static Finding F(Severity severity, FindingStatus status = FindingStatus.Open) => new() { Severity = severity, Status = status };

    [Fact]
    public void 高以上の未対応があれば不合格()
    {
        var scan = AllDone();
        VerdictEvaluator.Evaluate(scan, new[] { F(Severity.High), F(Severity.Low) }, new AuditSettings());
        Assert.Equal(Verdict.Fail, scan.Verdict);
        Assert.Equal(1, scan.HighCount);
        Assert.Equal(1, scan.LowCount);
    }

    [Fact]
    public void 必須の段階が欠けたら判定保留()
    {
        var scan = AllDone();
        scan.DependencyCheck = CheckState.Failed;
        VerdictEvaluator.Evaluate(scan, new[] { F(Severity.Low) }, new AuditSettings());
        Assert.Equal(Verdict.Incomplete, scan.Verdict);
        Assert.Contains("依存パッケージの検査", scan.VerdictReason);
    }

    [Fact]
    public void 必須を外した段階は欠けても判定保留にしない()
    {
        var scan = AllDone();
        scan.BuildCheck = CheckState.NotRun;
        VerdictEvaluator.Evaluate(scan, Array.Empty<Finding>(), new AuditSettings { RequireBuildCheck = false });
        Assert.Equal(Verdict.Pass, scan.Verdict);
    }

    [Fact]
    public void 中の未対応かリスク受容があれば条件付き合格()
    {
        var a = AllDone();
        VerdictEvaluator.Evaluate(a, new[] { F(Severity.Medium) }, new AuditSettings());
        Assert.Equal(Verdict.ConditionalPass, a.Verdict);

        var b = AllDone();
        VerdictEvaluator.Evaluate(b, new[] { F(Severity.Critical, FindingStatus.Accepted) }, new AuditSettings());
        Assert.Equal(Verdict.ConditionalPass, b.Verdict);
        Assert.Equal(0, b.CriticalCount);
        Assert.Equal(1, b.ExceptionCount);
    }

    [Fact]
    public void 誤検知と低以下だけなら合格()
    {
        var scan = AllDone();
        VerdictEvaluator.Evaluate(scan, new[] { F(Severity.High, FindingStatus.FalsePositive), F(Severity.Low), F(Severity.Info) }, new AuditSettings());
        Assert.Equal(Verdict.Pass, scan.Verdict);
        Assert.Contains("誤検知", scan.VerdictReason);
    }

    [Fact]
    public void 不合格の閾値を中にすると中で不合格()
    {
        var scan = AllDone();
        VerdictEvaluator.Evaluate(scan, new[] { F(Severity.Medium) }, new AuditSettings { FailThreshold = Severity.Medium, WarnThreshold = Severity.Low });
        Assert.Equal(Verdict.Fail, scan.Verdict);
    }

    [Fact]
    public void 期限内の例外だけを指紋で当てはめる()
    {
        var findings = new List<Finding> { new() { Fingerprint = "a" }, new() { Fingerprint = "b" }, new() { Fingerprint = "c" } };
        var suppressions = new[]
        {
            new Suppression { TargetName = "App", Fingerprint = "a", Status = FindingStatus.FalsePositive, Reason = "固定値なので安全", ApprovedBy = "x" },
            new Suppression { TargetName = "App", Fingerprint = "b", Status = FindingStatus.Accepted, Reason = "期限切れ", ApprovedBy = "x", ExpiresAt = DateTime.Today.AddDays(-1) },
            new Suppression { TargetName = "Other", Fingerprint = "c", Status = FindingStatus.Accepted, Reason = "別の対象", ApprovedBy = "x" },
        };
        AuditService.ApplySuppressions("App", findings, suppressions);
        Assert.Equal(FindingStatus.FalsePositive, findings[0].Status);
        Assert.Equal(FindingStatus.Open, findings[1].Status);
        Assert.Equal(FindingStatus.Open, findings[2].Status);
    }

    [Fact]
    public void ルール一式の指紋は重さを変えると変わる()
    {
        var rules = BuiltInCatalog.Rules.Select(r => r.Clone()).ToList();
        var before = AuditService.ComputeRuleSetHash(rules);
        Assert.Equal(before, AuditService.ComputeRuleSetHash(rules.AsEnumerable().Reverse()));
        rules[0].Severity = Severity.Critical == rules[0].Severity ? Severity.High : Severity.Critical;
        Assert.NotEqual(before, AuditService.ComputeRuleSetHash(rules));
    }
}

public class ReportWriterTests
{
    private static ReportData Data(Verdict verdict, params Finding[] findings)
    {
        var scan = new ScanRun
        {
            ScanId = 7,
            TargetName = "SampleApp",
            TargetPath = @"C:\nowhere",
            StartedAt = new DateTime(2026, 10, 17, 9, 0, 0),
            Verdict = verdict,
            VerdictReason = verdict == Verdict.Pass ? "問題なし" : "高以上の未対応があります",
            BuildCheck = CheckState.Done,
            BinaryCheck = CheckState.Done,
            DependencyCheck = CheckState.Done,
            RuleSetHash = new string('a', 64),
            RuleCount = 3,
            ToolVersion = "1.0.0",
        };
        return new ReportData
        {
            Scan = scan,
            Findings = findings.ToList(),
            Artifacts = new List<ArtifactInfo> { new() { RelativePath = "SampleApp.dll", Sha256 = new string('b', 64), IsOwnAssembly = true, Size = 1024 } },
            Rules = BuiltInCatalog.Rules.ToDictionary(r => r.RuleId, r => r, StringComparer.OrdinalIgnoreCase),
            ManifestHash = new string('c', 64),
        };
    }

    private static Finding SqlFinding() => new()
    {
        RuleId = "CSA-SQL-001",
        Title = "SQL を文字列の連結・補間で組み立てている",
        Severity = Severity.Critical,
        FilePath = "Db.cs",
        Line = 10,
        Message = "SQL を連結しています <script>alert(1)</script> | 値は SqlParameter で",
        Snippet = "new SqlCommand(\"SELECT \" + x | y)",
    };

    [Fact]
    public void 結果レポートは文字列をエンコードしスクリプトを動かさない()
    {
        var html = HtmlReportWriter.WriteResultReport(Data(Verdict.Fail, SqlFinding()));
        Assert.DoesNotContain("<script>alert(1)</script>", html);
        Assert.Contains("&lt;script&gt;", html);
        Assert.Contains("Content-Security-Policy", html);
        Assert.Contains("この検証で分からないこと", html);
        Assert.Contains("target=\"_blank\" rel=\"noopener noreferrer\"", html);
    }

    [Fact]
    public void 不合格なら担保報告書は担保できないと書く()
    {
        var html = HtmlReportWriter.WriteAssuranceReport(Data(Verdict.Fail, SqlFinding()));
        Assert.Contains("担保できません", html);
        Assert.DoesNotContain("問題が無い</b>ことを確認しました", html);
    }

    [Fact]
    public void 合格なら担保を宣言し成果物のハッシュと承認欄を載せる()
    {
        var html = HtmlReportWriter.WriteAssuranceReport(Data(Verdict.Pass));
        Assert.Contains("問題が無い</b>ことを確認しました", html);
        Assert.Contains(new string('b', 64), html);
        Assert.Contains("承認者", html);
    }

    [Fact]
    public void 例外は理由と承認者を載せる()
    {
        var finding = SqlFinding();
        finding.Status = FindingStatus.FalsePositive;
        finding.StatusReason = "列名は定数だけで、外部入力は入らない";
        finding.StatusBy = "山田";
        var html = HtmlReportWriter.WriteAssuranceReport(Data(Verdict.Pass, finding));
        Assert.Contains("列名は定数だけで、外部入力は入らない", html);
        Assert.Contains("山田", html);
    }

    [Fact]
    public void AI修正指示は守ることと修正方法と完了条件を含む()
    {
        var md = MarkdownReportWriter.WriteAiInstructions(Data(Verdict.Fail, SqlFinding()));
        Assert.Contains("必ず守ること", md);
        Assert.Contains("SqlParameter", md);
        Assert.Contains("`Db.cs:10`", md);
        Assert.Contains("完了条件", md);
        Assert.Contains("nuget.org に実在する", md);
    }

    [Fact]
    public void AI修正指示は例外と閾値未満を載せない()
    {
        var accepted = SqlFinding();
        accepted.Status = FindingStatus.Accepted;
        var info = new Finding { RuleId = "CSA-BIN-005", Title = "情報", Severity = Severity.Info, FilePath = "a.dll" };
        var md = MarkdownReportWriter.WriteAiInstructions(Data(Verdict.Pass, accepted, info));
        Assert.Contains("修正が必要な指摘はありません", md);
    }

    [Fact]
    public void Markdownの表で縦棒をエスケープする()
    {
        var md = MarkdownReportWriter.WriteResultReport(Data(Verdict.Fail, SqlFinding()));
        Assert.Contains("\\|", md);
    }

    [Fact]
    public void 前後のコードを添えるときも秘密は伏せる()
    {
        var root = Path.Combine(Path.GetTempPath(), "csa-ctx-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            System.IO.File.WriteAllText(Path.Combine(root, "Db.cs"), "line1\nconst string C = \"Server=s;Password=Sup3rSecret!;\";\nvar cmd = new SqlCommand(sql, c);\n");
            var context = MarkdownReportWriter.ReadContext(root, new Finding { FilePath = "Db.cs", Line = 3 }, 2, mask: false);
            Assert.Contains(">    3 | var cmd", context);
            Assert.DoesNotContain("Sup3rSecret", context);
            Assert.Empty(MarkdownReportWriter.ReadContext(root, new Finding { FilePath = "..\\..\\Windows\\win.ini", Line = 1 }, 2, false));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}

public class AssemblyInspectorTests
{
    [Fact]
    public void 自分のアセンブリの参照APIと文字列とハッシュを読む()
    {
        var directory = AppContext.BaseDirectory;
        var inventory = AssemblyInspector.Inspect(directory, new[] { "CodeSecAudit.Core" });
        var core = Assert.Single(inventory.Assemblies, a => a.AssemblyName == "CodeSecAudit.Core");
        Assert.Contains(core.TypeReferences, t => t == "Microsoft.Data.SqlClient.SqlCommand");
        Assert.Contains(core.MemberReferences, m => m.StartsWith("System.Security.Cryptography.SHA256::", StringComparison.Ordinal));
        Assert.NotEmpty(core.UserStrings);
        Assert.StartsWith(".NETCoreApp,Version=v10.0", core.TargetFramework);
        Assert.All(inventory.Files, f => Assert.Equal(64, f.Sha256.Length));
        Assert.Equal(64, inventory.ManifestHash.Length);
    }

    [Fact]
    public void ネイティブや壊れたファイルは読まずにnullを返す()
    {
        var path = Path.Combine(Path.GetTempPath(), "csa-bad-" + Guid.NewGuid().ToString("N") + ".dll");
        System.IO.File.WriteAllText(path, "not a pe file");
        try
        {
            Assert.Null(AssemblyInspector.ReadAssembly(path, "x.dll", readContents: true));
        }
        finally
        {
            System.IO.File.Delete(path);
        }
    }

    [Fact]
    public void 成果物の参照APIと埋め込み文字列をルールに当てる()
    {
        var report = new AssemblyReport { RelativePath = "App.dll", AssemblyName = "App", IsDebugBuild = true };
        report.TypeReferences.Add("System.Runtime.Serialization.Formatters.Binary.BinaryFormatter");
        report.MemberReferences.Add("System.Security.Cryptography.MD5::Create");
        report.UserStrings.Add("Server=s;User ID=u;Password=Sup3rSecret!;");
        report.UserStrings.Add("ただの文字列");
        var inventory = new ArtifactInventory();
        inventory.Files.Add(new ArtifactInfo { RelativePath = "App.exe", IsOwnAssembly = true, HasSignature = false });
        var findings = AuditService.MapBinaryFindings(new[] { report }, inventory, BuiltInCatalog.Rules).ToList();
        Assert.Contains(findings, f => f.RuleId == "CSA-BIN-001" && f.Severity == Severity.Critical);
        Assert.Contains(findings, f => f.RuleId == "CSA-BIN-002");
        Assert.Contains(findings, f => f.RuleId == "CSA-BIN-020");
        Assert.Contains(findings, f => f.RuleId == "CSA-BIN-021");
        var secret = Assert.Single(findings, f => f.RuleId == "CSA-BIN-010");
        Assert.DoesNotContain("Sup3rSecret", secret.Snippet);
        Assert.DoesNotContain("Sup3rSecret", secret.Message);
    }
}
