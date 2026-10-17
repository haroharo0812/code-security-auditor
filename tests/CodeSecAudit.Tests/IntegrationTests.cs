using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Rules;
using CodeSecAudit.Core.Services;

namespace CodeSecAudit.Tests;

/// <summary>SQL Server を使う統合テスト（同じ DB を順番に使うので 1 つのコレクションにまとめる）。</summary>
[Collection("Database")]
public class IntegrationTests
{
    private readonly DatabaseFixture _db;

    public IntegrationTests(DatabaseFixture db)
    {
        _db = db;
    }

    private AppServices Services => _db.Services;

    private static string Sample(string name) => Path.Combine(TestHelpers.RepositoryRoot, "samples", name);

    [Fact]
    public void 初期データが入り二度目は何も足さない()
    {
        Assert.Equal(BuiltInCatalog.Rules.Count, Services.Rules.ListRules().Count(r => r.Origin == "builtin"));
        Assert.Equal(BuiltInCatalog.TrendSources.Count, Services.Trends.ListSources().Count);
        Assert.Equal(0, Services.Setup.EnsureSeeded("テスト"));
    }

    [Fact]
    public void ルールの保存と削除は履歴に残る()
    {
        var rule = BuiltInCatalog.Rules.First(r => r.RuleId == "CSA-CRY-001").Clone();
        rule.RuleId = "USR-TEST-1";
        rule.Origin = "user";
        Services.Rules.SaveRule(rule, "add", "テストで追加", "tester");
        Assert.NotNull(Services.Rules.GetRule("USR-TEST-1"));
        Services.Rules.DeleteRule("USR-TEST-1", "テストで削除", "tester");
        Assert.Null(Services.Rules.GetRule("USR-TEST-1"));
        var history = Services.Rules.ListHistory().Where(h => h.RuleId == "USR-TEST-1").ToList();
        Assert.Contains(history, h => h.Kind == "add" && h.ChangedBy == "tester");
        Assert.Contains(history, h => h.Kind == "delete");
    }

    [Fact]
    public void HTTPS以外の取得元は登録できない()
    {
        var source = BuiltInCatalog.TrendSources[0];
        var bad = new TrendSource { Code = "bad", Name = "bad", Publisher = "x", Url = "http://example.com/feed.json", Kind = source.Kind };
        Assert.Throws<ArgumentException>(() => Services.Trends.SaveSource(bad));
    }

    [Fact]
    public async Task トレンドを取得して見直し案を作り選んだ案だけ反映する()
    {
        var result = await Services.TrendUpdate.FetchAsync();
        Assert.Equal(BuiltInCatalog.TrendSources.Count, result.SucceededCount);
        Assert.True(Services.Trends.CountVulnerabilityFeed() >= 3);
        Assert.NotEmpty(Services.Trends.ListSignals("cisa-kev"));

        var raise = result.Proposals.Single(p => p.Kind == ProposalKind.AdjustSeverity && p.RuleId == "CSA-SQL-001");
        var add = result.Proposals.Single(p => p.Kind == ProposalKind.AddBuildRule && p.RuleId == "CSA-BLD-CA5999");
        Assert.Contains(result.Proposals, p => p.Kind == ProposalKind.UpdateFrameworkSupport);

        Assert.Equal(2, Services.TrendUpdate.Apply(new[] { raise.ProposalId, add.ProposalId }, "tester"));
        Assert.Equal(Severity.Critical, Services.Rules.GetRule("CSA-SQL-001")!.Severity);
        Assert.Equal(Severity.High, Services.Rules.GetRule("CSA-SQL-001")!.BaseSeverity);
        var added = Services.Rules.GetRule("CSA-BLD-CA5999");
        Assert.NotNull(added);
        Assert.Equal(DetectorKind.BuildDiagnostic, added!.Detector);
        Assert.Equal("trend", added.Origin);
        Assert.DoesNotContain(Services.Trends.ListProposals(pendingOnly: true), p => p.ProposalId == raise.ProposalId);

        // 後片付け（他のテストの前提を変えない）
        Services.Setup.RestoreBuiltInRules("tester");
        Services.Rules.DeleteRule("CSA-BLD-CA5999", "後片付け", "tester");
    }

    [Fact]
    public async Task 危険なサンプルはソースと依存の段階で多数の指摘が出て不合格になる()
    {
        await Services.TrendUpdate.FetchAsync();
        var outcome = await Services.Audit.RunAsync(new AuditRequest
        {
            TargetPath = Sample("VulnerableWinFormsApp"),
            TargetName = "Vulnerable-Test",
            RunBuild = false,
            CheckPackageExistence = false,
        });

        var rules = outcome.Findings.Select(f => f.RuleId).ToHashSet();
        foreach (var expected in new[]
                 {
                     "CSA-SQL-001", "CSA-SEC-001", "CSA-CON-001", "CSA-CON-003", "CSA-DES-001", "CSA-DES-002", "CSA-CRY-001",
                     "CSA-CRY-005", "CSA-NET-001", "CSA-NET-002", "CSA-CMD-001", "CSA-PTH-001", "CSA-ERR-001", "CSA-ERR-003",
                     "CSA-ERR-004", "CSA-SEC-002", "CSA-SEC-003", "CSA-SEC-005", "CSA-SQL-002", "CSA-SQL-005", "CSA-SQL-008",
                     "CSA-SQL-009", "CSA-PRJ-001", "CSA-PRJ-003", "CSA-SUP-001", "CSA-DEP-001", "CSA-DEP-002",
                 })
        {
            Assert.Contains(expected, rules);
        }

        Assert.Equal(Verdict.Fail, outcome.Scan.Verdict);
        Assert.Equal(CheckState.NotRun, outcome.Scan.BuildCheck);
        Assert.Equal(CheckState.Done, outcome.Scan.DependencyCheck);
        Assert.All(outcome.Findings, f => Assert.DoesNotContain("P@ssw0rd2024!", f.Snippet + f.Message));

        var saved = Services.Scans.GetScan(outcome.Scan.ScanId)!;
        Assert.Equal(outcome.Findings.Count, Services.Scans.ListFindings(saved.ScanId).Count);
        Assert.Equal(outcome.Scan.RuleSetHash, saved.RuleSetHash);
    }

    [Fact]
    public async Task 修正済みのサンプルはソースの段階で中以上の指摘が出ない()
    {
        await Services.TrendUpdate.FetchAsync();
        var outcome = await Services.Audit.RunAsync(new AuditRequest
        {
            TargetPath = Sample("SecureWinFormsApp"),
            TargetName = "Secure-Test",
            RunBuild = false,
            CheckPackageExistence = false,
        });

        Assert.DoesNotContain(outcome.Findings, f => f.Severity >= Severity.Low);

        // ビルド・成果物を実施していないので、合格ではなく判定保留（黙って合格にしない）
        Assert.Equal(Verdict.Incomplete, outcome.Scan.Verdict);
    }

    [Fact]
    public async Task 例外を登録すると判定がやり直され次の検証にも引き継がれる()
    {
        await Services.TrendUpdate.FetchAsync();
        var root = Path.Combine(Path.GetTempPath(), "csa-exc-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            File.WriteAllText(Path.Combine(root, "A.cs"), "class A { void M() { var h = System.Security.Cryptography.TripleDES.Create(); } }");
            var request = new AuditRequest { TargetPath = root, TargetName = "Exception-Test", RunBuild = false, CheckPackageExistence = false };
            Services.Rules.SaveSetting("verdict.require_build", "false");
            Services.Rules.SaveSetting("verdict.require_binary", "false");
            try
            {
                var first = await Services.Audit.RunAsync(request);
                Assert.Equal(Verdict.Fail, first.Scan.Verdict);
                var finding = Services.Scans.ListFindings(first.Scan.ScanId).Single(f => f.RuleId == "CSA-CRY-002");

                Assert.Throws<ArgumentException>(() => Services.Exceptions.Register(first.Scan.ScanId, finding, FindingStatus.Accepted, "短い", "x", null));
                var updated = Services.Exceptions.Register(first.Scan.ScanId, finding, FindingStatus.Accepted, "旧システムとの互換のため来期まで使う（暗号化対象は社内限定の一時ファイル）", "セキュリティ責任者", DateTime.Today.AddDays(30));
                Assert.Equal(Verdict.ConditionalPass, updated.Verdict);

                var second = await Services.Audit.RunAsync(request);
                Assert.Equal(FindingStatus.Accepted, second.Findings.Single(f => f.RuleId == "CSA-CRY-002").Status);
                Assert.False(second.Findings.Single(f => f.RuleId == "CSA-CRY-002").IsNew);
                Assert.Equal(Verdict.ConditionalPass, second.Scan.Verdict);

                var revoked = Services.Exceptions.Revoke(second.Scan.ScanId, Services.Scans.ListFindings(second.Scan.ScanId).Single(f => f.RuleId == "CSA-CRY-002"));
                Assert.Equal(Verdict.Fail, revoked.Verdict);
            }
            finally
            {
                Services.Rules.SaveSetting("verdict.require_build", "true");
                Services.Rules.SaveSetting("verdict.require_binary", "true");
            }
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task レポートを書き出してハッシュを記録する()
    {
        await Services.TrendUpdate.FetchAsync();
        var outcome = await Services.Audit.RunAsync(new AuditRequest
        {
            TargetPath = Sample("VulnerableWinFormsApp"),
            TargetName = "Report-Test",
            RunBuild = false,
            CheckPackageExistence = false,
        });
        var output = Path.Combine(Path.GetTempPath(), "csa-report-" + Guid.NewGuid().ToString("N"));
        try
        {
            var files = Services.Reports.Export(outcome.Scan.ScanId, output, ReportService.AllKinds);
            Assert.Equal(4, files.Count);
            Assert.All(files, f => Assert.True(File.Exists(f.Path)));
            Assert.Equal(4, Services.Scans.ListReports(outcome.Scan.ScanId).Count);
            var ai = File.ReadAllText(files.Single(f => f.Kind == ReportService.AiInstructions).Path);
            Assert.Contains("CSA-SQL-001", ai);
            Assert.DoesNotContain("P@ssw0rd2024!", ai);
            var assurance = File.ReadAllText(files.Single(f => f.Kind == ReportService.AssuranceHtml).Path);
            Assert.Contains("担保できません", assurance);
            Assert.Equal(files[0].Sha256, Core.Binary.AssemblyInspector.ComputeSha256(files[0].Path));
        }
        finally
        {
            if (Directory.Exists(output))
            {
                Directory.Delete(output, recursive: true);
            }
        }
    }

    [Fact]
    public async Task 稼働環境を登録するとCVEを取り込んで照合し確認ポイントとともにレポートに載る()
    {
        const string target = "Env-Test";
        var profile = new EnvironmentProfile { TargetName = target, UpdatedBy = "tester" };
        profile.Items.Add(new EnvironmentItem { ProductCode = "windows-server", Cycle = "2022", Version = "10.0.20348" });
        profile.Items.Add(new EnvironmentItem { ProductCode = "postgresql", Version = "17.4" });
        Services.Environment.SaveProfile(profile);
        Services.Environment.EnableCveFor(profile);

        // Windows Server の CVE は取り込まない（このテストでは PostgreSQL だけ）
        Services.EnvironmentData.SetCveEnabled("windows-server", false);
        var output = Path.Combine(Path.GetTempPath(), "csa-env-" + Guid.NewGuid().ToString("N"));
        try
        {
            var fetch = await Services.TrendUpdate.FetchAsync();
            Assert.Equal(BuiltInCatalog.TrendSources.Count, fetch.SucceededCount);
            Assert.Equal(7, Services.EnvironmentData.CountKev());
            var cves = Services.EnvironmentData.ListCves("postgresql");
            Assert.Equal(3, cves.Count);
            Assert.True(cves.Single(c => c.CveId == "CVE-2026-0002").InKev);
            Assert.Contains(Services.EnvironmentData.ListLifecycle("mssqlserver"), c => c.Cycle == "16.0" && c.Latest == "16.0.4305.5");

            // 言語仕様: C# 15.0 が出ているので見直し案が出る。反映すると確認済みの版が上がる
            var language = fetch.Proposals.Single(p => p.Kind == ProposalKind.ReviewLanguageSupport && p.Payload == "csharp|15.0");
            Assert.Equal(1, Services.TrendUpdate.Apply(new[] { language.ProposalId }, "tester"));
            Assert.Equal("15.0", Services.Rules.GetSettings()[LanguageCatalog.SettingKey("csharp")]);

            var windowsCheckpoint = Services.EnvironmentData.ListCheckpoints().First(c => c.Scope == "windows");
            Services.Environment.SaveCheckpointResult(target, windowsCheckpoint.Code, CheckpointStatus.NeedsAction, "テストで要対応", "tester");

            var outcome = await Services.Audit.RunAsync(new AuditRequest
            {
                TargetPath = Sample("SecureWinFormsApp"),
                TargetName = target,
                RunBuild = false,
                CheckPackageExistence = false,
            });

            var cve = outcome.Findings.Single(f => f.RuleId == "CSA-ENV-003");
            Assert.Equal(Severity.Critical, cve.Severity);
            Assert.Equal(FindingSource.Environment, cve.Source);
            Assert.Contains(outcome.Findings, f => f.RuleId == "CSA-ENV-002");
            Assert.Contains(outcome.Findings, f => f.RuleId == "CSA-ENV-004" && f.Message.Contains("テストで要対応"));
            Assert.DoesNotContain(outcome.Findings, f => f.RuleId == "CSA-ENV-001");

            // Windows Server の CVE を取り込んでいないので、稼働環境の段階は「照合できなかった」になる
            Assert.Equal(CheckState.Failed, outcome.Scan.EnvironmentCheck);
            Assert.Contains("Windows Server の CVE を取り込んでいません", outcome.Scan.EnvironmentSummary);
            Assert.NotEmpty(Services.EnvironmentData.ListScanCheckpoints(outcome.Scan.ScanId));

            var files = Services.Reports.Export(outcome.Scan.ScanId, output, ReportService.AllKinds);
            var html = File.ReadAllText(files.Single(f => f.Kind == ReportService.ResultHtml).Path);
            Assert.Contains("稼働環境（OS・データベース・.NET ランタイム）", html);
            Assert.Contains("CVE-2026-0002", html);
            Assert.Contains(windowsCheckpoint.Title, html);
            var ai = File.ReadAllText(files.Single(f => f.Kind == ReportService.AiInstructions).Path);
            Assert.Contains("CSA-ENV-003", ai);
        }
        finally
        {
            Services.EnvironmentData.SetCveEnabled("postgresql", false);
            Services.EnvironmentData.DeleteProfile(target);
            Services.Rules.SaveSetting(LanguageCatalog.SettingKey("csharp"), LanguageCatalog.Languages[0].ReviewedVersion);
            if (Directory.Exists(output))
            {
                Directory.Delete(output, recursive: true);
            }
        }
    }

    [Fact]
    public async Task 脆弱性データが古ければ依存の検査を実施済みとみなさない()
    {
        await Services.TrendUpdate.FetchAsync();

        // 脆弱性フィードを 30 日前に取得したことにする（既定の有効期間は 7 日）
        using (var connection = new Microsoft.Data.SqlClient.SqlConnection(_db.ConnectionString))
        {
            connection.Open();
            using var command = new Microsoft.Data.SqlClient.SqlCommand(
                "UPDATE dbo.m_trend_source SET last_fetched_at = DATEADD(day, -30, SYSDATETIME()) WHERE code = @code", connection);
            command.Parameters.AddWithValue("@code", "nuget-vulnerabilities");
            command.ExecuteNonQuery();
        }

        try
        {
            var outcome = await Services.Audit.RunAsync(new AuditRequest
            {
                TargetPath = Sample("SecureWinFormsApp"),
                TargetName = "Feed-Test",
                RunBuild = false,
                CheckPackageExistence = false,
            });
            Assert.Equal(CheckState.Failed, outcome.Scan.DependencyCheck);
            Assert.Contains("古い", outcome.Scan.DependencySummary);
        }
        finally
        {
            // 他のテストのために取り直しておく
            await Services.TrendUpdate.FetchAsync();
        }
    }
}

/// <summary>
/// 本物の dotnet build を使う通しのテスト（1 分ほどかかる）。
/// 修正済みのサンプルを、ビルド → 成果物 → 依存 まですべて実施して「合格」になることを確かめる。
/// </summary>
[Collection("Database")]
public class EndToEndBuildTests
{
    private readonly DatabaseFixture _db;

    public EndToEndBuildTests(DatabaseFixture db)
    {
        _db = db;
    }

    [Fact]
    public async Task 修正済みのサンプルをビルドまで含めて検証すると合格になる()
    {
        await _db.Services.TrendUpdate.FetchAsync();
        var outcome = await _db.Services.Audit.RunAsync(new AuditRequest
        {
            TargetPath = Path.Combine(TestHelpers.RepositoryRoot, "samples", "SecureWinFormsApp"),
            TargetName = "Secure-E2E",
            RunBuild = true,
            CheckPackageExistence = false,
        });

        Assert.True(outcome.Build?.Succeeded, outcome.Build?.FailureReason);
        Assert.Equal(CheckState.Done, outcome.Scan.BuildCheck);
        Assert.Equal(CheckState.Done, outcome.Scan.BinaryCheck);
        Assert.Equal(CheckState.Done, outcome.Scan.DependencyCheck);
        Assert.Contains(outcome.Artifacts, a => a.IsOwnAssembly && a.RelativePath.EndsWith("SecureWinFormsApp.dll", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(Verdict.Pass, outcome.Scan.Verdict);
    }
}
