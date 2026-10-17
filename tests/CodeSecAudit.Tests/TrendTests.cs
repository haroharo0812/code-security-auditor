using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Rules;
using CodeSecAudit.Core.Trends;
using static CodeSecAudit.Tests.TestHelpers;

namespace CodeSecAudit.Tests;

public class TrendParserTests
{
    [Fact]
    public void KEVの直近1年のCWEを数え古いものと空のものを分ける()
    {
        var kev = TrendParsers.ParseKev(TrendFixtures.Kev, Today);
        Assert.Equal("2026.10.16", kev.CatalogVersion);
        Assert.Equal(7, kev.TotalCount);
        Assert.Equal(6, kev.RecentCount);
        Assert.Equal(2, kev.RecentWithoutCwe);
        Assert.Equal(("CWE-89", 3, 1), kev.RecentCwes[0]);
        Assert.DoesNotContain(kev.RecentCwes, c => c.Cwe == "CWE-20");
    }

    [Fact]
    public void CWETop25を順位順に読む()
    {
        var (name, cwes) = TrendParsers.ParseCweTop25(TrendFixtures.CweTop25);
        Assert.Contains("2025", name);
        Assert.Equal(25, cwes.Count);
        Assert.Equal("CWE-79", cwes[0]);
        Assert.Equal("CWE-89", cwes[1]);
    }

    [Fact]
    public void OWASPの一覧と対応CWEを読む()
    {
        var index = TrendParsers.ParseOwaspIndex(TrendFixtures.OwaspIndex);
        Assert.Equal(3, index.Count);
        Assert.Equal(("A05:2025", "Injection", "A05_2025-Injection.md"), index[2]);
        var cwes = TrendParsers.ParseOwaspCategory(TrendFixtures.OwaspA05);
        Assert.Equal(new[] { "CWE-78", "CWE-89" }, cwes.Select(c => c.Cwe));
    }

    [Fact]
    public void Microsoftのセキュリティ規則の表を読む()
    {
        var rules = TrendParsers.ParseSecurityRules(TrendFixtures.CaRules);
        Assert.Equal(3, rules.Count);
        Assert.Equal("CA2100", rules[0].Id);
        Assert.Equal("Review SQL queries for security vulnerabilities", rules[0].Title);
        Assert.EndsWith("/ca2100", rules[0].Url);
    }

    [Fact]
    public void NETのサポート期限を読みeoldateが無いチャネルも扱う()
    {
        var releases = TrendParsers.ParseDotNetReleases(TrendFixtures.Releases);
        Assert.Equal(5, releases.Count);
        Assert.Null(releases.Single(r => r.Channel == "11.0").Eol);
        Assert.Equal(new DateTime(2026, 11, 10), releases.Single(r => r.Channel == "8.0").Eol);
        Assert.Equal("maintenance", releases.Single(r => r.Channel == "8.0").Phase);
    }

    [Fact]
    public void 指針の見出しを読む() =>
        Assert.Equal(3, TrendParsers.ParseHeadings(TrendFixtures.OpenSsf).Count);
}

public class TrendAnalyzerTests
{
    private static List<TrendSignal> Signals(params TrendSignal[] signals) => signals.ToList();

    private static TrendSignal Kev(string cwe, int count, int rank) => new() { SourceCode = "cisa-kev", Key = cwe, Value = count, Rank = rank };

    private static TrendSignal Top25(string cwe, int rank) => new() { SourceCode = "cwe-top25", Key = cwe, Rank = rank };

    [Fact]
    public void よく悪用されるCWEのルールは1段上げる案を出す()
    {
        var rules = new List<RuleDefinition> { Rule("CSA-SQL-001") };
        var proposals = TrendAnalyzer.CreateProposals(rules, Signals(Kev("CWE-89", 8, 13), Top25("CWE-89", 2)), FrameworkSupportTable.CreateDefault(), new TrendCriteria());
        var raise = Assert.Single(proposals, p => p.Kind == ProposalKind.AdjustSeverity);
        Assert.Equal(Severity.High, raise.CurrentSeverity);
        Assert.Equal(Severity.Critical, raise.ProposedSeverity);
        var note = Assert.Single(proposals, p => p.Kind == ProposalKind.UpdateTrendNote);
        Assert.Contains("CWE Top 25 で CWE-89 は 2 位", note.Payload);
    }

    [Fact]
    public void 上位から外れたら定義時の重さへ戻す案を出す()
    {
        var rule = Rule("CSA-CRY-001");
        rule.Severity = Severity.High;
        var proposals = TrendAnalyzer.CreateProposals(new[] { rule }, Signals(Kev("CWE-89", 3, 1)), FrameworkSupportTable.CreateDefault(), new TrendCriteria());
        var back = Assert.Single(proposals, p => p.Kind == ProposalKind.AdjustSeverity);
        Assert.Equal(Severity.Medium, back.ProposedSeverity);
    }

    [Fact]
    public void すでに反映済みなら同じ案は出さない()
    {
        var rule = Rule("CSA-SQL-001");
        rule.Severity = Severity.Critical;
        rule.TrendNote = "CISA KEV 直近の追加で CWE-89 が 8 件（13 位）／CWE Top 25 で CWE-89 は 2 位";
        var proposals = TrendAnalyzer.CreateProposals(new[] { rule }, Signals(Kev("CWE-89", 8, 13), Top25("CWE-89", 2)), FrameworkSupportTable.CreateDefault(), new TrendCriteria());
        Assert.Empty(proposals);
    }

    [Fact]
    public void 情報のルールは上げない()
    {
        var proposals = TrendAnalyzer.CreateProposals(new[] { Rule("CSA-BIN-005") }, Signals(Kev("CWE-78", 17, 2)), FrameworkSupportTable.CreateDefault(), new TrendCriteria());
        Assert.DoesNotContain(proposals, p => p.Kind == ProposalKind.AdjustSeverity);
    }

    [Fact]
    public void ルールに無い公式の規則を追加する案を出す()
    {
        var signals = Signals(
            new TrendSignal { SourceCode = "dotnet-security-rules", Key = "CA2100", Title = "Review SQL" },
            new TrendSignal { SourceCode = "dotnet-security-rules", Key = "CA2305", Title = "Do not use insecure deserializer LosFormatter", Url = "https://learn.microsoft.com/x" });
        var proposals = TrendAnalyzer.CreateProposals(BuiltInCatalog.Rules, signals, FrameworkSupportTable.CreateDefault(), new TrendCriteria());
        var add = Assert.Single(proposals, p => p.Kind == ProposalKind.AddBuildRule);
        Assert.Equal("CSA-BLD-CA2305", add.RuleId);
        Assert.Equal(Severity.High, add.ProposedSeverity);
    }

    [Fact]
    public void OWASPの対応から外れた分類を直す案を出す()
    {
        var rule = Rule("CSA-SQL-001");
        rule.Owasp = "A03:2021";
        var signals = Signals(new TrendSignal { SourceCode = "owasp-top10", Key = "A05:2025", Title = "Injection", Detail = "CWE-78 CWE-89" });
        var proposal = Assert.Single(TrendAnalyzer.CreateProposals(new[] { rule }, signals, FrameworkSupportTable.CreateDefault(), new TrendCriteria()));
        Assert.Equal(ProposalKind.UpdateClassification, proposal.Kind);
        Assert.Equal("A05:2025", proposal.Payload);
    }

    [Fact]
    public void サポート期限が変わったら一覧を置き換える案を出す()
    {
        var signals = Signals(
            new TrendSignal { SourceCode = "dotnet-releases", Key = "8.0", Detail = "maintenance|2026-11-10" },
            new TrendSignal { SourceCode = "dotnet-releases", Key = "11.0", Detail = "go-live|" });
        var proposal = Assert.Single(TrendAnalyzer.CreateProposals(Array.Empty<RuleDefinition>(), signals, FrameworkSupportTable.CreateDefault(), new TrendCriteria()));
        Assert.Equal(ProposalKind.UpdateFrameworkSupport, proposal.Kind);
        var table = FrameworkSupportTable.FromJson(proposal.Payload, "test", null);
        Assert.True(table.TryGet("11.0", out _, out var phase));
        Assert.Equal("go-live", phase);
    }

    [Theory]
    [InlineData("CA2100", Severity.High)]
    [InlineData("CA2326", Severity.High)]
    [InlineData("CA3008", Severity.High)]
    [InlineData("CA5394", Severity.Medium)]
    public void 公式規則の番号帯から重さの目安を決める(string id, Severity expected) =>
        Assert.Equal(expected, TrendAnalyzer.SuggestSeverity(id));
}
