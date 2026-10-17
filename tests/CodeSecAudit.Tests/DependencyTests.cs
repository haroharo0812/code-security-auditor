using CodeSecAudit.Core.Dependencies;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Services;
using static CodeSecAudit.Tests.TestHelpers;

namespace CodeSecAudit.Tests;

public class NuGetVersionTests
{
    [Theory]
    [InlineData("1.0.0", "1.0.1", -1)]
    [InlineData("1.10.0", "1.9.9", 1)]
    [InlineData("1.0.0-preview.1", "1.0.0", -1)]
    [InlineData("1.0.0-preview.2", "1.0.0-preview.10", -1)]
    [InlineData("1.0.0-alpha", "1.0.0-beta", -1)]
    [InlineData("1.0", "1.0.0.0", 0)]
    [InlineData("2.0.0+build5", "2.0.0", 0)]
    public void 大小を比べる(string a, string b, int expected)
    {
        Assert.True(NuGetVersion.TryParse(a, out var va));
        Assert.True(NuGetVersion.TryParse(b, out var vb));
        Assert.Equal(expected, Math.Sign(va.CompareTo(vb)));
    }

    [Theory]
    [InlineData("(, 13.0.1)", "12.0.1", true)]
    [InlineData("(, 13.0.1)", "13.0.1", false)]
    [InlineData("[8.0.0, 8.0.4]", "8.0.4", true)]
    [InlineData("[8.0.0, 8.0.4]", "8.0.5", false)]
    [InlineData("[4.8.0, 4.8.6)", "4.8.5", true)]
    [InlineData("[1.2.3]", "1.2.3", true)]
    [InlineData("[1.2.3]", "1.2.4", false)]
    [InlineData("2.0.0", "3.0.0", true)]
    [InlineData("[11.0.0-preview.1, 11.0.0-rc.1]", "11.0.0-preview.5", true)]
    public void 範囲表記に含まれるか(string range, string version, bool expected)
    {
        Assert.True(NuGetVersionRange.TryParse(range, out var r));
        Assert.True(NuGetVersion.TryParse(version, out var v));
        Assert.Equal(expected, r.Contains(v));
    }

    [Fact]
    public void 上限が未満の範囲は上限を修正版として示す()
    {
        Assert.True(NuGetVersionRange.TryParse("(, 13.0.1)", out var r));
        Assert.Equal("13.0.1", r.FixedVersionHint);
    }
}

public class PackageCollectorTests
{
    [Fact]
    public void PackageReferenceのいろいろな書き方を読む()
    {
        var csproj = File("App/App.csproj", """
            <Project>
              <ItemGroup>
                <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
                <PackageReference Include="Dapper">
                  <Version>2.1.35</Version>
                </PackageReference>
                <PackageReference Include="Serilog" />
                <PackageReference Include="Polly" VersionOverride="8.4.0" Version="7.0.0" />
                <!-- <PackageReference Include="Old" Version="1.0.0" /> -->
              </ItemGroup>
            </Project>
            """);
        var central = File("Directory.Packages.props", "<Project><ItemGroup><PackageVersion Include=\"Serilog\" Version=\"4.0.0\" /></ItemGroup></Project>");
        var packages = PackageCollector.CollectDirect(new[] { csproj, central });
        Assert.Equal(4, packages.Count);
        Assert.Contains(packages, p => p.PackageId == "Dapper" && p.Version == "2.1.35");
        Assert.Contains(packages, p => p.PackageId == "Serilog" && p.Version == "4.0.0");
        Assert.Contains(packages, p => p.PackageId == "Polly" && p.Version == "8.4.0");
        Assert.All(packages, p => Assert.True(p.IsDirect));
        Assert.Equal(3, packages.Single(p => p.PackageId == "Newtonsoft.Json").Line);
    }

    [Fact]
    public void packagesconfigを読む()
    {
        var config = File("packages.config", "<packages><package id=\"EntityFramework\" version=\"6.1.3\" targetFramework=\"net45\" /></packages>");
        var package = Assert.Single(PackageCollector.CollectDirect(new[] { config }));
        Assert.Equal("6.1.3", package.Version);
    }

    [Theory]
    [InlineData("[1.2.3, )", "1.2.3")]
    [InlineData("1.2.*", "1.2.0")]
    [InlineData("$(SharedVersion)", "")]
    public void 範囲指定から実際の最小バージョンを取り出す(string input, string expected) =>
        Assert.Equal(expected, PackageCollector.NormalizeVersion(input));
}

public class DependencyCheckerTests
{
    private static List<VulnerabilityEntry> Feed() =>
        NuGetVulnerabilityFeed.ParsePage(TrendFixtures.NuGetBasePage);

    [Fact]
    public void フィードを読み更新ページの空オブジェクトも受け付ける()
    {
        Assert.Equal(3, Feed().Count);
        Assert.Empty(NuGetVulnerabilityFeed.ParsePage("{}"));
        Assert.Empty(NuGetVulnerabilityFeed.ParsePage("[]"));
        Assert.Equal(2, NuGetVulnerabilityFeed.ParseIndex(TrendFixtures.NuGetIndex).Count);
        Assert.Equal("GHSA-5crp-9r3c-p9vr", NuGetVulnerabilityFeed.AdvisoryId("https://github.com/advisories/GHSA-5crp-9r3c-p9vr"));
    }

    [Fact]
    public async Task 影響範囲のバージョンだけ脆弱性ありにする()
    {
        var packages = new List<PackageReference>
        {
            new("Newtonsoft.Json", "12.0.1", true, "App.csproj", 3),
            new("System.Text.Json", "8.0.5", false, "deps.json", 0),
        };
        var result = await new DependencyChecker(null).CheckAsync(packages, Feed(), Today, new Dictionary<string, string>(), false, false);
        var newtonsoft = result.Packages.Single(p => p.PackageId == "Newtonsoft.Json");
        var advisory = Assert.Single(newtonsoft.Advisories);
        Assert.Equal(Severity.High, advisory.Severity);
        Assert.Equal("13.0.1", advisory.FixedVersion);
        Assert.Empty(result.Packages.Single(p => p.PackageId == "System.Text.Json").Advisories);
    }

    [Fact]
    public async Task 存在しないパッケージとバージョンを見つける()
    {
        var fetcher = new FakeWebFetcher()
            .Status("https://api.nuget.org/v3-flatcontainer/system.text.jsonx/index.json", 404)
            .Add("https://api.nuget.org/v3-flatcontainer/newtonsoft.json/index.json", "{\"versions\":[\"12.0.1\",\"13.0.3\"]}");
        var packages = new List<PackageReference>
        {
            new("System.Text.JsonX", "1.0.0", true, "App.csproj", 3),
            new("Newtonsoft.Json", "13.0.9", true, "App.csproj", 4),
            new("Newtonsoft.Json", "12.0.1", true, "Other.csproj", 4),
        };
        var result = await new DependencyChecker(fetcher).CheckAsync(packages, Feed(), Today, new Dictionary<string, string>(), true, false);
        Assert.Equal("System.Text.JsonX", Assert.Single(result.UnknownPackages).PackageId);
        Assert.Equal("13.0.9", Assert.Single(result.UnknownVersions).Version);
        Assert.True(result.ExistenceChecked);
    }

    [Fact]
    public async Task 非推奨の一覧に載ったパッケージを見つけ指摘にする()
    {
        var packages = new List<PackageReference> { new("System.Data.SqlClient", "4.8.6", true, "App.csproj", 5) };
        var deprecated = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["System.Data.SqlClient"] = "移行してください" };
        var result = await new DependencyChecker(null).CheckAsync(packages, Feed(), Today, deprecated, false, false);
        Assert.Single(result.Deprecated);
        var findings = AuditService.MapDependencyFindings(result, Core.Rules.BuiltInCatalog.Rules, Array.Empty<SourceFile>());
        Assert.Equal("CSA-DEP-002", Assert.Single(findings).RuleId);
    }

    [Fact]
    public async Task 独自フィードがあるときは存在しないパッケージを軽く扱う()
    {
        var fetcher = new FakeWebFetcher().Status("https://api.nuget.org/v3-flatcontainer/contoso.internal/index.json", 404);
        var packages = new List<PackageReference> { new("Contoso.Internal", "1.0.0", true, "App.csproj", 3) };
        var result = await new DependencyChecker(fetcher).CheckAsync(packages, Feed(), Today, new Dictionary<string, string>(), true, hasCustomFeed: true);
        var finding = Assert.Single(AuditService.MapDependencyFindings(result, Core.Rules.BuiltInCatalog.Rules, Array.Empty<SourceFile>()));
        Assert.Equal(Severity.Low, finding.Severity);
        Assert.Contains("社内パッケージ", finding.Message);
    }

    [Fact]
    public async Task 脆弱性の指摘は勧告の重さを使い修正版を案内する()
    {
        var packages = new List<PackageReference> { new("Newtonsoft.Json", "12.0.1", true, "App.csproj", 3) };
        var result = await new DependencyChecker(null).CheckAsync(packages, Feed(), Today, new Dictionary<string, string>(), false, false);
        var finding = Assert.Single(AuditService.MapDependencyFindings(result, Core.Rules.BuiltInCatalog.Rules, Array.Empty<SourceFile>()));
        Assert.Equal("CSA-DEP-001", finding.RuleId);
        Assert.Equal(Severity.High, finding.Severity);
        Assert.Contains("13.0.1 以上", finding.Message);
    }
}
