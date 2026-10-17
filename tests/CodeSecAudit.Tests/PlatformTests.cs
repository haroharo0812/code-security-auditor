using CodeSecAudit.Core.Analysis;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Platform;
using CodeSecAudit.Core.Rules;
using CodeSecAudit.Core.Trends;
using static CodeSecAudit.Tests.TestHelpers;

namespace CodeSecAudit.Tests;

public class ProductVersionTests
{
    [Theory]
    [InlineData("16.0.4135.4", "16.0.4305.5", -1)]
    [InlineData("17.11", "17.6", 1)]
    [InlineData("16", "16.0", 0)]
    [InlineData("10.6.18-MariaDB", "10.6.18", 0)]
    [InlineData("16.0", "16.0beta1", 1)]
    [InlineData("10.0.26100.4652", "10.0.26100", 1)]
    [InlineData("3.46.1", "3.54.1", -1)]
    public void バージョンを数字の並びとして比べる(string a, string b, int expected) =>
        Assert.Equal(expected, Math.Sign(ProductVersion.Compare(a, b)));

    [Theory]
    [InlineData("17.0", "", "17.11", "", "17.5", true)]
    [InlineData("17.0", "", "17.11", "", "17.11", false)]
    [InlineData("17.0", "", "", "17.10", "17.10", true)]
    [InlineData("", "16.0", "", "", "16.0", false)]
    public void CVEの範囲に入るかを判定する(string startIncluding, string startExcluding, string endExcluding, string endIncluding, string installed, bool expected)
    {
        var range = new CveRange
        {
            Criteria = "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*",
            StartIncluding = startIncluding,
            StartExcluding = startExcluding,
            EndExcluding = endExcluding,
            EndIncluding = endIncluding,
        };
        Assert.Equal(expected, ProductVersion.Affects(range, installed));
    }

    [Fact]
    public void 範囲の無いCPEは版の一致かすべての版かで判定する()
    {
        Assert.True(ProductVersion.Affects(new CveRange { Criteria = "cpe:2.3:a:sqlite:sqlite:*:*:*:*:*:*:*:*" }, "3.46.1"));
        Assert.True(ProductVersion.Affects(new CveRange { Criteria = "cpe:2.3:a:sqlite:sqlite:3.46.1:*:*:*:*:*:*:*" }, "3.46.1"));
        Assert.False(ProductVersion.Affects(new CveRange { Criteria = "cpe:2.3:a:sqlite:sqlite:3.46.0:*:*:*:*:*:*:*" }, "3.46.1"));
    }

    [Theory]
    [InlineData(9.8, Severity.Critical)]
    [InlineData(7.5, Severity.High)]
    [InlineData(5.3, Severity.Medium)]
    [InlineData(2.0, Severity.Low)]
    public void CVSSの点数を重大度にする(double score, Severity expected) =>
        Assert.Equal(expected, ProductVersion.FromCvss(score));
}

public class PlatformParserTests
{
    private static readonly string[] PgPrefix = { "cpe:2.3:a:postgresql:postgresql" };

    [Fact]
    public void NVDの応答からCVEと範囲と重大度を読む()
    {
        var page = PlatformParsers.ParseNvd(TrendFixtures.NvdPostgres, "postgresql", PgPrefix);
        Assert.Equal(3, page.TotalResults);
        Assert.Equal(3, page.Cves.Count);
        var cve = page.Cves.Single(c => c.CveId == "CVE-2026-14662");
        Assert.Equal(8.8, cve.Score);
        Assert.Equal(Severity.High, cve.Severity);
        Assert.Equal("CWE-190", cve.Cwes);
        Assert.Equal(2, cve.Ranges.Count);
        Assert.Contains(cve.Ranges, r => r.StartIncluding == "17.0" && r.EndExcluding == "17.11");
        Assert.StartsWith("Integer wraparound", cve.Summary);
    }

    [Fact]
    public void 影響を受けない構成や他の製品のCPEは範囲に入れない()
    {
        var page = PlatformParsers.ParseNvd(TrendFixtures.NvdPostgres, "postgresql", PgPrefix);
        var cve = page.Cves.Single(c => c.CveId == "CVE-2026-0002");
        var range = Assert.Single(cve.Ranges);
        Assert.Equal("17.6", range.EndExcluding);
    }

    [Fact]
    public void 却下されたCVEは読み飛ばす()
    {
        var json = """{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-1","vulnStatus":"Rejected","descriptions":[]}}]}""";
        Assert.Empty(PlatformParsers.ParseNvd(json, "x", PgPrefix).Cves);
    }

    [Fact]
    public void サポート期限のv1形式を読み最新版の付記を落とす()
    {
        var cycles = PlatformParsers.ParseLifecycle(TrendFixtures.LifecycleSqlServer, "mssqlserver");
        Assert.Equal(3, cycles.Count);
        var sql2025 = cycles.Single(c => c.Cycle == "17.0");
        Assert.Equal("17.0.5015.4", sql2025.Latest);
        Assert.Equal("16.0.1210.3", cycles.Single(c => c.Cycle == "16.0").LatestGdr);
        Assert.Equal(new DateTime(2036, 1, 6), sql2025.EolDate!.Value.Date);
        Assert.False(sql2025.EolReached);
        var sql2014 = cycles.Single(c => c.Cycle == "12.0-sp3");
        Assert.True(sql2014.EolReached);
        Assert.Equal(new DateTime(2027, 7, 13), sql2014.ExtendedEolDate!.Value.Date);
    }

    [Fact]
    public void サポート期限の旧形式も読む()
    {
        var json = """[{"cycle":"8.4","releaseDate":"2024-04-30","eol":"2032-04-30","latest":"8.4.6","lts":true},{"cycle":8.0,"releaseDate":"2018-04-19","eol":true,"latest":"8.0.43"}]""";
        var cycles = PlatformParsers.ParseLifecycle(json, "mysql");
        Assert.Equal(2, cycles.Count);
        Assert.True(cycles[0].Lts);
        Assert.Equal("8.0", cycles[1].Cycle);
        Assert.True(cycles[1].EolReached);
    }

    [Fact]
    public void NVDの問い合わせは期間をUTCのミリ秒付きで指定する()
    {
        var url = PlatformDataService.BuildUrl("cpe:2.3:a:postgresql:postgresql", ("lastMod", new DateTime(2026, 10, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2026, 10, 17, 0, 0, 0, DateTimeKind.Utc)), 2000);
        Assert.StartsWith(PlatformDataService.NvdBase + "?virtualMatchString=cpe%3A2.3%3Aa%3Apostgresql%3Apostgresql&resultsPerPage=2000&startIndex=2000&noRejected", url);
        Assert.Contains("lastModStartDate=2026-10-01T00%3A00%3A00.000Z", url);
        Assert.Contains("lastModEndDate=2026-10-17T00%3A00%3A00.000Z", url);
        Assert.Equal(TrendFixtures.NvdPostgresUrl, PlatformDataService.BuildUrl("cpe:2.3:a:postgresql:postgresql", null, 0));
    }

    [Fact]
    public void 件数の多いOSは120日ごとに区切って直近の期間だけ取り込む()
    {
        var product = new PlatformProduct { Code = "windows", CveWindowDays = 365 };
        var now = new DateTime(2026, 10, 17, 0, 0, 0, DateTimeKind.Utc);
        var windows = PlatformDataService.Windows(true, product, null, now).ToList();
        Assert.Equal(4, windows.Count);
        Assert.All(windows, w => Assert.True((w!.Value.End - w.Value.Start).TotalDays <= PlatformDataService.NvdMaxRangeDays));
        Assert.Equal(now.AddDays(-365), windows.Min(w => w!.Value.Start));

        var diff = Assert.Single(PlatformDataService.Windows(false, product, now.AddDays(-3), now));
        Assert.Equal("lastMod", diff!.Value.Field);
        Assert.Equal(now.AddDays(-4), diff.Value.Start);

        Assert.Null(Assert.Single(PlatformDataService.Windows(true, new PlatformProduct { CveWindowDays = 0 }, null, now)));
    }
}

public class EnvironmentCheckerTests
{
    private static readonly DateTime Day = new(2026, 10, 17);

    private static EnvironmentData Data(bool withCves = true, List<CheckpointResult>? results = null)
    {
        var products = PlatformCatalog.Products.Select(p =>
        {
            var copy = new PlatformProduct
            {
                Code = p.Code, Name = p.Name, Category = p.Category, LifecycleSlug = p.LifecycleSlug, CpeMatch = p.CpeMatch,
                CveWindowDays = p.CveWindowDays, CheckpointScope = p.CheckpointScope, SortOrder = p.SortOrder,
                CveEnabled = p.Code is "postgresql" or "windows-server",
            };
            return copy;
        }).ToDictionary(p => p.Code, StringComparer.OrdinalIgnoreCase);
        var cves = PlatformParsers.ParseNvd(TrendFixtures.NvdPostgres, "postgresql", new[] { "cpe:2.3:a:postgresql:postgresql" }).Cves;
        cves.Single(c => c.CveId == "CVE-2026-0002").InKev = true;
        return new EnvironmentData
        {
            Products = products,
            Lifecycle = new Dictionary<string, List<LifecycleCycle>>(StringComparer.OrdinalIgnoreCase)
            {
                ["postgresql"] = PlatformParsers.ParseLifecycle(TrendFixtures.LifecyclePostgres, "postgresql"),
                ["mssqlserver"] = PlatformParsers.ParseLifecycle(TrendFixtures.LifecycleSqlServer, "mssqlserver"),
                ["windows-server"] = PlatformParsers.ParseLifecycle(TrendFixtures.LifecycleWindowsServer, "windows-server"),
            },
            CvesOf = code => code == "postgresql" ? cves : new List<CveRecord>(),
            CveFetchedAt = withCves ? new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase) { ["postgresql"] = Day, ["windows-server"] = Day } : new(StringComparer.OrdinalIgnoreCase),
            Checkpoints = PlatformCatalog.Checkpoints.ToList(),
            Results = results ?? new List<CheckpointResult>(),
        };
    }

    private static EnvironmentProfile Profile(params EnvironmentItem[] items)
    {
        var profile = new EnvironmentProfile { TargetName = "App" };
        profile.Items.AddRange(items);
        return profile;
    }

    private static EnvironmentCheckResult Check(EnvironmentProfile? profile, EnvironmentData? data = null) =>
        EnvironmentChecker.Check(profile, data ?? Data(), BuiltInCatalog.Rules, Day, 180);

    [Fact]
    public void 未登録なら対象外()
    {
        var result = Check(null);
        Assert.Equal(CheckState.NotApplicable, result.State);
        Assert.Empty(result.Findings);
    }

    [Fact]
    public void 当てはまるCVEを照合しKEVがあれば緊急にする()
    {
        var result = Check(Profile(new EnvironmentItem { ProductCode = "postgresql", Version = "17.4" }));
        var item = Assert.Single(result.Items);
        Assert.Equal("17", item.Cycle);
        Assert.Equal(2, item.CveCount);
        Assert.Equal(1, item.KevCount);
        var cve = result.Findings.Single(f => f.RuleId == "CSA-ENV-003");
        Assert.Equal(Severity.Critical, cve.Severity);
        Assert.Contains("CVE-2026-0002", cve.Message);
        Assert.DoesNotContain("CVE-2025-9999", cve.Message);
        Assert.Contains(result.Findings, f => f.RuleId == "CSA-ENV-002" && f.Message.Contains("17.11"));
    }

    [Fact]
    public void 最新のパッチならCVEも最新パッチの指摘も出ない()
    {
        var result = Check(Profile(new EnvironmentItem { ProductCode = "postgresql", Version = "17.11" }));
        Assert.DoesNotContain(result.Findings, f => f.RuleId is "CSA-ENV-002" or "CSA-ENV-003");
        Assert.Equal("当てはまる CVE なし", result.Items[0].CveStatus);
    }

    [Fact]
    public void サポートが終了した版を指摘する()
    {
        var result = Check(Profile(new EnvironmentItem { ProductCode = "postgresql", Version = "13.23" }));
        var eol = result.Findings.Single(f => f.RuleId == "CSA-ENV-001");
        Assert.Contains("サポートが終了", eol.Message);
        Assert.True(result.Items[0].Eol);
    }

    [Fact]
    public void SQLServerは年でもメジャーバージョンでもサイクルを決める()
    {
        var cycles = PlatformParsers.ParseLifecycle(TrendFixtures.LifecycleSqlServer, "mssqlserver");
        Assert.Equal("16.0", EnvironmentChecker.ResolveCycle("mssqlserver", new EnvironmentItem { Version = "16.0.4135.4" }, cycles));
        Assert.Equal("16.0", EnvironmentChecker.ResolveCycle("mssqlserver", new EnvironmentItem { Version = "2022" }, cycles));
        Assert.Equal("12.0-sp3", EnvironmentChecker.ResolveCycle("mssqlserver", new EnvironmentItem { Cycle = "12.0-sp3", Version = "12.0.6449.1" }, cycles));
    }

    [Theory]
    [InlineData("16.0.1210.3", null)]
    [InlineData("16.0.1135.2", "GDR の最新（16.0.1210.3）")]
    [InlineData("16.0.4135.4", "このサイクルの最新（16.0.4305.5）")]
    [InlineData("16.0.4305.5", null)]
    public void SQLServerはGDR系列ならGDRの最新と比べる(string version, string? expected)
    {
        var result = Check(Profile(new EnvironmentItem { ProductCode = "mssqlserver", Version = version }));
        var patch = result.Findings.SingleOrDefault(f => f.RuleId == "CSA-ENV-002");
        if (expected is null)
        {
            Assert.Null(patch);
        }
        else
        {
            Assert.Contains(expected, patch!.Message);
        }
    }

    [Theory]
    [InlineData("cpe:2.3:o:microsoft:windows_11_26h2", "11-26h2-w", true)]
    [InlineData("cpe:2.3:o:microsoft:windows_11_25h2", "11-26h2-w", false)]
    [InlineData("cpe:2.3:o:microsoft:windows_10_22h2", "11-26h2-w", false)]
    [InlineData("cpe:2.3:o:microsoft:windows_server_2022", "2022", true)]
    [InlineData("cpe:2.3:o:microsoft:windows_server_2025", "2022", false)]
    [InlineData("cpe:2.3:a:microsoft:sql_server_2022", "16.0", true)]
    [InlineData("cpe:2.3:a:microsoft:sql_server_2019", "16.0", false)]
    [InlineData("cpe:2.3:a:oracle:mysql_server", "8.4", true)]
    [InlineData("cpe:2.3:a:oracle:mysql", "8.4", true)]
    [InlineData("cpe:2.3:a:microsoft:.net_core", "10", true)]
    public void 版で分かれたCPEだけをサイクルで絞る(string prefix, string cycle, bool expected) =>
        Assert.Equal(expected, EnvironmentChecker.PrefixFitsCycle(prefix, cycle));

    [Theory]
    [InlineData("16.0.1210.3", false)]
    [InlineData("16.0.1100.1", true)]
    [InlineData("16.0.4100.1", true)]
    [InlineData("16.0.4135.4", false)]
    public void SQLServerのGDR系列は系列をまたぐNVDの範囲で誤検知しない(string version, bool expected)
    {
        // CVE-2024-21303 の NVD の実際の範囲（2026-10-17 取得）
        var cve = new CveRecord { ProductCode = "mssqlserver", CveId = "CVE-2024-21303", Score = 8.8, Severity = Severity.High, Published = new DateTime(2024, 7, 9) };
        cve.Ranges.Add(new CveRange { Criteria = "cpe:2.3:a:microsoft:sql_server_2022:*:*:*:*:*:*:x64:*", StartIncluding = "16.0.0.0", EndExcluding = "16.0.1121.4" });
        cve.Ranges.Add(new CveRange { Criteria = "cpe:2.3:a:microsoft:sql_server_2022:*:*:*:*:*:*:x64:*", StartIncluding = "16.0.1121.5", EndExcluding = "16.0.4131.2" });
        var data = Data();
        data.Products["mssqlserver"].CveEnabled = true;
        data.CveFetchedAt["mssqlserver"] = Day;
        var withCve = new EnvironmentData
        {
            Products = data.Products, Lifecycle = data.Lifecycle, CveFetchedAt = data.CveFetchedAt, Checkpoints = data.Checkpoints,
            CvesOf = code => code == "mssqlserver" ? new List<CveRecord> { cve } : new List<CveRecord>(),
        };
        var result = Check(Profile(new EnvironmentItem { ProductCode = "mssqlserver", Version = version }), withCve);
        Assert.Equal(expected, result.Findings.Any(f => f.RuleId == "CSA-ENV-003"));
    }

    [Fact]
    public void SQLServerのCPEは年でサイクルと結び付ける()
    {
        var prefixes = new[] { "cpe:2.3:a:microsoft:sql_server_2019", "cpe:2.3:a:microsoft:sql_server_2022" };
        var range = new CveRange { Criteria = "cpe:2.3:a:microsoft:sql_server_2022:*:*:*:*:*:*:x64:*", StartIncluding = "16.0.1000.6", EndExcluding = "16.0.1135.2" };
        Assert.True(EnvironmentChecker.RangeFitsCycle(range, prefixes, "16.0"));
        Assert.False(EnvironmentChecker.RangeFitsCycle(range, prefixes, "15.0"));
    }

    [Fact]
    public void CVEを取り込んでいなければ段階を未完了にする()
    {
        var result = Check(Profile(new EnvironmentItem { ProductCode = "postgresql", Version = "17.4" }), Data(withCves: false));
        Assert.Equal(CheckState.Failed, result.State);
        Assert.Contains("CVE を取り込んでいません", result.Summary);
    }

    [Fact]
    public void 確認ポイントは製品の範囲だけを出し要対応を指摘にする()
    {
        var results = new List<CheckpointResult>();
        var data = Data();
        var scopes = new[] { "windows", "windows-server", "postgresql", "sqlserver" };
        foreach (var checkpoint in data.Checkpoints.Where(c => scopes.Contains(c.Scope)))
        {
            results.Add(new CheckpointResult { TargetName = "App", CheckpointCode = checkpoint.Code, Status = CheckpointStatus.Ok });
        }

        results[0].Status = CheckpointStatus.NeedsAction;
        results[0].Note = "TLS 1.0 が有効";
        var result = Check(Profile(
                new EnvironmentItem { ProductCode = "windows-server", Cycle = "2022", Version = "10.0.20348" },
                new EnvironmentItem { ProductCode = "postgresql", Version = "17.11" }),
            Data(results: results));

        Assert.All(result.Checkpoints, c => Assert.Contains(c.Checkpoint.Scope, new[] { "windows", "windows-server", "postgresql" }));
        Assert.DoesNotContain(result.Checkpoints, c => c.Checkpoint.Scope.StartsWith("linux", StringComparison.Ordinal));
        var finding = Assert.Single(result.Findings, f => f.RuleId == "CSA-ENV-004");
        Assert.Contains("TLS 1.0 が有効", finding.Message);
        Assert.Equal(CheckState.Done, result.State);
    }

    [Fact]
    public void 未確認の確認ポイントが残れば段階を未実施にする()
    {
        var result = Check(Profile(new EnvironmentItem { ProductCode = "postgresql", Version = "17.11" }));
        Assert.NotEmpty(result.Checkpoints);
        Assert.Equal(CheckState.NotRun, result.State);
    }

    [Fact]
    public void 製品マスタのCPEとサポート期限の製品名は重複せず確認ポイントの範囲が存在する()
    {
        Assert.Equal(PlatformCatalog.Products.Count, PlatformCatalog.Products.Select(p => p.Code).Distinct().Count());
        Assert.Equal(PlatformCatalog.Checkpoints.Count, PlatformCatalog.Checkpoints.Select(c => c.Code).Distinct().Count());
        var scopes = PlatformCatalog.Products.SelectMany(p => p.CheckpointScope.Split(';')).ToHashSet();
        Assert.All(PlatformCatalog.Checkpoints, c => Assert.Contains(c.Scope, scopes));
        Assert.All(PlatformCatalog.Products.Where(p => p.CpeMatch.Length > 0), p =>
            Assert.All(p.CpeMatch.Split(';'), cpe => Assert.Matches(@"^cpe:2\.3:[aoh]:[a-z0-9_.\-]+:[a-z0-9_.\-]+$", cpe)));
        Assert.All(PlatformCatalog.Checkpoints, c => Assert.StartsWith("https://", c.ReferenceUrl));
    }
}

public class DatabaseDetectorTests
{
    [Fact]
    public void パッケージとコンテナーと接続文字列から製品を見つける()
    {
        var found = DatabaseDetector.Detect(new[]
        {
            File("App/App.csproj", "<Project><ItemGroup><PackageReference Include=\"Npgsql\" Version=\"9.0.3\" /><PackageReference Include=\"MySqlConnector\" Version=\"2.4.0\" /></ItemGroup></Project>"),
            File("docker-compose.yml", "services:\n  db:\n    image: postgres:17.6-bookworm\n  sql:\n    image: mcr.microsoft.com/mssql/server:2022-latest\n"),
            File("App/Db.cs", "const string C = \"Data Source=(DESCRIPTION=(ADDRESS=(PROTOCOL=TCPS)(HOST=db)(PORT=2484)));User Id=app;\";"),
            File("db/schema.sql", "ALTER DATABASE App SET COMPATIBILITY_LEVEL = 160;"),
        });

        Assert.Equal(new[] { "mssqlserver", "mysql", "oracle-database", "postgresql" }, found.Select(f => f.ProductCode).ToArray());
        Assert.Equal("17.6", found.Single(f => f.ProductCode == "postgresql").Version);
        Assert.Equal("2022", found.Single(f => f.ProductCode == "mssqlserver").Version);
    }

    [Theory]
    [InlineData("16.4-bookworm", "16.4")]
    [InlineData("2022-latest", "2022")]
    [InlineData("latest", "")]
    public void イメージのタグからバージョンを読む(string tag, string expected) =>
        Assert.Equal(expected, DatabaseDetector.VersionFromTag(tag));
}

public class LanguageParserTests
{
    [Fact]
    public void CSharpの版と機能を新しい順に読む()
    {
        var versions = LanguageParsers.ParseCSharpVersions(TrendFixtures.CSharpHistory);
        Assert.Equal(new[] { "15.0", "14.0", "13.0", "7.3" }, versions.Select(v => v.Version).ToArray());
        Assert.Contains("Unions", versions[0].Features);
        Assert.Contains("Labeled break and continue", versions[0].Features);
        Assert.StartsWith(".NET 11", versions[0].Note);
    }

    [Fact]
    public void 廃止APIの表を読み型名を残してセキュリティ関連を見分ける()
    {
        var items = LanguageParsers.ParseObsoletions(TrendFixtures.Obsoletions);
        Assert.Equal(new[] { "SYSLIB0001", "SYSLIB0002", "SYSLIB0060", "SYSLIB0066" }, items.Select(i => i.Id).ToArray());
        var pbkdf2 = items.Single(i => i.Id == "SYSLIB0060").Title;
        Assert.Contains("System.Security.Cryptography.Rfc2898DeriveBytes", pbkdf2);
        Assert.DoesNotContain("xref", pbkdf2);
        Assert.True(LanguageParsers.IsSecurityRelevant(pbkdf2));
        Assert.True(LanguageParsers.IsSecurityRelevant(items.Single(i => i.Id == "SYSLIB0001").Title));
        Assert.False(LanguageParsers.IsSecurityRelevant(items.Single(i => i.Id == "SYSLIB0066").Title));
    }

    [Fact]
    public void KEVの項目を読む()
    {
        var entries = LanguageParsers.ParseKevEntries(TrendFixtures.Kev);
        Assert.Equal(7, entries.Count);
        Assert.True(entries.Single(e => e.CveId == "CVE-2026-0001").Ransomware);
        Assert.Equal(new DateTime(2026, 9, 1), entries.Single(e => e.CveId == "CVE-2026-0002").DateAdded);
    }

    [Fact]
    public void 確認済みより新しいCSharpが出たら言語仕様の確認の案を出す()
    {
        var signals = new List<TrendSignal>
        {
            new() { SourceCode = "csharp-language", Key = "C# 15.0", Rank = 1, Detail = "Unions" },
            new() { SourceCode = "csharp-language", Key = "C# 14.0", Rank = 2 },
        };
        var proposal = Assert.Single(TrendAnalyzer.CreateLanguageProposals(signals, new Dictionary<string, string>()));
        Assert.Equal(ProposalKind.ReviewLanguageSupport, proposal.Kind);
        Assert.Contains("15.0", proposal.Title);

        // 確認済みの版を上げると案は出ない
        var reviewed = new Dictionary<string, string> { [LanguageCatalog.SettingKey("csharp")] = "15.0" };
        Assert.Empty(TrendAnalyzer.CreateLanguageProposals(signals, reviewed));
    }

    [Fact]
    public void RDBMSの新しい版が出たらSQL方言の確認の案を出す()
    {
        var signals = new List<TrendSignal>
        {
            new() { SourceCode = "product-lifecycle", Key = "mysql", Title = "MySQL の最新の版 9.7", Detail = "9.7|9.7.0" },
            new() { SourceCode = "product-lifecycle", Key = "postgresql", Title = "PostgreSQL の最新の版 18", Detail = "18|18.6" },
            new() { SourceCode = "product-lifecycle", Key = "sqlite", Title = "SQLite の最新の版 3", Detail = "3|3.54.1" },
        };
        var proposals = TrendAnalyzer.CreateLanguageProposals(signals, new Dictionary<string, string>()).ToList();
        Assert.Contains(proposals, p => p.Payload.Contains("mysql") && p.Title.Contains("9.7"));
        Assert.DoesNotContain(proposals, p => p.Payload.Contains("plpgsql"));
        Assert.DoesNotContain(proposals, p => p.Payload.Contains("sqlite"));
    }
}

public class HashCommentMaskTests
{
    [Fact]
    public void シャープのコメントを消し引用符の中は残す()
    {
        var masked = ScriptMasker.MaskHashComments("host all all 0.0.0.0/0 trust # 一時的\n# local all all trust\npassword = \"a#b\"", semicolon: false);
        Assert.Contains("host all all 0.0.0.0/0 trust", masked);
        Assert.DoesNotContain("一時的", masked);
        Assert.DoesNotContain("local all all", masked);
        Assert.Contains("\"a#b\"", masked);
        Assert.Equal(3, masked.Split('\n').Length);
    }

    [Fact]
    public void INI形式は行頭のセミコロンもコメント()
    {
        var masked = ScriptMasker.MaskHashComments("; skip-grant-tables\nlocal_infile=1 ; 本当は 0", semicolon: true);
        Assert.DoesNotContain("skip-grant-tables", masked);
        Assert.Contains("local_infile=1 ; 本当は 0", masked);
    }
}
