using System.Text.RegularExpressions;
using CodeSecAudit.Core.Models;

namespace CodeSecAudit.Core.Platform;

/// <summary>稼働環境の検査に使う材料（DB から読んで渡す。テストでは手で作る）。</summary>
public sealed class EnvironmentData
{
    public Dictionary<string, PlatformProduct> Products { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, List<LifecycleCycle>> Lifecycle { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>製品コード → CVE（製品ごとに必要なときだけ読む）。</summary>
    public Func<string, List<CveRecord>> CvesOf { get; init; } = _ => new List<CveRecord>();

    /// <summary>製品コード → CVE を最後に取り込んだ日時（取り込んでいなければ無い）。</summary>
    public Dictionary<string, DateTime> CveFetchedAt { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    public List<Checkpoint> Checkpoints { get; init; } = new();
    public List<CheckpointResult> Results { get; init; } = new();
}

/// <summary>稼働環境の検査の結果。</summary>
public sealed class EnvironmentCheckResult
{
    public CheckState State { get; set; } = CheckState.NotApplicable;
    public string Summary { get; set; } = string.Empty;
    public List<Finding> Findings { get; } = new();

    /// <summary>当てはまる確認ポイントと、その時点の結果（検証ごとの写しにする）。</summary>
    public List<(Checkpoint Checkpoint, CheckpointResult? Result)> Checkpoints { get; } = new();

    /// <summary>製品ごとの照合の明細（レポート用）。</summary>
    public List<EnvironmentItemResult> Items { get; } = new();
}

/// <summary>稼働環境の 1 項目の照合結果。</summary>
public sealed class EnvironmentItemResult
{
    public string ProductCode { get; set; } = string.Empty;
    public string ProductName { get; set; } = string.Empty;
    public string Cycle { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public DateTime? EolDate { get; set; }
    public bool Eol { get; set; }
    public string Latest { get; set; } = string.Empty;
    public int CveCount { get; set; }
    public int KevCount { get; set; }
    public string CveStatus { get; set; } = string.Empty;
    public List<string> TopCves { get; } = new();
}

/// <summary>
/// 稼働環境（OS・RDBMS・.NET ランタイム）の検査。
/// ・サポート期限（endoflife.date）… 終了済み → ルールの重さ、終了間近 → 中
/// ・最新パッチ … 入っているバージョンがそのサイクルの最新より古い → ルールの重さ
/// ・CVE（NVD）… 入っているバージョンが影響範囲に入る CVE。KEV（実際に悪用）に載っていれば緊急、それ以外は CVSS の最大
/// ・確認ポイント … OS・DB ごとの手作業の確認。「要対応」は指摘、「未確認」は段階を未完了にする
/// </summary>
public static class EnvironmentChecker
{
    public static EnvironmentCheckResult Check(EnvironmentProfile? profile, EnvironmentData data, IReadOnlyList<RuleDefinition> rules,
        DateTime today, int warnDays)
    {
        var result = new EnvironmentCheckResult();
        if (profile is null || profile.IsEmpty)
        {
            result.Summary = "稼働環境が登録されていないため、OS・DB・.NET ランタイムの検査は行っていません（⑦ 稼働環境で登録できます）。";
            return result;
        }

        RuleDefinition? Rule(string pattern) => rules.FirstOrDefault(r => r.Enabled && r.Detector == DetectorKind.Environment && r.Pattern == pattern);
        var eolRule = Rule("eol");
        var patchRule = Rule("patch");
        var cveRule = Rule("cve");
        var checkpointRule = Rule("checkpoint");
        var problems = new List<string>();
        var scopes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var item in profile.Items.Where(i => !string.IsNullOrWhiteSpace(i.ProductCode)))
        {
            if (!data.Products.TryGetValue(item.ProductCode, out var product))
            {
                problems.Add($"製品 {item.ProductCode} がマスタにありません");
                continue;
            }

            foreach (var scope in product.CheckpointScope.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                scopes.Add(scope);
            }

            var detail = new EnvironmentItemResult
            {
                ProductCode = product.Code,
                ProductName = product.Name,
                Version = item.Version.Trim(),
            };
            result.Items.Add(detail);
            var location = $"{product.Name} {(item.Cycle.Length > 0 ? item.Cycle : item.Version)}".Trim();

            // ---- サポート期限 ----
            data.Lifecycle.TryGetValue(product.Code, out var cycles);
            cycles ??= new List<LifecycleCycle>();
            var cycleName = ResolveCycle(product.Code, item, cycles);
            detail.Cycle = cycleName;
            var cycle = cycles.FirstOrDefault(c => string.Equals(c.Cycle, cycleName, StringComparison.OrdinalIgnoreCase));
            if (product.LifecycleSlug.Length > 0)
            {
                if (cycles.Count == 0)
                {
                    problems.Add($"{product.Name} のサポート期限を取り込んでいません");
                }
                else if (cycle is null)
                {
                    problems.Add($"{product.Name} のサイクル「{(cycleName.Length == 0 ? "（未入力）" : cycleName)}」がサポート期限の一覧にありません");
                }
                else
                {
                    detail.EolDate = cycle.EolDate;
                    detail.Latest = cycle.Latest;
                    var ended = cycle.EolReached || (cycle.EolDate is not null && cycle.EolDate.Value.Date < today);
                    detail.Eol = ended;
                    if (eolRule is not null && ended)
                    {
                        var extended = cycle.ExtendedEolDate is not null && cycle.ExtendedEolDate.Value.Date >= today
                            ? $"（延長サポートは {cycle.ExtendedEolDate:yyyy-MM-dd} まで。契約していなければ更新は出ません）"
                            : string.Empty;
                        result.Findings.Add(MakeFinding(eolRule, location, $"{product.Name} {cycle.Cycle}",
                            $"{product.Name} {cycle.Cycle} はサポートが終了しています（{(cycle.EolDate is null ? "終了済み" : cycle.EolDate.Value.ToString("yyyy-MM-dd") + " 終了")}）。セキュリティ更新が出ません{extended}。",
                            null, $"eol|{product.Code}|{cycle.Cycle}"));
                    }
                    else if (eolRule is not null && cycle.EolDate is not null && (cycle.EolDate.Value.Date - today).TotalDays <= warnDays)
                    {
                        var days = (int)(cycle.EolDate.Value.Date - today).TotalDays;
                        result.Findings.Add(MakeFinding(eolRule, location, $"{product.Name} {cycle.Cycle}",
                            $"{product.Name} {cycle.Cycle} のサポート終了（{cycle.EolDate:yyyy-MM-dd}）まで残り {days} 日です。移行の計画が必要です。",
                            Severity.Medium, $"eol|{product.Code}|{cycle.Cycle}"));
                    }

                    // ---- 最新パッチ ----
                    if (patchRule is not null && detail.Version.Length > 0 && cycle.Latest.Length > 0 && !ended
                        && ProductVersion.IsValid(detail.Version) && ProductVersion.IsValid(cycle.Latest)
                        && ProductVersion.Compare(detail.Version, cycle.Latest) < 0)
                    {
                        // SQL Server の GDR 系列（CU を当てずセキュリティ修正だけを当てる運用）は、GDR の最新と比べる
                        var onGdr = IsGdrBranch(detail.Version, cycle);
                        if (onGdr && ProductVersion.Compare(detail.Version, cycle.LatestGdr) >= 0)
                        {
                            detail.Latest = $"{cycle.LatestGdr}（GDR）／{cycle.Latest}（CU）";
                        }
                        else
                        {
                            var latestText = onGdr ? $"GDR の最新（{cycle.LatestGdr}）" : $"このサイクルの最新（{cycle.Latest}）";
                            result.Findings.Add(MakeFinding(patchRule, location, $"{product.Name} {detail.Version}",
                                $"{product.Name} {detail.Version} は、{latestText}より古いバージョンです。セキュリティ修正を含む更新を適用してください。",
                                null, $"patch|{product.Code}|{detail.Version}"));
                        }
                    }
                }
            }

            // ---- CVE ----
            if (product.CpeMatch.Length == 0)
            {
                detail.CveStatus = "CVE の照合対象外の製品";
                continue;
            }

            if (!product.CveEnabled || !data.CveFetchedAt.ContainsKey(product.Code))
            {
                detail.CveStatus = "CVE を取り込んでいません（① または ⑦ で取り込み）";
                problems.Add($"{product.Name} の CVE を取り込んでいません");
                continue;
            }

            if (detail.Version.Length == 0 || !ProductVersion.IsValid(detail.Version))
            {
                detail.CveStatus = "バージョン未入力のため照合していません";
                if (cveRule is not null)
                {
                    var recent = data.CvesOf(product.Code).Count(c => c.Published >= today.AddDays(-365));
                    result.Findings.Add(MakeFinding(cveRule, location, product.Name,
                        $"{product.Name} のバージョン（パッチ・ビルドまで）が入力されていないため、CVE を照合できません（この製品の直近 1 年の CVE は {recent} 件）。⑦ でバージョンを入力してください。",
                        Severity.Info, $"cve-noversion|{product.Code}|{cycleName}"));
                }

                continue;
            }

            var prefixes = product.CpeMatch.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            var onGdrBranch = cycle is not null && IsGdrBranch(detail.Version, cycle);
            var affected = data.CvesOf(product.Code)
                .Where(c => c.Ranges.Any(r => RangeFitsCycle(r, prefixes, cycleName) && ProductVersion.Affects(r, detail.Version)
                                              && !(onGdrBranch && SpansServicingBranches(r))))
                .OrderByDescending(c => c.InKev).ThenByDescending(c => c.Score).ThenByDescending(c => c.Published)
                .ToList();
            detail.CveCount = affected.Count;
            detail.KevCount = affected.Count(c => c.InKev);
            detail.TopCves.AddRange(affected.Take(10).Select(c => $"{c.CveId}{(c.InKev ? "【KEV】" : string.Empty)} CVSS {c.Score:0.0}"));
            detail.CveStatus = affected.Count == 0 ? "当てはまる CVE なし" : $"{affected.Count} 件（KEV {detail.KevCount} 件）";

            if (cveRule is not null && affected.Count > 0)
            {
                var severity = detail.KevCount > 0 ? Severity.Critical : affected.Max(c => c.Severity);
                var counts = string.Join(" / ", affected.GroupBy(c => c.Severity).OrderByDescending(g => g.Key).Select(g => $"{Labels.Of(g.Key)} {g.Count()}"));
                var latest = detail.Latest.Length > 0 ? $"最新の {detail.Latest} などの修正版へ更新してください。" : "修正版へ更新してください。";
                result.Findings.Add(MakeFinding(cveRule, location, $"{product.Name} {detail.Version}",
                    $"{product.Name} {detail.Version} に当てはまる既知の CVE が {affected.Count} 件あります（{counts}"
                    + (detail.KevCount > 0 ? $"、うち実際に悪用されたもの（CISA KEV）{detail.KevCount} 件" : string.Empty) + $"）。{latest}"
                    + $" 主な CVE: {string.Join("、", affected.Take(5).Select(c => c.CveId + (c.InKev ? "（KEV）" : string.Empty)))}",
                    severity, $"cve|{product.Code}|{detail.Version}"));
            }
        }

        // ---- 確認ポイント ----
        var results = data.Results.ToDictionary(r => r.CheckpointCode, StringComparer.OrdinalIgnoreCase);
        foreach (var checkpoint in data.Checkpoints.Where(c => c.Enabled && scopes.Contains(c.Scope)).OrderBy(c => c.Scope).ThenBy(c => c.SortOrder))
        {
            results.TryGetValue(checkpoint.Code, out var checkResult);
            result.Checkpoints.Add((checkpoint, checkResult));
            if (checkpointRule is not null && checkResult?.Status == CheckpointStatus.NeedsAction)
            {
                result.Findings.Add(MakeFinding(checkpointRule, $"確認ポイント {checkpoint.Code}", checkpoint.Title,
                    $"確認ポイント「{checkpoint.Title}」が要対応です。{(checkResult.Note.Length > 0 ? "メモ: " + checkResult.Note : string.Empty)}",
                    checkpoint.Severity, $"checkpoint|{checkpoint.Code}"));
            }
        }

        var uncheckedCount = result.Checkpoints.Count(c => c.Result is null || c.Result.Status == CheckpointStatus.Unchecked);
        result.State = problems.Count > 0 ? CheckState.Failed : uncheckedCount > 0 ? CheckState.NotRun : CheckState.Done;
        var parts = new List<string>
        {
            $"{result.Items.Count} 製品（{string.Join("、", result.Items.Select(i => $"{i.ProductName} {(i.Version.Length > 0 ? i.Version : i.Cycle)}".Trim()))}）のサポート期限・最新パッチ・CVE を照合",
        };
        if (result.Checkpoints.Count > 0)
        {
            parts.Add($"確認ポイント {result.Checkpoints.Count} 件（問題なし {result.Checkpoints.Count(c => c.Result?.Status == CheckpointStatus.Ok)} / 要対応 {result.Checkpoints.Count(c => c.Result?.Status == CheckpointStatus.NeedsAction)} / 対象外 {result.Checkpoints.Count(c => c.Result?.Status == CheckpointStatus.NotApplicable)} / 未確認 {uncheckedCount}）");
        }

        if (problems.Count > 0)
        {
            parts.Add("照合できなかったもの: " + string.Join("、", problems.Distinct()));
        }

        result.Summary = string.Join("。", parts) + "。";
        return result;
    }

    /// <summary>
    /// 入力されたサイクルを使う。空なら、バージョンの先頭に一致する最も長いサイクルを探す（16.4 → 16、8.4.2 → 8.4）。
    /// SQL Server はメジャーバージョン（16.0.x）を年（2022）に読み替える。
    /// </summary>
    public static string ResolveCycle(string productCode, EnvironmentItem item, IReadOnlyList<LifecycleCycle> cycles)
    {
        if (item.Cycle.Trim().Length > 0)
        {
            return item.Cycle.Trim();
        }

        var version = item.Version.Trim();
        if (version.Length == 0)
        {
            return string.Empty;
        }

        var match = cycles
            .Where(c => version.Equals(c.Cycle, StringComparison.OrdinalIgnoreCase) || version.StartsWith(c.Cycle + ".", StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(c => c.Cycle.Length)
            .Select(c => c.Cycle)
            .FirstOrDefault();
        if (match is not null)
        {
            return match;
        }

        // SQL Server は年（2022）で入力されることがあるので、メジャーバージョン（16.0）に読み替える
        if (productCode == "mssqlserver" && SqlServerYearToMajor.TryGetValue(version.Split('.')[0], out var major))
        {
            return cycles.FirstOrDefault(c => c.Cycle.StartsWith(major + ".", StringComparison.OrdinalIgnoreCase))?.Cycle ?? major + ".0";
        }

        return string.Empty;
    }

    /// <summary>
    /// 製品の CPE が版ごとに分かれている場合（sql_server_2019 / sql_server_2022、windows_11_24h2 など）、
    /// 入力されたサイクルの数字・記号を CPE の製品名が含むものだけを使う。分かれていなければすべて使う。
    /// </summary>
    public static bool RangeFitsCycle(CveRange range, IReadOnlyList<string> prefixes, string cycle)
    {
        var prefix = prefixes.FirstOrDefault(p => range.Criteria.StartsWith(p + ":", StringComparison.OrdinalIgnoreCase));
        return prefix is not null && PrefixFitsCycle(prefix, cycle);
    }

    /// <summary>
    /// CPE（cpe:2.3:a:vendor:product）がそのサイクルに当てはまるか。
    /// 製品名に数字が無い CPE（postgresql・mysql_server・.net など）は版で分かれていないので、どのサイクルにも当てはまる。
    /// 数字がある CPE（windows_11_26h2・sql_server_2022）は、サイクルの数字・記号をすべて含むものだけ。
    /// </summary>
    public static bool PrefixFitsCycle(string prefix, string cycle)
    {
        var cpeProduct = ProductVersion.SplitCpe(prefix).ElementAtOrDefault(4) ?? string.Empty;
        if (cycle.Length == 0 || !cpeProduct.Any(char.IsDigit))
        {
            return true;
        }

        var tokens = Regex.Split(cycle.ToLowerInvariant(), "[^a-z0-9]+", RegexOptions.None, TimeSpan.FromSeconds(1))
            .Where(t => t.Length > 0 && t.Any(char.IsDigit))
            .ToList();

        // SQL Server の CPE は年（sql_server_2022）、サポート期限のサイクルはメジャーバージョン（16.0）なので読み替える
        if (cpeProduct.StartsWith("sql_server", StringComparison.OrdinalIgnoreCase) && tokens.Count > 0
            && SqlServerMajorToYear.TryGetValue(tokens[0], out var year))
        {
            tokens = new List<string> { year };
        }

        return tokens.Count == 0 || tokens.All(t => Regex.IsMatch(cpeProduct, $"(?<![a-z0-9]){Regex.Escape(t)}(?![a-z0-9])", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1)));
    }

    /// <summary>
    /// GDR 系列のビルドか。SQL Server のビルド番号（3 つ目）は GDR が RTM に近い小さい番号（16.0.1xxx）、CU が大きい番号（16.0.4xxx）なので、
    /// GDR の最新と同じ桁・同じ先頭の数字なら GDR 系列とみなす。
    /// </summary>
    internal static bool IsGdrBranch(string version, LifecycleCycle cycle)
    {
        if (cycle.LatestGdr.Length == 0 || !ProductVersion.IsValid(cycle.LatestGdr))
        {
            return false;
        }

        var build = ProductVersion.Tokens(version).ElementAtOrDefault(2) ?? string.Empty;
        var gdrBuild = ProductVersion.Tokens(cycle.LatestGdr).ElementAtOrDefault(2) ?? string.Empty;
        var cuBuild = ProductVersion.Tokens(cycle.Latest).ElementAtOrDefault(2) ?? string.Empty;
        return build.Length > 0 && build.Length == gdrBuild.Length && build[0] == gdrBuild[0] && !(cuBuild.Length > 0 && cuBuild[0] == gdrBuild[0]);
    }

    /// <summary>
    /// SQL Server の NVD の影響範囲には「GDR の修正版の次（16.0.1121.5）から CU の修正版（16.0.4131.2）まで」のように、
    /// GDR 系列と CU 系列をまたぐものがある。これは CU 系列の範囲で、GDR 系列でそれより新しいビルドは修正済みなので、GDR 系列の照合には使わない。
    /// </summary>
    internal static bool SpansServicingBranches(CveRange range)
    {
        var start = range.StartIncluding.Length > 0 ? range.StartIncluding : range.StartExcluding;
        var end = range.EndExcluding.Length > 0 ? range.EndExcluding : range.EndIncluding;
        var startBuild = ProductVersion.Tokens(start).ElementAtOrDefault(2) ?? string.Empty;
        var endBuild = ProductVersion.Tokens(end).ElementAtOrDefault(2) ?? string.Empty;
        return startBuild.Length > 1 && endBuild.Length > 1 && startBuild != "0"
               && (startBuild.Length != endBuild.Length || startBuild[0] != endBuild[0]);
    }

    /// <summary>SQL Server のメジャーバージョン → 年。</summary>
    public static readonly IReadOnlyDictionary<string, string> SqlServerMajorToYear = new Dictionary<string, string>
    {
        ["11"] = "2012",
        ["12"] = "2014",
        ["13"] = "2016",
        ["14"] = "2017",
        ["15"] = "2019",
        ["16"] = "2022",
        ["17"] = "2025",
    };

    private static readonly IReadOnlyDictionary<string, string> SqlServerYearToMajor =
        SqlServerMajorToYear.ToDictionary(p => p.Value, p => p.Key);

    private static Finding MakeFinding(RuleDefinition rule, string location, string snippet, string message, Severity? severity, string fingerprint) => new()
    {
        RuleId = rule.RuleId,
        Title = rule.Title,
        Severity = severity ?? rule.Severity,
        Source = FindingSource.Environment,
        FilePath = location,
        Snippet = snippet,
        Message = message,
        Fingerprint = fingerprint,
    };
}
