using System.Globalization;
using System.Text.Json;
using CodeSecAudit.Core.Dependencies;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Repositories;
using CodeSecAudit.Core.Rules;
using CodeSecAudit.Core.Trends;

namespace CodeSecAudit.Core.Services;

/// <summary>取得元 1 つ分の取得結果。</summary>
public sealed class TrendFetchResult
{
    public TrendSource Source { get; init; } = new();
    public bool Succeeded { get; set; }
    public bool Changed { get; set; }
    public string Summary { get; set; } = string.Empty;
    public string Error { get; set; } = string.Empty;
    public List<TrendSignal> Signals { get; } = new();
}

/// <summary>STEP 1（取得して見直し案を作る）の結果。</summary>
public sealed class TrendUpdateResult
{
    public List<TrendFetchResult> Sources { get; } = new();
    public List<RuleProposal> Proposals { get; } = new();
    public DateTime FetchedAt { get; set; }
    public int SucceededCount => Sources.Count(s => s.Succeeded);
    public int FailedCount => Sources.Count(s => !s.Succeeded);
}

/// <summary>
/// 「最新のセキュリティトレンドを調べ、検証方式（ルール）を定義し直す」機能の本体。
///
/// STEP 1  取得する … 信頼できる取得元（CISA・MITRE・OWASP・Microsoft・OpenSSF）の機械可読データを HTTPS で取得し、
///                    傾向（CWE ごとの悪用件数・順位・公式ルールの一覧・サポート期限）に変換して保存、見直し案を作る
/// STEP 2  反映する … 人が選んだ見直し案だけをルールに反映し、変更履歴（誰が・なぜ）を残す
///
/// 取得元の生データそのものは保存せず、本文の SHA-256 と、読み取った傾向だけを残す。
/// </summary>
public sealed class TrendService
{
    private readonly TrendRepository _trends;
    private readonly RuleRepository _rules;
    private readonly Func<IWebFetcher> _fetcherFactory;

    public TrendService(TrendRepository trends, RuleRepository rules, Func<IWebFetcher> fetcherFactory)
    {
        _trends = trends;
        _rules = rules;
        _fetcherFactory = fetcherFactory;
    }

    public DateTime Today { get; set; } = DateTime.Today;

    /// <summary>稼働環境のデータ（サポート期限・CVE・KEV）の取り込み先。AppServices が設定する。</summary>
    public EnvironmentService? Platform { get; init; }

    public async Task<TrendUpdateResult> FetchAsync(IProgress<string>? progress = null, CancellationToken cancellationToken = default)
    {
        var result = new TrendUpdateResult { FetchedAt = DateTime.Now };
        var settings = _rules.GetSettings();
        var fetcher = _fetcherFactory();
        try
        {
            foreach (var source in _trends.ListSources().Where(s => s.Enabled))
            {
                cancellationToken.ThrowIfCancellationRequested();
                progress?.Report($"取得中: {source.Name}");
                var fetch = new TrendFetchResult { Source = source };
                try
                {
                    await FetchSourceAsync(fetcher, source, fetch, settings, progress, cancellationToken).ConfigureAwait(false);
                    fetch.Succeeded = true;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException
                                               or InvalidOperationException or KeyNotFoundException or FormatException or IndexOutOfRangeException)
                {
                    fetch.Succeeded = false;
                    fetch.Error = ex.Message;
                    fetch.Summary = "取得に失敗しました: " + ex.Message;
                }

                _trends.SaveFetch(source.Code, result.FetchedAt, fetch.Succeeded, fetch.Changed,
                    fetch.Succeeded ? fetch.Source.LastHash : string.Empty, fetch.Summary, fetch.Succeeded ? fetch.Signals : null);
                progress?.Report((fetch.Succeeded ? "  ✓ " : "  × ") + fetch.Summary);
                result.Sources.Add(fetch);
            }
        }
        finally
        {
            (fetcher as IDisposable)?.Dispose();
        }

        // すべての取得元の最新の傾向（今回失敗したものは前回の値）から見直し案を作り直す
        var proposals = TrendAnalyzer.CreateProposals(_rules.ListRules(), _trends.ListSignals(), LoadFrameworks(settings), LoadCriteria(settings),
            _rules.GetSettings());
        _trends.ReplacePendingProposals(proposals);
        result.Proposals.AddRange(_trends.ListProposals(pendingOnly: true));
        progress?.Report($"見直し案: {result.Proposals.Count} 件");
        return result;
    }

    private async Task FetchSourceAsync(IWebFetcher fetcher, TrendSource source, TrendFetchResult fetch,
        IReadOnlyDictionary<string, string> settings, IProgress<string>? progressForLong, CancellationToken cancellationToken)
    {
        // サポート期限と CVE は製品ごとに別の URL を取りに行くので、取得元の URL そのものは取らない
        var perProduct = source.Kind is TrendSourceKind.ProductLifecycle or TrendSourceKind.NvdCve;
        var body = perProduct ? string.Empty : await fetcher.GetStringAsync(source.Url, cancellationToken).ConfigureAwait(false);
        var hash = HttpWebFetcher.ComputeHash(body);
        fetch.Changed = !string.Equals(hash, source.LastHash, StringComparison.Ordinal);
        source.LastHash = hash;
        var changedText = source.LastFetchedAt is null ? "（初回）" : fetch.Changed ? "（前回から変化あり）" : "（前回と同じ）";

        switch (source.Kind)
        {
            case TrendSourceKind.CisaKev:
            {
                var window = GetInt(settings, "trend.kev_window_days", 365);
                var kev = TrendParsers.ParseKev(body, Today, window);
                var rank = 0;
                var previous = -1;
                var position = 0;
                foreach (var (cwe, count, ransomware) in kev.RecentCwes)
                {
                    position++;
                    if (count != previous)
                    {
                        rank = position;
                        previous = count;
                    }

                    fetch.Signals.Add(new TrendSignal
                    {
                        SourceCode = source.Code,
                        Key = cwe,
                        Title = CweNames.Describe(cwe),
                        Value = count,
                        Rank = rank,
                        Detail = ransomware > 0 ? $"うちランサムウェアでの悪用 {ransomware} 件" : string.Empty,
                        Url = $"https://cwe.mitre.org/data/definitions/{TrendParsers.CweNumber(cwe)}.html",
                    });
                }

                fetch.Signals.Add(new TrendSignal
                {
                    SourceCode = source.Code,
                    Key = "summary",
                    Title = $"カタログ {kev.CatalogVersion}",
                    Value = kev.TotalCount,
                    Detail = $"全 {kev.TotalCount} 件、{kev.WindowStart:yyyy-MM-dd} 以降の追加 {kev.RecentCount} 件（CWE 記載なし {kev.RecentWithoutCwe} 件）",
                    Url = source.HomeUrl,
                });
                // CVE の「実際に悪用された」印に使うため、KEV の CVE を丸ごと保存する
                Platform?.Repository.ReplaceKev(LanguageParsers.ParseKevEntries(body));
                var top = string.Join("、", kev.RecentCwes.Take(5).Select(c => $"{c.Cwe}={c.Count}"));
                fetch.Summary = $"KEV {kev.CatalogVersion}: 全 {kev.TotalCount} 件・直近 {window} 日の追加 {kev.RecentCount} 件。多い順 {top} {changedText}";
                break;
            }

            case TrendSourceKind.CweTop25:
            {
                var (name, cwes) = TrendParsers.ParseCweTop25(body);
                for (var i = 0; i < cwes.Count; i++)
                {
                    fetch.Signals.Add(new TrendSignal
                    {
                        SourceCode = source.Code,
                        Key = cwes[i],
                        Title = CweNames.Describe(cwes[i]),
                        Value = cwes.Count - i,
                        Rank = i + 1,
                        Url = $"https://cwe.mitre.org/data/definitions/{TrendParsers.CweNumber(cwes[i])}.html",
                    });
                }

                fetch.Summary = $"{name}: {cwes.Count} 件（1 位 {cwes.FirstOrDefault()}、2 位 {cwes.ElementAtOrDefault(1)}）{changedText}";
                break;
            }

            case TrendSourceKind.OwaspTop10:
            {
                var categories = TrendParsers.ParseOwaspIndex(body);
                var baseUrl = source.Url[..(source.Url.LastIndexOf('/') + 1)];
                var total = 0;
                foreach (var (id, title, file) in categories)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var categoryBody = await fetcher.GetStringAsync(baseUrl + file, cancellationToken).ConfigureAwait(false);
                    var cwes = TrendParsers.ParseOwaspCategory(categoryBody);
                    total += cwes.Count;
                    fetch.Signals.Add(new TrendSignal
                    {
                        SourceCode = source.Code,
                        Key = id,
                        Title = title,
                        Value = cwes.Count,
                        Rank = int.TryParse(id.AsSpan(1, 2), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : 0,
                        Detail = string.Join(' ', cwes.Select(c => c.Cwe)),
                        Url = source.HomeUrl,
                    });
                }

                if (categories.Count == 0)
                {
                    throw new FormatException("OWASP Top 10 の一覧を読み取れませんでした（書式が変わった可能性があります）。");
                }

                fetch.Summary = $"OWASP Top 10: {categories.Count} 分類・対応 CWE 計 {total} 件（{categories[0].Id} {categories[0].Name}）{changedText}";
                break;
            }

            case TrendSourceKind.DotNetSecurityRules:
            {
                var rules = TrendParsers.ParseSecurityRules(body);
                if (rules.Count == 0)
                {
                    throw new FormatException("ルールの表を読み取れませんでした（書式が変わった可能性があります）。");
                }

                fetch.Signals.AddRange(rules.Select(r => new TrendSignal
                {
                    SourceCode = source.Code,
                    Key = r.Id,
                    Title = r.Title,
                    Detail = r.Description,
                    Url = r.Url,
                }));
                fetch.Summary = $"Microsoft のセキュリティ規則 {rules.Count} 件（{rules[0].Id}〜{rules[^1].Id}）{changedText}";
                break;
            }

            case TrendSourceKind.DotNetReleases:
            {
                var releases = TrendParsers.ParseDotNetReleases(body);
                fetch.Signals.AddRange(releases.Select(r => new TrendSignal
                {
                    SourceCode = source.Code,
                    Key = r.Channel,
                    Title = $".NET {r.Channel}（最新 {r.Latest}）",
                    Value = r.Security ? 1 : 0,
                    Detail = $"{r.Phase}|{r.Eol:yyyy-MM-dd}",
                    Url = source.HomeUrl,
                }));
                var near = releases.Where(r => r.Eol is not null && r.Eol >= Today).OrderBy(r => r.Eol).FirstOrDefault();
                fetch.Summary = $".NET {releases.Count} チャネル。次にサポートが終わるのは .NET {near.Channel}（{near.Eol:yyyy-MM-dd}）{changedText}";
                break;
            }

            case TrendSourceKind.NuGetVulnerabilities:
            {
                var pages = NuGetVulnerabilityFeed.ParseIndex(body);
                var entries = new List<VulnerabilityEntry>();
                foreach (var (_, url) in pages)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var page = await fetcher.GetStringAsync(url, cancellationToken).ConfigureAwait(false);
                    entries.AddRange(NuGetVulnerabilityFeed.ParsePage(page));
                }

                if (entries.Count == 0)
                {
                    throw new FormatException("脆弱性フィードが空でした。");
                }

                // フィードは検証に使う「データ」なので、ルールの見直し案ではなくここで保存する
                _trends.ReplaceVulnerabilityFeed(entries);
                var packages = entries.Select(e => e.PackageId).Distinct(StringComparer.OrdinalIgnoreCase).Count();
                fetch.Signals.Add(new TrendSignal
                {
                    SourceCode = source.Code,
                    Key = "summary",
                    Title = "NuGet 既知の脆弱性",
                    Value = entries.Count,
                    Detail = $"{packages} パッケージ・{entries.Count} 件（緊急 {entries.Count(e => e.Severity >= 3)} / 高 {entries.Count(e => e.Severity == 2)}）",
                    Url = source.HomeUrl,
                });
                fetch.Summary = $"NuGet の脆弱性 {packages} パッケージ・{entries.Count} 件を保存しました {changedText}";
                break;
            }

            case TrendSourceKind.AiCodeGuidance:
            {
                var headings = TrendParsers.ParseHeadings(body);
                fetch.Signals.AddRange(headings.Take(80).Select((h, i) => new TrendSignal
                {
                    SourceCode = source.Code,
                    Key = "h" + (i + 1).ToString("000", CultureInfo.InvariantCulture),
                    Title = h,
                    Rank = i + 1,
                    Url = source.HomeUrl,
                }));

                if (fetch.Changed && source.LastFetchedAt is not null)
                {
                    fetch.Signals.Add(new TrendSignal
                    {
                        SourceCode = source.Code,
                        Key = "changed",
                        Title = "指針の本文が前回から変わりました",
                        Detail = $"見出し {headings.Count} 個。{source.HomeUrl} を開いて差分を確認してください。",
                        Url = source.HomeUrl,
                    });
                }

                fetch.Summary = $"OpenSSF の指針: 見出し {headings.Count} 個 {changedText}";
                break;
            }

            case TrendSourceKind.ProductLifecycle:
            {
                if (Platform is null)
                {
                    throw new InvalidOperationException("稼働環境のデータの取り込み先がありません。");
                }

                var lines = await Platform.Data.RefreshLifecycleAsync(fetcher, null, cancellationToken).ConfigureAwait(false);
                foreach (var product in Platform.Repository.ListProducts().Where(p => p.LifecycleSlug.Length > 0))
                {
                    var cycles = Platform.Repository.ListLifecycle(product.Code);
                    var newest = cycles.Where(c => c.ReleaseDate is not null).OrderByDescending(c => c.ReleaseDate).FirstOrDefault();
                    if (newest is null)
                    {
                        continue;
                    }

                    fetch.Signals.Add(new TrendSignal
                    {
                        SourceCode = source.Code,
                        Key = product.Code,
                        Title = $"{product.Name} の最新の版 {newest.Cycle}" + (newest.Latest.Length > 0 ? $"（最新 {newest.Latest}）" : string.Empty),
                        Value = cycles.Count,
                        Detail = newest.Latest.Length > 0 ? $"{newest.Cycle}|{newest.Latest}" : newest.Cycle,
                        Url = "https://endoflife.date/" + product.LifecycleSlug,
                    });
                }

                var failed = lines.Count(l => l.StartsWith('×'));
                fetch.Summary = $"{lines.Count - failed} 製品のサポート期限を保存しました" + (failed > 0 ? $"（失敗 {failed} 件: {string.Join(" / ", lines.Where(l => l.StartsWith('×')).Take(3))}）" : string.Empty);
                if (failed == lines.Count && lines.Count > 0)
                {
                    throw new HttpRequestException(fetch.Summary);
                }

                break;
            }

            case TrendSourceKind.NvdCve:
            {
                if (Platform is null)
                {
                    throw new InvalidOperationException("稼働環境のデータの取り込み先がありません。");
                }

                var lines = await Platform.Data.RefreshCvesAsync(fetcher, progressForLong, cancellationToken).ConfigureAwait(false);
                var states = Platform.Repository.ListCveFetchStates();
                foreach (var state in states)
                {
                    fetch.Signals.Add(new TrendSignal
                    {
                        SourceCode = source.Code,
                        Key = state.ProductCode,
                        Title = state.Status,
                        Value = state.Count,
                        Detail = state.LastFetchedAt?.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) ?? string.Empty,
                        Url = source.HomeUrl,
                    });
                }

                fetch.Summary = lines.Count == 0
                    ? "CVE を取り込む製品がありません（⑦ 稼働環境で製品を登録すると、その製品の CVE を取り込みます）"
                    : string.Join(" / ", lines.Select(l => l.StartsWith("✓ ", StringComparison.Ordinal) ? l[2..] : l));
                if (lines.Count > 0 && lines.All(l => l.StartsWith('×')))
                {
                    throw new HttpRequestException(fetch.Summary);
                }

                break;
            }

            case TrendSourceKind.CSharpLanguage:
            {
                var versions = LanguageParsers.ParseCSharpVersions(body);
                if (versions.Count == 0)
                {
                    throw new FormatException("C# の版の一覧を読み取れませんでした（書式が変わった可能性があります）。");
                }

                fetch.Signals.AddRange(versions.Take(30).Select((v, i) => new TrendSignal
                {
                    SourceCode = source.Code,
                    Key = "C# " + v.Version,
                    Title = v.Note,
                    Value = v.Features.Count,
                    Rank = i + 1,
                    Detail = string.Join("、", v.Features.Take(30)),
                    Url = source.HomeUrl,
                }));
                fetch.Summary = $"C# の最新は {versions[0].Version}（機能 {versions[0].Features.Count} 件）。同梱の解析器は C# {LanguageCatalog.Languages[0].ReviewedVersion} まで確認済み {changedText}";
                break;
            }

            case TrendSourceKind.DotNetObsoletions:
            {
                var items = LanguageParsers.ParseObsoletions(body);
                if (items.Count == 0)
                {
                    throw new FormatException("廃止 API の表を読み取れませんでした（書式が変わった可能性があります）。");
                }

                fetch.Signals.AddRange(items.Select(o => new TrendSignal
                {
                    SourceCode = source.Code,
                    Key = o.Id,
                    Title = o.Title,
                    Value = LanguageParsers.IsSecurityRelevant(o.Title) ? 1 : 0,
                    Url = $"https://learn.microsoft.com/dotnet/fundamentals/syslib-diagnostics/{o.Id.ToLowerInvariant()}",
                }));
                fetch.Summary = $".NET の廃止 API {items.Count} 件（うちセキュリティ関連 {items.Count(o => LanguageParsers.IsSecurityRelevant(o.Title))} 件、{items[0].Id}〜{items[^1].Id}）{changedText}";
                break;
            }

            default:
                throw new InvalidOperationException($"未対応の取得元の種類です: {source.Kind}");
        }
    }

    /// <summary>STEP 2: 選んだ見直し案をルールに反映する。反映した件数を返す。</summary>
    public int Apply(IEnumerable<int> proposalIds, string changedBy)
    {
        var ids = proposalIds.ToHashSet();
        var proposals = _trends.ListProposals(pendingOnly: true).Where(p => ids.Contains(p.ProposalId)).ToList();
        var applied = 0;
        foreach (var proposal in proposals)
        {
            ApplyOne(proposal, changedBy);
            applied++;
        }

        return applied;
    }

    private void ApplyOne(RuleProposal proposal, string changedBy)
    {
        var reason = $"トレンドの反映（{proposal.SourceCode}）: {proposal.Title}";
        var database = _rules;

        switch (proposal.Kind)
        {
            case ProposalKind.UpdateFrameworkSupport:
                database.SaveSetting("framework.support_table", proposal.Payload);
                database.SaveSetting("framework.support_source", $".NET のリリース情報（{DateTime.Now:yyyy-MM-dd HH:mm} 取り込み）");
                break;

            case ProposalKind.AddBuildRule:
            {
                using var document = JsonDocument.Parse(proposal.Payload);
                var root = document.RootElement;
                var id = root.GetProperty("id").GetString() ?? string.Empty;
                var title = root.GetProperty("title").GetString() ?? string.Empty;
                var url = root.GetProperty("url").GetString() ?? string.Empty;
                var description = root.TryGetProperty("description", out var d) ? d.GetString() ?? string.Empty : string.Empty;
                var severity = proposal.ProposedSeverity ?? Severity.Medium;
                database.SaveRule(new RuleDefinition
                {
                    RuleId = proposal.RuleId,
                    Title = $"[ビルド] {title}（{id}）",
                    Category = "公式ルール",
                    CaRule = id,
                    Detector = DetectorKind.BuildDiagnostic,
                    Pattern = $"^{id}$",
                    Severity = severity,
                    BaseSeverity = severity,
                    Message = $"Microsoft のコード分析ルール {id}: {title}",
                    Rationale = description.Length == 0 ? "Microsoft 公式のセキュリティ規則です。" : description,
                    FixGuidance = "Microsoft Learn の該当ルールの「違反の修正方法」に従って修正します。",
                    AiInstruction = $"コード分析の警告 {id}（{title}）の箇所を、Microsoft Learn（{url}）の「How to fix violations」に従って修正してください。警告を抑止（#pragma / SuppressMessage / NoWarn）して消さないこと。",
                    ReferenceUrl = url,
                    Origin = "trend",
                    Enabled = true,
                }, "add", reason, changedBy);
                break;
            }

            case ProposalKind.ReviewLanguageSupport:
            {
                // 「この版まで確認した」記録。次からは同じ案を出さない
                var parts = proposal.Payload.Split('|');
                if (parts.Length == 2)
                {
                    database.SaveSetting(LanguageCatalog.SettingKey(parts[0]), parts[1], $"{parts[0]} の確認済みの版（{changedBy} が {DateTime.Now:yyyy-MM-dd} に確認）");
                }

                break;
            }

            case ProposalKind.UpdateRulePattern:
            {
                var rule = database.GetRule(proposal.RuleId) ?? throw new InvalidOperationException($"ルール {proposal.RuleId} がありません。");
                _ = RuleEngine.CreateRegex(proposal.Payload);
                rule.Pattern = proposal.Payload;
                database.SaveRule(rule, "pattern", reason, changedBy);
                break;
            }

            default:
            {
                if (proposal.RuleId.Length == 0)
                {
                    // 指針の更新の知らせなど、ルールを変えない案は「確認した」記録だけ残す
                    break;
                }

                var rule = database.GetRule(proposal.RuleId) ?? throw new InvalidOperationException($"ルール {proposal.RuleId} がありません。");
                switch (proposal.Kind)
                {
                    case ProposalKind.AdjustSeverity:
                        rule.Severity = proposal.ProposedSeverity ?? rule.Severity;
                        break;
                    case ProposalKind.UpdateTrendNote:
                        rule.TrendNote = proposal.Payload;
                        break;
                    case ProposalKind.UpdateClassification:
                        rule.Owasp = proposal.Payload;
                        break;
                }

                database.SaveRule(rule, proposal.Kind.ToString(), reason, changedBy);
                break;
            }
        }

        _trends.MarkApplied(proposal.ProposalId);
    }

    public static FrameworkSupportTable LoadFrameworks(IReadOnlyDictionary<string, string> settings)
    {
        settings.TryGetValue("framework.support_table", out var json);
        settings.TryGetValue("framework.support_source", out var source);
        return FrameworkSupportTable.FromJson(json, source ?? "同梱の既定値", null);
    }

    public static TrendCriteria LoadCriteria(IReadOnlyDictionary<string, string> settings) => new()
    {
        KevRankLimit = GetInt(settings, "trend.kev_rank_limit", 15),
        Top25RankLimit = GetInt(settings, "trend.top25_rank_limit", 10),
    };

    public static int GetInt(IReadOnlyDictionary<string, string> settings, string key, int fallback) =>
        settings.TryGetValue(key, out var text) && int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value)
            ? value
            : fallback;
}
