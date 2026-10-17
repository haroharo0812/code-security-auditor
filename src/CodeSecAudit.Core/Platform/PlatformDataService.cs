using System.Globalization;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Repositories;
using CodeSecAudit.Core.Trends;

namespace CodeSecAudit.Core.Platform;

/// <summary>
/// 稼働環境のデータ（サポート期限・CVE）の取り込み。
///
/// サポート期限: endoflife.date の製品ごとの API を取得して丸ごと入れ替える。
///
/// CVE: NVD CVE API 2.0 から、製品の CPE ごとに取り込む。
///   ・初回（または前回の全件取得から 30 日以上たったとき）… 全件（件数の多い OS は直近 CveWindowDays 日に公開されたものだけ）
///   ・2 回目以降 … 前回の取得以降に更新された CVE だけ（lastModStartDate / lastModEndDate。NVD は 1 回の期間を 120 日までに制限）
///   ・NVD の制限（API キーなしは 30 秒に 5 回、キーありは 30 秒に 50 回）を守って間を空ける
///   ・API キーは環境変数 NVD_API_KEY から読む（DB や設定ファイルには保存しない）
/// </summary>
public sealed class PlatformDataService
{
    public const string NvdBase = "https://services.nvd.nist.gov/rest/json/cves/2.0";
    public const string LifecycleBase = "https://endoflife.date/api/v1/products/";
    public const int NvdPageSize = 2000;
    public const int NvdMaxRangeDays = 120;
    public const int FullRefreshDays = 30;

    private readonly EnvironmentRepository _environment;

    public PlatformDataService(EnvironmentRepository environment)
    {
        _environment = environment;
    }

    /// <summary>リクエストの間隔を空ける処理（テストでは待たないものに差し替える）。</summary>
    public Func<TimeSpan, CancellationToken, Task> Delay { get; set; } = (span, token) => Task.Delay(span, token);

    public Func<DateTime> Now { get; set; } = () => DateTime.UtcNow;

    /// <summary>NVD の API キー（環境変数 NVD_API_KEY）。無ければ null。</summary>
    public string? ApiKey { get; set; } = System.Environment.GetEnvironmentVariable("NVD_API_KEY");

    private TimeSpan RequestInterval => ApiKey is { Length: > 0 } ? TimeSpan.FromSeconds(0.7) : TimeSpan.FromSeconds(6.5);

    /// <summary>サポート期限を全製品分取り込む。製品ごとの結果の文を返す。</summary>
    public async Task<List<string>> RefreshLifecycleAsync(IWebFetcher fetcher, IProgress<string>? progress, CancellationToken cancellationToken)
    {
        var lines = new List<string>();
        foreach (var product in _environment.ListProducts().Where(p => p.LifecycleSlug.Length > 0))
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var body = await fetcher.GetStringAsync(LifecycleBase + Uri.EscapeDataString(product.LifecycleSlug), cancellationToken).ConfigureAwait(false);
                var cycles = PlatformParsers.ParseLifecycle(body, product.Code);
                if (cycles.Count == 0)
                {
                    lines.Add($"× {product.Name}: サポート期限を読み取れませんでした");
                    continue;
                }

                _environment.ReplaceLifecycle(product.Code, cycles, DateTime.Now);
                var current = cycles.Where(c => !c.EolReached).OrderByDescending(c => c.ReleaseDate).FirstOrDefault();
                lines.Add($"✓ {product.Name}: {cycles.Count} サイクル（最新 {current?.Cycle ?? cycles[0].Cycle}）");
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }

                lines.Add($"× {product.Name}: {ex.Message}");
            }

            progress?.Report(lines[^1]);
        }

        return lines;
    }

    /// <summary>CVE を取り込む（CveEnabled の製品だけ。onlyProduct を指定するとその製品だけ）。</summary>
    public async Task<List<string>> RefreshCvesAsync(IWebFetcher fetcher, IProgress<string>? progress, CancellationToken cancellationToken,
        string? onlyProduct = null)
    {
        var lines = new List<string>();
        var states = _environment.ListCveFetchStates().ToDictionary(s => s.ProductCode, StringComparer.OrdinalIgnoreCase);
        var products = _environment.ListProducts()
            .Where(p => p.CpeMatch.Length > 0 && (onlyProduct is null ? p.CveEnabled : string.Equals(p.Code, onlyProduct, StringComparison.OrdinalIgnoreCase)))
            .ToList();
        var first = true;

        foreach (var product in products)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var now = Now();
            states.TryGetValue(product.Code, out var state);
            var full = state.FullFetchedAt is null || state.LastFetchedAt is null
                       || (now - state.FullFetchedAt.Value).TotalDays >= FullRefreshDays
                       || (now - state.LastFetchedAt.Value).TotalDays >= NvdMaxRangeDays - 1;
            var prefixes = product.CpeMatch.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            var queried = PrefixesToQuery(product, prefixes);
            var collected = new List<CveRecord>();
            try
            {
                foreach (var prefix in queried)
                {
                    foreach (var window in Windows(full, product, state.LastFetchedAt, now))
                    {
                        var start = 0;
                        while (true)
                        {
                            if (!first)
                            {
                                await Delay(RequestInterval, cancellationToken).ConfigureAwait(false);
                            }

                            first = false;
                            var url = BuildUrl(prefix, window, start);
                            var body = await GetNvdAsync(fetcher, url, cancellationToken).ConfigureAwait(false);
                            var page = PlatformParsers.ParseNvd(body, product.Code, prefixes);
                            collected.AddRange(page.Cves);
                            start += Math.Max(page.ResultsPerPage, page.Cves.Count);
                            if (page.Cves.Count == 0 || start >= page.TotalResults)
                            {
                                break;
                            }
                        }
                    }
                }

                // 同じ CVE が複数の CPE に出るときは、範囲を合わせて 1 件にする
                var merged = collected.GroupBy(c => c.CveId).Select(g =>
                {
                    var head = g.OrderByDescending(c => c.LastModified).First();
                    head.Ranges = g.SelectMany(c => c.Ranges).DistinctBy(r => (r.Criteria, r.StartIncluding, r.StartExcluding, r.EndIncluding, r.EndExcluding)).ToList();
                    return head;
                }).ToList();
                _environment.UpsertCves(product.Code, merged);
                var scope = queried.Count < prefixes.Length
                    ? $"（{string.Join("・", queried.Select(q => ProductVersion.SplitCpe(q).ElementAtOrDefault(4)))}）"
                    : string.Empty;
                var message = $"{product.Name}{scope}: {(full ? "全件" : "差分")}取り込み {merged.Count} 件";
                _environment.SaveCveFetchState(product.Code, full, now, message);
                lines.Add("✓ " + message);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }

                var message = $"{product.Name}: 取り込みに失敗しました（{ex.Message}）";
                _environment.SaveCveFetchState(product.Code, false, state.LastFetchedAt ?? now, message);
                lines.Add("× " + message);
            }

            progress?.Report(lines[^1]);
        }

        return lines;
    }

    /// <summary>
    /// 問い合わせる CPE。版ごとに CPE が分かれている製品（Windows・SQL Server）は、登録された稼働環境のサイクルに当たるものだけにする
    /// （Windows の全版を 1 年分取ると応答が非常に大きくなるため）。サイクルが分からない登録があるときや、登録が無いときはすべて。
    /// </summary>
    internal List<string> PrefixesToQuery(PlatformProduct product, IReadOnlyList<string> prefixes)
    {
        var items = _environment.ListProfiles().SelectMany(p => p.Items)
            .Where(i => string.Equals(i.ProductCode, product.Code, StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (items.Count == 0 || prefixes.Count <= 1)
        {
            return prefixes.ToList();
        }

        var cycles = _environment.ListLifecycle(product.Code);
        var resolved = items.Select(i => EnvironmentChecker.ResolveCycle(product.Code, i, cycles)).ToList();
        if (resolved.Any(c => c.Length == 0))
        {
            return prefixes.ToList();
        }

        var selected = prefixes.Where(p => resolved.Any(c => EnvironmentChecker.PrefixFitsCycle(p, c))).ToList();
        return selected.Count > 0 ? selected : prefixes.ToList();
    }

    /// <summary>NVD の待ち時間（空の応答・タイムアウトのときに 1 回だけやり直す前に待つ）。</summary>
    public static readonly TimeSpan NvdRetryDelay = TimeSpan.FromSeconds(30);

    /// <summary>
    /// NVD から 1 ページ取る。大きな問い合わせでは空の応答やタイムアウトが返ることがあるため、30 秒待って 1 回だけやり直す。
    /// API キーは要求ヘッダー apiKey で渡す（URL には入れない）。
    /// </summary>
    private async Task<string> GetNvdAsync(IWebFetcher fetcher, string url, CancellationToken cancellationToken)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                var body = ApiKey is { Length: > 0 } key
                    ? await fetcher.GetStringAsync(url, new Dictionary<string, string> { ["apiKey"] = key }, cancellationToken).ConfigureAwait(false)
                    : await fetcher.GetStringAsync(url, cancellationToken).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(body))
                {
                    return body;
                }

                if (attempt >= 2)
                {
                    throw new HttpRequestException("NVD から空の応答が返りました（時間をおいて取り込み直してください）。");
                }
            }
            catch (Exception ex) when (attempt < 2 && !cancellationToken.IsCancellationRequested
                                       && ex is TaskCanceledException or HttpRequestException { StatusCode: null or >= System.Net.HttpStatusCode.InternalServerError })
            {
                // タイムアウト・接続断・5xx はやり直す（404 などの要求の誤りはやり直さない）
            }

            await Delay(NvdRetryDelay, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>取り込む期間の区切り。null は期間を指定しない（全件）。</summary>
    internal static IEnumerable<(string Field, DateTime Start, DateTime End)?> Windows(bool full, PlatformProduct product, DateTime? lastFetched, DateTime now)
    {
        if (!full && lastFetched is not null)
        {
            // 前回の取得の 1 日前から（取りこぼし防止）今まで
            yield return ("lastMod", lastFetched.Value.AddDays(-1), now);
            yield break;
        }

        if (product.CveWindowDays <= 0)
        {
            yield return null;
            yield break;
        }

        var end = now;
        var from = now.AddDays(-product.CveWindowDays);
        while (end > from)
        {
            var start = end.AddDays(-NvdMaxRangeDays) < from ? from : end.AddDays(-NvdMaxRangeDays);
            yield return ("pub", start, end);
            end = start;
        }
    }

    internal static string BuildUrl(string cpePrefix, (string Field, DateTime Start, DateTime End)? window, int startIndex)
    {
        var url = $"{NvdBase}?virtualMatchString={Uri.EscapeDataString(cpePrefix)}&resultsPerPage={NvdPageSize}&startIndex={startIndex}&noRejected";
        if (window is { } w)
        {
            url += $"&{w.Field}StartDate={Uri.EscapeDataString(NvdDate(w.Start))}&{w.Field}EndDate={Uri.EscapeDataString(NvdDate(w.End))}";
        }

        return url;
    }

    /// <summary>NVD の日時の書式（UTC の ISO 8601、ミリ秒まで）。</summary>
    internal static string NvdDate(DateTime value) =>
        value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
}
