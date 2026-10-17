using CodeSecAudit.Core.Analysis;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Platform;
using CodeSecAudit.Core.Repositories;
using CodeSecAudit.Core.Trends;

namespace CodeSecAudit.Core.Services;

/// <summary>⑦ 稼働環境（OS・DB・.NET）の登録・確認ポイント・データの取り込み。</summary>
public sealed class EnvironmentService
{
    private readonly EnvironmentRepository _environment;
    private readonly Func<IWebFetcher> _fetcherFactory;

    public EnvironmentService(EnvironmentRepository environment, Func<IWebFetcher> fetcherFactory)
    {
        _environment = environment;
        _fetcherFactory = fetcherFactory;
        Data = new PlatformDataService(environment);
    }

    public PlatformDataService Data { get; }

    public EnvironmentRepository Repository => _environment;

    /// <summary>検査に使う材料を DB から読む（CVE は製品ごとに必要になったときだけ読む）。</summary>
    public EnvironmentData LoadData(string targetName)
    {
        var cache = new Dictionary<string, List<CveRecord>>(StringComparer.OrdinalIgnoreCase);
        return new EnvironmentData
        {
            Products = _environment.ListProducts().ToDictionary(p => p.Code, StringComparer.OrdinalIgnoreCase),
            Lifecycle = _environment.ListLifecycle().GroupBy(c => c.ProductCode)
                .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase),
            CvesOf = code =>
            {
                if (!cache.TryGetValue(code, out var list))
                {
                    list = _environment.ListCves(code);
                    cache[code] = list;
                }

                return list;
            },
            CveFetchedAt = _environment.ListCveFetchStates().Where(s => s.LastFetchedAt is not null)
                .ToDictionary(s => s.ProductCode, s => s.LastFetchedAt!.Value, StringComparer.OrdinalIgnoreCase),
            Checkpoints = _environment.ListCheckpoints(),
            Results = _environment.ListCheckpointResults(targetName),
        };
    }

    public EnvironmentProfile? GetProfile(string targetName) => _environment.GetProfile(targetName);

    public void SaveProfile(EnvironmentProfile profile) => _environment.SaveProfile(profile);

    /// <summary>プロファイルの製品で CVE の取り込みを有効にする（使っている製品だけ取り込むため）。</summary>
    public void EnableCveFor(EnvironmentProfile profile)
    {
        var products = _environment.ListProducts().ToDictionary(p => p.Code, StringComparer.OrdinalIgnoreCase);
        foreach (var item in profile.Items)
        {
            if (products.TryGetValue(item.ProductCode, out var product) && product.CpeMatch.Length > 0 && !product.CveEnabled)
            {
                _environment.SetCveEnabled(product.Code, true);
            }
        }
    }

    public void SaveCheckpointResult(string targetName, string code, CheckpointStatus status, string note, string by) =>
        _environment.SaveCheckpointResult(new CheckpointResult
        {
            TargetName = targetName,
            CheckpointCode = code,
            Status = status,
            Note = note,
            CheckedBy = by,
        });

    /// <summary>フォルダーのソースから、使っているデータベース製品を見つける。</summary>
    public static List<DetectedDatabase> Detect(string folder)
    {
        var files = SourceScanner.Scan(folder, new ScanOptions());
        return DatabaseDetector.Detect(files);
    }

    /// <summary>1 製品の CVE を今すぐ取り込む（⑦ のボタン）。</summary>
    public async Task<List<string>> RefreshCvesAsync(string? productCode, IProgress<string>? progress, CancellationToken cancellationToken)
    {
        var fetcher = _fetcherFactory();
        try
        {
            return await Data.RefreshCvesAsync(fetcher, progress, cancellationToken, productCode).ConfigureAwait(false);
        }
        finally
        {
            (fetcher as IDisposable)?.Dispose();
        }
    }
}
