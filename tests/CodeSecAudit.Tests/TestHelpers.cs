using CodeSecAudit.Core.Analysis;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Rules;
using CodeSecAudit.Core.Trends;

namespace CodeSecAudit.Tests;

/// <summary>テストで共通に使う道具。</summary>
internal static class TestHelpers
{
    public static readonly DateTime Today = new(2026, 10, 17);

    public static SourceFile File(string relativePath, string text) => new()
    {
        RelativePath = relativePath,
        FullPath = relativePath,
        Kind = SourceScanner.Classify(relativePath),
        Text = text,
        LineCount = text.Split('\n').Length,
        IsTest = SourceScanner.IsTestPath(relativePath),
        IsGenerated = SourceScanner.IsGenerated(relativePath),
    };

    public static AnalysisContext Context(params SourceFile[] files) =>
        new("C:\\target", files, new AuditSettings { Today = Today }, FrameworkSupportTable.CreateDefault());

    /// <summary>同梱のルール 1 本を取り出す（テストで書き換えても同梱側に影響しないよう複製する）。</summary>
    public static RuleDefinition Rule(string ruleId) =>
        BuiltInCatalog.Rules.Single(r => r.RuleId == ruleId).Clone();

    /// <summary>ルール 1 本を、ファイル 1 つに当てた結果。</summary>
    public static List<Finding> Run(string ruleId, string relativePath, string text) =>
        new RuleEngine().RunRule(Rule(ruleId), Context(File(relativePath, text))).ToList();

    public static string RepositoryRoot
    {
        get
        {
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            while (directory is not null && !System.IO.File.Exists(Path.Combine(directory.FullName, "CodeSecAudit.sln")))
            {
                directory = directory.Parent;
            }

            return directory?.FullName ?? throw new InvalidOperationException("リポジトリのルートが見つかりません。");
        }
    }

    /// <summary>テストのソースに本物そっくりのトークンを書かないよう、実行時に組み立てる（リポジトリの秘密検知にかからないため）。</summary>
    public static string FakeGitHubToken() => "gh" + "p_" + new string('A', 20) + "0123456789abcdef";

    public static string FakeAwsKey() => "AK" + "IA" + "ABCDEFGHIJ234567";

    public static string FakePrivateKeyHeader() => "-----BEGIN " + "RSA PRIVATE KEY-----";
}

/// <summary>
/// 通信しない取得役。URL ごとに用意した本文を返す（テストのデータは実物の書式に合わせて小さくしたもの）。
/// 登録の無い URL は 404 として扱う。
/// </summary>
internal sealed class FakeWebFetcher : IWebFetcher
{
    private readonly Dictionary<string, string> _responses = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _status = new(StringComparer.OrdinalIgnoreCase);

    public List<string> Requested { get; } = new();

    public FakeWebFetcher Add(string url, string body)
    {
        _responses[url] = body;
        return this;
    }

    public FakeWebFetcher Status(string url, int status)
    {
        _status[url] = status;
        return this;
    }

    public Task<string> GetStringAsync(string url, CancellationToken cancellationToken = default)
    {
        HttpWebFetcher.EnsureHttps(url);
        Requested.Add(url);
        return _responses.TryGetValue(url, out var body)
            ? Task.FromResult(body)
            : throw new HttpRequestException($"404: {url}", null, System.Net.HttpStatusCode.NotFound);
    }

    public Task<string> PostJsonAsync(string url, string json, CancellationToken cancellationToken = default) =>
        GetStringAsync(url, cancellationToken);

    public Task<int?> GetStatusAsync(string url, CancellationToken cancellationToken = default)
    {
        Requested.Add(url);
        if (_status.TryGetValue(url, out var status))
        {
            return Task.FromResult<int?>(status);
        }

        return Task.FromResult<int?>(_responses.ContainsKey(url) ? 200 : 404);
    }

    /// <summary>トレンドの全取得元を、小さな本物の書式のデータで用意したもの。</summary>
    public static FakeWebFetcher WithTrendData()
    {
        var fetcher = new FakeWebFetcher();
        foreach (var (url, body) in TrendFixtures.All)
        {
            fetcher.Add(url, body);
        }

        return fetcher;
    }
}
