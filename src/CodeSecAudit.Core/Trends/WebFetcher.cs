using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;

namespace CodeSecAudit.Core.Trends;

/// <summary>Web からの取得。テストで差し替えられるように切り出してある。</summary>
public interface IWebFetcher
{
    Task<string> GetStringAsync(string url, CancellationToken cancellationToken = default);

    Task<string> PostJsonAsync(string url, string json, CancellationToken cancellationToken = default);

    /// <summary>本文を読まずに状態コードだけを知りたいとき（パッケージが存在するか など）。通信できなければ null。</summary>
    Task<int?> GetStatusAsync(string url, CancellationToken cancellationToken = default);
}

/// <summary>
/// HTTPS 専用の取得役。
/// ・http:// は受け付けない（取得元の差し替え・改ざんを防ぐため。取得元を登録するときも同じ検査をする）
/// ・gzip / brotli を自動で展開する（NuGet の脆弱性フィードは gzip で返ってくる）
/// ・何者かを User-Agent で名乗る
/// </summary>
public sealed class HttpWebFetcher : IWebFetcher, IDisposable
{
    private readonly HttpClient _client;

    public HttpWebFetcher(int timeoutSeconds = 60)
    {
        var handler = new HttpClientHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            AllowAutoRedirect = true,
            MaxAutomaticRedirections = 5,

            // 失効した証明書のサーバーには繋がない（CA5399）
            CheckCertificateRevocationList = true,
        };

        _client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(Math.Clamp(timeoutSeconds, 5, 600)),
        };
        _client.DefaultRequestHeaders.UserAgent.ParseAdd("CodeSecAudit/1.0 (+security-trend-updater)");
        _client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("*/*"));
    }

    public async Task<string> GetStringAsync(string url, CancellationToken cancellationToken = default)
    {
        EnsureHttps(url);
        using var response = await _client.GetAsync(url, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        EnsureHttps(response.RequestMessage?.RequestUri?.ToString() ?? url);
        return await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<string> PostJsonAsync(string url, string json, CancellationToken cancellationToken = default)
    {
        EnsureHttps(url);
        using var content = new StringContent(json, Encoding.UTF8, "application/json");
        using var response = await _client.PostAsync(url, content, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<int?> GetStatusAsync(string url, CancellationToken cancellationToken = default)
    {
        EnsureHttps(url);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);
            return (int)response.StatusCode;
        }
        catch (HttpRequestException)
        {
            return null;
        }
        catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }
    }

    public void Dispose() => _client.Dispose();

    public static void EnsureHttps(string url)
    {
        if (!IsHttps(url))
        {
            throw new InvalidOperationException($"HTTPS 以外の取得先は使えません: {url}");
        }
    }

    public static bool IsHttps(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps;

    /// <summary>取得した本文の指紋。前回と同じなら内容は変わっていない。</summary>
    public static string ComputeHash(string content) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(content ?? string.Empty))).ToLowerInvariant();
}
