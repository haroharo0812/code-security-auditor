using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;

namespace CodeSecAudit.Core.Trends;

/// <summary>Web からの取得。テストで差し替えられるように切り出してある。</summary>
public interface IWebFetcher
{
    Task<string> GetStringAsync(string url, CancellationToken cancellationToken = default);

    /// <summary>ヘッダー付きの取得（NVD の API キーなど）。既定では付けずに取得する。</summary>
    Task<string> GetStringAsync(string url, IReadOnlyDictionary<string, string> headers, CancellationToken cancellationToken = default) =>
        GetStringAsync(url, cancellationToken);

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

    public HttpWebFetcher(int timeoutSeconds = 180)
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
        EnsureSuccess(response);
        EnsureHttps(response.RequestMessage?.RequestUri?.ToString() ?? url);
        return await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<string> GetStringAsync(string url, IReadOnlyDictionary<string, string> headers, CancellationToken cancellationToken = default)
    {
        EnsureHttps(url);
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        foreach (var (name, value) in headers)
        {
            request.Headers.TryAddWithoutValidation(name, value);
        }

        using var response = await _client.SendAsync(request, cancellationToken).ConfigureAwait(false);
        EnsureSuccess(response);
        EnsureHttps(response.RequestMessage?.RequestUri?.ToString() ?? url);
        return await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// 失敗の応答を例外にする。NVD は誤りを本文が空の 404 で返し、理由を応答ヘッダー message に入れるので、その文を例外に含める。
    /// </summary>
    private static void EnsureSuccess(HttpResponseMessage response)
    {
        if (response.IsSuccessStatusCode)
        {
            return;
        }

        var reason = response.Headers.TryGetValues("message", out var values) ? string.Join(" ", values) : response.ReasonPhrase ?? string.Empty;
        throw new HttpRequestException($"{(int)response.StatusCode} {reason}".Trim(), null, response.StatusCode);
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
