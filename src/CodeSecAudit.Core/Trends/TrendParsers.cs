using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace CodeSecAudit.Core.Trends;

/// <summary>CISA KEV を集計した結果。</summary>
public sealed class KevSummary
{
    public string CatalogVersion { get; set; } = string.Empty;
    public int TotalCount { get; set; }
    public int RecentCount { get; set; }
    public int RecentWithoutCwe { get; set; }
    public DateTime WindowStart { get; set; }

    /// <summary>直近の期間に追加された項目の CWE ごとの件数（多い順）。</summary>
    public List<(string Cwe, int Count, int Ransomware)> RecentCwes { get; } = new();
}

/// <summary>
/// 取得元ごとの解析。どれも「文字列 → 結果」の純粋な関数にして、通信なしでテストできるようにしている。
/// 書式の根拠は docs/事前調査メモ.md（2026-10-17 に実物を取得して確認）。
/// </summary>
public static partial class TrendParsers
{
    /// <summary>
    /// CISA KEV（known_exploited_vulnerabilities.json）を読み、直近 windowDays 日に追加された項目の CWE を数える。
    /// cwes は必須項目ではなく空配列のこともあるので、その件数も数えておく。
    /// </summary>
    public static KevSummary ParseKev(string json, DateTime today, int windowDays = 365)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        var summary = new KevSummary
        {
            CatalogVersion = root.TryGetProperty("catalogVersion", out var version) ? version.GetString() ?? string.Empty : string.Empty,
            WindowStart = today.Date.AddDays(-windowDays),
        };

        var counts = new Dictionary<string, (int Count, int Ransomware)>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in root.GetProperty("vulnerabilities").EnumerateArray())
        {
            summary.TotalCount++;
            if (!item.TryGetProperty("dateAdded", out var added)
                || !DateTime.TryParseExact(added.GetString(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date)
                || date < summary.WindowStart)
            {
                continue;
            }

            summary.RecentCount++;
            var ransomware = item.TryGetProperty("knownRansomwareCampaignUse", out var r)
                             && string.Equals(r.GetString(), "Known", StringComparison.OrdinalIgnoreCase);
            var any = false;
            if (item.TryGetProperty("cwes", out var cwes) && cwes.ValueKind == JsonValueKind.Array)
            {
                foreach (var cwe in cwes.EnumerateArray())
                {
                    var id = cwe.GetString();
                    if (string.IsNullOrWhiteSpace(id) || !id.StartsWith("CWE-", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    any = true;
                    counts.TryGetValue(id, out var current);
                    counts[id] = (current.Count + 1, current.Ransomware + (ransomware ? 1 : 0));
                }
            }

            if (!any)
            {
                summary.RecentWithoutCwe++;
            }
        }

        summary.RecentCwes.AddRange(counts
            .OrderByDescending(p => p.Value.Count)
            .ThenBy(p => CweNumber(p.Key))
            .Select(p => (p.Key.ToUpperInvariant(), p.Value.Count, p.Value.Ransomware)));
        return summary;
    }

    /// <summary>CWE Top 25 のビュー（cwe-api.mitre.org/api/v1/cwe/view/{id}）。Members は順位順に並んでいる。</summary>
    public static (string ViewName, List<string> Cwes) ParseCweTop25(string json)
    {
        using var document = JsonDocument.Parse(json);
        var view = document.RootElement.GetProperty("Views")[0];
        var name = view.TryGetProperty("Name", out var n) ? n.GetString() ?? string.Empty : string.Empty;
        var list = new List<string>();
        foreach (var member in view.GetProperty("Members").EnumerateArray())
        {
            var id = member.GetProperty("CweID").GetString();
            if (!string.IsNullOrWhiteSpace(id))
            {
                list.Add("CWE-" + id.Trim());
            }
        }

        return (name, list);
    }

    [GeneratedRegex(@"^\d+\.\s*\[(?<id>A\d{2}):(?<year>\d{4})\s*-\s*(?<name>[^\]]+)\]\((?<file>[^)]+)\)", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex OwaspIndexLine();

    [GeneratedRegex(@"^\*\s?\[(?<cwe>CWE-\d+)\s+(?<name>[^\]]+)\]", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex OwaspCweLine();

    /// <summary>OWASP Top 10 の一覧（index.md）。「1. [A01:2025 - Broken Access Control](A01_2025-….md)」の形。</summary>
    public static List<(string Id, string Name, string File)> ParseOwaspIndex(string markdown) =>
        OwaspIndexLine().Matches(markdown)
            .Select(m => ($"{m.Groups["id"].Value}:{m.Groups["year"].Value}", m.Groups["name"].Value.Trim(), m.Groups["file"].Value.Trim()))
            .DistinctBy(x => x.Item1)
            .ToList();

    /// <summary>OWASP の各分類のページ末尾「List of Mapped CWEs」から CWE を読む。</summary>
    public static List<(string Cwe, string Name)> ParseOwaspCategory(string markdown)
    {
        var index = markdown.IndexOf("Mapped CWEs", StringComparison.OrdinalIgnoreCase);
        var body = index < 0 ? markdown : markdown[index..];
        return OwaspCweLine().Matches(body)
            .Select(m => (m.Groups["cwe"].Value.ToUpperInvariant(), m.Groups["name"].Value.Trim()))
            .DistinctBy(x => x.Item1)
            .ToList();
    }

    [GeneratedRegex(@"^\|\s*\[(?<id>CA\d{4}):\s*(?<title>[^\]]*)\]\((?<url>[^)]+)\)\s*\|(?<desc>.*)\|\s*$", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex CaRuleLine();

    /// <summary>Microsoft のセキュリティ系コード分析ルール一覧（security-warnings.md の表）。</summary>
    public static List<(string Id, string Title, string Url, string Description)> ParseSecurityRules(string markdown) =>
        CaRuleLine().Matches(markdown)
            .Select(m =>
            {
                var id = m.Groups["id"].Value.ToUpperInvariant();
                var url = "https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/" + id.ToLowerInvariant();
                return (id, m.Groups["title"].Value.Trim(), url, StripMarkdown(m.Groups["desc"].Value.Trim()));
            })
            .DistinctBy(x => x.id)
            .ToList();

    /// <summary>.NET のリリース情報（releases-index.json）。11.0 のように eol-date が無いチャネルもある。</summary>
    public static List<(string Channel, string Phase, DateTime? Eol, string Latest, bool Security)> ParseDotNetReleases(string json)
    {
        using var document = JsonDocument.Parse(json);
        var list = new List<(string, string, DateTime?, string, bool)>();
        foreach (var item in document.RootElement.GetProperty("releases-index").EnumerateArray())
        {
            var channel = item.GetProperty("channel-version").GetString() ?? string.Empty;
            var phase = item.TryGetProperty("support-phase", out var p) ? p.GetString() ?? string.Empty : string.Empty;
            DateTime? eol = null;
            if (item.TryGetProperty("eol-date", out var e) && e.ValueKind == JsonValueKind.String
                && DateTime.TryParseExact(e.GetString(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date))
            {
                eol = date;
            }

            var latest = item.TryGetProperty("latest-release", out var l) ? l.GetString() ?? string.Empty : string.Empty;
            var security = item.TryGetProperty("security", out var s) && s.ValueKind == JsonValueKind.True;
            list.Add((channel, phase, eol, latest, security));
        }

        return list;
    }

    [GeneratedRegex(@"^#{2,3}\s+(?<title>.+?)\s*$", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex MarkdownHeading();

    /// <summary>指針（OpenSSF など）の見出しを読む。中身の変化は本文のハッシュで見る。</summary>
    public static List<string> ParseHeadings(string markdown) =>
        MarkdownHeading().Matches(markdown).Select(m => StripMarkdown(m.Groups["title"].Value)).Where(t => t.Length > 0).ToList();

    private static string StripMarkdown(string text) =>
        Regex.Replace(Regex.Replace(text, @"\[([^\]]*)\]\([^)]*\)", "$1", RegexOptions.None, TimeSpan.FromSeconds(1)),
            @"[`*_]", string.Empty, RegexOptions.None, TimeSpan.FromSeconds(1)).Trim();

    public static int CweNumber(string cwe) =>
        int.TryParse(cwe.AsSpan(cwe.IndexOf('-') + 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : int.MaxValue;
}
