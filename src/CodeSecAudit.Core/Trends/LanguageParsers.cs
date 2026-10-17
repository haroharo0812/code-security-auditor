using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace CodeSecAudit.Core.Trends;

/// <summary>
/// 言語仕様・公式 API の一覧の解析（純粋関数）。
/// ・C# の言語バージョンの歴史（dotnet/csharplang の Language-Version-History.md）
/// ・.NET で廃止（Obsolete）になった API の一覧（dotnet/docs の obsoletions-overview.md の表）
/// ・CISA KEV の各項目（CVE と製品。CVE の「実際に悪用された」印に使う）
/// </summary>
public static partial class LanguageParsers
{
    [GeneratedRegex(@"^#{1,4}\s*C#\s*(?<version>\d+(?:\.\d+)?)\b(?<rest>[^\r\n]*?)\r?$", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex CSharpHeading();

    [GeneratedRegex(@"^\s*[-*]\s+(?:\[(?<name>[^\]]+)\]|(?<plain>[^:\r\n]+))", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex Bullet();

    /// <summary>C# の版と、その版で入った機能の名前（新しい版から順）。</summary>
    public static List<(string Version, string Note, List<string> Features)> ParseCSharpVersions(string markdown)
    {
        var headings = CSharpHeading().Matches(markdown).ToList();
        var list = new List<(string, string, List<string>)>();
        for (var i = 0; i < headings.Count; i++)
        {
            var start = headings[i].Index + headings[i].Length;
            var end = i + 1 < headings.Count ? headings[i + 1].Index : markdown.Length;
            var body = markdown[start..end];
            var features = Bullet().Matches(body)
                .Select(m => (m.Groups["name"].Success ? m.Groups["name"].Value : m.Groups["plain"].Value).Replace("`", string.Empty, StringComparison.Ordinal).Trim().Trim('*'))
                .Where(f => f.Length is > 1 and < 120)
                .Distinct()
                .ToList();
            var note = headings[i].Groups["rest"].Value.Trim().TrimStart('-', '–', '(', ' ').TrimEnd(')').Trim();
            list.Add((NormalizeVersion(headings[i].Groups["version"].Value), note, features));
        }

        return list
            .GroupBy(x => x.Item1)
            .Select(g => g.First())
            .OrderByDescending(x => VersionKey(x.Item1))
            .ToList();
    }

    [GeneratedRegex(@"\[(?<id>SYSLIB\d{4})\]\([^)]*\)\s*\|\s*(?:(?:Warning|Error)\s*\|\s*)?(?<title>[^|\r\n]+)", RegexOptions.CultureInvariant)]
    private static partial Regex ObsoletionRow();

    /// <summary>.NET の廃止 API（SYSLIB0001〜）。ID と説明。</summary>
    public static List<(string Id, string Title)> ParseObsoletions(string markdown) =>
        ObsoletionRow().Matches(markdown)
            .Select(m => (m.Groups["id"].Value.ToUpperInvariant(), StripMarkdown(m.Groups["title"].Value.Trim())))
            .DistinctBy(x => x.Item1)
            .OrderBy(x => x.Item1, StringComparer.Ordinal)
            .ToList();

    [GeneratedRegex(@"(?i)crypt|cipher|hash|md5|sha1|\bdes\b|tripledes|rc2|rijndael|x509|certificat|serializ|formatter|securestring|password|rfc2898|deriv|\bkey\b|\bdsa\b|\brsa\b|ecdsa|code access security|\bcas\b|tls|ssl|authenticat|protect|random|strongname|trust|insecure|\bsecurity\b|utf-?7|permission", RegexOptions.CultureInvariant)]
    private static partial Regex SecurityKeyword();

    /// <summary>セキュリティに関わる廃止か（暗号・証明書・シリアライズ・パスワード・鍵 など）。</summary>
    public static bool IsSecurityRelevant(string title) => SecurityKeyword().IsMatch(title);

    /// <summary>KEV の各項目（CVE・ベンダー・製品・追加日・ランサムウェアでの悪用）。</summary>
    public static List<(string CveId, string Vendor, string Product, DateTime? DateAdded, bool Ransomware)> ParseKevEntries(string json)
    {
        using var document = JsonDocument.Parse(json);
        var list = new List<(string, string, string, DateTime?, bool)>();
        if (!document.RootElement.TryGetProperty("vulnerabilities", out var items) || items.ValueKind != JsonValueKind.Array)
        {
            return list;
        }

        foreach (var item in items.EnumerateArray())
        {
            var id = item.TryGetProperty("cveID", out var v) ? v.GetString() ?? string.Empty : string.Empty;
            if (id.Length == 0)
            {
                continue;
            }

            DateTime? added = item.TryGetProperty("dateAdded", out var d)
                              && DateTime.TryParseExact(d.GetString(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date)
                ? date
                : null;
            list.Add((id,
                item.TryGetProperty("vendorProject", out var vendor) ? vendor.GetString() ?? string.Empty : string.Empty,
                item.TryGetProperty("product", out var product) ? product.GetString() ?? string.Empty : string.Empty,
                added,
                item.TryGetProperty("knownRansomwareCampaignUse", out var r) && string.Equals(r.GetString(), "Known", StringComparison.OrdinalIgnoreCase)));
        }

        return list;
    }

    /// <summary>"14" → "14.0"、"7.3" → "7.3"。</summary>
    public static string NormalizeVersion(string version) => version.Contains('.') ? version : version + ".0";

    public static decimal VersionKey(string version) =>
        decimal.TryParse(version, NumberStyles.Number, CultureInfo.InvariantCulture, out var value) ? value : 0;

    private static string StripMarkdown(string text)
    {
        // <xref:System.Security.Cryptography.Rfc2898DeriveBytes?displayProperty=...> → 型名を残す（暗号関連かの判定にも使う）
        var xref = Regex.Replace(text, @"<xref:(?<name>[^>?]+)(?:\?[^>]*)?>", m => m.Groups["name"].Value.Replace("*", string.Empty),
            RegexOptions.None, TimeSpan.FromSeconds(1));
        var links = Regex.Replace(xref, @"\[([^\]]*)\]\([^)]*\)", "$1", RegexOptions.None, TimeSpan.FromSeconds(1));
        return Regex.Replace(links, @"[`*]|<[^>]+>", string.Empty, RegexOptions.None, TimeSpan.FromSeconds(1)).Trim();
    }
}
