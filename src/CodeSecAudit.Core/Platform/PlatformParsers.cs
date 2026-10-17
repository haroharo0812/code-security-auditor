using System.Globalization;
using System.Text.Json;
using CodeSecAudit.Core.Models;

namespace CodeSecAudit.Core.Platform;

/// <summary>NVD の 1 ページ分の結果。</summary>
public sealed class NvdPage
{
    public int TotalResults { get; set; }
    public int StartIndex { get; set; }
    public int ResultsPerPage { get; set; }
    public List<CveRecord> Cves { get; } = new();
}

/// <summary>
/// 稼働環境のデータの解析（純粋関数。通信なしでテストできる）。
/// ・NVD CVE API 2.0（https://services.nvd.nist.gov/rest/json/cves/2.0）
/// ・endoflife.date（旧形式 /api/{製品}.json の配列と、v1 形式 /api/v1/products/{製品} の両方）
/// </summary>
public static class PlatformParsers
{
    /// <summary>
    /// NVD の応答を読む。cpePrefixes（cpe:2.3:a:vendor:product）に当てはまる cpeMatch だけを範囲として残す。
    /// 重大度は CVSS v4.0 → v3.1 → v3.0 → v2 の順に、Primary（NVD）を優先して取る。
    /// </summary>
    public static NvdPage ParseNvd(string json, string productCode, IReadOnlyList<string> cpePrefixes)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        var page = new NvdPage
        {
            TotalResults = Int(root, "totalResults"),
            StartIndex = Int(root, "startIndex"),
            ResultsPerPage = Int(root, "resultsPerPage"),
        };

        if (!root.TryGetProperty("vulnerabilities", out var items) || items.ValueKind != JsonValueKind.Array)
        {
            return page;
        }

        foreach (var item in items.EnumerateArray())
        {
            if (!item.TryGetProperty("cve", out var cve))
            {
                continue;
            }

            var status = Str(cve, "vulnStatus");
            if (status.Equals("Rejected", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var record = new CveRecord
            {
                ProductCode = productCode,
                CveId = Str(cve, "id"),
                Published = Date(cve, "published") ?? DateTime.MinValue,
                LastModified = Date(cve, "lastModified") ?? DateTime.MinValue,
                Summary = Description(cve),
            };

            (record.Score, var severityText) = Score(cve);
            record.Severity = severityText.Length > 0 ? FromNvdSeverity(severityText, record.Score) : ProductVersion.FromCvss(record.Score);
            record.Cwes = string.Join(" ", Cwes(cve));
            record.Ranges.AddRange(Ranges(cve, cpePrefixes));
            page.Cves.Add(record);
        }

        return page;
    }

    private static Severity FromNvdSeverity(string text, double score) => text.ToUpperInvariant() switch
    {
        "CRITICAL" => Severity.Critical,
        "HIGH" => Severity.High,
        "MEDIUM" => Severity.Medium,
        "LOW" => Severity.Low,
        _ => ProductVersion.FromCvss(score),
    };

    private static string Description(JsonElement cve)
    {
        if (!cve.TryGetProperty("descriptions", out var descriptions) || descriptions.ValueKind != JsonValueKind.Array)
        {
            return string.Empty;
        }

        foreach (var d in descriptions.EnumerateArray())
        {
            if (Str(d, "lang").Equals("en", StringComparison.OrdinalIgnoreCase))
            {
                return Str(d, "value");
            }
        }

        return descriptions.GetArrayLength() > 0 ? Str(descriptions[0], "value") : string.Empty;
    }

    private static (double Score, string Severity) Score(JsonElement cve)
    {
        if (!cve.TryGetProperty("metrics", out var metrics))
        {
            return (0, string.Empty);
        }

        foreach (var key in new[] { "cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2" })
        {
            if (!metrics.TryGetProperty(key, out var list) || list.ValueKind != JsonValueKind.Array || list.GetArrayLength() == 0)
            {
                continue;
            }

            var chosen = list.EnumerateArray().FirstOrDefault(m => Str(m, "type").Equals("Primary", StringComparison.OrdinalIgnoreCase));
            if (chosen.ValueKind == JsonValueKind.Undefined)
            {
                chosen = list[0];
            }

            if (!chosen.TryGetProperty("cvssData", out var data))
            {
                continue;
            }

            var score = data.TryGetProperty("baseScore", out var s) && s.TryGetDouble(out var value) ? value : 0;

            // v3 / v4 は cvssData の中、v2 は外側に baseSeverity がある
            var severity = Str(data, "baseSeverity");
            if (severity.Length == 0)
            {
                severity = Str(chosen, "baseSeverity");
            }

            return (score, severity);
        }

        return (0, string.Empty);
    }

    private static IEnumerable<string> Cwes(JsonElement cve)
    {
        if (!cve.TryGetProperty("weaknesses", out var weaknesses) || weaknesses.ValueKind != JsonValueKind.Array)
        {
            yield break;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var w in weaknesses.EnumerateArray())
        {
            if (!w.TryGetProperty("description", out var descriptions) || descriptions.ValueKind != JsonValueKind.Array)
            {
                continue;
            }

            foreach (var d in descriptions.EnumerateArray())
            {
                var value = Str(d, "value");
                if (value.StartsWith("CWE-", StringComparison.OrdinalIgnoreCase) && seen.Add(value))
                {
                    yield return value;
                }
            }
        }
    }

    private static IEnumerable<CveRange> Ranges(JsonElement cve, IReadOnlyList<string> prefixes)
    {
        if (!cve.TryGetProperty("configurations", out var configurations) || configurations.ValueKind != JsonValueKind.Array)
        {
            yield break;
        }

        foreach (var configuration in configurations.EnumerateArray())
        {
            if (!configuration.TryGetProperty("nodes", out var nodes) || nodes.ValueKind != JsonValueKind.Array)
            {
                continue;
            }

            foreach (var node in nodes.EnumerateArray())
            {
                if (node.TryGetProperty("negate", out var negate) && negate.ValueKind == JsonValueKind.True)
                {
                    continue;
                }

                if (!node.TryGetProperty("cpeMatch", out var matches) || matches.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                foreach (var match in matches.EnumerateArray())
                {
                    if (match.TryGetProperty("vulnerable", out var vulnerable) && vulnerable.ValueKind == JsonValueKind.False)
                    {
                        continue;
                    }

                    var criteria = Str(match, "criteria");
                    if (!prefixes.Any(p => criteria.StartsWith(p + ":", StringComparison.OrdinalIgnoreCase)))
                    {
                        continue;
                    }

                    yield return new CveRange
                    {
                        Criteria = criteria,
                        StartIncluding = Str(match, "versionStartIncluding"),
                        StartExcluding = Str(match, "versionStartExcluding"),
                        EndIncluding = Str(match, "versionEndIncluding"),
                        EndExcluding = Str(match, "versionEndExcluding"),
                    };
                }
            }
        }
    }

    /// <summary>
    /// endoflife.date のサポート期限を読む。
    /// 旧形式: [{ "cycle", "releaseDate", "eol": 日付|true|false, "latest", "lts": bool|日付, "extendedSupport" }]
    /// v1 形式: { "result": { "releases": [{ "name", "releaseDate", "isEol", "eolFrom", "isLts", "latest": { "name" }, "eoesFrom" }] } }
    /// </summary>
    public static List<LifecycleCycle> ParseLifecycle(string json, string productCode)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        var list = new List<LifecycleCycle>();

        if (root.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in root.EnumerateArray())
            {
                var cycle = new LifecycleCycle
                {
                    ProductCode = productCode,
                    Cycle = AnyString(item, "cycle"),
                    ReleaseDate = Date(item, "releaseDate"),
                    Latest = AnyString(item, "latest"),
                };
                ReadDateOrBool(item, "eol", out var eolDate, out var eolBool);
                cycle.EolDate = eolDate;
                cycle.EolReached = eolBool || (eolDate is not null && eolDate.Value.Date < DateTime.Today);
                ReadDateOrBool(item, "extendedSupport", out var extended, out _);
                cycle.ExtendedEolDate = extended;
                ReadDateOrBool(item, "lts", out var ltsDate, out var ltsBool);
                cycle.Lts = ltsBool || ltsDate is not null;
                if (cycle.Cycle.Length > 0)
                {
                    list.Add(cycle);
                }
            }

            return list;
        }

        var releases = root.TryGetProperty("result", out var result) && result.TryGetProperty("releases", out var r) ? r : default;
        if (releases.ValueKind != JsonValueKind.Array)
        {
            return list;
        }

        foreach (var item in releases.EnumerateArray())
        {
            var cycle = new LifecycleCycle
            {
                ProductCode = productCode,
                Cycle = AnyString(item, "name"),
                ReleaseDate = Date(item, "releaseDate"),
                EolDate = Date(item, "eolFrom"),
                EolReached = item.TryGetProperty("isEol", out var isEol) && isEol.ValueKind == JsonValueKind.True,
                ExtendedEolDate = Date(item, "eoesFrom"),
                Lts = item.TryGetProperty("isLts", out var isLts) && isLts.ValueKind == JsonValueKind.True,
                // "17.0.5015.4 CU9+GDR" のような付記は落とし、バージョンだけにする
                Latest = (item.TryGetProperty("latest", out var latest) && latest.ValueKind == JsonValueKind.Object ? AnyString(latest, "name") : string.Empty)
                    .Split(' ', 2)[0],
                LatestGdr = item.TryGetProperty("custom", out var custom) && custom.ValueKind == JsonValueKind.Object ? AnyString(custom, "latestGdr") : string.Empty,
            };
            if (cycle.Cycle.Length > 0)
            {
                list.Add(cycle);
            }
        }

        return list;
    }

    private static void ReadDateOrBool(JsonElement item, string name, out DateTime? date, out bool flag)
    {
        date = null;
        flag = false;
        if (!item.TryGetProperty(name, out var value))
        {
            return;
        }

        if (value.ValueKind == JsonValueKind.True)
        {
            flag = true;
        }
        else if (value.ValueKind == JsonValueKind.String
                 && DateTime.TryParseExact(value.GetString(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed))
        {
            date = parsed;
        }
    }

    private static int Int(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.TryGetInt32(out var number) ? number : 0;

    private static string Str(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? string.Empty
            : string.Empty;

    /// <summary>文字列でも数値でも文字列として読む（cycle が 8.0 のように数値で来ることがある）。</summary>
    private static string AnyString(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var value))
        {
            return string.Empty;
        }

        return value.ValueKind switch
        {
            JsonValueKind.String => value.GetString() ?? string.Empty,
            JsonValueKind.Number => value.GetRawText(),
            _ => string.Empty,
        };
    }

    private static DateTime? Date(JsonElement element, string name)
    {
        var text = element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
        if (string.IsNullOrEmpty(text))
        {
            return null;
        }

        return DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var date)
            ? date
            : null;
    }
}
