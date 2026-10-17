using System.Text.Json;
using System.Text.RegularExpressions;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Trends;

namespace CodeSecAudit.Core.Dependencies;

/// <summary>NuGet の脆弱性フィードの 1 行（パッケージ・影響範囲・重大度）。</summary>
public sealed record VulnerabilityEntry(string PackageId, string Url, int Severity, string Versions);

/// <summary>
/// NuGet の脆弱性フィード（https://api.nuget.org/v3/vulnerabilities/index.json）。
/// 索引 → base / update の 2 ページで、ページは「小文字のパッケージ ID → [{url, severity(0〜3), versions}]」。
/// update ページは仕様では配列だが、実物は {} のこともあるので両方を受け付ける。
/// 取り込んだ内容は DB に保存し、検証時は保存済みのデータで照合する（通信できない場所でも検証できる）。
/// </summary>
public static class NuGetVulnerabilityFeed
{
    public const string IndexUrl = "https://api.nuget.org/v3/vulnerabilities/index.json";

    public static List<(string Name, string Url)> ParseIndex(string json)
    {
        using var document = JsonDocument.Parse(json);
        var list = new List<(string, string)>();
        foreach (var item in document.RootElement.EnumerateArray())
        {
            var name = item.TryGetProperty("@name", out var n) ? n.GetString() ?? string.Empty : string.Empty;
            var url = item.TryGetProperty("@id", out var u) ? u.GetString() ?? string.Empty : string.Empty;
            if (url.Length > 0)
            {
                list.Add((name, url));
            }
        }

        return list;
    }

    public static List<VulnerabilityEntry> ParsePage(string json)
    {
        using var document = JsonDocument.Parse(json);
        var list = new List<VulnerabilityEntry>();
        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            return list;
        }

        foreach (var package in document.RootElement.EnumerateObject())
        {
            if (package.Value.ValueKind != JsonValueKind.Array)
            {
                continue;
            }

            foreach (var entry in package.Value.EnumerateArray())
            {
                var url = entry.TryGetProperty("url", out var u) ? u.GetString() ?? string.Empty : string.Empty;
                var severity = entry.TryGetProperty("severity", out var s) && s.TryGetInt32(out var value) ? value : 1;
                var versions = entry.TryGetProperty("versions", out var v) ? v.GetString() ?? string.Empty : string.Empty;
                list.Add(new VulnerabilityEntry(package.Name.ToLowerInvariant(), url, severity, versions));
            }
        }

        return list;
    }

    /// <summary>フィードの重大度（0=低, 1=中, 2=高, 3=緊急）。</summary>
    public static Severity ToSeverity(int value) => value switch
    {
        <= 0 => Severity.Low,
        1 => Severity.Medium,
        2 => Severity.High,
        _ => Severity.Critical,
    };

    /// <summary>URL の末尾から勧告 ID（GHSA-xxxx-xxxx-xxxx）を取り出す。</summary>
    public static string AdvisoryId(string url)
    {
        var match = Regex.Match(url, @"GHSA(?:-[0-9a-z]{4}){3}", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));
        return match.Success ? match.Value : url.TrimEnd('/').Split('/').LastOrDefault() ?? url;
    }
}

/// <summary>参照しているパッケージ 1 件（どこで宣言されていたか付き）。</summary>
public sealed record PackageReference(string PackageId, string Version, bool IsDirect, string DeclaredIn, int Line);

/// <summary>
/// 参照しているパッケージを集める。
/// ・.csproj / Directory.Build.props の PackageReference（Version 属性・子要素・VersionOverride）
/// ・Directory.Packages.props の PackageVersion（中央管理）
/// ・packages.config（.NET Framework の旧形式）
/// ・obj/project.assets.json とビルド成果物の deps.json（推移的な依存）
/// </summary>
public static partial class PackageCollector
{
    [GeneratedRegex(@"<PackageReference\b(?<attrs>[^>]*?)(?:/>|>(?<body>.*?)</PackageReference>)", RegexOptions.Singleline | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PackageReferenceElement();

    [GeneratedRegex(@"<PackageVersion\b(?<attrs>[^>]*?)/?>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PackageVersionElement();

    [GeneratedRegex(@"<package\b(?<attrs>[^>]*?)/?>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PackagesConfigElement();

    [GeneratedRegex(@"\b(?<name>Include|Update|Version|VersionOverride|id|version)\s*=\s*""(?<value>[^""]*)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Attribute();

    [GeneratedRegex(@"<(?<name>Version|VersionOverride)>(?<value>[^<]*)</\k<name>>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ChildVersion();

    public static List<PackageReference> CollectDirect(IEnumerable<SourceFile> files)
    {
        var list = new List<PackageReference>();
        var central = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var fileList = files.ToList();

        foreach (var file in fileList.Where(f => Path.GetFileName(f.RelativePath).Equals("Directory.Packages.props", StringComparison.OrdinalIgnoreCase)))
        {
            var text = Analysis.ScriptMasker.MaskConfig(file.Text);
            foreach (Match match in PackageVersionElement().Matches(text))
            {
                var attrs = ReadAttributes(match.Groups["attrs"].Value);
                if (attrs.TryGetValue("Include", out var id) && attrs.TryGetValue("Version", out var version))
                {
                    central[id] = version;
                }
            }
        }

        foreach (var file in fileList.Where(f => f.Kind == SourceKind.Project))
        {
            var text = Analysis.ScriptMasker.MaskConfig(file.Text);
            foreach (Match match in PackageReferenceElement().Matches(text))
            {
                var attrs = ReadAttributes(match.Groups["attrs"].Value);
                if (!attrs.TryGetValue("Include", out var id) || id.Length == 0)
                {
                    continue;
                }

                var body = match.Groups["body"].Value;
                var version = attrs.GetValueOrDefault("VersionOverride")
                              ?? attrs.GetValueOrDefault("Version")
                              ?? ChildVersion().Matches(body).Select(m => m.Groups["value"].Value).FirstOrDefault()
                              ?? central.GetValueOrDefault(id)
                              ?? string.Empty;
                var line = Rules.RuleEngine.LocateInText(file.Text, match.Index).Line;
                list.Add(new PackageReference(id, NormalizeVersion(version), true, file.RelativePath, line));
            }
        }

        foreach (var file in fileList.Where(f => Path.GetFileName(f.RelativePath).Equals("packages.config", StringComparison.OrdinalIgnoreCase)))
        {
            foreach (Match match in PackagesConfigElement().Matches(file.Text))
            {
                var attrs = ReadAttributes(match.Groups["attrs"].Value);
                if (attrs.TryGetValue("id", out var id) && attrs.TryGetValue("version", out var version))
                {
                    var line = Rules.RuleEngine.LocateInText(file.Text, match.Index).Line;
                    list.Add(new PackageReference(id, NormalizeVersion(version), true, file.RelativePath, line));
                }
            }
        }

        return list;
    }

    /// <summary>対象フォルダーの obj/project.assets.json から推移的な依存を読む（以前にビルドされていれば残っている）。</summary>
    public static List<PackageReference> CollectFromAssets(string root, int maxDepth = 4) =>
        CollectFromAssetFiles(FindFiles(root, "project.assets.json", maxDepth), root);

    /// <summary>指定した project.assets.json 群から、推移的な依存（type=package）を読む。</summary>
    public static List<PackageReference> CollectFromAssetFiles(IEnumerable<string> assetFiles, string root)
    {
        var list = new List<PackageReference>();
        foreach (var assets in assetFiles)
        {
            try
            {
                using var stream = File.OpenRead(assets);
                using var document = JsonDocument.Parse(stream);
                if (!document.RootElement.TryGetProperty("libraries", out var libraries))
                {
                    continue;
                }

                var relative = Path.GetRelativePath(root, assets);
                foreach (var library in libraries.EnumerateObject())
                {
                    var type = library.Value.TryGetProperty("type", out var t) ? t.GetString() : null;
                    var slash = library.Name.IndexOf('/');
                    if (slash > 0 && string.Equals(type, "package", StringComparison.OrdinalIgnoreCase))
                    {
                        list.Add(new PackageReference(library.Name[..slash], library.Name[(slash + 1)..], false, relative, 0));
                    }
                }
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
            {
                // 読めないファイルは飛ばす
            }
        }

        return list;
    }

    private static IEnumerable<string> FindFiles(string root, string fileName, int maxDepth)
    {
        var pending = new Queue<(string Path, int Depth)>();
        pending.Enqueue((root, 0));
        while (pending.Count > 0)
        {
            var (directory, depth) = pending.Dequeue();
            var candidate = Path.Combine(directory, "obj", fileName);
            if (File.Exists(candidate))
            {
                yield return candidate;
            }

            if (depth >= maxDepth)
            {
                continue;
            }

            string[] children;
            try
            {
                children = Directory.GetDirectories(directory);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                continue;
            }

            foreach (var child in children)
            {
                var name = Path.GetFileName(child);
                if (name is "bin" or "obj" or ".git" or ".vs" or "node_modules" or "packages")
                {
                    continue;
                }

                pending.Enqueue((child, depth + 1));
            }
        }
    }

    private static Dictionary<string, string> ReadAttributes(string text)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match match in Attribute().Matches(text))
        {
            map[match.Groups["name"].Value] = match.Groups["value"].Value.Trim();
        }

        return map;
    }

    /// <summary>"[1.2.3, )" や "1.2.*" のような指定から、実際に使われる最小のバージョンを取り出す。</summary>
    public static string NormalizeVersion(string version)
    {
        var v = version.Trim();
        if (v.StartsWith("$(", StringComparison.Ordinal))
        {
            return string.Empty;
        }

        if (v.StartsWith('[') || v.StartsWith('('))
        {
            v = v.Trim('[', '(', ']', ')').Split(',')[0].Trim();
        }

        return v.Replace("*", "0");
    }
}

/// <summary>依存パッケージを照合した結果。</summary>
public sealed class DependencyCheckResult
{
    public List<DependencyInfo> Packages { get; } = new();

    /// <summary>nuget.org に存在しないパッケージ（AI が作り出した名前・綴り違いの可能性）。</summary>
    public List<PackageReference> UnknownPackages { get; } = new();

    /// <summary>nuget.org に存在しないバージョン。</summary>
    public List<PackageReference> UnknownVersions { get; } = new();

    /// <summary>非推奨のパッケージ（同梱の一覧とマスタで管理）。</summary>
    public List<(PackageReference Package, string Note)> Deprecated { get; } = new();

    public bool FeedAvailable { get; set; }
    public DateTime? FeedFetchedAt { get; set; }
    public bool ExistenceChecked { get; set; }
    public bool HasCustomFeed { get; set; }
    public List<string> Notes { get; } = new();
}

/// <summary>
/// 依存パッケージの検査。
/// ・既知の脆弱性 … 取り込み済みの NuGet 脆弱性フィードと照合（通信不要）
/// ・存在しないパッケージ／バージョン … nuget.org の flat container に問い合わせ（通信が必要。AI の「パッケージの幻覚」対策）
/// ・非推奨 … マスタの一覧
/// </summary>
public sealed class DependencyChecker
{
    private readonly IWebFetcher? _fetcher;

    public DependencyChecker(IWebFetcher? fetcher)
    {
        _fetcher = fetcher;
    }

    public async Task<DependencyCheckResult> CheckAsync(
        IReadOnlyList<PackageReference> packages,
        IReadOnlyList<VulnerabilityEntry> feed,
        DateTime? feedFetchedAt,
        IReadOnlyDictionary<string, string> deprecated,
        bool checkExistence,
        bool hasCustomFeed,
        CancellationToken cancellationToken = default)
    {
        var result = new DependencyCheckResult
        {
            FeedAvailable = feed.Count > 0,
            FeedFetchedAt = feedFetchedAt,
            HasCustomFeed = hasCustomFeed,
        };

        var byPackage = feed.GroupBy(e => e.PackageId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

        // 同じパッケージ・バージョンは 1 件にまとめる（直接参照を優先して残す）
        var unique = packages
            .Where(p => p.PackageId.Length > 0)
            .GroupBy(p => (p.PackageId.ToLowerInvariant(), p.Version))
            .Select(g => g.OrderByDescending(p => p.IsDirect).First())
            .OrderBy(p => p.PackageId, StringComparer.OrdinalIgnoreCase)
            .ToList();

        foreach (var package in unique)
        {
            var info = new DependencyInfo
            {
                PackageId = package.PackageId,
                Version = package.Version,
                IsDirect = package.IsDirect,
                DeclaredIn = package.DeclaredIn,
            };

            if (NuGetVersion.TryParse(package.Version, out var version) && byPackage.TryGetValue(package.PackageId, out var entries))
            {
                foreach (var entry in entries)
                {
                    if (!NuGetVersionRange.TryParse(entry.Versions, out var range) || !range.Contains(version))
                    {
                        continue;
                    }

                    info.Advisories.Add(new Advisory
                    {
                        Id = NuGetVulnerabilityFeed.AdvisoryId(entry.Url),
                        Url = entry.Url,
                        Severity = NuGetVulnerabilityFeed.ToSeverity(entry.Severity),
                        FixedVersion = range.FixedVersionHint,
                        Summary = $"影響を受けるバージョン {entry.Versions}",
                    });
                }
            }

            if (deprecated.TryGetValue(package.PackageId, out var note))
            {
                info.IsDeprecated = true;
                info.DeprecationNote = note;
                if (package.IsDirect)
                {
                    result.Deprecated.Add((package, note));
                }
            }

            result.Packages.Add(info);
        }

        if (checkExistence && _fetcher is not null)
        {
            await CheckExistenceAsync(unique.Where(p => p.IsDirect).ToList(), result, cancellationToken).ConfigureAwait(false);
        }

        return result;
    }

    private async Task CheckExistenceAsync(List<PackageReference> direct, DependencyCheckResult result, CancellationToken cancellationToken)
    {
        var failures = 0;
        foreach (var package in direct.DistinctBy(p => (p.PackageId.ToLowerInvariant(), p.Version)))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var url = $"https://api.nuget.org/v3-flatcontainer/{Uri.EscapeDataString(package.PackageId.ToLowerInvariant())}/index.json";
            string? body = null;
            try
            {
                var status = await _fetcher!.GetStatusAsync(url, cancellationToken).ConfigureAwait(false);
                if (status is null)
                {
                    failures++;
                    continue;
                }

                if (status == 404)
                {
                    result.UnknownPackages.Add(package);
                    continue;
                }

                if (status != 200)
                {
                    failures++;
                    continue;
                }

                body = await _fetcher.GetStringAsync(url, cancellationToken).ConfigureAwait(false);
            }
            catch (HttpRequestException)
            {
                failures++;
                continue;
            }

            if (package.Version.Length == 0 || body is null)
            {
                continue;
            }

            try
            {
                using var document = JsonDocument.Parse(body);
                var versions = document.RootElement.GetProperty("versions").EnumerateArray()
                    .Select(v => v.GetString() ?? string.Empty)
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);
                if (NuGetVersion.TryParse(package.Version, out var wanted)
                    && !versions.Any(v => NuGetVersion.TryParse(v, out var candidate) && candidate.CompareTo(wanted) == 0))
                {
                    result.UnknownVersions.Add(package);
                }
            }
            catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
            {
                failures++;
            }
        }

        result.ExistenceChecked = failures == 0 || failures < direct.Count;
        if (failures > 0)
        {
            result.Notes.Add($"nuget.org への問い合わせが {failures} 件できませんでした。");
        }
    }
}
