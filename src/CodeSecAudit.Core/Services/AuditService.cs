using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using CodeSecAudit.Core.Analysis;
using CodeSecAudit.Core.Binary;
using CodeSecAudit.Core.Build;
using CodeSecAudit.Core.Dependencies;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Platform;
using CodeSecAudit.Core.Repositories;
using CodeSecAudit.Core.Rules;
using CodeSecAudit.Core.Rules.Analyzers;
using CodeSecAudit.Core.Trends;

namespace CodeSecAudit.Core.Services;

/// <summary>検証の依頼内容。</summary>
public sealed class AuditRequest
{
    public string TargetPath { get; set; } = string.Empty;

    /// <summary>レポートや例外の紐づけに使う名前。空ならフォルダー名。</summary>
    public string TargetName { get; set; } = string.Empty;

    /// <summary>セキュリティ解析を有効にしてビルドする（対象の MSBuild 処理が実行される点に注意）。</summary>
    public bool RunBuild { get; set; } = true;

    /// <summary>
    /// 検査するビルド成果物のフォルダー（配布するもの）。
    /// 空ならこのツールがビルドした成果物を検査する。両方なければ成果物の検査は「未実施」。
    /// </summary>
    public string BinaryDirectory { get; set; } = string.Empty;

    public bool CheckDependencies { get; set; } = true;

    /// <summary>nuget.org に問い合わせて、存在しないパッケージ（AI の幻覚）を調べる。</summary>
    public bool CheckPackageExistence { get; set; } = true;

    public bool IncludeTests { get; set; } = true;

    /// <summary>この検証だけ追加で読まないフォルダー名（; 区切り。例: samples;docs）。マスタの除外フォルダーに足される。</summary>
    public string ExtraExcludeDirectories { get; set; } = string.Empty;

    /// <summary>稼働環境（指定が無ければ ⑦ で対象名に登録したものを使う）。</summary>
    public EnvironmentProfile? EnvironmentOverride { get; set; }

    public string Operator { get; set; } = Environment.UserName;
}

/// <summary>検証の結果一式（画面・レポートで使う）。</summary>
public sealed class AuditOutcome
{
    public ScanRun Scan { get; set; } = new();
    public List<Finding> Findings { get; } = new();
    public List<ArtifactInfo> Artifacts { get; } = new();
    public List<DependencyInfo> Dependencies { get; } = new();
    public BuildResult? Build { get; set; }
    public List<RuleDefinition> Rules { get; } = new();
    public EnvironmentCheckResult? EnvironmentResult { get; set; }
}

/// <summary>
/// 検証の実行。ソース → ビルド → ビルド成果物 → 依存パッケージ の 4 段階を順に行い、
/// 例外（リスク受容・誤検知）を当てはめて判定し、結果を DB に保存する。
/// </summary>
public sealed class AuditService
{
    private readonly RuleRepository _rules;
    private readonly ScanRepository _scans;
    private readonly TrendRepository _trends;
    private readonly Func<IWebFetcher> _fetcherFactory;

    public AuditService(RuleRepository rules, ScanRepository scans, TrendRepository trends, Func<IWebFetcher> fetcherFactory)
    {
        _rules = rules;
        _scans = scans;
        _trends = trends;
        _fetcherFactory = fetcherFactory;
    }

    /// <summary>稼働環境の検査（AppServices が設定する。無ければ稼働環境の段階は行わない）。</summary>
    public EnvironmentService? EnvironmentService { get; init; }

    public static string ToolVersion =>
        typeof(AuditService).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Split('+')[0]
        ?? typeof(AuditService).Assembly.GetName().Version?.ToString() ?? "1.0.0";

    public async Task<AuditOutcome> RunAsync(AuditRequest request, IProgress<AuditProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var root = Path.GetFullPath(request.TargetPath);
        var settingsMap = _rules.GetSettings();
        var settings = LoadAuditSettings(settingsMap);
        var frameworks = TrendService.LoadFrameworks(settingsMap);
        var outcome = new AuditOutcome();
        outcome.Rules.AddRange(_rules.ListRules().Where(r => r.Enabled));

        var scan = outcome.Scan;
        scan.TargetPath = root;
        scan.TargetName = string.IsNullOrWhiteSpace(request.TargetName) ? new DirectoryInfo(root).Name : request.TargetName.Trim();
        scan.StartedAt = DateTime.Now;
        scan.RuleCount = outcome.Rules.Count;
        scan.RuleSetHash = ComputeRuleSetHash(outcome.Rules);
        scan.TrendBasisAt = _trends.ListSources().Where(s => s.LastFetchedAt is not null).Select(s => s.LastFetchedAt).Max();
        scan.ToolVersion = ToolVersion;
        scan.Operator = request.Operator;

        // ---- 1. ソース ----
        progress?.Report(new AuditProgress(5, "ソース", "ファイルを読み込んでいます…"));
        var options = new ScanOptions { IncludeTests = request.IncludeTests };
        if (settingsMap.TryGetValue("scan.exclude_directories", out var excludes) && excludes.Length > 0)
        {
            options.ExcludeDirectories.Clear();
            options.ExcludeDirectories.AddRange(excludes.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        }

        options.ExcludeDirectories.AddRange(request.ExtraExcludeDirectories.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        options.MaxFileKilobytes = TrendService.GetInt(settingsMap, "scan.max_file_kb", 2048);
        var files = await Task.Run(() => SourceScanner.Scan(root, options, cancellationToken), cancellationToken).ConfigureAwait(false);
        scan.FileCount = files.Count;
        scan.LineCount = files.Sum(f => f.LineCount);

        progress?.Report(new AuditProgress(15, "ソース", $"{files.Count} ファイル・{scan.LineCount:N0} 行にルール {outcome.Rules.Count} 本を当てています…"));
        var context = new AnalysisContext(root, files, settings, frameworks);
        var findings = await Task.Run(() => new RuleEngine().Run(outcome.Rules, context, cancellationToken), cancellationToken).ConfigureAwait(false);

        // ---- 2. ビルド ----
        string? artifactsRoot = null;
        if (request.RunBuild)
        {
            progress?.Report(new AuditProgress(30, "ビルド", "セキュリティ解析を有効にしてビルドしています（数分かかることがあります）…"));
            var target = BuildVerifier.FindBuildTarget(root);
            if (target is null)
            {
                scan.BuildCheck = CheckState.NotApplicable;
                scan.BuildSummary = "ビルドできるソリューション／プロジェクト（.sln / .slnx / .csproj）が見つかりませんでした。";
            }
            else
            {
                // 予測できない名前の一時フォルダーを作る（CWE-377。Directory.CreateTempSubdirectory は乱数の名前で作成まで行う）
                artifactsRoot = Directory.CreateTempSubdirectory("CodeSecAudit-build-").FullName;
                var verifier = new BuildVerifier { TimeoutSeconds = TrendService.GetInt(settingsMap, "build.timeout_seconds", 900) };
                var logProgress = new Progress<string>(line =>
                {
                    if (line.Contains(" -> ", StringComparison.Ordinal) || line.Contains("error", StringComparison.OrdinalIgnoreCase))
                    {
                        progress?.Report(new AuditProgress(45, "ビルド", line.Trim()));
                    }
                });
                var build = await verifier.BuildAsync(target, artifactsRoot, logProgress, cancellationToken).ConfigureAwait(false);
                outcome.Build = build;
                scan.BuildCheck = build.Succeeded ? CheckState.Done : CheckState.Failed;
                findings.AddRange(MapBuildDiagnostics(build, outcome.Rules, root, request.IncludeTests));
                var security = build.Diagnostics.Count(d => IsSecurityDiagnostic(d.Id));
                scan.BuildSummary = build.Succeeded
                    ? $"{Path.GetRelativePath(root, target)} を Release でビルド（{build.Duration.TotalSeconds:0} 秒）。警告 {build.WarningCount} 件のうちセキュリティ関連 {security} 件。"
                    : $"ビルドに失敗しました: {build.FailureReason}";
            }
        }
        else
        {
            scan.BuildSummary = "ビルド解析は実施しませんでした（実行時に切りました）。";
        }

        // ---- 3. ビルド成果物 ----
        progress?.Report(new AuditProgress(65, "成果物", "ビルド後のプログラム（EXE / DLL）を調べています…"));
        var binaryDirectory = !string.IsNullOrWhiteSpace(request.BinaryDirectory)
            ? Path.GetFullPath(request.BinaryDirectory)
            : artifactsRoot is not null && scan.BuildCheck == CheckState.Done ? Path.Combine(artifactsRoot, "bin") : null;
        ArtifactInventory? inventory = null;
        if (binaryDirectory is null)
        {
            scan.BinarySummary = "検査する成果物がありません（ビルドを実施するか、成果物のフォルダーを指定してください）。";
        }
        else if (!Directory.Exists(binaryDirectory))
        {
            scan.BinaryCheck = CheckState.Failed;
            scan.BinarySummary = $"成果物のフォルダーが見つかりません: {binaryDirectory}";
        }
        else
        {
            var ownNames = GuessOwnAssemblyNames(files);
            inventory = await Task.Run(() => AssemblyInspector.Inspect(binaryDirectory, ownNames, cancellationToken), cancellationToken).ConfigureAwait(false);
            // 同じ DLL が複数の出力フォルダーに入る（App の bin にも Core の bin にもある）ので、名前ごとに 1 回だけ調べる
            var inspected = inventory.Assemblies
                .Where(a => request.IncludeTests || !IsTestAssembly(a.AssemblyName, a.RelativePath))
                .DistinctBy(a => Path.GetFileName(a.RelativePath), StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (!request.IncludeTests)
            {
                // テストを対象外にしたときは、テストの出力フォルダーにあるものを「配布する自作の成果物」として扱わない（担保の対象から外す）
                foreach (var file in inventory.Files.Where(f => f.IsOwnAssembly && IsTestAssembly(Path.GetFileNameWithoutExtension(f.RelativePath), f.RelativePath)))
                {
                    file.IsOwnAssembly = false;
                }
            }

            outcome.Artifacts.AddRange(inventory.Files);
            findings.AddRange(MapBinaryFindings(inspected, inventory, outcome.Rules));
            scan.BinaryCheck = inspected.Count > 0 ? CheckState.Done : CheckState.Failed;
            scan.BinarySummary = inspected.Count > 0
                ? $"{inventory.Files.Count} ファイルの SHA-256 を記録し、自分のアセンブリ {inspected.Count} 個（{string.Join(", ", inspected.Select(a => a.AssemblyName).Distinct().Take(6))}）の参照 API と埋め込み文字列を検査しました。成果物一式の指紋: {inventory.ManifestHash[..16]}…"
                : "成果物の中に、このソースから作られたアセンブリが見つかりませんでした。";
        }

        // ---- 4. 依存パッケージ ----
        if (request.CheckDependencies)
        {
            progress?.Report(new AuditProgress(80, "依存", "依存パッケージを既知の脆弱性と照合しています…"));
            findings.AddRange(await CheckDependenciesAsync(request, root, files, artifactsRoot, inventory, settingsMap, scan, outcome, cancellationToken)
                .ConfigureAwait(false));
        }
        else
        {
            scan.DependencySummary = "依存パッケージの検査は実施しませんでした（実行時に切りました）。";
        }

        // ---- 5. 稼働環境（OS・DB・.NET ランタイム） ----
        string environmentJson = string.Empty;
        if (EnvironmentService is not null)
        {
            progress?.Report(new AuditProgress(88, "稼働環境", "OS・DB・.NET のサポート期限・CVE・確認ポイントを照合しています…"));
            var profile = request.EnvironmentOverride ?? EnvironmentService.GetProfile(scan.TargetName);
            var environment = EnvironmentChecker.Check(profile, EnvironmentService.LoadData(scan.TargetName), outcome.Rules, DateTime.Today,
                settings.FrameworkWarnDays);
            outcome.EnvironmentResult = environment;
            findings.AddRange(environment.Findings);
            scan.EnvironmentCheck = environment.State;
            scan.EnvironmentSummary = environment.Summary;
            environmentJson = JsonSerializer.Serialize(new { Profile = profile?.Items ?? new List<EnvironmentItem>(), environment.Items });
        }

        // ---- 6. 例外の当てはめ・判定・保存 ----
        progress?.Report(new AuditProgress(92, "判定", "例外を当てはめて判定しています…"));
        RuleEngine.AssignFingerprints(findings);
        ApplySuppressions(scan.TargetName, findings, _scans.ListSuppressions(scan.TargetName));
        var previous = _scans.ListScans(50).FirstOrDefault(s => s.TargetName == scan.TargetName);
        if (previous is not null)
        {
            var before = _scans.GetFingerprints(previous.ScanId);
            foreach (var finding in findings)
            {
                finding.IsNew = !before.Contains(finding.Fingerprint);
            }
        }

        findings.Sort((a, b) => b.Severity != a.Severity ? b.Severity.CompareTo(a.Severity)
            : string.Compare(a.RuleId, b.RuleId, StringComparison.Ordinal) != 0 ? string.Compare(a.RuleId, b.RuleId, StringComparison.Ordinal)
            : string.Compare(a.FilePath, b.FilePath, StringComparison.OrdinalIgnoreCase) != 0 ? string.Compare(a.FilePath, b.FilePath, StringComparison.OrdinalIgnoreCase)
            : a.Line.CompareTo(b.Line));
        outcome.Findings.AddRange(findings);

        scan.FinishedAt = DateTime.Now;
        VerdictEvaluator.Evaluate(scan, findings, settings);
        var snapshot = JsonSerializer.Serialize(outcome.Rules.Select(r => new
        {
            r.RuleId, r.Title, Detector = r.Detector.ToString(), r.Pattern, r.FileGlob, Severity = r.Severity.ToString(), r.Cwe, r.Owasp, r.TrendNote,
        }));
        _scans.SaveScan(scan, findings, outcome.Artifacts, outcome.Dependencies, snapshot,
            outcome.Build?.Log is { Length: > 0 } log ? (log.Length > 2_000_000 ? log[^2_000_000..] : log) : string.Empty,
            inventory?.ManifestHash ?? string.Empty, environmentJson);
        if (outcome.EnvironmentResult is { Checkpoints.Count: > 0 } envResult && EnvironmentService is not null)
        {
            EnvironmentService.Repository.SaveScanCheckpoints(scan.ScanId, envResult.Checkpoints);
        }

        // 一時フォルダーのビルド成果物は消す（ハッシュは記録済み）
        if (artifactsRoot is not null)
        {
            TryDeleteDirectory(artifactsRoot);
        }

        progress?.Report(new AuditProgress(100, "完了", $"判定: {Labels.Of(scan.Verdict)}（緊急 {scan.CriticalCount} / 高 {scan.HighCount} / 中 {scan.MediumCount} / 低 {scan.LowCount}）"));
        return outcome;
    }

    private async Task<List<Finding>> CheckDependenciesAsync(AuditRequest request, string root, List<SourceFile> files, string? artifactsRoot,
        ArtifactInventory? inventory, IReadOnlyDictionary<string, string> settingsMap, ScanRun scan, AuditOutcome outcome,
        CancellationToken cancellationToken)
    {
        var packages = PackageCollector.CollectDirect(files.Where(f => request.IncludeTests || !f.IsTest));
        packages.AddRange(PackageCollector.CollectFromAssets(root));
        if (artifactsRoot is not null && Directory.Exists(Path.Combine(artifactsRoot, "obj")))
        {
            packages.AddRange(PackageCollector.CollectFromAssetFiles(
                Directory.EnumerateFiles(Path.Combine(artifactsRoot, "obj"), "project.assets.json", SearchOption.AllDirectories), artifactsRoot));
        }

        if (inventory is not null)
        {
            packages.AddRange(inventory.Packages.Select(p => new PackageReference(p.Key, p.Value, false, "deps.json", 0)));
        }

        var feedSource = _trends.ListSources().FirstOrDefault(s => s.Kind == TrendSourceKind.NuGetVulnerabilities);
        var feed = _trends.LoadVulnerabilityFeed();
        var maxAge = TrendService.GetInt(settingsMap, "verdict.feed_max_age_days", 7);
        var deprecated = LoadDeprecated(settingsMap);
        var hasCustomFeed = files.Any(f => Path.GetFileName(f.RelativePath).Equals("nuget.config", StringComparison.OrdinalIgnoreCase)
                                           && Regex.IsMatch(f.Text, @"<add\s[^>]*value\s*=\s*""(?!https://api\.nuget\.org)", RegexOptions.IgnoreCase, RuleEngine.RegexTimeout));

        var fetcher = request.CheckPackageExistence ? _fetcherFactory() : null;
        DependencyCheckResult result;
        try
        {
            result = await new DependencyChecker(fetcher).CheckAsync(packages, feed, feedSource?.LastFetchedAt, deprecated,
                request.CheckPackageExistence, hasCustomFeed, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            (fetcher as IDisposable)?.Dispose();
        }

        outcome.Dependencies.AddRange(result.Packages);
        var feedFresh = feed.Count > 0 && feedSource?.LastFetchedAt is { } fetchedAt && (DateTime.Now - fetchedAt).TotalDays <= maxAge;
        if (!feedFresh)
        {
            scan.DependencyCheck = CheckState.Failed;
            scan.DependencySummary = feed.Count == 0
                ? "脆弱性データ（NuGet 脆弱性フィード）がまだ取り込まれていません。① トレンドの取り込みを実行してください。"
                : $"脆弱性データが古いため（{feedSource?.LastFetchedAt:yyyy-MM-dd} 取得・基準 {maxAge} 日以内）、検査済みとはみなしません。① で取り込み直してください。";
        }
        else
        {
            scan.DependencyCheck = CheckState.Done;
            var vulnerable = result.Packages.Count(p => p.Advisories.Count > 0);
            scan.DependencySummary = $"パッケージ {result.Packages.Count} 件（直接 {result.Packages.Count(p => p.IsDirect)} 件）を、"
                                     + $"{feedSource!.LastFetchedAt:yyyy-MM-dd HH:mm} 取得の NuGet 脆弱性フィード（{feed.Count:N0} 件）と照合。脆弱性あり {vulnerable} 件。"
                                     + (request.CheckPackageExistence
                                         ? result.ExistenceChecked ? $" nuget.org で実在を確認（存在しない名前 {result.UnknownPackages.Count} 件）。" : " nuget.org での実在確認はできませんでした。"
                                         : " 実在確認は実施していません。")
                                     + string.Join(" ", result.Notes);
        }

        return MapDependencyFindings(result, outcome.Rules, files);
    }

    // ---------- 段階ごとの指摘への変換 ----------

    internal static IEnumerable<Finding> MapBuildDiagnostics(BuildResult build, IReadOnlyList<RuleDefinition> rules, string root, bool includeTests)
    {
        var buildRules = rules.Where(r => r.Detector == DetectorKind.BuildDiagnostic)
            .OrderBy(r => r.Pattern.Length)
            .Select(r => (Rule: r, Regex: TryRegex(r.Pattern)))
            .Where(x => x.Regex is not null)
            .ToList();

        foreach (var diagnostic in build.Diagnostics)
        {
            var match = buildRules.FirstOrDefault(x => x.Regex!.IsMatch(diagnostic.Id));
            if (match.Rule is null)
            {
                continue;
            }

            var path = diagnostic.FilePath;
            var relative = path;
            try
            {
                if (Path.IsPathFullyQualified(path) && Path.GetFullPath(path).StartsWith(root, StringComparison.OrdinalIgnoreCase))
                {
                    relative = Path.GetRelativePath(root, path);
                }
                else if (Path.IsPathFullyQualified(path))
                {
                    relative = Path.GetFileName(path);
                }
            }
            catch (ArgumentException)
            {
                relative = path;
            }

            if (!includeTests && SourceScanner.IsTestPath(relative))
            {
                continue;
            }

            var lineText = diagnostic.Line > 0 ? ReadLine(path, diagnostic.Line) : string.Empty;
            yield return new Finding
            {
                RuleId = match.Rule.RuleId,
                Title = match.Rule.Title,
                Severity = SeverityForDiagnostic(diagnostic.Id, match.Rule.Severity),
                Source = FindingSource.Build,
                FilePath = relative,
                Line = diagnostic.Line,
                Column = diagnostic.Column,
                Snippet = RuleEngine.MakeSnippet(lineText.Length > 0 ? lineText : diagnostic.Message, match.Rule.MaskSnippet),
                Message = $"{diagnostic.Id}: {diagnostic.Message}",
                Fingerprint = diagnostic.Id + "|" + (lineText.Length > 0 ? Regex.Replace(lineText.Trim(), @"\s+", " ", RegexOptions.None, RuleEngine.RegexTimeout) : diagnostic.Message),
            };
        }
    }

    /// <summary>NU1901〜NU1904 は番号が重大度を表す（低・中・高・緊急）。</summary>
    internal static Severity SeverityForDiagnostic(string id, Severity fallback) => id switch
    {
        "NU1901" => Severity.Low,
        "NU1902" => Severity.Medium,
        "NU1903" => Severity.High,
        "NU1904" => Severity.Critical,
        _ => fallback,
    };

    internal static bool IsSecurityDiagnostic(string id) =>
        Regex.IsMatch(id, @"^(?:CA21\d\d|CA23\d\d|CA3\d{3}|CA5\d{3}|NU190[1-4]|SYSLIB00\d\d)$", RegexOptions.None, RuleEngine.RegexTimeout);

    internal static IEnumerable<Finding> MapBinaryFindings(IReadOnlyList<AssemblyReport> assemblies, ArtifactInventory inventory,
        IReadOnlyList<RuleDefinition> rules)
    {
        foreach (var assembly in assemblies)
        {
            var fileName = Path.GetFileName(assembly.RelativePath);
            var symbols = assembly.TypeReferences.Concat(assembly.MemberReferences).ToList();

            foreach (var rule in rules.Where(r => r.Detector == DetectorKind.BinaryApi))
            {
                if (rule.Pattern == "@debug-build")
                {
                    if (assembly.IsDebugBuild)
                    {
                        yield return BinaryFinding(rule, fileName, "DebuggableAttribute: DisableOptimizations",
                            $"{fileName} は最適化なし（Debug 構成）でビルドされています。");
                    }

                    continue;
                }

                if (rule.Pattern == "@unsigned")
                {
                    continue; // 実行ファイル単位で下でまとめて調べる
                }

                var regex = TryRegex(rule.Pattern);
                if (regex is null)
                {
                    continue;
                }

                var hits = symbols.Where(s => SafeIsMatch(regex, s)).Distinct().ToList();
                if (hits.Count > 0)
                {
                    yield return BinaryFinding(rule, fileName, hits[0],
                        $"{fileName} が参照しています: {string.Join(", ", hits.Take(5))}{(hits.Count > 5 ? $" ほか {hits.Count - 5} 件" : string.Empty)}");
                }
            }

            foreach (var rule in rules.Where(r => r.Detector == DetectorKind.BinaryString))
            {
                var regex = TryRegex(rule.Pattern);
                if (regex is null)
                {
                    continue;
                }

                var count = 0;
                foreach (var text in assembly.UserStrings)
                {
                    if (!SafeIsMatch(regex, text) || count++ >= 20)
                    {
                        continue;
                    }

                    var shown = rule.MaskSnippet ? SecretPatterns.RedactLine(text) : text;
                    yield return BinaryFinding(rule, fileName, shown, $"{fileName} に埋め込まれた文字列: {RuleEngine.MakeSnippet(shown, false)}", text);
                }
            }
        }

        // 署名: 自分の実行ファイル（.exe）ごとに 1 件
        var unsigned = rules.FirstOrDefault(r => r.Detector == DetectorKind.BinaryApi && r.Pattern == "@unsigned");
        if (unsigned is not null)
        {
            foreach (var exe in inventory.Files.Where(f => f.IsOwnAssembly && !f.HasSignature
                                                          && f.RelativePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                                                          && !IsTestAssembly(Path.GetFileNameWithoutExtension(f.RelativePath), f.RelativePath)))
            {
                var name = Path.GetFileName(exe.RelativePath);
                yield return BinaryFinding(unsigned, name, "Authenticode 署名なし", $"{name} に Authenticode 署名がありません。");
            }
        }
    }

    private static Finding BinaryFinding(RuleDefinition rule, string fileName, string snippet, string message, string? fingerprintBasis = null) => new()
    {
        RuleId = rule.RuleId,
        Title = rule.Title,
        Severity = rule.Severity,
        Source = FindingSource.Binary,
        FilePath = fileName,
        Snippet = RuleEngine.MakeSnippet(snippet, rule.MaskSnippet),
        Message = message,
        Fingerprint = fingerprintBasis ?? snippet,
    };

    internal static List<Finding> MapDependencyFindings(DependencyCheckResult result, IReadOnlyList<RuleDefinition> rules, IReadOnlyList<SourceFile> files)
    {
        var list = new List<Finding>();
        RuleDefinition? Rule(string pattern) => rules.FirstOrDefault(r => r.Detector == DetectorKind.Dependency && r.Pattern == pattern);

        var vulnerable = Rule("vulnerable");
        if (vulnerable is not null)
        {
            foreach (var package in result.Packages.Where(p => p.Advisories.Count > 0))
            {
                var fixedVersion = package.Advisories.Select(a => a.FixedVersion).Where(v => v.Length > 0)
                    .OrderByDescending(v => NuGetVersion.TryParse(v, out var parsed) ? parsed : null).FirstOrDefault();
                list.Add(new Finding
                {
                    RuleId = vulnerable.RuleId,
                    Title = vulnerable.Title,
                    Severity = package.MaxSeverity,
                    Source = FindingSource.Dependency,
                    FilePath = package.DeclaredIn,
                    Line = FindPackageLine(files, package.DeclaredIn, package.PackageId),
                    Snippet = $"{package.PackageId} {package.Version}（{(package.IsDirect ? "直接参照" : "推移的な依存")}）",
                    Message = $"{package.PackageId} {package.Version} に既知の脆弱性 {package.Advisories.Count} 件: "
                              + string.Join("、", package.Advisories.Select(a => $"{a.Id}（{Labels.Of(a.Severity)}）"))
                              + (fixedVersion is null ? string.Empty : $"。{fixedVersion} 以上に更新してください。"),
                    Fingerprint = $"{package.PackageId.ToLowerInvariant()}|{package.Version}",
                });
            }
        }

        var deprecated = Rule("deprecated");
        if (deprecated is not null)
        {
            foreach (var (package, note) in result.Deprecated)
            {
                list.Add(DependencyFinding(deprecated, package, $"{package.PackageId} は非推奨です: {note}"));
            }
        }

        var unknown = Rule("unknown-package");
        if (unknown is not null)
        {
            foreach (var package in result.UnknownPackages)
            {
                var finding = DependencyFinding(unknown, package,
                    $"{package.PackageId} は nuget.org に存在しません。" + (result.HasCustomFeed ? "nuget.config に独自のフィードがあるため、社内パッケージの可能性があります。" : "実在しない名前（AI の幻覚）か綴り違いの可能性があります。"));
                if (result.HasCustomFeed)
                {
                    finding.Severity = Severity.Low;
                }

                list.Add(finding);
            }
        }

        var unknownVersion = Rule("unknown-version");
        if (unknownVersion is not null)
        {
            foreach (var package in result.UnknownVersions)
            {
                list.Add(DependencyFinding(unknownVersion, package, $"{package.PackageId} のバージョン {package.Version} は nuget.org にありません。"));
            }
        }

        return list;
    }

    private static Finding DependencyFinding(RuleDefinition rule, PackageReference package, string message) => new()
    {
        RuleId = rule.RuleId,
        Title = rule.Title,
        Severity = rule.Severity,
        Source = FindingSource.Dependency,
        FilePath = package.DeclaredIn,
        Line = package.Line,
        Snippet = $"{package.PackageId} {package.Version}",
        Message = message,
        Fingerprint = $"{package.PackageId.ToLowerInvariant()}|{package.Version}",
    };

    private static int FindPackageLine(IReadOnlyList<SourceFile> files, string declaredIn, string packageId)
    {
        var file = files.FirstOrDefault(f => string.Equals(f.RelativePath, declaredIn, StringComparison.OrdinalIgnoreCase));
        if (file is null)
        {
            return 0;
        }

        var index = file.Text.IndexOf("\"" + packageId + "\"", StringComparison.OrdinalIgnoreCase);
        return index < 0 ? 0 : RuleEngine.LocateInText(file.Text, index).Line;
    }

    // ---------- 例外 ----------

    /// <summary>登録済みの例外（期限内）を指紋で当てはめる。</summary>
    public static void ApplySuppressions(string targetName, IEnumerable<Finding> findings, IEnumerable<Suppression> suppressions)
    {
        var today = DateTime.Today;
        var map = suppressions
            .Where(s => s.TargetName == targetName && (s.ExpiresAt is null || s.ExpiresAt.Value.Date >= today))
            .GroupBy(s => s.Fingerprint)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);

        foreach (var finding in findings)
        {
            if (map.TryGetValue(finding.Fingerprint, out var s))
            {
                finding.Status = s.Status;
                finding.StatusReason = s.Reason + (s.ExpiresAt is null ? string.Empty : $"（期限 {s.ExpiresAt:yyyy-MM-dd}）");
                finding.StatusBy = s.ApprovedBy;
            }
        }
    }

    // ---------- 補助 ----------

    public static AuditSettings LoadAuditSettings(IReadOnlyDictionary<string, string> map)
    {
        Severity Parse(string key, Severity fallback) =>
            map.TryGetValue(key, out var text) && Enum.TryParse<Severity>(text, true, out var value) ? value : fallback;
        bool Bool(string key, bool fallback) =>
            map.TryGetValue(key, out var text) && bool.TryParse(text, out var value) ? value : fallback;

        return new AuditSettings
        {
            FailThreshold = Parse("verdict.fail_threshold", Severity.High),
            WarnThreshold = Parse("verdict.warn_threshold", Severity.Medium),
            RequireBuildCheck = Bool("verdict.require_build", true),
            RequireBinaryCheck = Bool("verdict.require_binary", true),
            RequireDependencyCheck = Bool("verdict.require_dependency", true),
            RequireEnvironmentCheck = Bool("verdict.require_environment", false),
            Pbkdf2MinSha1 = TrendService.GetInt(map, "crypto.pbkdf2_min_sha1", 1_300_000),
            Pbkdf2MinSha256 = TrendService.GetInt(map, "crypto.pbkdf2_min_sha256", 600_000),
            Pbkdf2MinSha512 = TrendService.GetInt(map, "crypto.pbkdf2_min_sha512", 210_000),
            FrameworkWarnDays = TrendService.GetInt(map, "framework.warn_days", 180),
        };
    }

    private static Dictionary<string, string> LoadDeprecated(IReadOnlyDictionary<string, string> map)
    {
        if (!map.TryGetValue("dependency.deprecated", out var json) || string.IsNullOrWhiteSpace(json))
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        try
        {
            var parsed = JsonSerializer.Deserialize<Dictionary<string, string>>(json) ?? new Dictionary<string, string>();
            return new Dictionary<string, string>(parsed, StringComparer.OrdinalIgnoreCase);
        }
        catch (JsonException)
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }
    }

    /// <summary>ルール一式の指紋。同じ指紋なら同じ基準で検証したことになる（担保レポートに載せる）。</summary>
    public static string ComputeRuleSetHash(IEnumerable<RuleDefinition> rules)
    {
        var text = new StringBuilder();
        foreach (var rule in rules.OrderBy(r => r.RuleId, StringComparer.Ordinal))
        {
            text.Append(rule.RuleId).Append('|').Append(rule.Detector).Append('|').Append(rule.Pattern).Append('|')
                .Append(rule.FileGlob).Append('|').Append((int)rule.Severity).Append('|').Append(rule.SkipTests).Append('\n');
        }

        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text.ToString()))).ToLowerInvariant();
    }

    /// <summary>ソースの .csproj から、自分のアセンブリ名（AssemblyName か、ファイル名）を集める。</summary>
    internal static List<string> GuessOwnAssemblyNames(IEnumerable<SourceFile> files)
    {
        var names = new List<string>();
        foreach (var file in files.Where(f => f.RelativePath.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase)))
        {
            var match = Regex.Match(file.Text, @"<AssemblyName>\s*([^<$]+?)\s*</AssemblyName>", RegexOptions.IgnoreCase, RuleEngine.RegexTimeout);
            names.Add(match.Success ? match.Groups[1].Value : Path.GetFileNameWithoutExtension(file.RelativePath));
        }

        return names;
    }

    internal static bool IsTestAssembly(string name, string relativePath) =>
        name.EndsWith(".Tests", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".Test", StringComparison.OrdinalIgnoreCase)
        || name.EndsWith(".UnitTests", StringComparison.OrdinalIgnoreCase) || SourceScanner.IsTestPath(relativePath);

    private static Regex? TryRegex(string pattern)
    {
        try
        {
            return RuleEngine.CreateRegex(pattern);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static bool SafeIsMatch(Regex regex, string text)
    {
        try
        {
            return regex.IsMatch(text);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private static string ReadLine(string path, int line)
    {
        try
        {
            if (!File.Exists(path))
            {
                return string.Empty;
            }

            return File.ReadLines(path).Skip(line - 1).FirstOrDefault() ?? string.Empty;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return string.Empty;
        }
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            Directory.Delete(path, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // 消せなくても検証結果には影響しない（一時フォルダーなので OS が後で片付ける）
        }
    }
}
