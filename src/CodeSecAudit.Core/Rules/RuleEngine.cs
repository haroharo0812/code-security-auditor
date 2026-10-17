using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Rules.Analyzers;

namespace CodeSecAudit.Core.Rules;

/// <summary>
/// ソース段階のルール（コード・設定・SQL・プロジェクトファイル・組み込み解析器）を実行する。
/// ビルド・成果物・依存パッケージの段階は、それぞれ別のクラスが同じルール定義を見て実行する。
/// </summary>
public sealed class RuleEngine
{
    /// <summary>利用者が書いた正規表現が暴走しても止まるように、1 回の照合に上限を付ける（ReDoS 対策）。</summary>
    public static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(2);

    private static readonly IReadOnlyDictionary<string, IBuiltInAnalyzer> AnalyzerMap =
        new IBuiltInAnalyzer[]
        {
            new SqlInjectionAnalyzer(),
            new HardcodedSecretAnalyzer(),
            new PasswordTextBoxAnalyzer(),
            new Pbkdf2Analyzer(),
            new FrameworkSupportAnalyzer(),
            new SecurityTodoAnalyzer(),
            new EmptyCatchAnalyzer(),
            new PgSecurityDefinerAnalyzer(),
        }.ToDictionary(a => a.Name, StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyCollection<IBuiltInAnalyzer> Analyzers => AnalyzerMap.Values.ToList();

    /// <summary>ソース段階で実行する種類。</summary>
    public static bool IsSourceStage(DetectorKind kind) => kind is DetectorKind.CodePattern or DetectorKind.TextPattern
        or DetectorKind.ConfigPattern or DetectorKind.SqlScriptPattern or DetectorKind.ProjectPattern or DetectorKind.Analyzer;

    public List<Finding> Run(IEnumerable<RuleDefinition> rules, AnalysisContext context, CancellationToken cancellationToken = default)
    {
        var findings = new List<Finding>();
        foreach (var rule in rules.Where(r => r.Enabled && IsSourceStage(r.Detector)))
        {
            cancellationToken.ThrowIfCancellationRequested();
            findings.AddRange(RunRule(rule, context, cancellationToken));
        }

        // 指紋（AssignFingerprints）は、ビルド・成果物・依存の段階の指摘と合わせてから最後に 1 回だけ付ける
        return findings;
    }

    /// <summary>ルール 1 本を実行する（ルール定義画面の「試す」でも使う）。</summary>
    public IEnumerable<Finding> RunRule(RuleDefinition rule, AnalysisContext context, CancellationToken cancellationToken = default)
    {
        var glob = string.IsNullOrWhiteSpace(rule.FileGlob) ? DefaultGlob(rule) : rule.FileGlob;
        var matcher = GlobMatcher.Create(glob);
        Regex? regex = null;
        IBuiltInAnalyzer? analyzer = null;

        if (rule.Detector == DetectorKind.Analyzer)
        {
            if (!AnalyzerMap.TryGetValue(rule.Pattern.Trim(), out analyzer))
            {
                yield break;
            }
        }
        else
        {
            regex = CreateRegex(rule.Pattern);
        }

        foreach (var file in context.Files)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if ((rule.SkipTests && file.IsTest) || !matcher.IsMatch(file.RelativePath))
            {
                continue;
            }

            if (analyzer is not null)
            {
                List<AnalyzerHit> hits;
                try
                {
                    hits = analyzer.Analyze(file, context).ToList();
                }
                catch (RegexMatchTimeoutException)
                {
                    continue;
                }

                foreach (var hit in hits)
                {
                    yield return CreateFinding(rule, file, context, hit.Index, hit.Detail, hit.SeverityOverride);
                }

                continue;
            }

            var target = SelectText(rule.Detector, file, context);
            if (target is null)
            {
                continue;
            }

            MatchCollection matches;
            try
            {
                matches = regex!.Matches(target);
                _ = matches.Count;
            }
            catch (RegexMatchTimeoutException)
            {
                continue;
            }

            foreach (Match match in matches)
            {
                yield return CreateFinding(rule, file, context, match.Index, string.Empty, null);
            }
        }
    }

    /// <summary>種類ごとに、正規表現を当てる「見え方」を選ぶ。対象外の種類のファイルなら null。</summary>
    private static string? SelectText(DetectorKind kind, SourceFile file, AnalysisContext context) => kind switch
    {
        DetectorKind.CodePattern when file.Kind == SourceKind.CSharp => context.GetCSharp(file).Code,
        DetectorKind.TextPattern when file.Kind == SourceKind.CSharp => context.GetCSharp(file).Text,
        DetectorKind.TextPattern when file.Kind is SourceKind.Config or SourceKind.Project or SourceKind.Sql => context.GetMaskedScript(file),
        DetectorKind.ConfigPattern when file.Kind == SourceKind.Config => context.GetMaskedScript(file),
        DetectorKind.SqlScriptPattern when file.Kind == SourceKind.Sql => context.GetMaskedScript(file),
        DetectorKind.ProjectPattern when file.Kind == SourceKind.Project => context.GetMaskedScript(file),
        _ => null,
    };

    public static string DefaultGlob(RuleDefinition rule) => rule.Detector switch
    {
        DetectorKind.CodePattern or DetectorKind.TextPattern => "*.cs",
        DetectorKind.ConfigPattern => "*.config;*.json;*.xml;*.settings;*.pubxml;*.conf;*.cnf;*.ini;*.ora;*.yml;*.yaml;*.manifest;*.env;Dockerfile;Containerfile",
        DetectorKind.SqlScriptPattern => "*.sql",
        DetectorKind.ProjectPattern => "*.csproj;*.props;*.targets",
        DetectorKind.Analyzer when AnalyzerMap.TryGetValue(rule.Pattern.Trim(), out var analyzer) => analyzer.DefaultGlob,
        _ => "*",
    };

    public static Regex CreateRegex(string pattern) =>
        new(pattern, RegexOptions.Multiline | RegexOptions.CultureInvariant, RegexTimeout);

    private static Finding CreateFinding(RuleDefinition rule, SourceFile file, AnalysisContext context, int index, string detail,
        Severity? severityOverride)
    {
        int line;
        int column;
        string lineText;
        if (file.Kind == SourceKind.CSharp)
        {
            var masked = context.GetCSharp(file);
            (line, column) = masked.GetLineColumn(index);
            lineText = masked.GetLine(line);
        }
        else
        {
            (line, column, lineText) = LocateInText(file.Text, index);
        }

        var source = file.Kind switch
        {
            SourceKind.Project => FindingSource.Project,
            SourceKind.Config => FindingSource.Config,
            _ => FindingSource.Source,
        };

        return new Finding
        {
            RuleId = rule.RuleId,
            Title = rule.Title,
            Severity = severityOverride ?? rule.Severity,
            Source = source,
            FilePath = file.RelativePath,
            Line = line,
            Column = column,
            Snippet = MakeSnippet(lineText, rule.MaskSnippet),
            Message = string.IsNullOrEmpty(detail) ? rule.Message : detail,
            Fingerprint = NormalizeForFingerprint(lineText),
        };
    }

    internal static (int Line, int Column, string LineText) LocateInText(string text, int index)
    {
        index = Math.Clamp(index, 0, text.Length);
        var line = 1;
        var lineStart = 0;
        for (var i = 0; i < index; i++)
        {
            if (text[i] == '\n')
            {
                line++;
                lineStart = i + 1;
            }
        }

        var lineEnd = text.IndexOf('\n', lineStart);
        var lineText = (lineEnd < 0 ? text[lineStart..] : text[lineStart..lineEnd]).TrimEnd('\r');
        return (line, index - lineStart + 1, lineText);
    }

    /// <summary>
    /// レポートに載せる 1 行。秘密情報らしい値（接続文字列のパスワード・トークンなど）は、どのルールの指摘でも必ず伏せる
    /// （「sa で接続している」指摘の 1 行にパスワードも写り込む、といった漏れを防ぐ）。
    /// mask はルールが秘密情報そのものを扱うことを示し、将来の強い伏せ方の切り替えに使う。
    /// </summary>
    public static string MakeSnippet(string lineText, bool mask)
    {
        _ = mask;
        var text = SecretPatterns.RedactLine(lineText.Trim());

        return text.Length <= 240 ? text : text[..240] + "…";
    }

    private static string NormalizeForFingerprint(string lineText) =>
        Regex.Replace(lineText.Trim(), @"\s+", " ", RegexOptions.None, RegexTimeout);

    /// <summary>
    /// 指紋 = ルール + ファイル + 正規化した行 + 同じ行の何番目か。
    /// 行番号を含めないので、上に行が増えても同じ指摘として扱え、例外（リスク受容・誤検知）が引き継がれる。
    /// 行の中身（秘密の値を含みうる）はハッシュにしてから保存する。
    /// </summary>
    public static void AssignFingerprints(List<Finding> findings)
    {
        var counter = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var finding in findings)
        {
            var basis = string.Join('|', finding.RuleId, finding.FilePath.Replace('\\', '/').ToLowerInvariant(), finding.Fingerprint);
            counter.TryGetValue(basis, out var occurrence);
            counter[basis] = occurrence + 1;
            finding.Fingerprint = ComputeFingerprint(basis + "|" + occurrence.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    public static string ComputeFingerprint(string basis) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(basis)))[..24].ToLowerInvariant();

    /// <summary>ルール定義が実行できる形か確かめる。問題があれば理由を返す。</summary>
    public static string? Validate(RuleDefinition rule)
    {
        if (string.IsNullOrWhiteSpace(rule.RuleId))
        {
            return "ルール ID を入力してください。";
        }

        if (!Regex.IsMatch(rule.RuleId, @"^[A-Za-z0-9][A-Za-z0-9_.-]{1,39}$", RegexOptions.None, RegexTimeout))
        {
            return "ルール ID は英数字と - _ . で 2〜40 文字にしてください。";
        }

        if (string.IsNullOrWhiteSpace(rule.Title))
        {
            return "名前を入力してください。";
        }

        if (rule.Detector == DetectorKind.Analyzer)
        {
            return AnalyzerMap.ContainsKey(rule.Pattern.Trim())
                ? null
                : $"組み込み解析器「{rule.Pattern}」はありません。使えるもの: {string.Join(", ", AnalyzerMap.Keys)}";
        }

        if (rule.Detector == DetectorKind.Environment)
        {
            return EnvironmentPatterns.Contains(rule.Pattern.Trim()) ? null : $"稼働環境のルールの Pattern は {string.Join(" / ", EnvironmentPatterns)} のどれかです。";
        }

        if (rule.Detector == DetectorKind.Dependency)
        {
            return DependencyPatterns.Contains(rule.Pattern.Trim()) ? null : $"依存パッケージのルールの Pattern は {string.Join(" / ", DependencyPatterns)} のどれかです。";
        }

        if (string.IsNullOrWhiteSpace(rule.Pattern))
        {
            return "パターン（正規表現）を入力してください。";
        }

        try
        {
            _ = CreateRegex(rule.Pattern);
        }
        catch (ArgumentException ex)
        {
            return "正規表現の書き方に誤りがあります: " + ex.Message;
        }

        return null;
    }

    /// <summary>依存パッケージのルールで使える Pattern。</summary>
    public static readonly string[] DependencyPatterns = { "vulnerable", "deprecated", "unknown-package", "unknown-version" };

    /// <summary>稼働環境のルールで使える Pattern。</summary>
    public static readonly string[] EnvironmentPatterns = { "eol", "patch", "cve", "checkpoint" };
}

/// <summary>*.cs;*.config のようなファイル名の絞り込み。パス区切りを含む指定はパス全体と比べる。</summary>
public sealed class GlobMatcher
{
    private readonly List<(Regex Regex, bool MatchPath)> _patterns = new();

    private GlobMatcher()
    {
    }

    public static GlobMatcher Create(string glob)
    {
        var matcher = new GlobMatcher();
        foreach (var part in glob.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var normalized = part.Replace('\\', '/');
            var regex = "^" + Regex.Escape(normalized).Replace(@"\*\*/", "(?:.*/)?").Replace(@"\*", "[^/]*").Replace(@"\?", "[^/]") + "$";
            matcher._patterns.Add((new Regex(regex, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RuleEngine.RegexTimeout),
                normalized.Contains('/')));
        }

        return matcher;
    }

    public bool IsMatch(string relativePath)
    {
        if (_patterns.Count == 0)
        {
            return true;
        }

        var path = relativePath.Replace('\\', '/');
        var name = Path.GetFileName(path);
        return _patterns.Any(p => p.Regex.IsMatch(p.MatchPath ? path : name));
    }
}
