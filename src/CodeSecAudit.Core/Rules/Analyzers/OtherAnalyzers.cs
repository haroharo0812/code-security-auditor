using System.Globalization;
using System.Text.RegularExpressions;
using CodeSecAudit.Core.Analysis;
using CodeSecAudit.Core.Models;

namespace CodeSecAudit.Core.Rules.Analyzers;

/// <summary>
/// WinForms のパスワード入力欄が伏せ字になっていない（CWE-549）。
/// Designer.cs に「パスワードらしい名前の TextBox」があるのに、
/// UseSystemPasswordChar = true も PasswordChar の指定もどこにも無いものを指摘する。
/// </summary>
public sealed partial class PasswordTextBoxAnalyzer : IBuiltInAnalyzer
{
    public string Name => "PasswordTextBox";

    public string Description =>
        "Designer.cs で宣言された、名前に password / pass / pwd / pin を含む TextBox が、"
        + "UseSystemPasswordChar = true または PasswordChar で伏せ字になっているかを、同じフォルダーの C# ファイル全体で確かめます。";

    public string DefaultGlob => "*.Designer.cs;*.cs";

    [GeneratedRegex(@"\b(?:System\.Windows\.Forms\.)?(?:TextBox|MaskedTextBox)\s+(?<name>\w*(?:password|passwd|pass|pwd|pin|secret)\w*)\s*[;=]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PasswordField();

    public IEnumerable<AnalyzerHit> Analyze(SourceFile file, AnalysisContext context)
    {
        if (file.Kind != SourceKind.CSharp)
        {
            yield break;
        }

        var masked = context.GetCSharp(file);
        var matches = PasswordField().Matches(masked.Code);
        if (matches.Count == 0)
        {
            yield break;
        }

        var directory = Path.GetDirectoryName(file.RelativePath) ?? string.Empty;
        var siblings = context.Files
            .Where(f => f.Kind == SourceKind.CSharp
                        && string.Equals(Path.GetDirectoryName(f.RelativePath) ?? string.Empty, directory, StringComparison.OrdinalIgnoreCase))
            .Select(f => context.GetCSharp(f).Code)
            .ToList();

        foreach (Match match in matches)
        {
            var name = match.Groups["name"].Value;
            var masks = new Regex(@"\b" + Regex.Escape(name) + @"\s*\.\s*(?:UseSystemPasswordChar\s*=\s*true|PasswordChar\s*=\s*'[^']|PasswordChar\s*=\s*[^;'\s])",
                RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));
            if (siblings.Any(code => masks.IsMatch(code)))
            {
                continue;
            }

            yield return new AnalyzerHit(match.Groups["name"].Index,
                $"入力欄 {name} が伏せ字になっていません。肩越しののぞき見・画面共有・スクリーンショットで漏れます。");
        }
    }
}

/// <summary>
/// パスワードの保存に使う PBKDF2 の反復回数とハッシュ関数を確かめる（CWE-916）。
/// 旧来の new Rfc2898DeriveBytes(password, salt) は SHA-1・1,000 回で、今の基準では弱い。
/// 基準値は OWASP Password Storage Cheat Sheet（マスタで変更可）。
/// </summary>
public sealed partial class Pbkdf2Analyzer : IBuiltInAnalyzer
{
    public string Name => "Pbkdf2Iterations";

    public string Description =>
        "new Rfc2898DeriveBytes(…) / Rfc2898DeriveBytes.Pbkdf2(…) の反復回数とハッシュ関数を読み取り、"
        + "OWASP の推奨値（SHA-256 で 600,000 回など。マスタで変更可）に満たないものを指摘します。";

    public string DefaultGlob => "*.cs";

    [GeneratedRegex(@"\bnew\s+(?:System\.Security\.Cryptography\.)?Rfc2898DeriveBytes\s*\(|\bRfc2898DeriveBytes\s*\.\s*Pbkdf2\s*\(", RegexOptions.CultureInvariant)]
    private static partial Regex Call();

    public IEnumerable<AnalyzerHit> Analyze(SourceFile file, AnalysisContext context)
    {
        if (file.Kind != SourceKind.CSharp)
        {
            yield break;
        }

        var masked = context.GetCSharp(file);
        var code = masked.Code;
        foreach (Match match in Call().Matches(code))
        {
            var isStatic = match.Value.Contains("Pbkdf2", StringComparison.Ordinal);
            var args = ExpressionTools.ReadArguments(code, match.Index + match.Length);
            var texts = args.Select(a => code[a.Start..a.End].Trim()).ToList();

            if (!isStatic && texts.Count <= 2)
            {
                yield return new AnalyzerHit(match.Index,
                    "反復回数とハッシュ関数を省略しています（既定は SHA-1・1,000 回）。Rfc2898DeriveBytes.Pbkdf2 で SHA-256・600,000 回以上を指定してください。");
                continue;
            }

            var iterationText = texts.Count > 2 ? texts[2] : string.Empty;
            var algorithmText = texts.Count > 3 ? texts[3] : string.Empty;
            var algorithm = algorithmText.Contains("SHA512", StringComparison.OrdinalIgnoreCase) ? "SHA512"
                : algorithmText.Contains("SHA384", StringComparison.OrdinalIgnoreCase) ? "SHA384"
                : algorithmText.Contains("SHA256", StringComparison.OrdinalIgnoreCase) ? "SHA256"
                : algorithmText.Length == 0 ? "SHA1（省略時の既定）" : algorithmText.Contains("SHA1", StringComparison.OrdinalIgnoreCase) ? "SHA1" : algorithmText;

            var minimum = algorithm switch
            {
                "SHA512" => context.Settings.Pbkdf2MinSha512,
                "SHA384" or "SHA256" => context.Settings.Pbkdf2MinSha256,
                _ => context.Settings.Pbkdf2MinSha1,
            };

            var iterations = ResolveInteger(code, iterationText, match.Index);
            if (iterations is null)
            {
                continue;
            }

            if (iterations < minimum)
            {
                yield return new AnalyzerHit(match.Index,
                    $"反復回数が {iterations:N0} 回です（{algorithm} の推奨は {minimum:N0} 回以上）。");
            }
        }
    }

    /// <summary>数値リテラルか、同じファイル内の const / 代入から整数を読み取る。読めなければ null。</summary>
    internal static int? ResolveInteger(string code, string text, int beforeIndex)
    {
        var t = text.Replace("_", string.Empty).Trim();
        if (int.TryParse(t, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value))
        {
            return value;
        }

        if (!ExpressionTools.IsIdentifier(t))
        {
            return null;
        }

        var name = t.Contains('.') ? t[(t.LastIndexOf('.') + 1)..] : t;
        var declaration = new Regex(@"\b" + Regex.Escape(name) + @"\s*=\s*(?<v>[\d_]+)\s*;", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));
        var match = declaration.Match(code);
        if (match.Success && int.TryParse(match.Groups["v"].Value.Replace("_", string.Empty), NumberStyles.Integer,
                CultureInfo.InvariantCulture, out value))
        {
            return value;
        }

        return null;
    }
}

/// <summary>
/// 対象フレームワークのサポート終了（CWE-1104: 保守されない部品の使用）。
/// サポートが切れた .NET にはセキュリティ更新が出ないので、コードが正しくても安全とは言えない。
/// サポート終了日は .NET のリリース情報（トレンドの取り込み）で最新にする。
/// </summary>
public sealed partial class FrameworkSupportAnalyzer : IBuiltInAnalyzer
{
    public string Name => "FrameworkSupport";

    public string Description =>
        ".csproj の TargetFramework(s) を読み、.NET のサポート終了日と比べます。終了済みは重大度どおり、"
        + "終了間近（既定 180 日以内）は 1 段軽くして指摘します。.NET Framework 4.6.2 未満も指摘します。";

    public string DefaultGlob => "*.csproj;*.props";

    [GeneratedRegex(@"<TargetFrameworks?>(?<value>[^<]+)</TargetFrameworks?>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex TargetFramework();

    [GeneratedRegex(@"^net(?:coreapp)?(?<major>\d+)\.(?<minor>\d+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ModernTfm();

    [GeneratedRegex(@"^net(?<digits>[2-4]\d{1,2})$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex FrameworkTfm();

    public IEnumerable<AnalyzerHit> Analyze(SourceFile file, AnalysisContext context)
    {
        if (file.Kind != SourceKind.Project)
        {
            yield break;
        }

        var text = context.GetMaskedScript(file);
        foreach (Match match in TargetFramework().Matches(text))
        {
            var group = match.Groups["value"];
            foreach (var raw in group.Value.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var hit = Inspect(raw, group.Index, context);
                if (hit is not null)
                {
                    yield return hit;
                }
            }
        }
    }

    private static AnalyzerHit? Inspect(string tfm, int index, AnalysisContext context)
    {
        if (tfm.StartsWith("$(", StringComparison.Ordinal))
        {
            return null;
        }

        var framework = FrameworkTfm().Match(tfm);
        if (framework.Success)
        {
            // .NET Framework は OS の一部としてサポートされるが、4.6.2 未満はサポート終了
            var digits = framework.Groups["digits"].Value;
            var version = digits.Length == 2 ? int.Parse(digits, CultureInfo.InvariantCulture) * 10 : int.Parse(digits, CultureInfo.InvariantCulture);
            return version < 462
                ? new AnalyzerHit(index, $"{tfm} はサポートが終了した .NET Framework です。4.8.1 か、最新の .NET への移行が必要です。")
                : null;
        }

        var modern = ModernTfm().Match(tfm);
        if (!modern.Success)
        {
            return null;
        }

        var channel = $"{modern.Groups["major"].Value}.{modern.Groups["minor"].Value}";
        if (!context.Frameworks.TryGet(channel, out var eol, out var phase))
        {
            return null;
        }

        var basis = context.Frameworks.SourceDescription;
        if (eol is not null && eol.Value.Date < context.Settings.Today)
        {
            return new AnalyzerHit(index,
                $"{tfm}（.NET {channel}）は {eol:yyyy-MM-dd} にサポートが終了しています。セキュリティ更新が出ません（根拠: {basis}）。");
        }

        if (string.Equals(phase, "eol", StringComparison.OrdinalIgnoreCase))
        {
            return new AnalyzerHit(index, $"{tfm}（.NET {channel}）はサポート終了です（根拠: {basis}）。");
        }

        if (eol is not null && (eol.Value.Date - context.Settings.Today).TotalDays <= context.Settings.FrameworkWarnDays)
        {
            var days = (int)(eol.Value.Date - context.Settings.Today).TotalDays;
            return new AnalyzerHit(index,
                $"{tfm}（.NET {channel}）のサポート終了（{eol:yyyy-MM-dd}）まで残り {days} 日です。移行の計画が必要です（根拠: {basis}）。",
                Severity.Medium);
        }

        return null;
    }
}

/// <summary>
/// セキュリティの「やり残し」コメント（TODO: 認証を追加 など）。
/// AI は動く形を先に作り、検証・認証・暗号化を TODO で残すことが多い。コメントの中だけを見る。
/// </summary>
public sealed partial class SecurityTodoAnalyzer : IBuiltInAnalyzer
{
    public string Name => "SecurityTodo";

    public string Description =>
        "コメントに書かれた TODO / FIXME / HACK のうち、認証・権限・検証・暗号化・パスワード・SQL などセキュリティに関わるものを拾います。";

    public string DefaultGlob => "*.cs";

    [GeneratedRegex(@"\b(?:TODO|FIXME|HACK|XXX)\b[^\r\n]*?(?:auth|認証|権限|認可|validat|検証|入力チェック|sanitiz|escape|エスケープ|encrypt|暗号|hash|ハッシュ|password|パスワード|secret|秘密|security|セキュリティ|injection|インジェクション|sql|permission|role|ロール|token|トークン|certificate|証明書)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Todo();

    public IEnumerable<AnalyzerHit> Analyze(SourceFile file, AnalysisContext context)
    {
        if (file.Kind != SourceKind.CSharp)
        {
            yield break;
        }

        var masked = context.GetCSharp(file);
        foreach (Match match in Todo().Matches(masked.Original))
        {
            // コメントの中か＝コメントを空白にした Text で、その位置が空白になっているか
            if (masked.Text[match.Index] != ' ' || masked.Original[match.Index] == ' ')
            {
                continue;
            }

            // XML ドキュメントコメント（///）は説明文なので対象外（「TODO を拾う」という説明そのものを拾わない）
            var line = masked.GetLine(masked.GetLineColumn(match.Index).Line).Trim();
            if (line.StartsWith("///", StringComparison.Ordinal))
            {
                continue;
            }

            yield return new AnalyzerHit(match.Index, $"セキュリティの対応が未完了のまま残っています: {Shorten(line)}");
        }
    }

    private static string Shorten(string text) => text.Length <= 120 ? text : text[..120] + "…";
}

/// <summary>
/// PostgreSQL の SECURITY DEFINER 関数に search_path の固定が無い（CWE-427）。
/// CREATE FUNCTION / PROCEDURE ごとに区切り、その中に SECURITY DEFINER があって SET search_path が無いものを指摘する。
/// （正規表現 1 本だと関数の本体をまたいで判定してしまうため、文ごとに分けて見る）
/// </summary>
public sealed partial class PgSecurityDefinerAnalyzer : IBuiltInAnalyzer
{
    public string Name => "PgSecurityDefiner";

    public string Description => "SQL スクリプトの CREATE FUNCTION / PROCEDURE ごとに、SECURITY DEFINER なのに SET search_path が無いものを探します（PostgreSQL）。";

    public string DefaultGlob => "*.sql";

    [GeneratedRegex(@"(?i)\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)\b", RegexOptions.CultureInvariant)]
    private static partial Regex Create();

    [GeneratedRegex(@"(?i)\bSECURITY\s+DEFINER\b", RegexOptions.CultureInvariant)]
    private static partial Regex Definer();

    [GeneratedRegex(@"(?i)\bSET\s+search_path\b", RegexOptions.CultureInvariant)]
    private static partial Regex SearchPath();

    public IEnumerable<AnalyzerHit> Analyze(SourceFile file, AnalysisContext context)
    {
        if (file.Kind != SourceKind.Sql)
        {
            yield break;
        }

        var text = context.GetMaskedScript(file);
        var starts = Create().Matches(text).Select(m => m.Index).ToList();
        for (var i = 0; i < starts.Count; i++)
        {
            var end = i + 1 < starts.Count ? starts[i + 1] : text.Length;
            var segment = text[starts[i]..end];
            var definer = Definer().Match(segment);
            if (definer.Success && !SearchPath().IsMatch(segment))
            {
                yield return new AnalyzerHit(starts[i] + definer.Index, "SECURITY DEFINER の関数・プロシージャに SET search_path がありません。");
            }
        }
    }
}

/// <summary>
/// 空の catch（CWE-390）。中身もコメントも無いものだけを指摘する。
/// 「ここは失敗しても続行してよい」とコメントで理由を書いてある catch は、意図して握っているので指摘しない。
/// </summary>
public sealed partial class EmptyCatchAnalyzer : IBuiltInAnalyzer
{
    public string Name => "EmptyCatch";

    public string Description => "中身が空の catch ブロックのうち、続行してよい理由のコメントも無いものを指摘します。";

    public string DefaultGlob => "*.cs";

    [GeneratedRegex(@"\bcatch\s*(?:\(\s*[\w.]*(?:\s+\w+)?\s*\))?\s*(?:when\s*\([^)]*\)\s*)?\{(?<body>\s*)\}", RegexOptions.CultureInvariant)]
    private static partial Regex EmptyCatch();

    public IEnumerable<AnalyzerHit> Analyze(SourceFile file, AnalysisContext context)
    {
        if (file.Kind != SourceKind.CSharp)
        {
            yield break;
        }

        var masked = context.GetCSharp(file);
        foreach (Match match in EmptyCatch().Matches(masked.Code))
        {
            var body = match.Groups["body"];
            var original = masked.Original.Substring(body.Index, body.Length);
            if (original.Contains("//", StringComparison.Ordinal) || original.Contains("/*", StringComparison.Ordinal))
            {
                continue;
            }

            yield return new AnalyzerHit(match.Index, "catch ブロックが空で、続行してよい理由のコメントもありません。例外が黙って捨てられます。");
        }
    }
}
