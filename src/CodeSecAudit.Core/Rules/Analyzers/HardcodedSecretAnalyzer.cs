using System.Text.RegularExpressions;
using CodeSecAudit.Core.Analysis;
using CodeSecAudit.Core.Models;

namespace CodeSecAudit.Core.Rules.Analyzers;

/// <summary>
/// ソースと設定ファイルに書き込まれた秘密情報（パスワード・API キー・秘密鍵）を探す（CWE-798）。
/// AI はサンプルを動かすために接続文字列へパスワードを直書きしがちで、それがそのまま配布物に残る。
/// C# は文字列リテラルの中身だけを見るので、コメントの例示は拾わない。
/// </summary>
public sealed partial class HardcodedSecretAnalyzer : IBuiltInAnalyzer
{
    public string Name => "HardcodedSecret";

    public string Description =>
        "文字列リテラルと設定ファイルの値から、接続文字列のパスワード・秘密らしい名前に入れた値・"
        + "形の決まったトークン（秘密鍵 / AWS / GitHub / Entra のクライアントシークレット など）を探します。";

    public string DefaultGlob => "*.cs;*.config;*.json;*.xml;*.settings;*.pubxml;*.ini;*.cnf;*.conf;*.env;*.yml;*.yaml";

    [GeneratedRegex(@"(?<name>[A-Za-z_][\w.]*)\s*(?:=|:)\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex AssignedTo();

    // 辞書の初期化 { "Password", "値" }・Add("Password", "値")・インデクサー ["Password"] = "値" のキー名。
    // 配列 ["a", "b", "c"] の要素どうしを「キーと値」と取り違えないよう、直前が { か Add( のものだけにする
    // （new[] { … } / = { … } / new List<string> { … } の { は配列・リストなので除く）
    [GeneratedRegex(@"(?:(?<![\]=>)]\s*)\{|\bAdd\s*\(|\bTryAdd\s*\()\s*""(?<name>[^""]+)""\s*,\s*$|\[\s*""(?<name>[^""]+)""\s*\]\s*=\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex DictionaryKey();

    // JSON の "Key": "value"
    [GeneratedRegex(@"""(?<name>[^""\r\n]+)""\s*:\s*""(?<value>(?:[^""\\\r\n]|\\.)*)""", RegexOptions.CultureInvariant)]
    private static partial Regex JsonPair();

    // XML の <add key="…" value="…"> / <Setting Name="…"> … <Value>…</Value>
    [GeneratedRegex(@"<add\s[^>]*?(?:key|name)\s*=\s*""(?<name>[^""]+)""[^>]*?\svalue\s*=\s*""(?<value>[^""]*)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex XmlAdd();

    [GeneratedRegex(@"<Setting\s[^>]*?Name\s*=\s*""(?<name>[^""]+)""[^>]*>\s*<Value[^>]*>(?<value>[^<]*)</Value>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex XmlSetting();

    [GeneratedRegex(@"<(?<name>\w*(?:Password|Secret|ApiKey|Token)\w*)>(?<value>[^<]+)</\k<name>>", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex XmlElement();

    // .env / INI / my.cnf / YAML の「名前 = 値」「名前: 値」
    [GeneratedRegex(@"(?m)^[ \t-]*(?:export\s+)?(?<name>[A-Za-z_][\w.-]*)[ \t]*[=:][ \t]*[""']?(?<value>[^""'\r\n#]+?)[""']?[ \t]*$", RegexOptions.CultureInvariant)]
    private static partial Regex KeyValueLine();

    public IEnumerable<AnalyzerHit> Analyze(SourceFile file, AnalysisContext context)
    {
        return file.Kind switch
        {
            SourceKind.CSharp => AnalyzeCSharp(context.GetCSharp(file)),
            SourceKind.Config or SourceKind.Project => AnalyzeConfig(context.GetMaskedScript(file)),
            _ => Enumerable.Empty<AnalyzerHit>(),
        };
    }

    private static IEnumerable<AnalyzerHit> AnalyzeCSharp(MaskedSource masked)
    {
        foreach (var literal in masked.Literals)
        {
            var content = literal.Content;
            if (content.Length < 4)
            {
                continue;
            }

            var hit = InspectValueText(content, literal.Start);
            if (hit is not null)
            {
                yield return hit;
                continue;
            }

            if (literal.HoleCount > 0)
            {
                continue;
            }

            // 秘密らしい名前の変数・プロパティ・辞書キーに入れている値
            var lineStart = masked.Code.LastIndexOf('\n', Math.Max(0, literal.Start - 1)) + 1;
            var before = masked.Code[lineStart..literal.Start].TrimEnd();
            if (before.EndsWith('@') || before.EndsWith('$'))
            {
                before = before[..^1].TrimEnd();
            }

            var name = AssignedTo().Match(before) is { Success: true } assigned
                ? assigned.Groups["name"].Value
                : DictionaryKeyBefore(masked, lineStart, literal.Start);

            if (name is null || !SecretPatterns.SecretName().IsMatch(name))
            {
                continue;
            }

            if (SecretPatterns.IsPlaceholder(content) || SecretPatterns.LooksLikeLabelOrKeyName(content))
            {
                continue;
            }

            // token / credential のような意味の広い名前（DetectToken・TokenType など）は、値が鍵らしく見えるときだけ指摘する
            if (!SecretPatterns.StrongSecretName().IsMatch(name) && !SecretPatterns.LooksRandom(content))
            {
                continue;
            }

            yield return new AnalyzerHit(literal.Start,
                $"秘密らしい名前「{name}」に固定の値を入れています（値: {SecretPatterns.Redact(content)}）。");
        }
    }

    /// <summary>辞書の初期化 { "Password", "値" } / Add("Password", "値") のキー名。</summary>
    private static string? DictionaryKeyBefore(MaskedSource masked, int lineStart, int literalStart)
    {
        var text = masked.Text[lineStart..literalStart];
        var match = DictionaryKey().Match(text);
        return match.Success ? match.Groups["name"].Value : null;
    }

    /// <summary>値そのものを見て判断できるもの（トークンの形・接続文字列のパスワード）。</summary>
    private static AnalyzerHit? InspectValueText(string content, int index)
    {
        foreach (var (tokenName, pattern) in SecretPatterns.Tokens)
        {
            var match = pattern.Match(content);
            if (match.Success)
            {
                return new AnalyzerHit(index, $"{tokenName}が書き込まれています（{SecretPatterns.Redact(match.Value)}）。", Severity.Critical);
            }
        }

        var password = SecretPatterns.ConnectionPassword().Match(content);
        if (password.Success && LooksLikeConnectionString(content))
        {
            var value = password.Groups["value"].Value;
            if (!SecretPatterns.IsPlaceholder(value))
            {
                return new AnalyzerHit(index, $"接続文字列にパスワードが書き込まれています（{SecretPatterns.Redact(value.Trim('\'', '"'))}）。");
            }
        }

        return null;
    }

    private static bool LooksLikeConnectionString(string text) =>
        text.Contains(';') || text.Contains("Server", StringComparison.OrdinalIgnoreCase)
                           || text.Contains("Data Source", StringComparison.OrdinalIgnoreCase)
                           || text.Contains("User ID", StringComparison.OrdinalIgnoreCase)
                           || text.Contains("Uid", StringComparison.OrdinalIgnoreCase);

    private static IEnumerable<AnalyzerHit> AnalyzeConfig(string text)
    {
        // 同じ値を別の書き方の検査で二重に報告しないよう、報告した範囲を覚えておく
        var reported = new List<(int Start, int End)>();
        bool TryReport(int start, int length)
        {
            var end = start + Math.Max(1, length);
            if (reported.Any(r => start < r.End && r.Start < end))
            {
                return false;
            }

            reported.Add((start, end));
            return true;
        }

        foreach (var regex in new[] { JsonPair(), XmlAdd(), XmlSetting(), XmlElement(), KeyValueLine() })
        {
            foreach (Match match in regex.Matches(text))
            {
                var name = match.Groups["name"].Value;
                var valueGroup = match.Groups["value"];
                var value = System.Net.WebUtility.HtmlDecode(valueGroup.Value);

                var hit = InspectValueText(value, valueGroup.Index);
                if (hit is not null)
                {
                    if (TryReport(valueGroup.Index, valueGroup.Length))
                    {
                        yield return hit;
                    }

                    continue;
                }

                if (!SecretPatterns.SecretName().IsMatch(name) || SecretPatterns.IsPlaceholder(value)
                    || SecretPatterns.LooksLikeLabelOrKeyName(value)
                    || (!SecretPatterns.StrongSecretName().IsMatch(name) && !SecretPatterns.LooksRandom(value)))
                {
                    continue;
                }

                if (TryReport(valueGroup.Index, valueGroup.Length))
                {
                    yield return new AnalyzerHit(valueGroup.Index,
                        $"設定「{name}」に秘密情報が平文で書かれています（{SecretPatterns.Redact(value)}）。");
                }
            }
        }

        // 上の形に当てはまらない書き方（connectionString="…Password=…" など）
        foreach (Match match in SecretPatterns.ConnectionPassword().Matches(text))
        {
            var value = match.Groups["value"].Value;
            if (SecretPatterns.IsPlaceholder(value) || !TryReport(match.Index, match.Length))
            {
                continue;
            }

            yield return new AnalyzerHit(match.Index,
                $"接続文字列にパスワードが書き込まれています（{SecretPatterns.Redact(value.Trim('\'', '"'))}）。");
        }

        foreach (var (tokenName, pattern) in SecretPatterns.Tokens)
        {
            foreach (Match match in pattern.Matches(text))
            {
                if (TryReport(match.Index, match.Length))
                {
                    yield return new AnalyzerHit(match.Index, $"{tokenName}が書き込まれています（{SecretPatterns.Redact(match.Value)}）。", Severity.Critical);
                }
            }
        }
    }

}
