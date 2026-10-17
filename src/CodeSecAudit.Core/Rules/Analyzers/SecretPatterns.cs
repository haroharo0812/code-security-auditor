using System.Text.RegularExpressions;

namespace CodeSecAudit.Core.Rules.Analyzers;

/// <summary>
/// 秘密情報の見分け方。ソース・設定ファイル・ビルド後の埋め込み文字列で同じ基準を使うため、ここに集める。
/// </summary>
public static partial class SecretPatterns
{
    /// <summary>形が決まっているトークン（取り違えがほぼ無いもの）。</summary>
    public static readonly (string Name, Regex Pattern)[] Tokens =
    {
        ("秘密鍵（PEM）", PrivateKey()),
        ("AWS アクセスキー", AwsAccessKey()),
        ("GitHub トークン", GitHubToken()),
        ("Slack トークン", SlackToken()),
        ("Microsoft Entra のクライアントシークレット", EntraSecret()),
        ("Azure Storage のアカウントキー", AzureStorageKey()),
        ("Google API キー", GoogleApiKey()),
        ("OpenAI / Anthropic などの API キー", LlmApiKey()),
        ("JWT", Jwt()),
    };

    [GeneratedRegex(@"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----", RegexOptions.CultureInvariant)]
    private static partial Regex PrivateKey();

    [GeneratedRegex(@"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", RegexOptions.CultureInvariant)]
    private static partial Regex AwsAccessKey();

    [GeneratedRegex(@"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b", RegexOptions.CultureInvariant)]
    private static partial Regex GitHubToken();

    [GeneratedRegex(@"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", RegexOptions.CultureInvariant)]
    private static partial Regex SlackToken();

    [GeneratedRegex(@"(?<![A-Za-z0-9_~.-])[A-Za-z0-9_~.-]{3}\dQ~[A-Za-z0-9_~.-]{31,34}(?![A-Za-z0-9_~.-])", RegexOptions.CultureInvariant)]
    private static partial Regex EntraSecret();

    [GeneratedRegex(@"AccountKey\s*=\s*[A-Za-z0-9+/]{40,}={0,2}", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex AzureStorageKey();

    [GeneratedRegex(@"\bAIza[0-9A-Za-z_-]{35}\b", RegexOptions.CultureInvariant)]
    private static partial Regex GoogleApiKey();

    [GeneratedRegex(@"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}\b", RegexOptions.CultureInvariant)]
    private static partial Regex LlmApiKey();

    [GeneratedRegex(@"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", RegexOptions.CultureInvariant)]
    private static partial Regex Jwt();

    /// <summary>接続文字列の Password= / Pwd= の値。</summary>
    [GeneratedRegex(@"(?<![A-Za-z])(?:Password|Pwd)\s*=\s*(?<value>'[^']*'|""[^""]*""|[^;""'<>\r\n]*)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    public static partial Regex ConnectionPassword();

    /// <summary>秘密らしい名前（変数・プロパティ・設定キー）。</summary>
    [GeneratedRegex(@"(?:password|passwd|passphrase|pwd|secret|apikey|api_key|accesskey|access_key|privatekey|private_key|clientsecret|client_secret|token|credential)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    public static partial Regex SecretName();

    /// <summary>名前だけで秘密と言い切れるもの（password・secret・api key など）。token・credential は含めない。</summary>
    [GeneratedRegex(@"(?:password|passwd|passphrase|pwd|secret|apikey|api_key|accesskey|access_key|privatekey|private_key)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    public static partial Regex StrongSecretName();

    /// <summary>鍵・トークンらしい値か（16 文字以上・空白なし・英字と数字の両方を含む）。</summary>
    public static bool LooksRandom(string value)
    {
        var v = value.Trim();
        if (v.Length < 16 || v.Any(char.IsWhiteSpace))
        {
            return false;
        }

        // 鍵・トークンは数字を含むのが普通（16 進・Base64）。英字と記号だけの「zz_never_match_zz」のような値は名前・目印とみなす
        var classes = 0;
        classes += v.Any(char.IsUpper) ? 1 : 0;
        classes += v.Any(char.IsLower) ? 1 : 0;
        classes += v.Any(char.IsDigit) ? 1 : 0;
        classes += v.Any(c => !char.IsLetterOrDigit(c)) ? 1 : 0;
        return v.Any(char.IsDigit) && v.Any(char.IsLetter) && classes >= 2;
    }

    /// <summary>
    /// 値がプレースホルダーか（実際の秘密ではない）。
    /// 空・{0}・${VAR}・%VAR%・&lt;your-password&gt;・*** などは指摘しない。
    /// </summary>
    public static bool IsPlaceholder(string value)
    {
        var v = value.Trim().Trim('\'', '"').Trim();
        if (v.Length == 0)
        {
            return true;
        }

        if (v.StartsWith('{') || v.StartsWith("${", StringComparison.Ordinal) || v.StartsWith("$(", StringComparison.Ordinal)
            || (v.StartsWith('%') && v.EndsWith('%')) || (v.StartsWith('<') && v.EndsWith('>'))
            || (v.StartsWith('[') && v.EndsWith(']')) || v.StartsWith("__", StringComparison.Ordinal))
        {
            return true;
        }

        if (v.All(c => c is '*' or 'x' or 'X' or '•' or '?' or '.' or '#'))
        {
            return true;
        }

        var lower = v.ToLowerInvariant();
        return lower is "null" or "none" or "string" or "password" or "secret" or "your_password" or "yourpassword"
            or "<password>" or "redacted" or "dummy" or "placeholder" or "todo" or "env" or "required"
            || lower.StartsWith("your", StringComparison.Ordinal) || lower.StartsWith("env:", StringComparison.Ordinal)
            || lower.StartsWith("keyvault", StringComparison.Ordinal) || lower.StartsWith("@microsoft.keyvault", StringComparison.Ordinal);
    }

    /// <summary>
    /// 秘密らしい名前に代入された値が、秘密ではなく「名前・ラベル・キー名」に見えるか。
    /// 例: "パスワード"（日本語のラベル）、"Password"・"X-Api-Key"（キー名）、"パスワードを入力してください"。
    /// </summary>
    public static bool LooksLikeLabelOrKeyName(string value)
    {
        var v = value.Trim();
        if (v.Length < 4)
        {
            return true;
        }

        if (v.Any(c => c > 0x7F) || v.Contains(' '))
        {
            return true;
        }

        var compact = v.Replace("-", string.Empty).Replace("_", string.Empty).Replace(".", string.Empty).Replace(":", string.Empty);
        if (SecretName().IsMatch(compact) && compact.All(char.IsLetterOrDigit))
        {
            return true;
        }

        // パス・URL・書式指定は値ではない
        return v.Contains('/') || v.Contains('\\') || v.Contains("{0") || v.StartsWith("http", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>表示用に伏せる。先頭 2 文字だけ残し、長さも分からないよう固定長の * にする。</summary>
    public static string Redact(string value)
    {
        var v = value.Trim();
        if (v.Length <= 2)
        {
            return "****";
        }

        return v[..2] + "********";
    }

    /// <summary>行の中の秘密らしい値をすべて伏せる（スニペットの表示用）。</summary>
    public static string RedactLine(string line)
    {
        var result = ConnectionPassword().Replace(line, m =>
        {
            var value = m.Groups["value"];
            if (!value.Success || value.Length == 0 || IsPlaceholder(value.Value))
            {
                return m.Value;
            }

            return m.Value[..(value.Index - m.Index)] + Redact(value.Value.Trim('\'', '"'));
        });

        foreach (var (_, pattern) in Tokens)
        {
            result = pattern.Replace(result, m => Redact(m.Value));
        }

        // name = "value" / "name": "value" / key="name" value="value" の値
        result = AssignedSecretLiteral().Replace(result, m =>
        {
            var value = m.Groups["value"].Value;
            if (IsPlaceholder(value) || LooksLikeLabelOrKeyName(value))
            {
                return m.Value;
            }

            return m.Value[..(m.Groups["value"].Index - m.Index)] + Redact(value) + m.Value[(m.Groups["value"].Index - m.Index + value.Length)..];
        });

        // 引用符なしの「名前: 値」「名前=値」（docker-compose.yml・.env・my.cnf・Dockerfile の ENV）
        result = AssignedSecretBare().Replace(result, m =>
        {
            var value = m.Groups["value"].Value;
            return IsPlaceholder(value) ? m.Value : m.Value[..(m.Groups["value"].Index - m.Index)] + Redact(value);
        });

        return result;
    }

    [GeneratedRegex(@"(?i)(?<![\w.-])[\w.-]*(?:password|passwd|pwd|secret|apikey|api_key|token)[\w.-]*[ \t]*[:=][ \t]*(?![""'$*])(?<value>[^\s""'#;,*]{3,})(?![^\s;,]*\*)", RegexOptions.CultureInvariant)]
    private static partial Regex AssignedSecretBare();

    [GeneratedRegex(@"(?:password|passwd|pwd|secret|apikey|api_key|accesskey|privatekey|clientsecret|client_secret|token|credential)\w*""?\s*(?:=|:|,|value\s*=)\s*@?""(?<value>[^""\r\n]*)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AssignedSecretLiteral();
}
