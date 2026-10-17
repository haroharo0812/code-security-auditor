using CodeSecAudit.Core.Analysis;
using CodeSecAudit.Core.Models;

namespace CodeSecAudit.Core.Rules.Analyzers;

/// <summary>組み込み解析器が見つけた 1 か所。</summary>
/// <param name="Index">元のソース上の文字位置。</param>
/// <param name="Detail">その場所に固有の説明（ルールの Message の後ろに付ける）。</param>
/// <param name="SeverityOverride">ルールの重大度より重く／軽くしたいとき。</param>
public sealed record AnalyzerHit(int Index, string Detail, Severity? SeverityOverride = null);

/// <summary>
/// 正規表現 1 本では判断できない検査（変数をさかのぼる・複数ファイルを見比べる など）。
/// ルールの Detector を Analyzer にし、Pattern に Name を書くと呼ばれる。
/// </summary>
public interface IBuiltInAnalyzer
{
    string Name { get; }

    /// <summary>ルール定義画面に出す説明。</summary>
    string Description { get; }

    /// <summary>対象ファイルの既定（ルールの FileGlob が空のとき）。</summary>
    string DefaultGlob { get; }

    IEnumerable<AnalyzerHit> Analyze(SourceFile file, AnalysisContext context);
}

/// <summary>式の切り出しなど、解析器で共通に使う道具。対象はマスク済みの Code（文字列の中身が空白）。</summary>
internal static class ExpressionTools
{
    /// <summary>
    /// start（開き括弧の直後）から、深さ 0 の「,」か「)」までを返す。
    /// Code は文字列の中身が空白なので、文字列内の , や ) で止まらない。
    /// </summary>
    public static (int Start, int End) ReadArgument(string code, int start)
    {
        var depth = 0;
        var i = start;
        while (i < code.Length)
        {
            var c = code[i];
            if (c is '(' or '[' or '{')
            {
                depth++;
            }
            else if (c is ')' or ']' or '}')
            {
                if (depth == 0)
                {
                    break;
                }

                depth--;
            }
            else if (c == ',' && depth == 0)
            {
                break;
            }
            else if (c == ';' && depth == 0)
            {
                break;
            }

            i++;
        }

        return (start, i);
    }

    /// <summary>開き括弧の直後から閉じ括弧までの引数を、深さ 0 の「,」で分けて返す。</summary>
    public static List<(int Start, int End)> ReadArguments(string code, int start)
    {
        var list = new List<(int, int)>();
        var k = start;
        while (k < code.Length && char.IsWhiteSpace(code[k]))
        {
            k++;
        }

        if (k < code.Length && code[k] == ')')
        {
            return list;
        }

        var i = start;
        while (i < code.Length)
        {
            var (s, e) = ReadArgument(code, i);
            list.Add((s, e));

            if (e >= code.Length || code[e] != ',')
            {
                break;
            }

            i = e + 1;
        }

        return list;
    }

    /// <summary>start から深さ 0 の「;」までを返す（代入の右辺など）。</summary>
    public static (int Start, int End) ReadStatement(string code, int start)
    {
        var depth = 0;
        var i = start;
        while (i < code.Length)
        {
            var c = code[i];
            if (c is '(' or '[' or '{')
            {
                depth++;
            }
            else if (c is ')' or ']' or '}')
            {
                if (depth == 0)
                {
                    break;
                }

                depth--;
            }
            else if (c == ';' && depth == 0)
            {
                break;
            }

            i++;
        }

        return (start, i);
    }

    /// <summary>深さ 0 の「+」（++ と += は除く）で式を分ける。</summary>
    public static List<string> SplitConcatenation(string expression)
    {
        var parts = new List<string>();
        var depth = 0;
        var last = 0;
        for (var i = 0; i < expression.Length; i++)
        {
            var c = expression[i];
            if (c is '(' or '[' or '{')
            {
                depth++;
            }
            else if (c is ')' or ']' or '}')
            {
                depth--;
            }
            else if (c == '+' && depth == 0)
            {
                var prev = i > 0 ? expression[i - 1] : ' ';
                var next = i + 1 < expression.Length ? expression[i + 1] : ' ';
                if (prev == '+' || next == '+' || next == '=')
                {
                    continue;
                }

                parts.Add(expression[last..i]);
                last = i + 1;
            }
        }

        parts.Add(expression[last..]);
        return parts;
    }

    /// <summary>マスク済みの式が、文字列リテラルだけでできているか（"   " / @"   "）。</summary>
    public static bool IsPlainLiteral(string maskedOperand)
    {
        var t = maskedOperand.Trim();
        while (t.StartsWith('(') && t.EndsWith(')'))
        {
            t = t[1..^1].Trim();
        }

        if (t.StartsWith("@\"", StringComparison.Ordinal))
        {
            t = t[1..];
        }

        return t.Length >= 2 && t[0] == '"' && t[^1] == '"' && t.IndexOf('"', 1) == t.Length - 1;
    }

    /// <summary>範囲に含まれる、穴のある補間文字列を返す。</summary>
    public static IEnumerable<StringLiteral> InterpolatedIn(MaskedSource masked, int start, int end) =>
        masked.Literals.Where(l => l.Start >= start && l.Start < end && l.IsInterpolated && l.HoleCount > 0);

    /// <summary>範囲に含まれる文字列リテラルの中身をつなげたもの（SQL らしさの判定用）。</summary>
    public static string LiteralTextIn(MaskedSource masked, int start, int end) =>
        string.Join(" ", masked.Literals.Where(l => l.Start >= start && l.Start < end).Select(l => l.Content));

    public static bool IsIdentifier(string text)
    {
        var t = text.Trim();
        if (t.Length == 0 || !(char.IsLetter(t[0]) || t[0] == '_' || t[0] == '@'))
        {
            return false;
        }

        return t.Skip(1).All(c => char.IsLetterOrDigit(c) || c is '_' or '.');
    }
}
