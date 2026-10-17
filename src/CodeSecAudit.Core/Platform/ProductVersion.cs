using System.Globalization;
using System.Text.RegularExpressions;
using CodeSecAudit.Core.Models;

namespace CodeSecAudit.Core.Platform;

/// <summary>
/// 製品のバージョンの比較。OS・RDBMS はバージョンの書き方がまちまちなので、
/// 「数字の並び」と「英字」に分けて左から比べる（16.0.4135.4 / 8.4.2 / 10.6.18 / 19c / 3.46.1 / 10.0.26100.4652）。
/// 数字の並びが短い方は 0 で埋める（16 と 16.0 は同じ）。
/// </summary>
public static partial class ProductVersion
{
    [GeneratedRegex(@"\d+|[A-Za-z]+", RegexOptions.CultureInvariant)]
    private static partial Regex Token();

    public static int Compare(string a, string b)
    {
        var x = Tokens(a);
        var y = Tokens(b);
        var length = Math.Max(x.Count, y.Count);
        for (var i = 0; i < length; i++)
        {
            var left = i < x.Count ? x[i] : "0";
            var right = i < y.Count ? y[i] : "0";
            var leftNumber = long.TryParse(left, NumberStyles.None, CultureInfo.InvariantCulture, out var ln);
            var rightNumber = long.TryParse(right, NumberStyles.None, CultureInfo.InvariantCulture, out var rn);
            int c;
            if (leftNumber && rightNumber)
            {
                c = ln.CompareTo(rn);
            }
            else if (leftNumber != rightNumber)
            {
                // 数字と英字が並んだら数字の方を大きくする（16.0 > 16.0beta）
                c = leftNumber ? 1 : -1;
            }
            else
            {
                c = string.Compare(left, right, StringComparison.OrdinalIgnoreCase);
            }

            if (c != 0)
            {
                return c;
            }
        }

        return 0;
    }

    /// <summary>"10.6.18-MariaDB" の後ろの説明や、ビルドの付記を落とした比較用のトークン列。</summary>
    public static List<string> Tokens(string version)
    {
        var text = (version ?? string.Empty).Trim();
        var dash = text.IndexOf('-', StringComparison.Ordinal);
        if (dash > 0 && char.IsDigit(text[0]))
        {
            text = text[..dash];
        }

        return Token().Matches(text).Select(m => m.Value).ToList();
    }

    public static bool IsValid(string version) => Tokens(version).Count > 0 && char.IsDigit(version.Trim().FirstOrDefault());

    /// <summary>CPE（cpe:2.3:part:vendor:product:version:update:...）の各項目。</summary>
    public static string[] SplitCpe(string cpe)
    {
        // \: のエスケープを壊さないように分ける
        var parts = new List<string>();
        var current = new System.Text.StringBuilder();
        for (var i = 0; i < cpe.Length; i++)
        {
            if (cpe[i] == '\\' && i + 1 < cpe.Length)
            {
                current.Append(cpe[i + 1]);
                i++;
                continue;
            }

            if (cpe[i] == ':')
            {
                parts.Add(current.ToString());
                current.Clear();
                continue;
            }

            current.Append(cpe[i]);
        }

        parts.Add(current.ToString());
        return parts.ToArray();
    }

    /// <summary>
    /// その範囲（cpeMatch）が、入っているバージョンに当てはまるか。
    /// ・範囲（versionStart/End）があればそれで判定
    /// ・範囲が無く CPE の version が具体的なら、その版と同じかで判定
    /// ・範囲が無く version が * / - なら「その製品のすべての版」とみなす
    /// </summary>
    public static bool Affects(CveRange range, string installed)
    {
        var hasRange = range.StartIncluding.Length + range.StartExcluding.Length + range.EndIncluding.Length + range.EndExcluding.Length > 0;
        if (hasRange)
        {
            if (range.StartIncluding.Length > 0 && Compare(installed, range.StartIncluding) < 0)
            {
                return false;
            }

            if (range.StartExcluding.Length > 0 && Compare(installed, range.StartExcluding) <= 0)
            {
                return false;
            }

            if (range.EndIncluding.Length > 0 && Compare(installed, range.EndIncluding) > 0)
            {
                return false;
            }

            if (range.EndExcluding.Length > 0 && Compare(installed, range.EndExcluding) >= 0)
            {
                return false;
            }

            return true;
        }

        var parts = SplitCpe(range.Criteria);
        var version = parts.Length > 5 ? parts[5] : "*";
        if (version is "*" or "-" or "")
        {
            return true;
        }

        // CPE の version は「その版だけ」。入っているバージョンがその版で始まるかで見る（16.0 → 16.0.4135.4 は同じ系列とは限らないので完全一致を基本にする）
        return Compare(installed, version) == 0;
    }

    /// <summary>CVSS の基本値から重大度（9.0 以上=緊急、7.0 以上=高、4.0 以上=中、0 より大=低）。値が無ければ中とする。</summary>
    public static Severity FromCvss(double score) => score switch
    {
        >= 9.0 => Severity.Critical,
        >= 7.0 => Severity.High,
        >= 4.0 => Severity.Medium,
        > 0 => Severity.Low,
        _ => Severity.Medium,
    };
}
