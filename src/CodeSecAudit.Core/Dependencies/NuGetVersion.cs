using System.Globalization;

namespace CodeSecAudit.Core.Dependencies;

/// <summary>
/// NuGet のバージョン（1.2.3 / 1.2.3.4 / 1.2.3-preview.1+meta）の比較。
/// SemVer 2.0 の規則に沿い、プレリリースは同じ数字のリリースより小さい。
/// </summary>
public sealed class NuGetVersion : IComparable<NuGetVersion>
{
    private NuGetVersion(int[] numbers, string[] prerelease, string original)
    {
        Numbers = numbers;
        Prerelease = prerelease;
        Original = original;
    }

    public int[] Numbers { get; }
    public string[] Prerelease { get; }
    public string Original { get; }

    public static bool TryParse(string? text, out NuGetVersion version)
    {
        version = null!;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        var t = text.Trim();
        var plus = t.IndexOf('+');
        if (plus >= 0)
        {
            t = t[..plus];
        }

        var dash = t.IndexOf('-');
        var core = dash >= 0 ? t[..dash] : t;
        var pre = dash >= 0 ? t[(dash + 1)..].Split('.', StringSplitOptions.RemoveEmptyEntries) : Array.Empty<string>();

        var parts = core.Split('.');
        if (parts.Length is < 1 or > 4)
        {
            return false;
        }

        var numbers = new int[4];
        for (var i = 0; i < parts.Length; i++)
        {
            if (!int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out numbers[i]))
            {
                return false;
            }
        }

        version = new NuGetVersion(numbers, pre, text.Trim());
        return true;
    }

    public int CompareTo(NuGetVersion? other)
    {
        if (other is null)
        {
            return 1;
        }

        for (var i = 0; i < 4; i++)
        {
            var c = Numbers[i].CompareTo(other.Numbers[i]);
            if (c != 0)
            {
                return c;
            }
        }

        // プレリリースが無い方が大きい
        if (Prerelease.Length == 0 && other.Prerelease.Length == 0)
        {
            return 0;
        }

        if (Prerelease.Length == 0)
        {
            return 1;
        }

        if (other.Prerelease.Length == 0)
        {
            return -1;
        }

        for (var i = 0; i < Math.Min(Prerelease.Length, other.Prerelease.Length); i++)
        {
            var a = Prerelease[i];
            var b = other.Prerelease[i];
            var aNumeric = int.TryParse(a, NumberStyles.None, CultureInfo.InvariantCulture, out var an);
            var bNumeric = int.TryParse(b, NumberStyles.None, CultureInfo.InvariantCulture, out var bn);
            int c;
            if (aNumeric && bNumeric)
            {
                c = an.CompareTo(bn);
            }
            else if (aNumeric != bNumeric)
            {
                c = aNumeric ? -1 : 1;
            }
            else
            {
                c = string.Compare(a, b, StringComparison.OrdinalIgnoreCase);
            }

            if (c != 0)
            {
                return c;
            }
        }

        return Prerelease.Length.CompareTo(other.Prerelease.Length);
    }

    public override string ToString() => Original;
}

/// <summary>
/// NuGet の範囲表記（"(, 13.0.1)" / "[8.0.0, 8.0.4]" / "[1.0.0]" / "1.0.0"）。
/// 脆弱性フィードの versions はこの表記で「影響を受けるバージョン」を表す。
/// </summary>
public sealed class NuGetVersionRange
{
    public NuGetVersion? Min { get; private init; }
    public bool MinInclusive { get; private init; }
    public NuGetVersion? Max { get; private init; }
    public bool MaxInclusive { get; private init; }
    public string Original { get; private init; } = string.Empty;

    public static bool TryParse(string? text, out NuGetVersionRange range)
    {
        range = null!;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        var t = text.Trim();
        if (t[0] is not ('[' or '('))
        {
            // 角括弧の無い "1.0.0" は「1.0.0 以上」
            if (!NuGetVersion.TryParse(t, out var only))
            {
                return false;
            }

            range = new NuGetVersionRange { Min = only, MinInclusive = true, Original = t };
            return true;
        }

        if (t.Length < 3 || t[^1] is not (']' or ')'))
        {
            return false;
        }

        var minInclusive = t[0] == '[';
        var maxInclusive = t[^1] == ']';
        var inner = t[1..^1];
        var comma = inner.IndexOf(',');
        if (comma < 0)
        {
            // [1.0.0] は「ちょうど 1.0.0」
            if (!NuGetVersion.TryParse(inner, out var exact))
            {
                return false;
            }

            range = new NuGetVersionRange { Min = exact, MinInclusive = true, Max = exact, MaxInclusive = true, Original = t };
            return true;
        }

        var left = inner[..comma].Trim();
        var right = inner[(comma + 1)..].Trim();
        NuGetVersion? min = null;
        NuGetVersion? max = null;
        if (left.Length > 0 && !NuGetVersion.TryParse(left, out min))
        {
            return false;
        }

        if (right.Length > 0 && !NuGetVersion.TryParse(right, out max))
        {
            return false;
        }

        range = new NuGetVersionRange
        {
            Min = min,
            MinInclusive = minInclusive,
            Max = max,
            MaxInclusive = maxInclusive,
            Original = t,
        };
        return true;
    }

    public bool Contains(NuGetVersion version)
    {
        if (Min is not null)
        {
            var c = version.CompareTo(Min);
            if (c < 0 || (c == 0 && !MinInclusive))
            {
                return false;
            }
        }

        if (Max is not null)
        {
            var c = version.CompareTo(Max);
            if (c > 0 || (c == 0 && !MaxInclusive))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>修正されたバージョン（範囲の上限が「未満」なら、その上限が最初の修正版）。</summary>
    public string FixedVersionHint => Max is not null && !MaxInclusive ? Max.Original : string.Empty;
}
