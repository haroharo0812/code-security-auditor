using System.Text.RegularExpressions;
using CodeSecAudit.Core.Analysis;
using CodeSecAudit.Core.Models;

namespace CodeSecAudit.Core.Rules.Analyzers;

/// <summary>
/// SQL を文字列の連結・補間・string.Format で組み立てて実行している箇所を探す（CWE-89）。
///
/// AI が書いた ADO.NET のコードで最も多い危険がこれで、
/// 「new SqlCommand($"SELECT … WHERE Name = '{txtName.Text}'")」のように 1 行で済ませてしまう。
/// 実行する側（SqlCommand・CommandText・FromSqlRaw・Dapper など）を起点に、渡している式を調べ、
/// 変数なら同じファイルの中で代入をさかのぼる（StringBuilder の Append も見る）。
/// </summary>
public sealed partial class SqlInjectionAnalyzer : IBuiltInAnalyzer
{
    public string Name => "SqlInjection";

    public string Description =>
        "SqlCommand / CommandText / SqlDataAdapter / ExecuteSqlRaw / FromSqlRaw / Dapper に渡す SQL が、"
        + "連結（+）・補間（$\"…{x}\"）・string.Format・StringBuilder で作られていないかを調べます。変数はファイル内の代入をさかのぼります。";

    public string DefaultGlob => "*.cs";

    // 実行する側。種類によって「SQL らしさ」の確認が要るかどうかが変わる
    [GeneratedRegex(@"\bnew\s+(?:System\.Data\.SqlClient\.|Microsoft\.Data\.SqlClient\.)?(?:Sql|SqlCe|OleDb|Odbc|Npgsql|MySql|Sqlite|SQLite|Oracle|DB2|Db2|Fb)(?:Command|DataAdapter)\s*\(", RegexOptions.CultureInvariant)]
    private static partial Regex ConstructorSink();

    [GeneratedRegex(@"\.CommandText\s*=(?!=)", RegexOptions.CultureInvariant)]
    private static partial Regex CommandTextSink();

    [GeneratedRegex(@"\.(?:ExecuteSqlRaw|ExecuteSqlRawAsync|FromSqlRaw|SqlQueryRaw)\s*(?:<[^>()]*>)?\s*\(", RegexOptions.CultureInvariant)]
    private static partial Regex EfRawSink();

    [GeneratedRegex(@"\.(?:Query|QueryFirst|QueryFirstOrDefault|QuerySingle|QuerySingleOrDefault|QueryMultiple|Execute|ExecuteScalar|ExecuteReader)(?:Async)?\s*(?:<[^>()]*>)?\s*\(", RegexOptions.CultureInvariant)]
    private static partial Regex DapperSink();

    [GeneratedRegex(@"\b(?:SELECT|INSERT|UPDATE|DELETE|MERGE|EXEC|EXECUTE|WHERE|FROM|INTO|VALUES|ORDER\s+BY|DROP|TRUNCATE)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SqlKeyword();

    [GeneratedRegex(@"\b(?:string|String)\s*\.\s*(?:Format|Concat|Join)\s*\(", RegexOptions.CultureInvariant)]
    private static partial Regex StringFormat();

    public IEnumerable<AnalyzerHit> Analyze(SourceFile file, AnalysisContext context)
    {
        if (file.Kind != SourceKind.CSharp)
        {
            yield break;
        }

        var masked = context.GetCSharp(file);
        var code = masked.Code;

        foreach (Match match in ConstructorSink().Matches(code))
        {
            var (start, end) = ExpressionTools.ReadArgument(code, match.Index + match.Length);
            var finding = Inspect(masked, start, end, match.Index, requireSqlEvidence: false);
            if (finding is not null)
            {
                yield return new AnalyzerHit(match.Index, finding);
            }
        }

        foreach (Match match in CommandTextSink().Matches(code))
        {
            var (start, end) = ExpressionTools.ReadStatement(code, match.Index + match.Length);
            var finding = Inspect(masked, start, end, match.Index, requireSqlEvidence: false);
            if (finding is not null)
            {
                yield return new AnalyzerHit(match.Index, finding);
            }
        }

        foreach (Match match in EfRawSink().Matches(code))
        {
            var (start, end) = ExpressionTools.ReadArgument(code, match.Index + match.Length);
            var finding = Inspect(masked, start, end, match.Index, requireSqlEvidence: false);
            if (finding is not null)
            {
                yield return new AnalyzerHit(match.Index,
                    finding + " EF Core では FromSql / ExecuteSql（補間はパラメーター化される）か、SqlParameter を渡してください。");
            }
        }

        foreach (Match match in DapperSink().Matches(code))
        {
            // Execute( などの名前は SQL 以外にも多いので、SQL のキーワードが見えるときだけ指摘する
            var (start, end) = ExpressionTools.ReadArgument(code, match.Index + match.Length);
            var finding = Inspect(masked, start, end, match.Index, requireSqlEvidence: true);
            if (finding is not null)
            {
                yield return new AnalyzerHit(match.Index, finding);
            }
        }
    }

    /// <summary>実行側に渡している式を調べ、危険なら説明を返す。安全・判断できないときは null。</summary>
    private string? Inspect(MaskedSource masked, int start, int end, int sinkIndex, bool requireSqlEvidence, int depth = 0)
    {
        var code = masked.Code;
        if (end <= start)
        {
            return null;
        }

        var expression = code[start..end];
        var reason = DescribeUnsafeExpression(masked, start, end);
        if (reason is not null)
        {
            if (requireSqlEvidence && !SqlKeyword().IsMatch(ExpressionTools.LiteralTextIn(masked, start, end)))
            {
                return null;
            }

            return reason;
        }

        // 変数を渡している場合は、同じファイルの中で手前の代入をさかのぼる
        var trimmed = expression.Trim();
        if (depth == 0 && ExpressionTools.IsIdentifier(trimmed) && !trimmed.Contains('.'))
        {
            return TraceVariable(masked, trimmed, sinkIndex, requireSqlEvidence);
        }

        return null;
    }

    private string? DescribeUnsafeExpression(MaskedSource masked, int start, int end)
    {
        var code = masked.Code;
        var expression = code[start..end];

        var interpolated = ExpressionTools.InterpolatedIn(masked, start, end).FirstOrDefault(l => !AllHolesAreConstants(masked, l));
        if (interpolated is not null)
        {
            var (line, _) = masked.GetLineColumn(interpolated.Start);
            return $"SQL を補間文字列（$\"…{{式}}\"）で組み立てています（{line} 行目、穴 {interpolated.HoleCount} 個）。値は SqlParameter で渡してください。";
        }

        if (StringFormat().IsMatch(expression))
        {
            return "SQL を string.Format / Concat / Join で組み立てています。値は SqlParameter で渡してください。";
        }

        var parts = ExpressionTools.SplitConcatenation(expression);
        if (parts.Count > 1)
        {
            var dynamicParts = parts.Where(p => !ExpressionTools.IsPlainLiteral(p) && p.Trim().Length > 0).ToList();
            if (dynamicParts.Count > 0)
            {
                var names = string.Join(", ", dynamicParts.Select(p => p.Trim()).Take(3));
                return $"SQL を文字列連結（+）で組み立てています（連結している値: {names}）。値は SqlParameter で渡してください。";
            }
        }

        return null;
    }

    [GeneratedRegex(@"\{(?<expr>[^{}]+)\}", RegexOptions.CultureInvariant)]
    private static partial Regex Hole();

    /// <summary>
    /// 補間の穴 {式} がすべて「同じファイルで const 宣言された名前」なら、外部入力は入らないので安全とみなす。
    /// 例: const string Columns = "id, name"; … $"SELECT {Columns} FROM t WHERE id = @id"
    /// </summary>
    internal static bool AllHolesAreConstants(MaskedSource masked, StringLiteral literal)
    {
        var holes = Hole().Matches(literal.Content).Select(m => m.Groups["expr"].Value).ToList();
        if (holes.Count == 0)
        {
            return false;
        }

        foreach (var hole in holes)
        {
            // 書式指定（:N2）と幅指定（,10）を除いた式
            var expression = hole.Split(':', ',')[0].Trim();
            if (expression.StartsWith("nameof(", StringComparison.Ordinal))
            {
                continue;
            }

            if (!ExpressionTools.IsIdentifier(expression))
            {
                return false;
            }

            var name = expression.Contains('.') ? expression[(expression.LastIndexOf('.') + 1)..] : expression;
            var declaration = new Regex(@"\bconst\s+[\w.?<>]+\s+" + Regex.Escape(name) + @"\s*=", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));
            if (!declaration.IsMatch(masked.Code) && !IsLiteralOnlyLocal(masked, name, literal.Start))
            {
                return false;
            }
        }

        return true;
    }

    [GeneratedRegex(@"^\s*(?:[^?;""]*\?\s*)?(?:@?""[^""]*""|[Ss]tring\s*\.\s*Empty)\s*(?::\s*(?:@?""[^""]*""|[Ss]tring\s*\.\s*Empty)\s*)?$", RegexOptions.CultureInvariant)]
    private static partial Regex LiteralOrTernaryOfLiterals();

    /// <summary>
    /// 直前で「固定の文字列」か「条件 ? 固定の文字列 : 固定の文字列」だけを代入したローカル変数か。
    /// 例: var column = includeContent ? "content" : "NULL AS content"; … $"SELECT {column} FROM t"
    /// （マスク済みの Code では文字列の中身が空白なので、引用符の並びだけで判定できる）
    /// </summary>
    private static bool IsLiteralOnlyLocal(MaskedSource masked, string name, int beforeIndex)
    {
        var code = masked.Code;
        var assignment = new Regex(@"(?<![\w.])" + Regex.Escape(name) + @"\s*=(?!=)", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));
        Match? last = null;
        foreach (Match match in assignment.Matches(code[..Math.Min(beforeIndex, code.Length)], Math.Max(0, beforeIndex - 5000)))
        {
            last = match;
        }

        if (last is null)
        {
            return false;
        }

        var (start, end) = ExpressionTools.ReadStatement(code, last.Index + last.Length);
        var rhs = code[start..end];
        return LiteralOrTernaryOfLiterals().IsMatch(rhs) && !ExpressionTools.InterpolatedIn(masked, start, end).Any();
    }

    private string? TraceVariable(MaskedSource masked, string name, int sinkIndex, bool requireSqlEvidence)
    {
        var code = masked.Code;

        // 代入（= と +=）を手前から探す。宣言（string sql = …）もここに含まれる
        var assignment = new Regex(@"(?<![\w.])" + Regex.Escape(name) + @"\s*(\+?=)(?!=)", RegexOptions.CultureInvariant,
            TimeSpan.FromSeconds(2));
        var windowStart = Math.Max(0, sinkIndex - 20000);
        string? found = null;

        foreach (Match match in assignment.Matches(code[..sinkIndex], windowStart))
        {
            var (start, end) = ExpressionTools.ReadStatement(code, match.Index + match.Length);
            var isAppend = match.Groups[1].Value == "+=";
            var rhs = code[start..end].Trim();
            var (line, _) = masked.GetLineColumn(match.Index);

            if (isAppend && rhs.Length > 0 && !ExpressionTools.IsPlainLiteral(rhs))
            {
                var reason = DescribeUnsafeExpression(masked, start, end)
                             ?? $"SQL の変数 {name} に値を += で連結しています（{line} 行目: {rhs}）。";
                found = $"変数 {name} をさかのぼると: " + reason;
            }
            else
            {
                var reason = DescribeUnsafeExpression(masked, start, end);
                if (reason is not null)
                {
                    found = $"変数 {name}（{line} 行目で代入）をさかのぼると: " + reason;
                }
                else if (rhs.EndsWith(".ToString()", StringComparison.Ordinal))
                {
                    var builder = rhs[..^".ToString()".Length].Trim();
                    if (ExpressionTools.IsIdentifier(builder))
                    {
                        var appended = TraceStringBuilder(masked, builder, match.Index);
                        found = appended is null ? null : $"変数 {name} は StringBuilder {builder} から作られ、" + appended;
                    }
                }
                else
                {
                    // 安全な値で代入し直している。それより前の連結は効かなくなる
                    found = null;
                }
            }
        }

        if (found is null)
        {
            return null;
        }

        if (requireSqlEvidence)
        {
            var literalText = ExpressionTools.LiteralTextIn(masked, windowStart, sinkIndex);
            if (!SqlKeyword().IsMatch(literalText))
            {
                return null;
            }
        }

        return found;
    }

    private static string? TraceStringBuilder(MaskedSource masked, string builder, int beforeIndex)
    {
        var code = masked.Code;
        var append = new Regex(@"(?<![\w.])" + Regex.Escape(builder) + @"\s*\.\s*(Append|AppendLine|AppendFormat|Insert)\s*\(",
            RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));
        var start = Math.Max(0, beforeIndex - 20000);

        foreach (Match match in append.Matches(code[..beforeIndex], start))
        {
            var arguments = ExpressionTools.ReadArguments(code, match.Index + match.Length);
            if (arguments.Count == 0)
            {
                continue;
            }

            var method = match.Groups[1].Value;
            var (line, _) = masked.GetLineColumn(match.Index);

            if (method == "AppendFormat")
            {
                return $"{line} 行目で AppendFormat により値を埋め込んでいます。";
            }

            var (s, e) = method == "Insert" && arguments.Count > 1 ? arguments[1] : arguments[0];
            var argument = code[s..e].Trim();
            if (argument.Length == 0 || ExpressionTools.IsPlainLiteral(argument))
            {
                continue;
            }

            if (ExpressionTools.InterpolatedIn(masked, s, e).Any() || ExpressionTools.SplitConcatenation(argument).Count > 1
                || ExpressionTools.IsIdentifier(argument) || argument.Contains('('))
            {
                return $"{line} 行目で {method}({argument}) により値をそのまま埋め込んでいます。";
            }
        }

        return null;
    }
}
