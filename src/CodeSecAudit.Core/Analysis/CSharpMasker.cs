namespace CodeSecAudit.Core.Analysis;

/// <summary>文字列リテラル 1 つ分の位置と中身。</summary>
/// <param name="HoleCount">補間の穴 {式} の数。0 なら中身はすべて固定の文字。</param>
public sealed record StringLiteral(int Start, int Length, string Content, bool IsInterpolated, bool IsVerbatim, bool IsRaw, int HoleCount = 0)
{
    public int End => Start + Length;
}

/// <summary>
/// マスク済みのソース。元の文字数と改行位置を保っているので、
/// どの見え方で見つけても、元のソースの行・列にそのまま戻せる。
/// </summary>
public sealed class MaskedSource
{
    private readonly int[] _lineStarts;

    public MaskedSource(string original, string code, string text, IReadOnlyList<StringLiteral> literals)
    {
        Original = original;
        Code = code;
        Text = text;
        Literals = literals;
        _lineStarts = ComputeLineStarts(original);
    }

    /// <summary>元のソース。</summary>
    public string Original { get; }

    /// <summary>コメントと文字列の中身を空白にしたもの（引用符と補間の穴 {式} は残る）。</summary>
    public string Code { get; }

    /// <summary>コメントだけを空白にしたもの（文字列は残る）。</summary>
    public string Text { get; }

    public IReadOnlyList<StringLiteral> Literals { get; }

    public int LineCount => _lineStarts.Length;

    /// <summary>文字位置を 1 始まりの行・列にする。</summary>
    public (int Line, int Column) GetLineColumn(int index)
    {
        index = Math.Clamp(index, 0, Math.Max(0, Original.Length));
        var line = Array.BinarySearch(_lineStarts, index);
        if (line < 0)
        {
            line = ~line - 1;
        }

        return (line + 1, index - _lineStarts[line] + 1);
    }

    /// <summary>1 始まりの行番号の元の行（改行なし）。</summary>
    public string GetLine(int line)
    {
        if (line < 1 || line > _lineStarts.Length)
        {
            return string.Empty;
        }

        var start = _lineStarts[line - 1];
        var end = line < _lineStarts.Length ? _lineStarts[line] : Original.Length;
        return Original[start..end].TrimEnd('\r', '\n');
    }

    internal static int[] ComputeLineStarts(string text)
    {
        var starts = new List<int> { 0 };
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] == '\n')
            {
                starts.Add(i + 1);
            }
        }

        return starts.ToArray();
    }
}

/// <summary>
/// C# のソースから「コメントを除いたもの」「コメントと文字列を除いたもの」を作る。
/// 参考にした解説手順書ジェネレーターの CodeMasker と同じ考え方で、
/// 文字数を変えずに空白へ置き換えるので行番号がずれない。
///
/// セキュリティ検査ではここが要になる。
/// ・「コメントに書いた BinaryFormatter」を危険 API と誤認しない（Code で見る）
/// ・SQL を文字列連結しているかを見分ける（引用符と補間の穴 {式} は Code に残す）
/// ・ハードコードされたパスワードを探す（Literals の中身を見る）
/// </summary>
public static class CSharpMasker
{
    public static MaskedSource Mask(string source)
    {
        source ??= string.Empty;
        var scanner = new Scanner(source);
        scanner.ScanCode(0, stopAtCloseBrace: false);
        return new MaskedSource(source, new string(scanner.Code), new string(scanner.Text), scanner.Literals);
    }

    private sealed class Scanner
    {
        private readonly string _s;

        public Scanner(string source)
        {
            _s = source;
            Code = source.ToCharArray();
            Text = source.ToCharArray();
        }

        public char[] Code { get; }
        public char[] Text { get; }
        public List<StringLiteral> Literals { get; } = new();

        private char At(int i) => i >= 0 && i < _s.Length ? _s[i] : '\0';

        private void BlankCode(int i)
        {
            if (i < _s.Length && _s[i] is not ('\r' or '\n'))
            {
                Code[i] = ' ';
            }
        }

        private void BlankBoth(int i)
        {
            if (i < _s.Length && _s[i] is not ('\r' or '\n'))
            {
                Code[i] = ' ';
                Text[i] = ' ';
            }
        }

        /// <summary>
        /// コードの部分を読み進める。stopAtCloseBrace のときは、対応の取れない } の位置で止まって返す
        /// （補間文字列の穴 {式} の中を読むときに使う）。
        /// </summary>
        public int ScanCode(int start, bool stopAtCloseBrace)
        {
            var i = start;
            var depth = 0;
            var atLineStart = true;

            while (i < _s.Length)
            {
                var c = _s[i];

                if (atLineStart && c == '#' && !stopAtCloseBrace)
                {
                    // #region 名前's などに ' が入っても文字リテラルと誤認しないよう、行ごと飛ばす
                    while (i < _s.Length && _s[i] != '\n')
                    {
                        i++;
                    }

                    continue;
                }

                if (c == '\n')
                {
                    atLineStart = true;
                    i++;
                    continue;
                }

                if (c is not (' ' or '\t' or '\r'))
                {
                    atLineStart = false;
                }

                if (c == '/' && At(i + 1) == '/')
                {
                    while (i < _s.Length && _s[i] != '\n')
                    {
                        BlankBoth(i);
                        i++;
                    }

                    continue;
                }

                if (c == '/' && At(i + 1) == '*')
                {
                    BlankBoth(i);
                    BlankBoth(i + 1);
                    i += 2;
                    while (i < _s.Length && !(_s[i] == '*' && At(i + 1) == '/'))
                    {
                        BlankBoth(i);
                        i++;
                    }

                    if (i < _s.Length)
                    {
                        BlankBoth(i);
                        BlankBoth(i + 1);
                        i += 2;
                    }

                    continue;
                }

                if (TryScanString(i, out var next))
                {
                    i = next;
                    continue;
                }

                if (c == '\'')
                {
                    i = ScanChar(i);
                    continue;
                }

                if (stopAtCloseBrace)
                {
                    if (c == '{')
                    {
                        depth++;
                    }
                    else if (c == '}')
                    {
                        if (depth == 0)
                        {
                            return i;
                        }

                        depth--;
                    }
                }

                i++;
            }

            return i;
        }

        private int ScanChar(int i)
        {
            // 'a' '\n' 'A' 。閉じが見つからなければ 1 文字進めるだけにする
            var j = i + 1;
            if (At(j) == '\\')
            {
                j += 2;
                while (j < _s.Length && j - i < 12 && _s[j] != '\'' && _s[j] != '\n')
                {
                    j++;
                }
            }
            else
            {
                j++;
            }

            if (At(j) != '\'')
            {
                return i + 1;
            }

            for (var k = i + 1; k < j; k++)
            {
                BlankCode(k);
            }

            return j + 1;
        }

        /// <summary>i から文字列リテラルが始まっていれば読み切って、次の位置を返す。</summary>
        private bool TryScanString(int i, out int next)
        {
            next = i;
            var j = i;
            var dollars = 0;
            var verbatim = false;

            // 接頭辞（$ の個数と @）。$@"" と @$"" の両方の順がある
            while (j < _s.Length && (_s[j] == '$' || _s[j] == '@'))
            {
                if (_s[j] == '$')
                {
                    dollars++;
                }
                else
                {
                    if (verbatim)
                    {
                        return false;
                    }

                    verbatim = true;
                }

                j++;
            }

            if (At(j) != '"')
            {
                return false;
            }

            // 識別子の一部（例: x"…" は無いが、念のため直前が英数字なら文字列とみなさない）
            if (dollars == 0 && !verbatim && i > 0 && (char.IsLetterOrDigit(_s[i - 1]) || _s[i - 1] == '_'))
            {
                return false;
            }

            var quotes = 0;
            while (At(j + quotes) == '"')
            {
                quotes++;
            }

            if (quotes >= 3)
            {
                next = ScanRawString(i, j, quotes, dollars);
                return true;
            }

            next = ScanRegularString(i, j, dollars > 0, verbatim);
            return true;
        }

        private int ScanRegularString(int literalStart, int quoteIndex, bool interpolated, bool verbatim)
        {
            var content = new System.Text.StringBuilder();
            var holes = 0;
            var j = quoteIndex + 1;
            while (j < _s.Length)
            {
                var c = _s[j];
                if (verbatim && c == '"' && At(j + 1) == '"')
                {
                    content.Append('"');
                    BlankCode(j);
                    BlankCode(j + 1);
                    j += 2;
                    continue;
                }

                if (c == '"')
                {
                    j++;
                    break;
                }

                if (!verbatim && c == '\\')
                {
                    content.Append(c).Append(At(j + 1));
                    BlankCode(j);
                    BlankCode(j + 1);
                    j += 2;
                    continue;
                }

                if (!verbatim && c == '\n')
                {
                    // 閉じ忘れ。行末で打ち切る
                    break;
                }

                if (interpolated && c == '{')
                {
                    if (At(j + 1) == '{')
                    {
                        content.Append('{');
                        BlankCode(j);
                        BlankCode(j + 1);
                        j += 2;
                        continue;
                    }

                    // 穴 {式} の中はコードとして読む（Code にも残す）
                    var close = ScanCode(j + 1, stopAtCloseBrace: true);
                    holes++;
                    content.Append('{').Append(_s, j + 1, Math.Max(0, close - j - 1)).Append('}');
                    j = close + 1;
                    continue;
                }

                if (interpolated && c == '}' && At(j + 1) == '}')
                {
                    content.Append('}');
                    BlankCode(j);
                    BlankCode(j + 1);
                    j += 2;
                    continue;
                }

                content.Append(c);
                BlankCode(j);
                j++;
            }

            Literals.Add(new StringLiteral(literalStart, j - literalStart, content.ToString(), interpolated, verbatim, false, holes));
            return j;
        }

        private int ScanRawString(int literalStart, int quoteIndex, int quotes, int dollars)
        {
            var content = new System.Text.StringBuilder();
            var holes = 0;
            var j = quoteIndex + quotes;
            while (j < _s.Length)
            {
                if (_s[j] == '"')
                {
                    var run = 0;
                    while (At(j + run) == '"')
                    {
                        run++;
                    }

                    if (run >= quotes)
                    {
                        j += run;
                        Literals.Add(new StringLiteral(literalStart, j - literalStart, content.ToString(), dollars > 0, false, true, holes));
                        return j;
                    }
                }

                if (dollars > 0 && _s[j] == '{')
                {
                    var run = 0;
                    while (At(j + run) == '{')
                    {
                        run++;
                    }

                    if (run >= dollars)
                    {
                        // 余分な { は文字。最後の $ 個ぶんが穴の開始
                        for (var k = 0; k < run - dollars; k++)
                        {
                            content.Append('{');
                            BlankCode(j + k);
                        }

                        var holeStart = j + run;
                        var close = ScanCode(holeStart, stopAtCloseBrace: true);
                        holes++;
                        content.Append('{').Append(_s, holeStart, Math.Max(0, close - holeStart)).Append('}');
                        j = close;
                        while (At(j) == '}' && j < _s.Length)
                        {
                            j++;
                        }

                        continue;
                    }
                }

                content.Append(_s[j]);
                BlankCode(j);
                j++;
            }

            Literals.Add(new StringLiteral(literalStart, j - literalStart, content.ToString(), dollars > 0, false, true, holes));
            return j;
        }
    }
}
