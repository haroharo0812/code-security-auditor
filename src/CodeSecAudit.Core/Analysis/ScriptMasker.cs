using System.Text;

namespace CodeSecAudit.Core.Analysis;

/// <summary>
/// SQL スクリプトと設定ファイル（XML / JSON）のコメントを空白にする。
/// 「コメントアウトした危険な設定」を指摘しないためのもの。文字数は変えない。
/// </summary>
public static class ScriptMasker
{
    /// <summary>T-SQL の -- 行コメントと /* */ ブロックコメント（入れ子可）を空白にする。文字列 '…' はそのまま。</summary>
    public static string MaskSql(string source)
    {
        source ??= string.Empty;
        var buffer = source.ToCharArray();
        var i = 0;
        while (i < source.Length)
        {
            var c = source[i];
            if (c == '\'')
            {
                i++;
                while (i < source.Length)
                {
                    if (source[i] == '\'' && i + 1 < source.Length && source[i + 1] == '\'')
                    {
                        i += 2;
                        continue;
                    }

                    if (source[i] == '\'')
                    {
                        i++;
                        break;
                    }

                    i++;
                }

                continue;
            }

            if (c == '-' && i + 1 < source.Length && source[i + 1] == '-')
            {
                while (i < source.Length && source[i] != '\n')
                {
                    Blank(buffer, source, i++);
                }

                continue;
            }

            if (c == '/' && i + 1 < source.Length && source[i + 1] == '*')
            {
                var depth = 0;
                while (i < source.Length)
                {
                    if (source[i] == '/' && i + 1 < source.Length && source[i + 1] == '*')
                    {
                        depth++;
                        Blank(buffer, source, i++);
                        Blank(buffer, source, i++);
                        continue;
                    }

                    if (source[i] == '*' && i + 1 < source.Length && source[i + 1] == '/')
                    {
                        depth--;
                        Blank(buffer, source, i++);
                        Blank(buffer, source, i++);
                        if (depth == 0)
                        {
                            break;
                        }

                        continue;
                    }

                    Blank(buffer, source, i++);
                }

                continue;
            }

            i++;
        }

        return new string(buffer);
    }

    /// <summary>XML の &lt;!-- --&gt; と、JSON の // ・ /* */ コメントを空白にする（JSON の文字列 "…" の中は触らない）。</summary>
    public static string MaskConfig(string source)
    {
        source ??= string.Empty;
        var buffer = source.ToCharArray();
        var trimmed = source.TrimStart('﻿', ' ', '\t', '\r', '\n');
        var isXml = trimmed.StartsWith('<');
        var i = 0;

        while (i < source.Length)
        {
            if (isXml)
            {
                if (string.CompareOrdinal(source, i, "<!--", 0, 4) == 0)
                {
                    var end = source.IndexOf("-->", i + 4, StringComparison.Ordinal);
                    end = end < 0 ? source.Length : end + 3;
                    while (i < end)
                    {
                        Blank(buffer, source, i++);
                    }

                    continue;
                }

                i++;
                continue;
            }

            var c = source[i];
            if (c == '"')
            {
                i++;
                while (i < source.Length && source[i] != '"' && source[i] != '\n')
                {
                    i += source[i] == '\\' ? 2 : 1;
                }

                i++;
                continue;
            }

            if (c == '/' && i + 1 < source.Length && source[i + 1] == '/')
            {
                while (i < source.Length && source[i] != '\n')
                {
                    Blank(buffer, source, i++);
                }

                continue;
            }

            if (c == '/' && i + 1 < source.Length && source[i + 1] == '*')
            {
                var end = source.IndexOf("*/", i + 2, StringComparison.Ordinal);
                end = end < 0 ? source.Length : end + 2;
                while (i < end)
                {
                    Blank(buffer, source, i++);
                }

                continue;
            }

            i++;
        }

        return new string(buffer);
    }

    private static void Blank(char[] buffer, string source, int index)
    {
        if (index < source.Length && source[index] is not ('\r' or '\n'))
        {
            buffer[index] = ' ';
        }
    }

    /// <summary>テキストを行に分けずに、行番号付きの検索結果を作るための小道具。</summary>
    internal static string Normalize(string text) => new StringBuilder(text).Replace("\r\n", "\n").ToString();
}
