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

    /// <summary>
    /// # で始まるコメント（pg_hba.conf / postgresql.conf / my.cnf / sqlnet.ora / YAML / Dockerfile）を空白にする。
    /// semicolon が true なら行頭の ; もコメント（my.ini などの INI 形式）。引用符の中の # はそのまま。
    /// </summary>
    public static string MaskHashComments(string source, bool semicolon)
    {
        source ??= string.Empty;
        var buffer = source.ToCharArray();
        var atLineStart = true;
        char quote = '\0';
        for (var i = 0; i < source.Length; i++)
        {
            var c = source[i];
            if (c == '\n')
            {
                atLineStart = true;
                quote = '\0';
                continue;
            }

            if (quote != '\0')
            {
                if (c == quote)
                {
                    quote = '\0';
                }

                continue;
            }

            if (c is '"' or '\'')
            {
                quote = c;
                atLineStart = false;
                continue;
            }

            if (c == '#' || (semicolon && atLineStart && c == ';'))
            {
                while (i < source.Length && source[i] != '\n')
                {
                    Blank(buffer, source, i++);
                }

                i--;
                continue;
            }

            if (c is not (' ' or '\t' or '\r'))
            {
                atLineStart = false;
            }
        }

        return new string(buffer);
    }

    /// <summary>ファイル名から、設定ファイルのコメントの書き方を選んで空白にする。</summary>
    public static string MaskConfigByName(string fileName, string source)
    {
        var extension = Path.GetExtension(fileName).ToLowerInvariant();
        return extension switch
        {
            ".conf" or ".ora" or ".yml" or ".yaml" or ".env" => MaskHashComments(source, semicolon: false),
            ".cnf" or ".ini" => MaskHashComments(source, semicolon: true),
            "" => MaskHashComments(source, semicolon: false),
            _ => MaskConfig(source),
        };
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
