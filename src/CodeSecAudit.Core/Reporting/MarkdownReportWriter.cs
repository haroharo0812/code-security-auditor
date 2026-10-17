using System.Text;
using CodeSecAudit.Core.Analysis;
using CodeSecAudit.Core.Models;

namespace CodeSecAudit.Core.Reporting;

/// <summary>AI 修正指示ファイルの作り方。</summary>
public sealed class AiInstructionOptions
{
    /// <summary>この重大度以上の未対応だけを載せる。</summary>
    public Severity MinimumSeverity { get; set; } = Severity.Low;

    /// <summary>指摘箇所の前後に何行のコードを添えるか（AI が場所を取り違えないように）。</summary>
    public int ContextLines { get; set; } = 3;

    /// <summary>1 つのルールに載せる箇所の上限（多すぎると AI が途中で手を抜くため）。</summary>
    public int MaxLocationsPerRule { get; set; } = 30;
}

/// <summary>
/// Markdown の出力 2 種。
/// ・AI 修正指示 … Claude Code / GitHub Copilot などの AI に「そのまま渡して直させる」ための指示書。
///   守ること（動作を変えない・警告を抑止しない・存在するパッケージだけ使う 等）→ 優先順の修正一覧 → 完了条件 → 再検証の手順
/// ・セキュリティ確認結果レポート（Markdown 版）… リポジトリに置いて差分で追えるように
/// </summary>
public static class MarkdownReportWriter
{
    public static string WriteAiInstructions(ReportData data, AiInstructionOptions? options = null)
    {
        options ??= new AiInstructionOptions();
        var scan = data.Scan;
        var md = new StringBuilder();
        var targets = data.OpenFindings.Where(f => f.Severity >= options.MinimumSeverity).ToList();

        md.AppendLine($"# セキュリティ修正指示（AI 向け）: {scan.TargetName}");
        md.AppendLine();
        md.AppendLine($"- 検証: #{scan.ScanId}（{scan.StartedAt:yyyy-MM-dd HH:mm}、CodeSecAudit {scan.ToolVersion}）");
        md.AppendLine($"- 判定: **{Labels.Of(scan.Verdict)}**（未対応 緊急 {scan.CriticalCount} / 高 {scan.HighCount} / 中 {scan.MediumCount} / 低 {scan.LowCount}）");
        md.AppendLine($"- 対象フォルダー: `{scan.TargetPath}`");
        md.AppendLine($"- この指示書に載せた指摘: {targets.Count} 件（{Labels.Of(options.MinimumSeverity)}以上の未対応。例外として登録済みのものは除外）");
        md.AppendLine();

        if (targets.Count == 0)
        {
            md.AppendLine("修正が必要な指摘はありません。");
            return md.ToString();
        }

        md.AppendLine("## あなた（AI）への依頼");
        md.AppendLine();
        md.AppendLine("このリポジトリに対してセキュリティ検証を行い、以下の問題が見つかりました。");
        md.AppendLine("**優先度の高い順に**、各項目の「修正方法」に従ってソースコードを修正してください。");
        md.AppendLine();
        md.AppendLine("### 必ず守ること");
        md.AppendLine();
        md.AppendLine("1. 指摘された箇所の**セキュリティ上の問題だけ**を直し、画面の動作・入出力・データの形式は変えないこと。");
        md.AppendLine("2. 警告や指摘を**隠して消さない**こと（`#pragma warning disable`・`[SuppressMessage]`・`<NoWarn>`・空の catch・ルールの無効化はすべて禁止）。誤検知だと判断した項目は、修正せずに理由を報告すること（例外の登録は人が判断します）。");
        md.AppendLine("3. 秘密情報（パスワード・キー・トークン）はソースと設定ファイルから削除し、**その値を回答・コミットメッセージ・コメントに書かない**こと。");
        md.AppendLine("4. パッケージを追加・更新する場合は、**nuget.org に実在する公式のパッケージとバージョンだけ**を使うこと（存在しない名前を作らない）。");
        md.AppendLine("5. 暗号・認証は自作せず、.NET 標準の API（`RandomNumberGenerator`・`Rfc2898DeriveBytes.Pbkdf2`・`AesGcm`・`ProtectedData` など）を使うこと。");
        md.AppendLine("6. SQL は必ずパラメーター化（`SqlParameter`）し、文字列の連結・補間で SQL を作らないこと。");
        md.AppendLine("7. 修正後に `dotnet build` が通り、既存のテストが成功することを確認すること。");
        md.AppendLine("8. 最後に、項目ごとに「何を・どのファイルで・どう変えたか」と、直せなかった項目とその理由を一覧で報告すること。");
        md.AppendLine();

        md.AppendLine("## 修正一覧（優先順）");
        md.AppendLine();
        md.AppendLine("| # | 重大度 | ルール | 件数 | 内容 |");
        md.AppendLine("|---|---|---|---|---|");
        var groups = targets.GroupBy(f => f.RuleId)
            .Select(g => (RuleId: g.Key, Items: g.OrderBy(f => f.FilePath).ThenBy(f => f.Line).ToList(), Max: g.Max(f => f.Severity)))
            .OrderByDescending(g => g.Max).ThenByDescending(g => g.Items.Count).ThenBy(g => g.RuleId)
            .ToList();
        var index = 0;
        foreach (var group in groups)
        {
            index++;
            md.AppendLine($"| {index} | {Labels.Of(group.Max)} | {group.RuleId} | {group.Items.Count} | {Cell(group.Items[0].Title)} |");
        }

        md.AppendLine();
        index = 0;
        foreach (var group in groups)
        {
            index++;
            var rule = data.Rules.GetValueOrDefault(group.RuleId);
            md.AppendLine($"### {index}. [{Labels.Of(group.Max)}] {group.RuleId} {group.Items[0].Title}（{group.Items.Count} 箇所）");
            md.AppendLine();
            if (rule is not null)
            {
                md.AppendLine($"**問題:** {rule.Message} {rule.Rationale}");
                md.AppendLine();
                md.AppendLine($"**修正方法:** {rule.AiInstruction}");
                md.AppendLine();
                var refs = new List<string>();
                if (rule.Cwe.Length > 0)
                {
                    refs.Add(rule.Cwe);
                }

                if (rule.Owasp.Length > 0)
                {
                    refs.Add("OWASP " + rule.Owasp);
                }

                if (rule.CaRule.Length > 0)
                {
                    refs.Add("Microsoft " + rule.CaRule);
                }

                if (rule.ReferenceUrl.Length > 0)
                {
                    refs.Add(rule.ReferenceUrl);
                }

                if (refs.Count > 0)
                {
                    md.AppendLine("**参考:** " + string.Join(" / ", refs));
                    md.AppendLine();
                }
            }

            md.AppendLine("**対象箇所:**");
            md.AppendLine();
            foreach (var finding in group.Items.Take(options.MaxLocationsPerRule))
            {
                var location = finding.Line > 0 ? $"{finding.FilePath}:{finding.Line}" : finding.FilePath;
                md.AppendLine($"- `{location}`（{Labels.Of(finding.Severity)}・{Labels.Of(finding.Source)}）— {finding.Message}");
                var context = ReadContext(scan.TargetPath, finding, options.ContextLines, rule?.MaskSnippet ?? false);
                if (context.Length > 0)
                {
                    md.AppendLine();
                    md.AppendLine("  ```" + Fence(finding.FilePath));
                    foreach (var line in context.Split('\n'))
                    {
                        md.AppendLine("  " + line.TrimEnd('\r'));
                    }

                    md.AppendLine("  ```");
                }
                else if (finding.Snippet.Length > 0)
                {
                    md.AppendLine($"  - 該当: `{finding.Snippet.Replace("`", "'", StringComparison.Ordinal)}`");
                }
            }

            if (group.Items.Count > options.MaxLocationsPerRule)
            {
                md.AppendLine($"- ほか {group.Items.Count - options.MaxLocationsPerRule} 箇所（同じ方針で修正すること。一覧は確認結果レポートを参照）");
            }

            md.AppendLine();
            md.AppendLine("**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。");
            md.AppendLine();
        }

        md.AppendLine("## 修正後の確認（人が行う）");
        md.AppendLine();
        md.AppendLine("1. AI の修正内容（差分）をレビューし、動作が変わっていないことを確認する。");
        md.AppendLine("2. CodeSecAudit で同じフォルダーを再検証し、上記のルール ID が消えていることを確認する。");
        md.AppendLine("3. 判定が合格（または条件付き合格）になったら、「セキュリティ担保報告書」を作成して承認を受ける。");
        md.AppendLine();
        md.AppendLine("> このファイルは CodeSecAudit が自動生成しました。秘密情報の値は伏せ字にしています。");
        return md.ToString();
    }

    public static string WriteResultReport(ReportData data)
    {
        var scan = data.Scan;
        var md = new StringBuilder();
        md.AppendLine($"# セキュリティ確認結果レポート: {scan.TargetName}");
        md.AppendLine();
        md.AppendLine($"- 検証: #{scan.ScanId}　{scan.StartedAt:yyyy-MM-dd HH:mm}　実施者 {scan.Operator}　CodeSecAudit {scan.ToolVersion}");
        md.AppendLine($"- **判定: {Labels.Of(scan.Verdict)}**");
        foreach (var reason in scan.VerdictReason.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            md.AppendLine($"  - {reason.Trim()}");
        }

        md.AppendLine();
        md.AppendLine("## 検証の範囲と方法");
        md.AppendLine();
        md.AppendLine("| 段階 | 状態 | 内容 |");
        md.AppendLine("|---|---|---|");
        md.AppendLine($"| ① ソースコード | 実施済み | {scan.FileCount:N0} ファイル・{scan.LineCount:N0} 行 |");
        md.AppendLine($"| ② ビルド解析 | {Labels.Of(scan.BuildCheck)} | {Cell(scan.BuildSummary)} |");
        md.AppendLine($"| ③ ビルド成果物 | {Labels.Of(scan.BinaryCheck)} | {Cell(scan.BinarySummary)} |");
        md.AppendLine($"| ④ 依存パッケージ | {Labels.Of(scan.DependencyCheck)} | {Cell(scan.DependencySummary)} |");
        md.AppendLine($"| ⑤ 稼働環境（OS・DB） | {Labels.Of(scan.EnvironmentCheck)} | {Cell(scan.EnvironmentSummary)} |");
        md.AppendLine();
        md.AppendLine($"- 検証ルール {scan.RuleCount} 本（指紋 `{scan.RuleSetHash}`）");
        md.AppendLine($"- トレンドの基準日: {(scan.TrendBasisAt is null ? "未取得" : scan.TrendBasisAt.Value.ToString("yyyy-MM-dd HH:mm"))}");
        foreach (var source in data.TrendSources)
        {
            md.AppendLine($"  - {source.Name}（{source.Publisher}）: {(source.LastFetchedAt is null ? "未取得" : source.LastFetchedAt.Value.ToString("yyyy-MM-dd HH:mm"))}");
        }

        md.AppendLine();
        md.AppendLine("## 結果の概要（未対応）");
        md.AppendLine();
        md.AppendLine("| 緊急 | 高 | 中 | 低 | 情報 | 例外 |");
        md.AppendLine("|---|---|---|---|---|---|");
        md.AppendLine($"| {scan.CriticalCount} | {scan.HighCount} | {scan.MediumCount} | {scan.LowCount} | {scan.InfoCount} | {scan.ExceptionCount} |");
        md.AppendLine();

        md.AppendLine("## 未対応の指摘");
        md.AppendLine();
        var open = data.OpenFindings.ToList();
        if (open.Count == 0)
        {
            md.AppendLine("なし");
        }
        else
        {
            md.AppendLine("| # | 重大度 | ルール | 場所 | 内容 |");
            md.AppendLine("|---|---|---|---|---|");
            var n = 0;
            foreach (var f in open)
            {
                n++;
                md.AppendLine($"| {n} | {Labels.Of(f.Severity)} | {f.RuleId} | `{f.FilePath}{(f.Line > 0 ? ":" + f.Line : string.Empty)}` | {Cell(f.Message)} |");
            }
        }

        md.AppendLine();
        md.AppendLine("## 例外（リスク受容・誤検知）");
        md.AppendLine();
        var exceptions = data.ExceptionFindings.ToList();
        if (exceptions.Count == 0)
        {
            md.AppendLine("なし");
        }
        else
        {
            md.AppendLine("| 扱い | ルール | 場所 | 理由 | 承認者 |");
            md.AppendLine("|---|---|---|---|---|");
            foreach (var f in exceptions)
            {
                md.AppendLine($"| {Labels.Of(f.Status)} | {f.RuleId} | `{f.FilePath}{(f.Line > 0 ? ":" + f.Line : string.Empty)}` | {Cell(f.StatusReason)} | {Cell(f.StatusBy)} |");
            }
        }

        md.AppendLine();
        md.AppendLine("## 検証したビルド成果物（このソースから作られたもの）");
        md.AppendLine();
        md.AppendLine($"成果物一式の指紋: `{(data.ManifestHash.Length == 0 ? "なし" : data.ManifestHash)}`");
        md.AppendLine();
        var own = data.Artifacts.Where(a => a.IsOwnAssembly).ToList();
        if (own.Count > 0)
        {
            md.AppendLine("| ファイル | SHA-256 |");
            md.AppendLine("|---|---|");
            foreach (var a in own)
            {
                md.AppendLine($"| `{a.RelativePath}` | `{a.Sha256}` |");
            }
        }

        md.AppendLine();
        var environment = data.EnvironmentItems;
        if (environment.Count > 0 || data.Checkpoints.Count > 0)
        {
            md.AppendLine("## 稼働環境（OS・DB・.NET）");
            md.AppendLine();
            if (environment.Count > 0)
            {
                md.AppendLine("| 製品 | 版 | バージョン | サポート期限 | 最新 | CVE |");
                md.AppendLine("|---|---|---|---|---|---|");
                foreach (var item in environment)
                {
                    md.AppendLine($"| {Cell(item.ProductName)} | {Cell(item.Cycle)} | {Cell(item.Version)} | {(item.EolDate is null ? (item.Eol ? "終了済み" : "-") : item.EolDate.Value.ToString("yyyy-MM-dd"))}{(item.Eol ? "（終了）" : string.Empty)} | {Cell(item.Latest)} | {Cell(item.CveStatus)} |");
                }

                md.AppendLine();
            }

            if (data.Checkpoints.Count > 0)
            {
                md.AppendLine("| 範囲 | 確認ポイント | 結果 | メモ | 確認者 |");
                md.AppendLine("|---|---|---|---|---|");
                foreach (var c in data.Checkpoints)
                {
                    md.AppendLine($"| {Cell(c.Scope)} | {Cell(c.Code + " " + c.Title)} | {Labels.Of(c.Status)} | {Cell(c.Note)} | {Cell(c.CheckedBy)} |");
                }

                md.AppendLine();
            }
        }

        md.AppendLine("## この検証で分からないこと");
        md.AppendLine();
        foreach (var item in ReportData.Limitations)
        {
            md.AppendLine($"- {item}");
        }

        return md.ToString();
    }

    /// <summary>指摘箇所の前後のコード。ファイルが無い・成果物の指摘などは空。秘密情報のルールは値を伏せる。</summary>
    public static string ReadContext(string root, Finding finding, int contextLines, bool mask)
    {
        if (finding.Line <= 0 || finding.Source is FindingSource.Binary)
        {
            return string.Empty;
        }

        try
        {
            var path = Path.GetFullPath(Path.Combine(root, finding.FilePath));
            if (!path.StartsWith(Path.GetFullPath(root), StringComparison.OrdinalIgnoreCase) || !File.Exists(path))
            {
                return string.Empty;
            }

            var lines = SourceScanner.ReadText(path).Split('\n');
            var start = Math.Max(1, finding.Line - contextLines);
            var end = Math.Min(lines.Length, finding.Line + contextLines);
            var builder = new StringBuilder();
            for (var i = start; i <= end; i++)
            {
                // 前後の行にも秘密情報が写り込みうるので、ルールに関係なく必ず伏せる
                _ = mask;
                var text = Rules.Analyzers.SecretPatterns.RedactLine(lines[i - 1].TrimEnd('\r'));

                builder.Append(i == finding.Line ? ">" : " ").Append(i.ToString().PadLeft(5)).Append(" | ").Append(text);
                if (i < end)
                {
                    builder.Append('\n');
                }
            }

            return builder.ToString();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return string.Empty;
        }
    }

    private static string Fence(string path) => Path.GetExtension(path).ToLowerInvariant() switch
    {
        ".cs" => "csharp",
        ".sql" => "sql",
        ".json" => "json",
        ".config" or ".xml" or ".csproj" or ".props" or ".settings" => "xml",
        _ => string.Empty,
    };

    private static string Cell(string text) => text.Replace("|", "\\|", StringComparison.Ordinal).Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", "<br>", StringComparison.Ordinal);
}
