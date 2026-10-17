using System.Net;
using System.Text;
using CodeSecAudit.Core.Models;

namespace CodeSecAudit.Core.Reporting;

/// <summary>
/// HTML のレポート 2 種。どちらも 1 ファイル完結（外部の CSS・スクリプトを読まない）で、印刷にも耐える。
/// ・セキュリティ確認結果レポート … 検証の範囲・方法・指摘の全件・例外・依存・成果物
/// ・セキュリティ担保報告書       … 判定と担保の宣言（または担保できない理由）、対象成果物の SHA-256、承認欄
/// 文字列はすべて HTML エンコードする（ソースの断片に &lt;script&gt; などが含まれても、レポートを開いた人の画面で動かない）。
/// </summary>
public static class HtmlReportWriter
{
    private const string Style = """
        <style>
        :root { --ink:#1f2933; --muted:#616e7c; --line:#d9e2ec; --accent:#0b5394; --bg:#f5f7fa;
                --critical:#8e1b1b; --high:#c0392b; --medium:#b9770e; --low:#2e6b8a; --info:#5f6b76; --ok:#1e7b4d; }
        * { box-sizing: border-box; }
        body { font-family: "Yu Gothic UI", "Meiryo", sans-serif; color: var(--ink); margin: 0; background: #fff; line-height: 1.6; }
        main { max-width: 1100px; margin: 0 auto; padding: 24px 32px 64px; }
        h1 { font-size: 24px; margin: 0 0 4px; color: var(--accent); }
        h2 { font-size: 18px; border-left: 6px solid var(--accent); padding-left: 10px; margin: 32px 0 12px; }
        h3 { font-size: 15px; margin: 20px 0 8px; }
        .sub { color: var(--muted); margin: 0 0 16px; }
        table { border-collapse: collapse; width: 100%; margin: 8px 0 16px; font-size: 13px; }
        th, td { border: 1px solid var(--line); padding: 6px 8px; vertical-align: top; text-align: left; }
        th { background: var(--bg); white-space: nowrap; }
        td.num { text-align: right; white-space: nowrap; }
        code, pre, .mono { font-family: Consolas, "BIZ UDGothic", monospace; font-size: 12px; }
        pre { background: #f8f9fb; border: 1px solid var(--line); padding: 8px; white-space: pre-wrap; word-break: break-all; margin: 4px 0; }
        .verdict { display: flex; gap: 16px; align-items: center; border: 2px solid var(--line); border-radius: 8px; padding: 16px; margin: 16px 0; }
        .badge { font-size: 26px; font-weight: bold; padding: 8px 18px; border-radius: 6px; color: #fff; white-space: nowrap; }
        .v-Pass { background: var(--ok); } .v-ConditionalPass { background: #2f7f5f; } .v-Incomplete { background: var(--medium); } .v-Fail { background: var(--high); }
        .sev { display: inline-block; min-width: 38px; text-align: center; color: #fff; border-radius: 4px; padding: 0 6px; font-size: 12px; font-weight: bold; }
        .s-Critical { background: var(--critical); } .s-High { background: var(--high); } .s-Medium { background: var(--medium); } .s-Low { background: var(--low); } .s-Info { background: var(--info); }
        .cards { display: grid; grid-template-columns: repeat(6, 1fr); gap: 8px; margin: 8px 0 16px; }
        .card { border: 1px solid var(--line); border-radius: 6px; padding: 8px; text-align: center; }
        .card b { display: block; font-size: 22px; }
        .muted { color: var(--muted); }
        .state-Done { color: var(--ok); font-weight: bold; } .state-Failed { color: var(--high); font-weight: bold; } .state-NotRun, .state-NotApplicable { color: var(--medium); font-weight: bold; }
        details { margin: 2px 0; } summary { cursor: pointer; color: var(--accent); }
        .declaration { border: 2px solid var(--accent); background: #f2f7fc; padding: 16px; border-radius: 6px; font-size: 15px; }
        .declaration.ng { border-color: var(--high); background: #fdf3f2; }
        .sign td { height: 56px; }
        .new { color: var(--high); font-weight: bold; font-size: 11px; }
        @media print { main { padding: 0; } details { display: block; } details > summary { display: none; } h2 { break-after: avoid; } tr { break-inside: avoid; } }
        </style>
        """;

    public static string WriteResultReport(ReportData data)
    {
        var scan = data.Scan;
        var html = new StringBuilder();
        Head(html, $"セキュリティ確認結果レポート - {scan.TargetName}");
        html.Append("<main>");
        html.Append("<h1>セキュリティ確認結果レポート</h1>");
        html.Append($"<p class=\"sub\">対象: <b>{E(scan.TargetName)}</b>　検証 #{scan.ScanId}　{scan.StartedAt:yyyy-MM-dd HH:mm} 実施（{E(scan.Operator)}）　CodeSecAudit {E(scan.ToolVersion)}</p>");

        VerdictBox(html, data);

        // 1. 範囲と方法
        html.Append("<h2>1. 検証の範囲と方法</h2>");
        html.Append("<table><tr><th>項目</th><th>内容</th></tr>");
        Row(html, "対象フォルダー", $"<span class=\"mono\">{E(scan.TargetPath)}</span>");
        Row(html, "読み込んだファイル", $"{scan.FileCount:N0} ファイル・{scan.LineCount:N0} 行（C# / 設定 / SQL / プロジェクトファイル）");
        Row(html, "検証ルール", $"{scan.RuleCount} 本（ルール一式の指紋 <span class=\"mono\">{E(scan.RuleSetHash)}</span>）");
        Row(html, "トレンドの基準日", scan.TrendBasisAt is null ? "<span class=\"state-Failed\">未取得（同梱の初期ルールのまま）</span>" : $"{scan.TrendBasisAt:yyyy-MM-dd HH:mm} に取り込んだ最新情報に基づく");
        Row(html, "判定基準", $"不合格: {Labels.Of(data.Settings.FailThreshold)}以上の未対応が 1 件以上／条件付き: {Labels.Of(data.Settings.WarnThreshold)}以上の未対応かリスク受容あり／必須の段階: "
                             + string.Join("・", new[] { data.Settings.RequireBuildCheck ? "ビルド解析" : null, data.Settings.RequireBinaryCheck ? "成果物の検査" : null, data.Settings.RequireDependencyCheck ? "依存パッケージの検査" : null }.Where(x => x is not null)));
        html.Append("</table>");

        html.Append("<h3>検証の段階</h3><table><tr><th>段階</th><th>状態</th><th>内容</th></tr>");
        StageRow(html, "① ソースコード", CheckState.Done, $"{scan.FileCount:N0} ファイルに、コード・設定・SQL・プロジェクト設定の規則と組み込み解析器（SQL インジェクション・秘密情報・パスワード欄・PBKDF2・フレームワークのサポート期限 など）を適用。");
        StageRow(html, "② ビルド解析", scan.BuildCheck, scan.BuildSummary);
        StageRow(html, "③ ビルド成果物", scan.BinaryCheck, scan.BinarySummary);
        StageRow(html, "④ 依存パッケージ", scan.DependencyCheck, scan.DependencySummary);
        StageRow(html, "⑤ 稼働環境（OS・DB）", scan.EnvironmentCheck, scan.EnvironmentSummary);
        html.Append("</table>");

        if (data.TrendSources.Count > 0)
        {
            html.Append("<h3>ルールの根拠にした情報源（トレンド）</h3><table><tr><th>情報源</th><th>発行者</th><th>最終取得</th><th>信頼できる理由</th></tr>");
            foreach (var source in data.TrendSources)
            {
                html.Append($"<tr><td>{Link(source.HomeUrl.Length > 0 ? source.HomeUrl : source.Url, source.Name)}</td><td>{E(source.Publisher)}</td>"
                            + $"<td class=\"num\">{(source.LastFetchedAt is null ? "<span class=\"state-Failed\">未取得</span>" : source.LastFetchedAt.Value.ToString("yyyy-MM-dd HH:mm"))}</td><td>{E(source.TrustNote)}</td></tr>");
            }

            html.Append("</table>");
        }

        // 2. 概要
        html.Append("<h2>2. 結果の概要</h2>");
        Cards(html, scan);
        if (data.Previous is not null)
        {
            var newCount = data.OpenFindings.Count(f => f.IsNew);
            html.Append($"<p>前回の検証（#{data.Previous.ScanId}、{data.Previous.StartedAt:yyyy-MM-dd HH:mm}、判定 {Labels.Of(data.Previous.Verdict)}）との比較: "
                        + $"新しく見つかった未対応 <b>{newCount}</b> 件／解消した指摘 <b>{data.ResolvedSincePrevious}</b> 件。</p>");
        }

        var groups = data.OpenFindings.GroupBy(f => data.RuleOf(f)?.Category ?? "その他")
            .OrderByDescending(g => g.Max(f => f.Severity)).ThenByDescending(g => g.Count()).ToList();
        if (groups.Count > 0)
        {
            html.Append("<table><tr><th>分類</th><th>件数</th><th>最も重い指摘</th><th>主なルール</th></tr>");
            foreach (var g in groups)
            {
                var top = g.OrderByDescending(f => f.Severity).First();
                html.Append($"<tr><td>{E(g.Key)}</td><td class=\"num\">{g.Count()}</td><td>{Sev(top.Severity)}</td>"
                            + $"<td>{E(string.Join("、", g.Select(f => f.RuleId).Distinct().Take(4)))}</td></tr>");
            }

            html.Append("</table>");
        }

        // 3. 指摘一覧
        html.Append("<h2>3. 未対応の指摘</h2>");
        var open = data.OpenFindings.ToList();
        if (open.Count == 0)
        {
            html.Append("<p>未対応の指摘はありません。</p>");
        }
        else
        {
            html.Append("<table><tr><th>#</th><th>重大度</th><th>ルール</th><th>場所</th><th>内容と直し方</th></tr>");
            var number = 0;
            foreach (var f in open)
            {
                number++;
                var rule = data.RuleOf(f);
                html.Append("<tr>");
                html.Append($"<td class=\"num\">{number}</td><td>{Sev(f.Severity)}{(f.IsNew && data.Previous is not null ? "<br><span class=\"new\">新規</span>" : string.Empty)}</td>");
                html.Append($"<td><b>{E(f.RuleId)}</b><br>{E(f.Title)}<br><span class=\"muted\">{E(Labels.Of(f.Source))}"
                            + (rule is null ? string.Empty : $"　{Cwe(rule.Cwe)} {E(rule.Owasp)}") + "</span></td>");
                html.Append($"<td class=\"mono\">{E(f.FilePath)}{(f.Line > 0 ? ":" + f.Line : string.Empty)}</td>");
                html.Append($"<td>{E(f.Message)}");
                if (f.Snippet.Length > 0)
                {
                    html.Append($"<pre>{E(f.Snippet)}</pre>");
                }

                if (rule is not null)
                {
                    html.Append("<details><summary>なぜ危ないか・どう直すか</summary>");
                    html.Append($"<p>{E(rule.Rationale)}</p><p><b>直し方:</b> {E(rule.FixGuidance)}</p>");
                    if (rule.TrendNote.Length > 0)
                    {
                        html.Append($"<p class=\"muted\">トレンド: {E(rule.TrendNote)}</p>");
                    }

                    if (rule.ReferenceUrl.Length > 0)
                    {
                        html.Append($"<p>参考: {Link(rule.ReferenceUrl, rule.ReferenceUrl)}</p>");
                    }

                    html.Append("</details>");
                }

                html.Append("</td></tr>");
            }

            html.Append("</table>");
        }

        // 4. 例外
        html.Append("<h2>4. 例外（リスク受容・誤検知）</h2>");
        ExceptionTable(html, data);

        // 5. 依存
        html.Append("<h2>5. 依存パッケージ</h2>");
        if (data.Dependencies.Count == 0)
        {
            html.Append("<p>記録された依存パッケージはありません。</p>");
        }
        else
        {
            var vulnerable = data.Dependencies.Count(d => d.Advisories.Count > 0);
            html.Append($"<p>{data.Dependencies.Count} 件（直接参照 {data.Dependencies.Count(d => d.IsDirect)} 件）。既知の脆弱性あり {vulnerable} 件。</p>");
            html.Append("<table><tr><th>パッケージ</th><th>バージョン</th><th>参照</th><th>既知の脆弱性</th></tr>");
            foreach (var d in data.Dependencies.OrderByDescending(d => d.Advisories.Count > 0).ThenByDescending(d => d.IsDirect).ThenBy(d => d.PackageId).Take(400))
            {
                var advisories = d.Advisories.Count == 0
                    ? (d.IsDeprecated ? $"非推奨: {E(d.DeprecationNote)}" : "<span class=\"muted\">なし</span>")
                    : string.Join("<br>", d.Advisories.Select(a => $"{Sev(a.Severity)} {Link(a.Url, a.Id)}{(a.FixedVersion.Length > 0 ? $"（{E(a.FixedVersion)} で修正）" : string.Empty)}"));
                html.Append($"<tr><td>{E(d.PackageId)}</td><td class=\"mono\">{E(d.Version)}</td><td>{(d.IsDirect ? "直接" : "推移的")}</td><td>{advisories}</td></tr>");
            }

            html.Append("</table>");
        }

        // 6. 成果物
        html.Append("<h2>6. 検証したビルド成果物</h2>");
        ArtifactTable(html, data, ownOnly: false);

        // 7. 稼働環境
        html.Append("<h2>7. 稼働環境（OS・データベース・.NET ランタイム）</h2>");
        EnvironmentSection(html, data);

        // 8. 限界
        html.Append("<h2>8. この検証で分からないこと</h2><ul>");
        foreach (var item in ReportData.Limitations)
        {
            html.Append($"<li>{E(item)}</li>");
        }

        html.Append("</ul>");
        html.Append($"<p class=\"muted\">このレポートは CodeSecAudit {E(scan.ToolVersion)} が {DateTime.Now:yyyy-MM-dd HH:mm} に作成しました。作成時のファイルの SHA-256 はデータベース（t_report）に記録されます。</p>");
        html.Append("</main></body></html>");
        return html.ToString();
    }

    /// <summary>セキュリティ担保報告書。判定が合格・条件付き合格のときだけ担保を宣言し、それ以外は担保できない理由を書く。</summary>
    public static string WriteAssuranceReport(ReportData data)
    {
        var scan = data.Scan;
        var html = new StringBuilder();
        Head(html, $"セキュリティ担保報告書 - {scan.TargetName}");
        html.Append("<main>");
        html.Append("<h1>セキュリティ担保報告書</h1>");
        html.Append($"<p class=\"sub\">対象: <b>{E(scan.TargetName)}</b>　検証 #{scan.ScanId}（{scan.StartedAt:yyyy-MM-dd HH:mm}）　報告日 {DateTime.Now:yyyy-MM-dd}</p>");

        VerdictBox(html, data);

        html.Append("<h2>1. 結論</h2>");
        var own = data.Artifacts.Where(a => a.IsOwnAssembly).ToList();
        if (data.CanAssure)
        {
            html.Append("<div class=\"declaration\">");
            html.Append($"本報告書「3. 担保の対象」に SHA-256 を記載したビルド成果物（{own.Count} ファイル、成果物一式の指紋 <span class=\"mono\">{E(Short(data.ManifestHash))}</span>）は、");
            html.Append($"「2. 検証の基準」に記載した基準（検証ルール {scan.RuleCount} 本・ルール一式の指紋 <span class=\"mono\">{E(Short(scan.RuleSetHash))}</span>"
                        + (scan.TrendBasisAt is null ? string.Empty : $"、{scan.TrendBasisAt:yyyy-MM-dd} 取得の最新トレンドを反映") + "）による検証の結果、");
            html.Append($"<b>{Labels.Of(data.Settings.FailThreshold)}以上の重大度をもつ未対応のセキュリティ上の問題が無い</b>ことを確認しました。");
            if (scan.Verdict == Verdict.ConditionalPass)
            {
                html.Append($"<br>ただし、{Labels.Of(data.Settings.WarnThreshold)}以上の未対応 {data.OpenFindings.Count(f => f.Severity >= data.Settings.WarnThreshold)} 件・"
                            + $"リスク受容 {data.Findings.Count(f => f.Status == FindingStatus.Accepted)} 件を条件として残します（「4. 残るリスクと例外」参照）。");
            }

            html.Append("</div>");
        }
        else
        {
            html.Append("<div class=\"declaration ng\">");
            html.Append($"<b>この成果物のセキュリティは担保できません（判定: {Labels.Of(scan.Verdict)}）。</b><br>");
            html.Append(E(scan.VerdictReason).Replace("\n", "<br>", StringComparison.Ordinal));
            html.Append("<br>指摘を修正して（AI 修正指示ファイルを利用できます）再検証し、合格または条件付き合格になった時点で、改めて本報告書を作成してください。");
            html.Append("</div>");
        }

        html.Append("<h2>2. 検証の基準</h2><table><tr><th>項目</th><th>内容</th></tr>");
        Row(html, "検証の段階", $"① ソース {Labels.Of(CheckState.Done)}／② ビルド解析 {Labels.Of(scan.BuildCheck)}／③ 成果物 {Labels.Of(scan.BinaryCheck)}／④ 依存パッケージ {Labels.Of(scan.DependencyCheck)}／⑤ 稼働環境 {Labels.Of(scan.EnvironmentCheck)}");
        Row(html, "不合格の基準", $"{Labels.Of(data.Settings.FailThreshold)}以上の未対応が 1 件でもあれば不合格");
        Row(html, "検証ルール", $"{scan.RuleCount} 本（指紋 <span class=\"mono\">{E(scan.RuleSetHash)}</span>）。OWASP Top 10:2025・CWE Top 25・CISA KEV・Microsoft のセキュリティ規則・OpenSSF の AI コード指針に基づく");
        Row(html, "情報源の取得日", data.TrendSources.Count == 0 ? "-" : string.Join("<br>", data.TrendSources.Select(s => $"{E(s.Name)}: {(s.LastFetchedAt is null ? "未取得" : s.LastFetchedAt.Value.ToString("yyyy-MM-dd HH:mm"))}")));
        Row(html, "ツール", $"CodeSecAudit {E(scan.ToolVersion)}（実施者 {E(scan.Operator)}）");
        html.Append("</table>");

        html.Append("<h2>3. 担保の対象（ビルド成果物）</h2>");
        html.Append($"<p>成果物一式の指紋（全ファイルの相対パスと SHA-256 から算出）: <span class=\"mono\">{E(data.ManifestHash.Length == 0 ? "（成果物の検査を実施していません）" : data.ManifestHash)}</span></p>");
        ArtifactTable(html, data, ownOnly: true);

        html.Append("<h2>4. 稼働環境と確認ポイント</h2>");
        EnvironmentSection(html, data);

        html.Append("<h2>5. 残るリスクと例外</h2>");
        var residual = data.OpenFindings.GroupBy(f => f.Severity).OrderByDescending(g => g.Key).ToList();
        html.Append("<p>未対応: " + (residual.Count == 0 ? "なし" : string.Join("／", residual.Select(g => $"{Labels.Of(g.Key)} {g.Count()} 件"))) + "</p>");
        ExceptionTable(html, data);

        html.Append("<h2>6. この担保の限界</h2><ul>");
        foreach (var item in ReportData.Limitations)
        {
            html.Append($"<li>{E(item)}</li>");
        }

        html.Append("</ul>");

        html.Append("<h2>7. 確認・承認</h2><table class=\"sign\"><tr><th style=\"width:20%\">役割</th><th style=\"width:30%\">氏名</th><th style=\"width:25%\">日付</th><th>署名・印</th></tr>");
        foreach (var role in new[] { "検証実施者", "確認者（レビュー）", "承認者" })
        {
            html.Append($"<tr><td>{role}</td><td>{(role == "検証実施者" ? E(scan.Operator) : string.Empty)}</td><td></td><td></td></tr>");
        }

        html.Append("</table>");
        html.Append("<p class=\"muted\">詳細な指摘・依存パッケージ・全成果物の一覧は「セキュリティ確認結果レポート」を参照してください。</p>");
        html.Append("</main></body></html>");
        return html.ToString();
    }

    // ---------- 部品 ----------

    private static void Head(StringBuilder html, string title)
    {
        html.Append("<!DOCTYPE html><html lang=\"ja\"><head><meta charset=\"utf-8\">");
        html.Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");

        // レポートの中でスクリプトは動かさない（万一、断片にスクリプトが紛れても実行されない）
        html.Append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">");
        html.Append($"<title>{E(title)}</title>").Append(Style).Append("</head><body>");
    }

    private static void VerdictBox(StringBuilder html, ReportData data)
    {
        var scan = data.Scan;
        html.Append($"<div class=\"verdict\"><span class=\"badge v-{scan.Verdict}\">{Labels.Of(scan.Verdict)}</span><div>");
        html.Append(E(scan.VerdictReason).Replace("\n", "<br>", StringComparison.Ordinal));
        html.Append("</div></div>");
    }

    private static void Cards(StringBuilder html, ScanRun scan)
    {
        html.Append("<div class=\"cards\">");
        Card(html, "緊急", scan.CriticalCount, "s-Critical");
        Card(html, "高", scan.HighCount, "s-High");
        Card(html, "中", scan.MediumCount, "s-Medium");
        Card(html, "低", scan.LowCount, "s-Low");
        Card(html, "情報", scan.InfoCount, "s-Info");
        Card(html, "例外", scan.ExceptionCount, string.Empty);
        html.Append("</div><p class=\"muted\">件数は未対応のみ（例外は除く）。</p>");
    }

    private static void Card(StringBuilder html, string label, int count, string css) =>
        html.Append($"<div class=\"card\"><span class=\"sev {css}\">{label}</span><b>{count}</b></div>");

    /// <summary>稼働環境の製品ごとの照合結果と、確認ポイントの結果。</summary>
    private static void EnvironmentSection(StringBuilder html, ReportData data)
    {
        var items = data.EnvironmentItems;
        if (items.Count == 0)
        {
            html.Append($"<p class=\"muted\">{E(data.Scan.EnvironmentSummary.Length > 0 ? data.Scan.EnvironmentSummary : "稼働環境は登録されていません。")}</p>");
        }
        else
        {
            html.Append("<table><tr><th>製品</th><th>版</th><th>バージョン</th><th>サポート期限</th><th>このサイクルの最新</th><th>CVE（NVD）</th></tr>");
            foreach (var item in items)
            {
                var eol = item.EolDate is null ? (item.Eol ? "終了済み" : "-") : item.EolDate.Value.ToString("yyyy-MM-dd");
                var eolHtml = item.Eol ? $"<span class=\"state-Failed\">{E(eol)}（終了）</span>" : E(eol);
                var cve = item.CveCount > 0
                    ? $"<span class=\"state-Failed\">{E(item.CveStatus)}</span><br><span class=\"muted mono\">{E(string.Join(" / ", item.TopCves.Take(5)))}</span>"
                    : E(item.CveStatus);
                html.Append($"<tr><td>{E(item.ProductName)}</td><td>{E(item.Cycle)}</td><td class=\"mono\">{E(item.Version)}</td><td>{eolHtml}</td><td class=\"mono\">{E(item.Latest)}</td><td>{cve}</td></tr>");
            }

            html.Append("</table>");
        }

        if (data.Checkpoints.Count == 0)
        {
            return;
        }

        html.Append("<h3>OS・DB の確認ポイント（検証時点の記録）</h3>");
        html.Append("<table><tr><th>範囲</th><th>確認ポイント</th><th>重さ</th><th>結果</th><th>メモ</th><th>確認者・日時</th></tr>");
        foreach (var c in data.Checkpoints)
        {
            var css = c.Status switch
            {
                CheckpointStatus.Ok => "state-Done",
                CheckpointStatus.NeedsAction => "state-Failed",
                CheckpointStatus.Unchecked => "state-NotRun",
                _ => "muted",
            };
            html.Append($"<tr><td>{E(c.Scope)}</td><td><b>{E(c.Code)}</b> {E(c.Title)}</td><td>{Sev(c.Severity)}</td><td class=\"{css}\">{E(Labels.Of(c.Status))}</td>"
                        + $"<td>{E(c.Note)}</td><td>{E(c.CheckedBy)}<br>{E(c.CheckedAt?.ToString("yyyy-MM-dd HH:mm") ?? string.Empty)}</td></tr>");
        }

        html.Append("</table>");
    }

    private static void ExceptionTable(StringBuilder html, ReportData data)
    {
        var exceptions = data.ExceptionFindings.ToList();
        if (exceptions.Count == 0)
        {
            html.Append("<p>例外として扱った指摘はありません。</p>");
            return;
        }

        html.Append("<table><tr><th>扱い</th><th>重大度</th><th>ルール</th><th>場所</th><th>理由</th><th>承認者</th></tr>");
        foreach (var f in exceptions)
        {
            html.Append($"<tr><td>{E(Labels.Of(f.Status))}</td><td>{Sev(f.Severity)}</td><td><b>{E(f.RuleId)}</b><br>{E(f.Title)}</td>"
                        + $"<td class=\"mono\">{E(f.FilePath)}{(f.Line > 0 ? ":" + f.Line : string.Empty)}</td><td>{E(f.StatusReason)}</td><td>{E(f.StatusBy)}</td></tr>");
        }

        html.Append("</table>");
    }

    private static void ArtifactTable(StringBuilder html, ReportData data, bool ownOnly)
    {
        var artifacts = ownOnly ? data.Artifacts.Where(a => a.IsOwnAssembly).ToList() : data.Artifacts;
        if (artifacts.Count == 0)
        {
            html.Append("<p class=\"state-Failed\">記録された成果物はありません（ビルド成果物の検査を実施していません）。</p>");
            return;
        }

        if (!ownOnly)
        {
            html.Append($"<p>全 {data.Artifacts.Count} ファイル（このソースから作られたもの {data.Artifacts.Count(a => a.IsOwnAssembly)} 件）。成果物一式の指紋: <span class=\"mono\">{E(data.ManifestHash)}</span></p>");
        }

        html.Append("<table><tr><th>ファイル</th><th>バージョン</th><th>サイズ</th><th>SHA-256</th><th>状態</th></tr>");
        foreach (var a in artifacts.OrderByDescending(a => a.IsOwnAssembly).ThenBy(a => a.RelativePath).Take(ownOnly ? 500 : 300))
        {
            var state = new List<string>();
            if (a.IsOwnAssembly)
            {
                state.Add("自作");
            }

            if (a.IsDebugBuild)
            {
                state.Add("Debug");
            }

            state.Add(a.HasSignature ? "署名あり" : "署名なし");
            html.Append($"<tr><td class=\"mono\">{E(a.RelativePath)}</td><td class=\"mono\">{E(a.FileVersion)}</td><td class=\"num\">{a.Size:N0}</td>"
                        + $"<td class=\"mono\">{E(a.Sha256)}</td><td>{E(string.Join("・", state))}</td></tr>");
        }

        html.Append("</table>");
        if (!ownOnly && data.Artifacts.Count > 300)
        {
            html.Append($"<p class=\"muted\">ほか {data.Artifacts.Count - 300} ファイルはデータベースに記録しています（成果物一式の指紋に含まれます）。</p>");
        }
    }

    private static void StageRow(StringBuilder html, string name, CheckState state, string summary) =>
        html.Append($"<tr><td>{name}</td><td class=\"state-{state}\">{Labels.Of(state)}</td><td>{E(summary)}</td></tr>");

    private static void Row(StringBuilder html, string label, string valueHtml) =>
        html.Append($"<tr><th>{E(label)}</th><td>{valueHtml}</td></tr>");

    private static string Sev(Severity severity) => $"<span class=\"sev s-{severity}\">{Labels.Of(severity)}</span>";

    private static string Cwe(string cwe)
    {
        var parts = Trends.TrendAnalyzer.SplitList(cwe);
        return string.Join(" ", parts.Select(c => Link($"https://cwe.mitre.org/data/definitions/{Trends.TrendParsers.CweNumber(c)}.html", c)));
    }

    /// <summary>外部リンクは新しいタブで開き、開いた先から元のページを操作されないようにする。</summary>
    private static string Link(string url, string text) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp)
            ? $"<a href=\"{E(url)}\" target=\"_blank\" rel=\"noopener noreferrer\">{E(text)}</a>"
            : E(text);

    private static string Short(string hash) => hash.Length > 16 ? hash[..16] + "…" : hash;

    private static string E(string? text) => WebUtility.HtmlEncode(text ?? string.Empty);
}
