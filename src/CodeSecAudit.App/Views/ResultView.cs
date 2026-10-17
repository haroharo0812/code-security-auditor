using System.Diagnostics;
using System.Text;
using System.Windows.Forms;
using CodeSecAudit.App.Forms;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Reporting;
using CodeSecAudit.Core.Services;

namespace CodeSecAudit.App.Views;

/// <summary>
/// ④ 検証結果。指摘を確かめ、誤検知・リスク受容を理由と承認者つきで例外にする（判定はその場でやり直す）。
/// </summary>
internal sealed class ResultView : ViewBase
{
    private readonly ComboBox _scan = ScanSelector();
    private readonly Label _badge = UiTheme.VerdictBadge();
    private readonly Label _verdictText = new() { Dock = DockStyle.Fill, Padding = new Padding(10, 6, 6, 6), Font = UiTheme.BaseFont };
    private readonly ComboBox _severityFilter = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 110 };
    private readonly ComboBox _statusFilter = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 110 };
    private readonly ComboBox _sourceFilter = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 130 };
    private readonly TextBox _textFilter = new() { Width = 220, PlaceholderText = "ルール・ファイル・内容で絞り込み" };
    private readonly Label _count = UiTheme.Caption(string.Empty);
    private readonly DataGridView _grid = UiTheme.Grid();
    private readonly RichTextBox _detail = new() { Dock = DockStyle.Fill, ReadOnly = true, BorderStyle = BorderStyle.None, BackColor = Color.White, DetectUrls = true };
    private readonly TextBox _code = UiTheme.ReadOnlyBox(multiline: true);
    private readonly Button _accept = UiTheme.SecondaryButton("リスク受容として登録…", 170);
    private readonly Button _falsePositive = UiTheme.SecondaryButton("誤検知として登録…", 150);
    private readonly Button _revoke = UiTheme.SecondaryButton("例外を取り消す", 120);
    private readonly DataGridView _dependencies = UiTheme.Grid();
    private readonly DataGridView _artifacts = UiTheme.Grid();
    private readonly TextBox _buildLog = UiTheme.ReadOnlyBox(multiline: true);
    private List<Finding> _findings = new();
    private Dictionary<string, RuleDefinition> _rules = new(StringComparer.OrdinalIgnoreCase);
    private ScanRun? _current;
    private bool _loading;

    public ResultView(AppServices services, AppState state)
        : base(services, state)
    {
        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = false };
        top.Controls.Add(UiTheme.Heading("④ 検証結果"));
        top.Controls.Add(UiTheme.FieldLabel("　検証:"));
        top.Controls.Add(_scan);
        _scan.SelectedIndexChanged += (_, _) =>
        {
            if (!_loading && _scan.SelectedItem is ScanItem item)
            {
                State.ScanId = item.Scan.ScanId;
                LoadScan(item.Scan.ScanId);
            }
        };

        var verdict = new Panel { Dock = DockStyle.Top, Height = 84, BorderStyle = BorderStyle.FixedSingle };
        verdict.Controls.Add(_verdictText);
        verdict.Controls.Add(_badge);

        foreach (var text in new[] { "すべての重さ", "緊急", "高以上", "中以上", "低以上" })
        {
            _severityFilter.Items.Add(text);
        }

        foreach (var text in new[] { "未対応", "例外", "すべて" })
        {
            _statusFilter.Items.Add(text);
        }

        _sourceFilter.Items.Add("すべての段階");
        foreach (var source in Enum.GetValues<FindingSource>())
        {
            _sourceFilter.Items.Add(Labels.Of(source));
        }

        _severityFilter.SelectedIndex = 0;
        _statusFilter.SelectedIndex = 0;
        _sourceFilter.SelectedIndex = 0;
        var filters = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = false, Padding = new Padding(0, 6, 0, 2) };
        filters.Controls.AddRange(new Control[] { _severityFilter, _statusFilter, _sourceFilter, _textFilter, _count });
        _severityFilter.SelectedIndexChanged += (_, _) => ApplyFilter();
        _statusFilter.SelectedIndexChanged += (_, _) => ApplyFilter();
        _sourceFilter.SelectedIndexChanged += (_, _) => ApplyFilter();
        _textFilter.TextChanged += (_, _) => ApplyFilter();

        UiTheme.AddColumn(_grid, "重大度", nameof(FindingRow.SeverityText), 60);
        UiTheme.AddColumn(_grid, "ルール", nameof(FindingRow.RuleId), 120);
        UiTheme.AddColumn(_grid, "名前", nameof(FindingRow.Title), 220, fillWeight: 35);
        UiTheme.AddColumn(_grid, "場所", nameof(FindingRow.Location), 220, fillWeight: 30);
        UiTheme.AddColumn(_grid, "段階", nameof(FindingRow.SourceText), 90);
        UiTheme.AddColumn(_grid, "状態", nameof(FindingRow.StatusText), 80);
        UiTheme.AddColumn(_grid, "新規", nameof(FindingRow.NewText), 44);
        _grid.SelectionChanged += (_, _) => ShowDetail();
        _grid.CellFormatting += (_, e) =>
        {
            if (e.RowIndex >= 0 && _grid.Rows[e.RowIndex].DataBoundItem is FindingRow row)
            {
                if (_grid.Columns[e.ColumnIndex].Name == nameof(FindingRow.SeverityText))
                {
                    e.CellStyle!.ForeColor = UiTheme.SeverityColor(row.Finding.Severity);
                    e.CellStyle.Font = UiTheme.BoldFont;
                }

                if (row.Finding.Status != FindingStatus.Open)
                {
                    e.CellStyle!.ForeColor = UiTheme.Muted;
                }
            }
        };

        var detailButtons = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true };
        detailButtons.Controls.AddRange(new Control[] { _accept, _falsePositive, _revoke });
        _accept.Click += (_, _) => Register(FindingStatus.Accepted);
        _falsePositive.Click += (_, _) => Register(FindingStatus.FalsePositive);
        _revoke.Click += (_, _) => Revoke();
        var open = UiTheme.SecondaryButton("ファイルを開く", 110);
        open.Click += (_, _) => OpenFile();
        detailButtons.Controls.Add(open);

        _code.Dock = DockStyle.Bottom;
        _code.Height = 160;
        _code.Font = UiTheme.CodeFont;
        _code.WordWrap = false;
        _code.ScrollBars = ScrollBars.Both;
        _detail.LinkClicked += (_, e) =>
        {
            if (Uri.TryCreate(e.LinkText, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps)
            {
                Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true });
            }
        };
        var detailPanel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(6) };
        detailPanel.Controls.Add(_detail);
        detailPanel.Controls.Add(_code);
        detailPanel.Controls.Add(detailButtons);

        var findingSplit = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Vertical };
        findingSplit.Panel1.Controls.Add(_grid);
        findingSplit.Panel2.Controls.Add(detailPanel);
        UiTheme.ApplySplitRatio(findingSplit, 0.55, 320);

        var tabs = new TabControl { Dock = DockStyle.Fill };
        var findingsPage = new TabPage("指摘") { Padding = new Padding(4) };
        findingsPage.Controls.Add(findingSplit);
        findingsPage.Controls.Add(filters);
        tabs.TabPages.Add(findingsPage);

        UiTheme.AddColumn(_dependencies, "パッケージ", nameof(DependencyInfo.PackageId), 220, fillWeight: 30);
        UiTheme.AddColumn(_dependencies, "バージョン", nameof(DependencyInfo.Version), 100);
        UiTheme.AddColumn(_dependencies, "参照", "Direct", 70);
        UiTheme.AddColumn(_dependencies, "既知の脆弱性", "AdvisoryText", 360, fillWeight: 50);
        UiTheme.AddColumn(_dependencies, "宣言場所", nameof(DependencyInfo.DeclaredIn), 220, fillWeight: 20);
        var depPage = new TabPage("依存パッケージ") { Padding = new Padding(4) };
        depPage.Controls.Add(_dependencies);
        tabs.TabPages.Add(depPage);

        UiTheme.AddColumn(_artifacts, "ファイル", nameof(ArtifactInfo.RelativePath), 320, fillWeight: 40);
        UiTheme.AddColumn(_artifacts, "自作", "Own", 44);
        UiTheme.AddColumn(_artifacts, "バージョン", nameof(ArtifactInfo.FileVersion), 110);
        UiTheme.AddColumn(_artifacts, "サイズ", nameof(ArtifactInfo.Size), 90, rightAligned: true);
        UiTheme.AddColumn(_artifacts, "SHA-256", nameof(ArtifactInfo.Sha256), 420, fillWeight: 50);
        UiTheme.AddColumn(_artifacts, "署名", "Signed", 50);
        UiTheme.AddColumn(_artifacts, "Debug", "Debug", 50);
        var artPage = new TabPage("ビルド成果物") { Padding = new Padding(4) };
        artPage.Controls.Add(_artifacts);
        tabs.TabPages.Add(artPage);

        _buildLog.Dock = DockStyle.Fill;
        _buildLog.Font = UiTheme.CodeFont;
        _buildLog.WordWrap = false;
        _buildLog.ScrollBars = ScrollBars.Both;
        var logPage = new TabPage("ビルドログ") { Padding = new Padding(4) };
        logPage.Controls.Add(_buildLog);
        tabs.TabPages.Add(logPage);

        var goReport = UiTheme.PrimaryButton("⑤ レポート・AI 修正指示へ", 210);
        goReport.Click += (_, _) => GoTo(AppTab.Reports);
        var rerun = UiTheme.SecondaryButton("③ 修正後に再検証する", 170);
        rerun.Click += (_, _) => GoTo(AppTab.Run);
        var bar = UiTheme.NextStepBar("指摘を確かめ、例外にするものは理由を付けて登録。直す指摘は ⑤ で AI 修正指示にします。", goReport, rerun);

        Controls.Add(tabs);
        Controls.Add(verdict);
        Controls.Add(top);
        Controls.Add(bar);
    }

    public override void OnActivated()
    {
        _loading = true;
        try
        {
            LoadScans(_scan);
        }
        finally
        {
            _loading = false;
        }

        if (_scan.SelectedItem is ScanItem item)
        {
            State.ScanId = item.Scan.ScanId;
            LoadScan(item.Scan.ScanId);
        }
        else
        {
            _badge.Text = "―";
            _badge.BackColor = Color.Gray;
            _verdictText.Text = "まだ検証していません。③ で検証してください。";
            _grid.DataSource = null;
        }
    }

    private void LoadScan(int scanId)
    {
        _current = Services.Scans.GetScan(scanId);
        if (_current is null)
        {
            return;
        }

        _rules = Services.Rules.ListRules().ToDictionary(r => r.RuleId, StringComparer.OrdinalIgnoreCase);
        _findings = Services.Scans.ListFindings(scanId);
        ShowVerdict();
        ApplyFilter();

        _dependencies.DataSource = Services.Scans.ListDependencies(scanId).Select(d => new
        {
            d.PackageId,
            d.Version,
            Direct = d.IsDirect ? "直接" : "推移的",
            AdvisoryText = d.Advisories.Count == 0
                ? (d.IsDeprecated ? "非推奨: " + d.DeprecationNote : "なし")
                : string.Join("、", d.Advisories.Select(a => $"{a.Id}（{Labels.Of(a.Severity)}{(a.FixedVersion.Length > 0 ? $"・{a.FixedVersion} で修正" : string.Empty)}）")),
            d.DeclaredIn,
        }).ToList();

        _artifacts.DataSource = Services.Scans.ListArtifacts(scanId).Select(a => new
        {
            a.RelativePath,
            Own = a.IsOwnAssembly ? "○" : string.Empty,
            a.FileVersion,
            a.Size,
            a.Sha256,
            Signed = a.HasSignature ? "あり" : "なし",
            Debug = a.IsDebugBuild ? "Debug" : string.Empty,
        }).ToList();

        var log = Services.Scans.GetBuildLog(scanId);
        _buildLog.Text = log.Length == 0 ? "（ビルドログはありません）" : log.Replace("\n", Environment.NewLine, StringComparison.Ordinal);
    }

    private void ShowVerdict()
    {
        if (_current is null)
        {
            return;
        }

        _badge.Text = Labels.Of(_current.Verdict);
        _badge.BackColor = UiTheme.VerdictColor(_current.Verdict);
        _verdictText.Text = $"未対応: 緊急 {_current.CriticalCount} / 高 {_current.HighCount} / 中 {_current.MediumCount} / 低 {_current.LowCount} / 情報 {_current.InfoCount}　例外 {_current.ExceptionCount}　"
                            + $"（ソース 実施済み・ビルド解析 {Labels.Of(_current.BuildCheck)}・成果物 {Labels.Of(_current.BinaryCheck)}・依存 {Labels.Of(_current.DependencyCheck)}・稼働環境 {Labels.Of(_current.EnvironmentCheck)}）"
                            + Environment.NewLine + _current.VerdictReason.Replace(Environment.NewLine, " ", StringComparison.Ordinal);
    }

    private void ApplyFilter()
    {
        IEnumerable<Finding> query = _findings;
        query = _severityFilter.SelectedIndex switch
        {
            1 => query.Where(f => f.Severity == Severity.Critical),
            2 => query.Where(f => f.Severity >= Severity.High),
            3 => query.Where(f => f.Severity >= Severity.Medium),
            4 => query.Where(f => f.Severity >= Severity.Low),
            _ => query,
        };
        query = _statusFilter.SelectedIndex switch
        {
            0 => query.Where(f => f.Status == FindingStatus.Open),
            1 => query.Where(f => f.Status != FindingStatus.Open),
            _ => query,
        };
        if (_sourceFilter.SelectedIndex > 0)
        {
            var source = (FindingSource)(_sourceFilter.SelectedIndex - 1);
            query = query.Where(f => f.Source == source);
        }

        var text = _textFilter.Text.Trim();
        if (text.Length > 0)
        {
            query = query.Where(f => f.RuleId.Contains(text, StringComparison.OrdinalIgnoreCase)
                                     || f.FilePath.Contains(text, StringComparison.OrdinalIgnoreCase)
                                     || f.Message.Contains(text, StringComparison.OrdinalIgnoreCase)
                                     || f.Title.Contains(text, StringComparison.OrdinalIgnoreCase));
        }

        var rows = query.Select(f => new FindingRow(f)).ToList();
        _grid.DataSource = rows;
        _count.Text = $"　{rows.Count} 件表示（全 {_findings.Count} 件）";
        if (rows.Count == 0)
        {
            _detail.Text = _findings.Count == 0 ? "指摘はありません。" : "条件に合う指摘はありません。";
            _code.Clear();
        }
    }

    private Finding? Selected => (_grid.CurrentRow?.DataBoundItem as FindingRow)?.Finding;

    private void ShowDetail()
    {
        var finding = Selected;
        _accept.Enabled = finding?.Status == FindingStatus.Open;
        _falsePositive.Enabled = finding?.Status == FindingStatus.Open;
        _revoke.Enabled = finding is not null && finding.Status != FindingStatus.Open;
        if (finding is null || _current is null)
        {
            return;
        }

        var rule = _rules.GetValueOrDefault(finding.RuleId);
        var text = new StringBuilder();
        text.AppendLine($"[{Labels.Of(finding.Severity)}] {finding.RuleId}  {finding.Title}");
        text.AppendLine($"場所: {finding.FilePath}{(finding.Line > 0 ? $"  {finding.Line} 行目" : string.Empty)}（{Labels.Of(finding.Source)}）");
        text.AppendLine();
        text.AppendLine(finding.Message);
        if (finding.Status != FindingStatus.Open)
        {
            text.AppendLine();
            text.AppendLine($"【{Labels.Of(finding.Status)}】{finding.StatusReason}（承認: {finding.StatusBy}）");
        }

        if (rule is not null)
        {
            text.AppendLine();
            text.AppendLine("■ なぜ危ないか");
            text.AppendLine(rule.Rationale);
            text.AppendLine();
            text.AppendLine("■ 直し方");
            text.AppendLine(rule.FixGuidance);
            if (rule.TrendNote.Length > 0)
            {
                text.AppendLine();
                text.AppendLine("■ トレンド");
                text.AppendLine(rule.TrendNote);
            }

            text.AppendLine();
            text.AppendLine($"分類: {rule.Category}　{rule.Cwe}　OWASP {rule.Owasp}　{rule.CaRule}");
            if (rule.ReferenceUrl.Length > 0)
            {
                text.AppendLine(rule.ReferenceUrl);
            }
        }

        _detail.Text = text.ToString();
        var context = MarkdownReportWriter.ReadContext(_current.TargetPath, finding, 6, mask: true);
        _code.Text = (context.Length > 0 ? context : finding.Snippet).Replace("\n", Environment.NewLine, StringComparison.Ordinal);
    }

    private void Register(FindingStatus status)
    {
        var finding = Selected;
        if (finding is null || _current is null)
        {
            return;
        }

        using var dialog = new ExceptionDialog(finding, status);
        if (dialog.ShowDialog(this) != DialogResult.OK)
        {
            return;
        }

        try
        {
            var scan = Services.Exceptions.Register(_current.ScanId, finding, status, dialog.Reason, dialog.Approver, dialog.ExpiresAt);
            AfterChange(scan, $"{finding.RuleId} を{Labels.Of(status)}として登録しました。判定: {Labels.Of(scan.Verdict)}");
        }
        catch (ArgumentException ex)
        {
            MessageBox.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private void Revoke()
    {
        var finding = Selected;
        if (finding is null || _current is null)
        {
            return;
        }

        if (MessageBox.Show(this, $"{finding.RuleId} の例外を取り消し、未対応に戻しますか？（次回以降の検証にも反映されます）", "例外の取り消し",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
        {
            return;
        }

        var scan = Services.Exceptions.Revoke(_current.ScanId, finding);
        AfterChange(scan, $"{finding.RuleId} の例外を取り消しました。判定: {Labels.Of(scan.Verdict)}");
    }

    private void AfterChange(ScanRun scan, string message)
    {
        var index = _grid.CurrentRow?.Index ?? 0;
        LoadScan(scan.ScanId);
        State.NotifyScansChanged();
        if (_grid.Rows.Count > 0)
        {
            var row = Math.Min(index, _grid.Rows.Count - 1);
            _grid.CurrentCell = _grid.Rows[row].Cells[0];
        }

        _loading = true;
        LoadScans(_scan);
        _loading = false;
        SetStatus(message);
    }

    private void OpenFile()
    {
        var finding = Selected;
        if (finding is null || _current is null || finding.Source == FindingSource.Binary)
        {
            return;
        }

        var path = Path.GetFullPath(Path.Combine(_current.TargetPath, finding.FilePath));
        if (path.StartsWith(Path.GetFullPath(_current.TargetPath), StringComparison.OrdinalIgnoreCase) && File.Exists(path))
        {
            // 既定のアプリではなくメモ帳で開く（.cs などに実行可能な関連付けがあっても動かさない）
            Process.Start(new ProcessStartInfo("notepad.exe") { ArgumentList = { path }, UseShellExecute = false });
        }
    }

    private sealed class FindingRow
    {
        public FindingRow(Finding finding)
        {
            Finding = finding;
        }

        public Finding Finding { get; }
        public string SeverityText => Labels.Of(Finding.Severity);
        public string RuleId => Finding.RuleId;
        public string Title => Finding.Title;
        public string Location => Finding.Line > 0 ? $"{Finding.FilePath}:{Finding.Line}" : Finding.FilePath;
        public string SourceText => Labels.Of(Finding.Source);
        public string StatusText => Labels.Of(Finding.Status);
        public string NewText => Finding.IsNew ? "●" : string.Empty;
    }
}
