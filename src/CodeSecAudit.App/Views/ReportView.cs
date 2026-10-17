using System.Diagnostics;
using System.Windows.Forms;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Reporting;
using CodeSecAudit.Core.Services;

namespace CodeSecAudit.App.Views;

/// <summary>
/// ⑤ レポート・AI 修正指示の書き出し。
/// ・セキュリティ確認結果レポート（HTML / Markdown）… 検証の範囲・方法・指摘の全件
/// ・セキュリティ担保報告書（HTML）… 判定と担保の宣言、対象成果物の SHA-256、承認欄
/// ・AI 修正指示（Markdown）… Claude Code / GitHub Copilot などにそのまま渡して直させる指示書
/// </summary>
internal sealed class ReportView : ViewBase
{
    private readonly ComboBox _scan = ScanSelector();
    private readonly CheckedListBox _kinds = new() { CheckOnClick = true, Height = 90, Width = 300, BorderStyle = BorderStyle.FixedSingle };
    private readonly ComboBox _minimum = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 90 };
    private readonly NumericUpDown _context = new() { Minimum = 0, Maximum = 20, Value = 3, Width = 60 };
    private readonly TextBox _folder = new() { Width = 520 };
    private readonly Button _export = UiTheme.PrimaryButton("書き出す", 120);
    private readonly DataGridView _files = UiTheme.Grid();
    private readonly TextBox _preview = UiTheme.ReadOnlyBox(multiline: true);
    private readonly Label _assurance = UiTheme.Caption(string.Empty);
    private bool _loading;

    public ReportView(AppServices services, AppState state)
        : base(services, state)
    {
        var header = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false };
        header.Controls.Add(UiTheme.Heading("⑤ レポートと AI 修正指示の書き出し"));
        header.Controls.Add(UiTheme.Caption("担保報告書は、判定が「合格」「条件付き合格」のときだけ担保を宣言します。不合格・判定保留のときは「担保できない理由」を書いた報告書になります。"));

        var form = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2, Padding = new Padding(0, 6, 0, 6) };
        form.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 130));
        form.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        form.Controls.Add(UiTheme.FieldLabel("検証"));
        form.Controls.Add(_scan);
        form.Controls.Add(UiTheme.FieldLabel(string.Empty));
        form.Controls.Add(_assurance);
        form.Controls.Add(UiTheme.FieldLabel("書き出すもの"));
        foreach (var kind in ReportService.AllKinds)
        {
            _kinds.Items.Add(kind, kind != ReportService.ResultMarkdown);
        }

        form.Controls.Add(_kinds);
        foreach (var severity in new[] { Severity.Critical, Severity.High, Severity.Medium, Severity.Low, Severity.Info })
        {
            _minimum.Items.Add(Labels.Of(severity));
        }

        _minimum.SelectedIndex = 3;
        var aiRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false };
        aiRow.Controls.AddRange(new Control[] { UiTheme.Caption("載せる重さ:"), _minimum, UiTheme.Caption("以上　前後のコード:"), _context, UiTheme.Caption("行") });
        form.Controls.Add(UiTheme.FieldLabel("AI 修正指示"));
        form.Controls.Add(aiRow);
        var browse = UiTheme.SecondaryButton("参照…", 80);
        browse.Click += (_, _) =>
        {
            using var dialog = new FolderBrowserDialog { SelectedPath = _folder.Text, UseDescriptionForTitle = true, Description = "書き出し先" };
            if (dialog.ShowDialog(this) == DialogResult.OK)
            {
                _folder.Text = dialog.SelectedPath;
            }
        };
        var folderRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false };
        folderRow.Controls.AddRange(new Control[] { _folder, browse, _export });
        form.Controls.Add(UiTheme.FieldLabel("書き出し先"));
        form.Controls.Add(folderRow);

        UiTheme.AddColumn(_files, "日時", "CreatedAt", 140);
        UiTheme.AddColumn(_files, "種類", "Kind", 180);
        UiTheme.AddColumn(_files, "ファイル", "FilePath", 420, fillWeight: 60);
        UiTheme.AddColumn(_files, "SHA-256（書き出し時）", "Sha256", 300, fillWeight: 40);
        _files.CellDoubleClick += (_, e) => OpenFile(e.RowIndex);
        _files.SelectionChanged += (_, _) => ShowPreview();

        var filesPanel = new Panel { Dock = DockStyle.Fill };
        var filesButtons = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true };
        var open = UiTheme.SecondaryButton("開く", 70);
        open.Click += (_, _) => OpenFile(_files.CurrentRow?.Index ?? -1);
        var openFolder = UiTheme.SecondaryButton("フォルダーを開く", 120);
        openFolder.Click += (_, _) => OpenFolder();
        var verify = UiTheme.SecondaryButton("改ざんの確認", 110);
        verify.Click += (_, _) => VerifyFile();
        filesButtons.Controls.AddRange(new Control[] { open, openFolder, verify, UiTheme.Caption("書き出したファイルの SHA-256 を DB に記録しています。［改ざんの確認］で今のファイルと照合できます。") });
        filesPanel.Controls.Add(_files);
        filesPanel.Controls.Add(filesButtons);
        filesPanel.Controls.Add(new Label { Text = "書き出したファイル", Dock = DockStyle.Top, Height = 22, Font = UiTheme.SubHeadingFont, ForeColor = UiTheme.Accent });

        _preview.Dock = DockStyle.Fill;
        _preview.Font = UiTheme.CodeFont;
        _preview.WordWrap = false;
        _preview.ScrollBars = ScrollBars.Both;
        var previewPanel = new Panel { Dock = DockStyle.Fill };
        previewPanel.Controls.Add(_preview);
        previewPanel.Controls.Add(new Label { Text = "中身（Markdown はここで確認できます。HTML は［開く］でブラウザー表示）", Dock = DockStyle.Top, Height = 22, Font = UiTheme.SubHeadingFont, ForeColor = UiTheme.Accent });

        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Vertical };
        split.Panel1.Controls.Add(filesPanel);
        split.Panel2.Controls.Add(previewPanel);
        UiTheme.ApplySplitRatio(split, 0.5, 300);

        var goRun = UiTheme.PrimaryButton("③ AI で直したら再検証する", 210);
        goRun.Click += (_, _) => GoTo(AppTab.Run);
        var bar = UiTheme.NextStepBar("AI 修正指示を AI に渡して直させ、差分を確かめたら再検証。合格したら担保報告書を書き出して承認を受けます。", goRun);

        Controls.Add(split);
        Controls.Add(form);
        Controls.Add(header);
        Controls.Add(bar);

        _folder.Text = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "CodeSecAudit");
        _scan.SelectedIndexChanged += (_, _) =>
        {
            if (!_loading && _scan.SelectedItem is ScanItem item)
            {
                State.ScanId = item.Scan.ScanId;
                LoadFiles();
            }
        };
        _export.Click += (_, _) => Export();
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

        LoadFiles();
    }

    public override void OnNavigatedTo() => _export.Focus();

    private void LoadFiles()
    {
        if (_scan.SelectedItem is not ScanItem item)
        {
            _assurance.Text = "まだ検証がありません。";
            _export.Enabled = false;
            return;
        }

        _export.Enabled = true;
        var scan = item.Scan;
        _assurance.ForeColor = scan.Verdict is Verdict.Pass or Verdict.ConditionalPass ? UiTheme.OkFore : UiTheme.WarnFore;
        _assurance.Text = scan.Verdict switch
        {
            Verdict.Pass => "判定は「合格」です。担保報告書で担保を宣言できます。",
            Verdict.ConditionalPass => "判定は「条件付き合格」です。残るリスク・例外を条件として、担保を宣言できます。",
            Verdict.Incomplete => "判定は「判定保留」です（必須の検証を実施できていない）。担保報告書は「担保できない理由」の報告になります。",
            _ => "判定は「不合格」です。担保報告書は「担保できない理由」の報告になります。AI 修正指示で直してから再検証してください。",
        };
        _files.DataSource = Services.Scans.ListReports(scan.ScanId).Select(r => new
        {
            CreatedAt = r.CreatedAt.ToString("yyyy-MM-dd HH:mm:ss"),
            r.Kind,
            r.FilePath,
            r.Sha256,
        }).ToList();
    }

    private void Export()
    {
        if (_scan.SelectedItem is not ScanItem item)
        {
            return;
        }

        var kinds = _kinds.CheckedItems.Cast<string>().ToList();
        if (kinds.Count == 0)
        {
            MessageBox.Show(this, "書き出すものを選んでください。", Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        try
        {
            var minimum = new[] { Severity.Critical, Severity.High, Severity.Medium, Severity.Low, Severity.Info }[_minimum.SelectedIndex];
            var files = Services.Reports.Export(item.Scan.ScanId, _folder.Text.Trim(), kinds,
                new AiInstructionOptions { MinimumSeverity = minimum, ContextLines = (int)_context.Value });
            LoadFiles();
            SetStatus($"{files.Count} ファイルを書き出しました: {_folder.Text}");
            if (_files.Rows.Count > 0)
            {
                _files.CurrentCell = _files.Rows[0].Cells[0];
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException)
        {
            ShowError("書き出し", ex);
        }
    }

    private string? SelectedPath => _files.CurrentRow?.Cells["FilePath"].Value as string;

    private void ShowPreview()
    {
        var path = SelectedPath;
        if (path is null || !File.Exists(path))
        {
            _preview.Text = path is null ? string.Empty : "（ファイルが見つかりません。移動・削除された可能性があります）";
            return;
        }

        var text = File.ReadAllText(path);
        _preview.Text = (path.EndsWith(".md", StringComparison.OrdinalIgnoreCase) ? text : text.Length > 4000 ? text[..4000] + "…" : text)
            .Replace("\r\n", "\n", StringComparison.Ordinal).Replace("\n", Environment.NewLine, StringComparison.Ordinal);
    }

    private void OpenFile(int rowIndex)
    {
        if (rowIndex < 0)
        {
            return;
        }

        var path = _files.Rows[rowIndex].Cells["FilePath"].Value as string;
        if (path is not null && File.Exists(path) && (path.EndsWith(".html", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".md", StringComparison.OrdinalIgnoreCase)))
        {
            Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
        }
    }

    private void OpenFolder()
    {
        var folder = SelectedPath is { } path ? Path.GetDirectoryName(path) : _folder.Text;
        if (folder is not null && Directory.Exists(folder))
        {
            Process.Start(new ProcessStartInfo("explorer.exe") { ArgumentList = { folder }, UseShellExecute = false });
        }
    }

    private void VerifyFile()
    {
        var path = SelectedPath;
        var expected = _files.CurrentRow?.Cells["Sha256"].Value as string;
        if (path is null || expected is null)
        {
            return;
        }

        if (!File.Exists(path))
        {
            MessageBox.Show(this, "ファイルが見つかりません。", "改ざんの確認", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        var actual = Core.Binary.AssemblyInspector.ComputeSha256(path);
        var same = string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase);
        MessageBox.Show(this,
            (same ? "書き出したときから変更されていません。" : "書き出したときと内容が違います（編集・改ざんされた可能性があります）。") + Environment.NewLine + Environment.NewLine
            + "記録: " + expected + Environment.NewLine + "現在: " + actual,
            "改ざんの確認", MessageBoxButtons.OK, same ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
    }
}
