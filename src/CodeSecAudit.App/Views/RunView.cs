using System.Windows.Forms;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Services;

namespace CodeSecAudit.App.Views;

/// <summary>
/// ③ 検証の実行。ソース → ビルド解析 → ビルド成果物 → 依存パッケージ の順に調べ、判定して保存する。
/// </summary>
internal sealed class RunView : ViewBase
{
    private readonly TextBox _target = new() { Width = 620 };
    private readonly TextBox _name = new() { Width = 240, PlaceholderText = "空ならフォルダー名" };
    private readonly TextBox _exclude = new() { Width = 240, PlaceholderText = "例: samples;docs" };
    private readonly CheckBox _build = new() { Text = "ビルド解析（Microsoft のセキュリティ解析をすべて有効にして Release ビルド）", AutoSize = true, Checked = true };
    private readonly RadioButton _binaryAuto = new() { Text = "このツールがビルドした成果物を検査する", AutoSize = true, Checked = true };
    private readonly RadioButton _binaryFolder = new() { Text = "配布する成果物のフォルダーを指定して検査する:", AutoSize = true };
    private readonly TextBox _binaryPath = new() { Width = 420, Enabled = false };
    private readonly CheckBox _dependency = new() { Text = "依存パッケージを既知の脆弱性と照合する", AutoSize = true, Checked = true };
    private readonly CheckBox _existence = new() { Text = "nuget.org でパッケージが実在するか確かめる（AI が作った架空の名前への対策・通信あり）", AutoSize = true, Checked = true };
    private readonly CheckBox _tests = new() { Text = "テストコード・テストプロジェクトも対象にする", AutoSize = true, Checked = true };
    private readonly Label _precondition = UiTheme.Caption(string.Empty);
    private readonly Button _start = UiTheme.PrimaryButton("検証を開始", 160);
    private readonly Button _cancel = UiTheme.SecondaryButton("中止", 80);
    private readonly ProgressBar _progress = new() { Width = 420, Height = 20 };
    private readonly Label _stage = UiTheme.Caption("待機中");
    private readonly TextBox _log = UiTheme.ReadOnlyBox(multiline: true);
    private readonly Label _badge = UiTheme.VerdictBadge();
    private readonly Label _summary = new() { Dock = DockStyle.Fill, Font = UiTheme.BaseFont, Padding = new Padding(10, 6, 6, 6) };
    private readonly Panel _resultPanel = new() { Dock = DockStyle.Top, Height = 92, Visible = false, BorderStyle = BorderStyle.FixedSingle };
    private readonly Panel _nextBar;
    private readonly Button _goResults = UiTheme.PrimaryButton("④ 検証結果を見る", 170);
    private CancellationTokenSource? _cancellation;

    public RunView(AppServices services, AppState state)
        : base(services, state)
    {
        var header = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false };
        header.Controls.Add(UiTheme.Heading("③ 検証の実行"));
        header.Controls.Add(UiTheme.Caption("検証するフォルダー（.sln / .csproj のあるフォルダー）を選びます。ソースだけでなく、ビルドした EXE / DLL そのものと依存パッケージまで調べて、配布物の安全性を確かめます。"));

        var form = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2, Padding = new Padding(0, 6, 0, 6) };
        form.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 130));
        form.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        var browse = UiTheme.SecondaryButton("参照…", 80);
        browse.Click += (_, _) => Browse(_target);
        form.Controls.Add(UiTheme.FieldLabel("検証するフォルダー"));
        form.Controls.Add(Row(_target, browse));
        form.Controls.Add(UiTheme.FieldLabel("名前"));
        form.Controls.Add(Row(_name, UiTheme.Caption("レポートと例外（誤検知・リスク受容）はこの名前に紐づきます。同じ対象は毎回同じ名前にしてください。")));
        form.Controls.Add(UiTheme.FieldLabel("読まないフォルダー"));
        form.Controls.Add(Row(_exclude, UiTheme.Caption("配布物に入らないフォルダー（わざと危険に作ったサンプルなど）を ; 区切りで。bin / obj / .git などは常に読みません。")));

        var options = UiTheme.Group("検証の段階");
        options.Dock = DockStyle.Top;
        options.AutoSize = true;
        var optionFlow = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false };
        optionFlow.Controls.Add(Plain(UiTheme.Caption("① ソースコード … 常に実施（C#・設定ファイル・SQL・プロジェクトファイル）")));
        optionFlow.Controls.Add(Plain(_build));
        var buildWarning = UiTheme.Caption("　　注意: ビルドは対象プロジェクトの MSBuild 処理（独自のターゲット・パッケージのスクリプト）を実行します。出どころの分からないソースでは切ってください。成果物は一時フォルダーに出し、対象のフォルダーは汚しません。");
        buildWarning.ForeColor = UiTheme.WarnFore;
        buildWarning.MaximumSize = new Size(1100, 0);
        optionFlow.Controls.Add(buildWarning);
        var browseBinary = UiTheme.SecondaryButton("参照…", 80);
        browseBinary.Click += (_, _) => Browse(_binaryPath);
        optionFlow.Controls.Add(Plain(UiTheme.Caption("③ ビルド成果物（EXE / DLL の参照 API・埋め込み文字列・SHA-256）")));
        optionFlow.Controls.Add(Indent(_binaryAuto));
        optionFlow.Controls.Add(Indent(Row(_binaryFolder, _binaryPath, browseBinary)));
        optionFlow.Controls.Add(Plain(_dependency));
        optionFlow.Controls.Add(Indent(_existence));
        optionFlow.Controls.Add(Plain(_tests));
        options.Controls.Add(optionFlow);
        _binaryFolder.CheckedChanged += (_, _) => _binaryPath.Enabled = _binaryFolder.Checked;
        _dependency.CheckedChanged += (_, _) => _existence.Enabled = _dependency.Checked;
        _name.Leave += (_, _) => UpdatePrecondition();
        _target.Leave += (_, _) => UpdatePrecondition();

        var runBar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(0, 8, 0, 4) };
        _cancel.Enabled = false;
        runBar.Controls.Add(_start);
        runBar.Controls.Add(_cancel);
        runBar.Controls.Add(_progress);
        _stage.Margin = new Padding(8, 8, 0, 0);
        runBar.Controls.Add(_stage);

        _precondition.Dock = DockStyle.Top;
        _precondition.Padding = new Padding(0, 4, 0, 4);

        _resultPanel.Controls.Add(_summary);
        _resultPanel.Controls.Add(_badge);

        _log.Dock = DockStyle.Fill;
        _log.Font = UiTheme.CodeFont;

        var goTrends = UiTheme.SecondaryButton("① トレンドを取り込む", 160);
        goTrends.Click += (_, _) => GoTo(AppTab.Trends);
        _goResults.Click += (_, _) => GoTo(AppTab.Results);
        _goResults.Enabled = false;
        _nextBar = UiTheme.NextStepBar("フォルダーを選んで［検証を開始］。終わったら結果へ。", _goResults, goTrends);

        Controls.Add(_log);
        Controls.Add(_resultPanel);
        Controls.Add(runBar);
        Controls.Add(_precondition);
        Controls.Add(options);
        Controls.Add(form);
        Controls.Add(header);
        Controls.Add(_nextBar);

        _start.Click += async (_, _) => await StartAsync();
        _cancel.Click += (_, _) => _cancellation?.Cancel();
    }

    private static FlowLayoutPanel Row(params Control[] controls)
    {
        var flow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        flow.Controls.AddRange(controls);
        return flow;
    }

    private static Control Plain(Control control)
    {
        control.Margin = new Padding(0, 4, 0, 2);
        return control;
    }

    private static Control Indent(Control control)
    {
        control.Margin = new Padding(24, 2, 0, 2);
        return control;
    }

    public override void OnActivated()
    {
        if (_target.Text.Length == 0 && State.LastTargetPath.Length > 0)
        {
            _target.Text = State.LastTargetPath;
        }

        UpdatePrecondition();
    }

    public override void OnNavigatedTo() => (_target.Text.Length == 0 ? (Control)_target : _start).Focus();

    /// <summary>検証の前提（トレンドの鮮度・脆弱性データ）を見せる。古いと担保できないことを先に知らせる。</summary>
    private void UpdatePrecondition()
    {
        var targetName = _name.Text.Trim().Length > 0 ? _name.Text.Trim() : (Directory.Exists(_target.Text.Trim()) ? new DirectoryInfo(_target.Text.Trim()).Name : string.Empty);
        var profile = targetName.Length == 0 ? null : Services.Environment.GetProfile(targetName);
        var environmentText = profile is null || profile.IsEmpty
            ? $"稼働環境: 「{targetName}」は未登録（⑦ で OS・DB・.NET を登録すると、サポート期限・CVE も照合します）"
            : $"稼働環境: {string.Join("、", profile.Items.Select(i => $"{i.ProductCode} {(i.Version.Length > 0 ? i.Version : i.Cycle)}".Trim()))}";
        var sources = Services.Trends.ListSources();
        var feed = sources.FirstOrDefault(s => s.Kind == TrendSourceKind.NuGetVulnerabilities);
        var last = sources.Where(s => s.LastFetchedAt is not null).Select(s => s.LastFetchedAt).Max();
        var rules = Services.Rules.ListRules().Count(r => r.Enabled);
        var lines = new List<string> { $"検証ルール {rules} 本で検証します。" };
        lines.Add(last is null ? "トレンドをまだ取り込んでいません（同梱の初期ルールのまま）。" : $"トレンドの最終取得: {last:yyyy-MM-dd HH:mm}");
        if (feed?.LastFetchedAt is null)
        {
            lines.Add("NuGet の脆弱性データが未取得のため、依存パッケージの検査は「失敗」扱いになり、判定は保留になります。① で取り込んでください。");
            _precondition.ForeColor = UiTheme.WarnFore;
        }
        else
        {
            _precondition.ForeColor = UiTheme.Muted;
        }

        lines.Add(environmentText);
        _precondition.Text = string.Join("　", lines);
    }

    private void Browse(TextBox box)
    {
        using var dialog = new FolderBrowserDialog { UseDescriptionForTitle = true, Description = "フォルダーを選んでください", SelectedPath = box.Text };
        if (dialog.ShowDialog(this) == DialogResult.OK)
        {
            box.Text = dialog.SelectedPath;
        }
    }

    private async Task StartAsync()
    {
        var target = _target.Text.Trim();
        if (!Directory.Exists(target))
        {
            MessageBox.Show(this, "検証するフォルダーが見つかりません。", "検証の実行", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        if (_binaryFolder.Checked && !Directory.Exists(_binaryPath.Text.Trim()))
        {
            MessageBox.Show(this, "成果物のフォルダーが見つかりません。", "検証の実行", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        var request = new AuditRequest
        {
            TargetPath = target,
            TargetName = _name.Text.Trim(),
            RunBuild = _build.Checked,
            BinaryDirectory = _binaryFolder.Checked ? _binaryPath.Text.Trim() : string.Empty,
            CheckDependencies = _dependency.Checked,
            CheckPackageExistence = _dependency.Checked && _existence.Checked,
            IncludeTests = _tests.Checked,
            ExtraExcludeDirectories = _exclude.Text.Trim(),
            Operator = Environment.UserName,
        };

        _start.Enabled = false;
        _cancel.Enabled = true;
        _goResults.Enabled = false;
        _resultPanel.Visible = false;
        _log.Clear();
        _progress.Value = 0;
        _cancellation = new CancellationTokenSource();
        State.LastTargetPath = target;

        try
        {
            var progress = new Progress<AuditProgress>(p =>
            {
                _progress.Value = Math.Clamp(p.Percent, 0, 100);
                _stage.Text = $"{p.Stage}: {Shorten(p.Message)}";
                _log.AppendText($"[{DateTime.Now:HH:mm:ss}] {p.Stage}: {p.Message}{Environment.NewLine}");
            });
            var outcome = await Services.Audit.RunAsync(request, progress, _cancellation.Token);
            ShowResult(outcome);
            State.ScanId = outcome.Scan.ScanId;
            State.NotifyScansChanged();
            _goResults.Enabled = true;
            UiTheme.SetGuidance(_nextBar, "検証が終わりました。④ で指摘を確認し、誤検知・リスク受容を判断してください。");
            SetStatus($"検証 #{outcome.Scan.ScanId} が終わりました。判定: {Labels.Of(outcome.Scan.Verdict)}");
            _goResults.Focus();
        }
        catch (OperationCanceledException)
        {
            _stage.Text = "中止しました。";
            SetStatus("検証を中止しました（結果は保存していません）。");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException
                                       or Microsoft.Data.SqlClient.SqlException or HttpRequestException or ArgumentException)
        {
            ShowError("検証の実行", ex);
        }
        finally
        {
            _start.Enabled = true;
            _cancel.Enabled = false;
            _cancellation.Dispose();
            _cancellation = null;
        }
    }

    private void ShowResult(AuditOutcome outcome)
    {
        var scan = outcome.Scan;
        _badge.Text = Labels.Of(scan.Verdict);
        _badge.BackColor = UiTheme.VerdictColor(scan.Verdict);
        _summary.Text = $"検証 #{scan.ScanId}　{scan.FileCount:N0} ファイル・{scan.LineCount:N0} 行　未対応: 緊急 {scan.CriticalCount} / 高 {scan.HighCount} / 中 {scan.MediumCount} / 低 {scan.LowCount} / 情報 {scan.InfoCount}　例外 {scan.ExceptionCount}"
                        + Environment.NewLine
                        + $"ビルド解析 {Labels.Of(scan.BuildCheck)}・成果物 {Labels.Of(scan.BinaryCheck)}・依存パッケージ {Labels.Of(scan.DependencyCheck)}・稼働環境 {Labels.Of(scan.EnvironmentCheck)}"
                        + Environment.NewLine + scan.VerdictReason.Replace(Environment.NewLine, " ", StringComparison.Ordinal);
        _resultPanel.Visible = true;
    }

    private static string Shorten(string text) => text.Length <= 110 ? text : text[..110] + "…";
}
