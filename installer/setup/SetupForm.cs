using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace CodeSecAudit.Setup;

/// <summary>
/// セットアップの画面。上: 環境の確認（何が入っていて、何を自動で入れるか）／中: 設定／下: 進み具合と記録。
/// </summary>
internal sealed class SetupForm : Form
{
    private static readonly Color Accent = Color.FromArgb(0x1F, 0x4E, 0x8C);
    private static readonly Color OkColor = Color.FromArgb(0x1B, 0x7F, 0x3B);
    private static readonly Color WarnColor = Color.FromArgb(0xB2, 0x5E, 0x00);

    private readonly ListView _checks = new() { View = View.Details, FullRowSelect = true, HeaderStyle = ColumnHeaderStyle.Nonclickable, Dock = DockStyle.Fill };
    private readonly TextBox _directory = new() { Width = 470 };
    private readonly TextBox _server = new() { Width = 260 };
    private readonly CheckBox _installSql = new() { Text = "SQL Server Express が無ければダウンロードして入れる（管理者権限の確認が出ます）", AutoSize = true, Checked = true };
    private readonly CheckBox _installSdk = new() { Text = ".NET SDK 10 が無ければダウンロードして入れる（検証の「ビルド解析」に使います）", AutoSize = true, Checked = true };
    private readonly CheckBox _desktop = new() { Text = "デスクトップにショートカットを作る", AutoSize = true, Checked = true };
    private readonly CheckBox _launch = new() { Text = "インストール後にアプリを起動して確認する", AutoSize = true, Checked = true };
    private readonly ProgressBar _progress = new() { Dock = DockStyle.Top, Height = 18 };
    private readonly Label _status = new() { Dock = DockStyle.Top, Height = 24, TextAlign = ContentAlignment.MiddleLeft };
    private readonly TextBox _log = new() { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill, Font = new Font("Consolas", 9F), BackColor = Color.White };
    private readonly Button _install = new() { Text = "インストール", Width = 140, Height = 32 };
    private readonly Button _close = new() { Text = "閉じる", Width = 100, Height = 32 };
    private readonly Button _openLog = new() { Text = "記録のフォルダーを開く", Width = 170, Height = 32 };
    private CancellationTokenSource? _cancel;
    private bool _running;

    public SetupForm()
    {
        Text = $"{SetupEngine.ProductName} セットアップ {SetupEngine.Version}";
        Font = new Font("Yu Gothic UI", 9.5F);
        ClientSize = new Size(860, 800);
        MinimumSize = new Size(820, 760);
        StartPosition = FormStartPosition.CenterScreen;
        try
        {
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        }
        catch (ArgumentException)
        {
        }

        var header = new Panel { Dock = DockStyle.Top, Height = 84, BackColor = Accent };
        header.Controls.Add(new Label
        {
            Text = $"{SetupEngine.ProductName}（C# WinForms + SQL Server）",
            ForeColor = Color.White,
            Font = new Font("Yu Gothic UI", 14F, FontStyle.Bold),
            AutoSize = true,
            Location = new Point(16, 8),
        });
        header.Controls.Add(new Label
        {
            Text = "動作に要るもの（SQL Server Express・.NET SDK）が無ければ、Microsoft 公式からダウンロードし、署名とハッシュを確かめてから入れます。最後に起動を確認します。",
            ForeColor = Color.White,
            AutoSize = false,
            Size = new Size(830, 40),
            Location = new Point(18, 38),
        });

        var checksGroup = new GroupBox { Text = "環境の確認", Dock = DockStyle.Top, Height = 215, Padding = new Padding(8) };
        _checks.Columns.Add("項目", 190);
        _checks.Columns.Add("状態", 300);
        _checks.Columns.Add("インストール時", 330);
        checksGroup.Controls.Add(_checks);

        var settings = new GroupBox { Text = "設定", Dock = DockStyle.Top, Height = 250, Padding = new Padding(8) };
        var flow = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false };
        var dirRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false };
        dirRow.Controls.Add(new Label { Text = "インストール先:", Width = 110, TextAlign = ContentAlignment.MiddleLeft, Height = 26 });
        dirRow.Controls.Add(_directory);
        var browse = new Button { Text = "参照…", Width = 70, Height = 26 };
        browse.Click += (_, _) => Browse();
        dirRow.Controls.Add(browse);
        var serverRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false };
        serverRow.Controls.Add(new Label { Text = "SQL Server:", Width = 110, TextAlign = ContentAlignment.MiddleLeft, Height = 26 });
        serverRow.Controls.Add(_server);
        serverRow.Controls.Add(new Label { Text = "（既定はこの PC の SQLEXPRESS。別のサーバーなら入力）", AutoSize = true, Padding = new Padding(0, 6, 0, 0) });
        flow.Controls.Add(dirRow);
        flow.Controls.Add(serverRow);
        flow.Controls.Add(_installSql);
        flow.Controls.Add(_installSdk);
        flow.Controls.Add(_desktop);
        flow.Controls.Add(_launch);
        settings.Controls.Add(flow);

        var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 48, FlowDirection = FlowDirection.RightToLeft, Padding = new Padding(8) };
        buttons.Controls.Add(_close);
        buttons.Controls.Add(_install);
        buttons.Controls.Add(_openLog);
        _install.BackColor = Accent;
        _install.ForeColor = Color.White;
        _install.FlatStyle = FlatStyle.Flat;

        var progressGroup = new GroupBox { Text = "進み具合と記録", Dock = DockStyle.Fill, Padding = new Padding(8) };
        progressGroup.Controls.Add(_log);
        progressGroup.Controls.Add(_status);
        progressGroup.Controls.Add(_progress);

        Controls.Add(progressGroup);
        Controls.Add(settings);
        Controls.Add(checksGroup);
        Controls.Add(header);
        Controls.Add(buttons);

        _directory.Text = SetupOptions.DefaultInstallDirectory;
        _server.Text = Prerequisites.DefaultServer;
        _server.TextChanged += (_, _) => _installSql.Enabled = IsDefaultServer();
        _install.Click += async (_, _) => await InstallAsync();
        _close.Click += (_, _) => Close();
        _openLog.Click += (_, _) => OpenFolder(SetupEngine.CacheDirectory);
        Shown += async (_, _) => await RefreshChecksAsync();
        FormClosing += (_, e) =>
        {
            if (_running && MessageBox.Show(this, "インストール中です。中止しますか？", Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
            {
                e.Cancel = true;
                return;
            }

            _cancel?.Cancel();
        };

        if (!SetupEngine.HasPayload)
        {
            _install.Enabled = false;
            _status.Text = "このセットアップには配布物が含まれていません（installer\\build-setup.ps1 で作り直してください）。";
            _status.ForeColor = Color.Firebrick;
        }
    }

    private bool IsDefaultServer() => new SetupOptions { Server = _server.Text }.UsesDefaultServer;

    private async Task RefreshChecksAsync()
    {
        _checks.Items.Clear();
        Add("Windows", Prerequisites.DescribeWindows(), Prerequisites.Is64BitWindows ? "そのまま" : "64 ビット版が必要です", Prerequisites.Is64BitWindows);
        var free = Prerequisites.GetFreeBytes(_directory.Text);
        Add("空き容量", Prerequisites.FormatBytes(free) + "（インストール先のドライブ）", "アプリ約 400 MB（SQL Server を入れるなら +2.5 GB）", free < 0 || free > 3L * 1024 * 1024 * 1024);
        var sql = Prerequisites.GetSqlServiceState();
        Add("SQL Server（SQLEXPRESS）", Prerequisites.Describe(sql),
            sql == SqlServiceState.NotInstalled ? "SQL Server Express を自動で入れる" : sql == SqlServiceState.Stopped ? "サービスを開始する" : "そのまま使う",
            sql == SqlServiceState.Running);
        var sdk = Prerequisites.FindSdk();
        Add(".NET SDK 10", sdk.Length > 0 ? sdk : "見つかりません", sdk.Length > 0 ? "そのまま使う" : "公式から入れる（ビルド解析に使用）", sdk.Length > 0);
        Add(".NET ランタイム", "アプリに同梱", "入れる必要はありません", true);
        Add("インストール先", Directory.Exists(_directory.Text) && File.Exists(Path.Combine(_directory.Text, SetupEngine.AppExe)) ? "以前の版があります" : "新しく入れます",
            "設定とデータベースは残して入れ替え", true);
        var internet = await Prerequisites.CanReachInternetAsync();
        Add("インターネット", internet ? "接続できます" : "接続できません",
            internet ? "必要なときだけダウンロードする" : sql == SqlServiceState.NotInstalled || sdk.Length == 0 ? "ダウンロードが必要なものを入れられません" : "ダウンロードは不要", internet || (sql != SqlServiceState.NotInstalled && sdk.Length > 0));
    }

    private void Add(string name, string state, string action, bool ok)
    {
        var item = new ListViewItem(new[] { name, state, action }) { ForeColor = ok ? OkColor : WarnColor };
        _checks.Items.Add(item);
    }

    private async Task InstallAsync()
    {
        var options = new SetupOptions
        {
            InstallDirectory = _directory.Text.Trim(),
            Server = _server.Text.Trim(),
            InstallSqlIfMissing = _installSql.Checked,
            InstallSdkIfMissing = _installSdk.Checked,
            DesktopShortcut = _desktop.Checked,
            LaunchAfterInstall = _launch.Checked,
        };

        _running = true;
        _install.Enabled = false;
        _log.Clear();
        _status.ForeColor = SystemColors.ControlText;
        _cancel = new CancellationTokenSource();
        var logPath = Path.Combine(SetupEngine.CacheDirectory, $"setup-{DateTime.Now:yyyyMMdd-HHmmss}.log");
        Directory.CreateDirectory(SetupEngine.CacheDirectory);
        var engine = new SetupEngine(
            line => BeginInvoke(new Action(() =>
            {
                _log.AppendText(line + Environment.NewLine);
                File.AppendAllText(logPath, line + Environment.NewLine);
            })),
            (percent, message) => BeginInvoke(new Action(() =>
            {
                _progress.Value = Math.Max(0, Math.Min(100, percent));
                _status.Text = message;
            })));

        var result = await Task.Run(() => engine.RunAsync(options, _cancel.Token));
        _running = false;
        foreach (var warning in result.Warnings)
        {
            _log.AppendText("注意: " + warning + Environment.NewLine);
        }

        _status.Text = result.Summary;
        _status.ForeColor = result.Succeeded ? OkColor : Color.Firebrick;
        if (result.Succeeded)
        {
            _progress.Value = 100;
            _install.Text = "完了";
            MessageBox.Show(this, result.Summary + (result.Warnings.Count > 0 ? Environment.NewLine + Environment.NewLine + string.Join(Environment.NewLine, result.Warnings) : string.Empty),
                Text, MessageBoxButtons.OK, result.Warnings.Count > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
        }
        else
        {
            _install.Enabled = true;
            _install.Text = "もう一度インストール";
            MessageBox.Show(this, "インストールできませんでした。" + Environment.NewLine + Environment.NewLine + result.Summary, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            await RefreshChecksAsync();
        }
    }

    private void Browse()
    {
        using var dialog = new FolderBrowserDialog { Description = "インストール先のフォルダー", SelectedPath = _directory.Text };
        if (dialog.ShowDialog(this) == DialogResult.OK)
        {
            _directory.Text = Path.Combine(dialog.SelectedPath, "CodeSecAudit");
        }
    }

    private static void OpenFolder(string folder)
    {
        Directory.CreateDirectory(folder);
        Process.Start(new ProcessStartInfo("explorer.exe", "\"" + folder + "\"") { UseShellExecute = false });
    }
}
