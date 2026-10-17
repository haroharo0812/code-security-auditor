using System.Windows.Forms;
using CodeSecAudit.App.Views;
using CodeSecAudit.Core.Services;

namespace CodeSecAudit.App.Forms;

/// <summary>
/// メイン画面。左のタブから順に進めば、
/// トレンドの取り込み → 検証方式（ルール）の定義 → 検証 → 結果の確認と例外の判断 → レポートと AI 修正指示 まで完了する。
/// </summary>
internal sealed class MainForm : Form
{
    private readonly AppServices _services;
    private readonly AppState _state = new();
    private readonly TabControl _tabs = new() { Dock = DockStyle.Fill, Font = UiTheme.BaseFont, Padding = new Point(14, 6) };
    private readonly StatusStrip _status = new();
    private readonly ToolStripStatusLabel _statusLabel = new() { Spring = true, TextAlign = ContentAlignment.MiddleLeft };
    private readonly ToolStripStatusLabel _connectionLabel = new();

    /// <summary>
    /// どのタブにいても見える「いまの検証基準」の帯。
    /// セキュリティのトレンドは変わり続けるので、ルールがいつの情報に基づいているかを常に見せ、
    /// 古ければすぐ取り込めるようにしている。
    /// </summary>
    private readonly Panel _basisBar = new()
    {
        Dock = DockStyle.Top,
        Height = 44,
        BackColor = UiTheme.AccentLight,
        Padding = new Padding(12, 6, 12, 6),
    };

    private readonly Label _basisLabel = new()
    {
        AutoSize = false,
        Dock = DockStyle.Fill,
        TextAlign = ContentAlignment.MiddleLeft,
        Font = UiTheme.BaseFont,
        ForeColor = UiTheme.Accent,
    };

    private readonly Button _basisButton = UiTheme.PrimaryButton("① 最新のトレンドを取り込む", 230);

    public MainForm(AppServices services)
    {
        _services = services;

        Text = "コードセキュリティ検証（C# WinForms + SQL Server）";
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(1150, 720);
        Size = new Size(1500, 950);
        Font = UiTheme.BaseFont;
        BackColor = UiTheme.Surface;
        UiTheme.ApplyAppIcon(this);

        BuildMenu();
        BuildTabs();
        BuildBasisBar();

        _status.Items.Add(_statusLabel);
        _status.Items.Add(_connectionLabel);
        _connectionLabel.Text = "接続先: " + _services.Database.DescribeTarget();
        Controls.Add(_tabs);
        Controls.Add(_basisBar);
        Controls.Add(_status);

        // ドッキングは「インデックスの大きいものから外側へ」並ぶ。
        // 外から順に ステータスバー（下）→ メニュー（上）→ 基準の帯（メニューの下）→ タブ（残り全部）にするため、
        // Fill のタブを 0 番（最後に配置）、帯を 1 番にする。逆だとタブ見出しが帯の下に隠れる
        Controls.SetChildIndex(_basisBar, 0);
        Controls.SetChildIndex(_tabs, 0);

        _tabs.SelectedIndexChanged += (_, _) => ActivateCurrent();
        _state.TabRequested += (_, tab) => ShowTab(tab);
        _state.RulesChanged += (_, _) => RefreshBasisBar();
        Shown += (_, _) =>
        {
            ActivateCurrent();
            RefreshBasisBar();
        };
        SetStatus("進め方: ① トレンドを取り込む → ② ルールを確かめる → ③ 検証する → ④ 結果を確認 → ⑤ レポートと AI 修正指示を書き出す");
    }

    private void BuildMenu()
    {
        var menu = new MenuStrip { Font = UiTheme.BaseFont };

        var file = new ToolStripMenuItem("ファイル(&F)");
        file.DropDownItems.Add("終了(&X)", null, (_, _) => Close());

        var tools = new ToolStripMenuItem("ツール(&T)");
        tools.DropDownItems.Add("最新のトレンドを取り込む(&U)　①", null, (_, _) => ShowTab(AppTab.Trends));
        tools.DropDownItems.Add("稼働環境（OS・DB）と確認ポイント(&E)　⑦", null, (_, _) => ShowTab(AppTab.Environment));
        tools.DropDownItems.Add("同梱のルールを初期状態に戻す(&R)…", null, (_, _) => RestoreRules());
        tools.DropDownItems.Add(new ToolStripSeparator());
        tools.DropDownItems.Add("接続の確認(&C)", null, (_, _) => CheckConnection());

        var help = new ToolStripMenuItem("ヘルプ(&H)");
        help.DropDownItems.Add("使い方(&U)", null, (_, _) => ShowUsage());
        help.DropDownItems.Add("コマンドでの使い方（CI 向け）(&M)", null, (_, _) => ShowCommandUsage());
        help.DropDownItems.Add("バージョン情報(&A)", null, (_, _) =>
            MessageBox.Show(this,
                "コードセキュリティ検証 " + AuditService.ToolVersion + Environment.NewLine
                + "AI が作ったものを含む C# WinForms + SQL Server のプログラムを、" + Environment.NewLine
                + "最新のセキュリティトレンドに基づくルールで検証し、担保レポートと AI 修正指示を作ります。" + Environment.NewLine + Environment.NewLine
                + "C# / .NET 10 / Windows フォーム / SQL Server 2022 Express",
                "バージョン情報", MessageBoxButtons.OK, MessageBoxIcon.Information));

        menu.Items.Add(file);
        menu.Items.Add(tools);
        menu.Items.Add(help);
        MainMenuStrip = menu;
        Controls.Add(menu);
    }

    private void BuildBasisBar()
    {
        _basisButton.Dock = DockStyle.Right;
        _basisButton.Click += (_, _) => ShowTab(AppTab.Trends);
        _basisBar.Controls.Add(_basisLabel);
        _basisBar.Controls.Add(new Panel { Dock = DockStyle.Right, Width = 8 });
        _basisBar.Controls.Add(_basisButton);
        _basisBar.Controls.Add(new Panel { Dock = DockStyle.Bottom, Height = 1, BackColor = UiTheme.Border });
    }

    /// <summary>帯に「ルールの本数・トレンドの最終取得日」を出す。古ければ赤字で知らせる。</summary>
    private void RefreshBasisBar()
    {
        try
        {
            var rules = _services.Rules.ListRules();
            var sources = _services.Trends.ListSources();
            var last = sources.Where(s => s.LastFetchedAt is not null).Select(s => s.LastFetchedAt!.Value).DefaultIfEmpty().Max();
            var pending = _services.Trends.ListProposals(pendingOnly: true).Count;
            if (last == default)
            {
                _basisLabel.ForeColor = UiTheme.WarnFore;
                _basisLabel.Text = $"検証ルール {rules.Count(r => r.Enabled)} 本（同梱の初期状態）。最新のセキュリティトレンドをまだ取り込んでいません。右のボタンから取り込んでください。";
                return;
            }

            var days = (DateTime.Now - last).TotalDays;
            _basisLabel.ForeColor = days > 7 ? UiTheme.WarnFore : UiTheme.Accent;
            _basisLabel.Text = $"検証ルール {rules.Count(r => r.Enabled)} 本（うちトレンドで追加・調整 {rules.Count(r => r.Origin == "trend" || r.Severity != r.BaseSeverity)} 本）"
                               + $"　トレンドの最終取得: {last:yyyy-MM-dd HH:mm}（{(days < 1 ? "今日" : $"{days:0} 日前")}）"
                               + (pending > 0 ? $"　未決定の見直し案 {pending} 件" : string.Empty)
                               + (days > 7 ? "　… 1 週間以上前です。取り込み直してください。" : string.Empty);
        }
        catch (Exception ex) when (ex is Microsoft.Data.SqlClient.SqlException or InvalidOperationException)
        {
            _basisLabel.Text = "検証基準を読み取れませんでした: " + ex.Message;
        }
    }

    private void BuildTabs()
    {
        AddTab("① トレンドの取り込み", new TrendView(_services, _state));
        AddTab("② 検証ルールの定義", new RuleView(_services, _state));
        AddTab("③ 検証の実行", new RunView(_services, _state));
        AddTab("④ 検証結果", new ResultView(_services, _state));
        AddTab("⑤ レポート・AI 修正指示", new ReportView(_services, _state));
        AddTab("⑥ 履歴と例外", new HistoryView(_services, _state));
        AddTab("⑦ 稼働環境（OS・DB）", new EnvironmentView(_services, _state));
    }

    private void AddTab(string title, ViewBase view)
    {
        var page = new TabPage(title) { BackColor = UiTheme.Surface, Padding = new Padding(4) };
        view.StatusChanged += (_, message) => SetStatus(message);
        page.Controls.Add(view);
        page.Tag = view;
        _tabs.TabPages.Add(page);
    }

    private void ShowTab(AppTab tab)
    {
        var index = (int)tab;
        if (index < 0 || index >= _tabs.TabPages.Count)
        {
            return;
        }

        if (_tabs.SelectedIndex == index)
        {
            ActivateCurrent();
        }
        else
        {
            _tabs.SelectedIndex = index;
        }

        if (_tabs.TabPages[index].Tag is ViewBase view)
        {
            view.OnNavigatedTo();
        }
    }

    private void ActivateCurrent()
    {
        if (_tabs.SelectedTab?.Tag is ViewBase view)
        {
            try
            {
                view.OnActivated();
            }
            catch (Exception ex) when (ex is Microsoft.Data.SqlClient.SqlException or InvalidOperationException)
            {
                SetStatus("読み込みに失敗しました: " + ex.Message);
            }
        }
    }

    private void SetStatus(string message) => _statusLabel.Text = message;

    private void RestoreRules()
    {
        var answer = MessageBox.Show(this,
            "同梱のルール（CSA- で始まるもの）を、配布時の状態に戻します。" + Environment.NewLine
            + "トレンドで上げた重大度・書き足した根拠・編集した内容は元に戻ります（変更履歴には残ります）。" + Environment.NewLine
            + "トレンドで追加したルール・自分で追加したルールはそのまま残ります。" + Environment.NewLine + Environment.NewLine + "戻しますか？",
            "同梱のルールを初期状態に戻す", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
        if (answer != DialogResult.Yes)
        {
            return;
        }

        var count = _services.Setup.RestoreBuiltInRules(Environment.UserName);
        _state.NotifyRulesChanged();
        ActivateCurrent();
        SetStatus($"同梱のルール {count} 本を初期状態に戻しました。");
    }

    private void CheckConnection()
    {
        var ok = _services.Database.TryConnect(out var message);
        MessageBox.Show(this, message + Environment.NewLine + "設定の読み込み元: " + _services.Config.SourceDescription, "接続の確認",
            MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Error);
    }

    private void ShowUsage() =>
        MessageBox.Show(this,
            "① トレンドの取り込み" + Environment.NewLine
            + "　CISA KEV・CWE Top 25・OWASP Top 10・Microsoft のセキュリティ規則・.NET のサポート期限・NuGet の脆弱性・OpenSSF の AI コード指針を取得し、"
            + "ルールの見直し案を作ります。反映するかは自分で選びます（STEP 1 → STEP 2）。" + Environment.NewLine + Environment.NewLine
            + "② 検証ルールの定義" + Environment.NewLine
            + "　ルールの確認・編集・追加。正規表現はその場でフォルダーに当てて試せます。判定基準（不合格の重さ・必須の段階）もここで決めます。" + Environment.NewLine + Environment.NewLine
            + "③ 検証の実行" + Environment.NewLine
            + "　ソース → セキュリティ解析を有効にしたビルド → ビルド成果物（EXE / DLL）→ 依存パッケージ の順に調べます。" + Environment.NewLine + Environment.NewLine
            + "④ 検証結果" + Environment.NewLine
            + "　指摘を確認し、誤検知・リスク受容は理由と承認者を付けて例外にします（判定がその場で変わります）。" + Environment.NewLine + Environment.NewLine
            + "⑤ レポート・AI 修正指示" + Environment.NewLine
            + "　確認結果レポート・担保報告書（HTML）と、AI にそのまま渡せる修正指示（Markdown）を書き出します。" + Environment.NewLine + Environment.NewLine
            + "⑥ 履歴と例外" + Environment.NewLine
            + "　過去の検証の比較と、登録した例外の一覧・取り消し。" + Environment.NewLine + Environment.NewLine
            + "⑦ 稼働環境（OS・DB）" + Environment.NewLine
            + "　動かす OS・RDBMS・.NET ランタイムの版とバージョンを登録すると、サポート期限・最新パッチ・CVE（NVD / CISA KEV）を照合します。"
            + "OS・DB ごとの確認ポイントの結果もここで記録します。",
            "使い方", MessageBoxButtons.OK, MessageBoxIcon.Information);

    private void ShowCommandUsage() =>
        MessageBox.Show(this,
            "ビルドの後工程や CI から、画面を開かずに検証できます。" + Environment.NewLine + Environment.NewLine
            + "CodeSecAudit.App.exe --scan <フォルダー> --out <レポートの出力先>" + Environment.NewLine
            + "　[--name 名前] [--no-build] [--bin 成果物フォルダー] [--offline] [--exclude-tests] [--exclude samples;docs]" + Environment.NewLine
            + "　[--env \"postgresql:16:16.4;windows-server:2022:10.0.20348.2700\"]（製品:版:バージョン。省略時は ⑦ で登録した稼働環境）" + Environment.NewLine + Environment.NewLine
            + "CodeSecAudit.App.exe --update-trends [--apply-all]" + Environment.NewLine + Environment.NewLine
            + "終了コード: 0=合格 / 1=条件付き合格 / 2=判定保留 / 3=不合格 / 9=実行できなかった" + Environment.NewLine
            + "PowerShell では「& .\\CodeSecAudit.App.exe --scan … | Out-Default」で終わるまで待ちます。",
            "コマンドでの使い方", MessageBoxButtons.OK, MessageBoxIcon.Information);
}
