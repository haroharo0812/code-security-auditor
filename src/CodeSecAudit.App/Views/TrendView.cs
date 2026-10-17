using System.ComponentModel;
using System.Diagnostics;
using System.Windows.Forms;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Rules;
using CodeSecAudit.Core.Services;
using CodeSecAudit.Core.Trends;

namespace CodeSecAudit.App.Views;

/// <summary>
/// ① トレンドの取り込み。
/// STEP 1: 信頼できる取得元から最新の情報を取り、ルールの見直し案を作る（ルールはまだ変わらない）
/// STEP 2: 見直し案から反映するものを選んで反映する（変更履歴に残る）
/// </summary>
internal sealed class TrendView : ViewBase
{
    private readonly DataGridView _sources = UiTheme.Grid();
    private readonly DataGridView _proposals = UiTheme.Grid();
    private readonly DataGridView _signals = UiTheme.Grid();
    private readonly DataGridView _log = UiTheme.Grid();
    private readonly DataGridView _languages = UiTheme.Grid();
    private readonly ComboBox _signalSource = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 360 };
    private readonly TextBox _output = UiTheme.ReadOnlyBox(multiline: true);
    private readonly Button _fetchButton = UiTheme.PrimaryButton("STEP 1　最新の情報を取得して見直し案を作る", 330);
    private readonly Button _applyButton = UiTheme.PrimaryButton("STEP 2　選んだ案をルールに反映", 260);
    private readonly Button _rejectButton = UiTheme.SecondaryButton("選んだ案を見送る", 140);
    private readonly Button _selectAllButton = UiTheme.SecondaryButton("すべて選ぶ", 100);
    private readonly Button _selectNoneButton = UiTheme.SecondaryButton("選択を外す", 100);
    private readonly Label _fetchResult = UiTheme.Caption("まだ取得していません。");
    private readonly Label _applyResult = UiTheme.Caption("STEP 1 を実行すると、ここに見直し案が出ます。");
    private readonly TabControl _bottomTabs = new() { Dock = DockStyle.Fill };
    private readonly Panel _nextBar;
    private BindingList<ProposalRow> _proposalRows = new();

    public TrendView(AppServices services, AppState state)
        : base(services, state)
    {
        var header = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false };
        header.Controls.Add(UiTheme.Heading("① 最新のセキュリティトレンドを取り込み、検証方式（ルール）を見直す"));
        header.Controls.Add(UiTheme.Caption(
            "セキュリティの傾向は変わり続けます。実際に悪用された脆弱性（CISA KEV）・危険な弱点の順位（CWE Top 25）・リスク分類（OWASP Top 10）・"
            + "Microsoft 公式の解析ルール・.NET のサポート期限・NuGet の脆弱性・AI コードの指針（OpenSSF）に加え、OS・RDBMS のサポート期限と最新版・稼働環境の製品の CVE（NVD）・"
            + "C# の言語仕様の版・.NET の廃止 API を取り込み、ルールの見直し案を作ります。"));
        header.Controls.Add(UiTheme.Caption("取得するのは各発行者の機械可読データ（HTTPS のみ）で、ルールを変えるのは STEP 2 で選んだ案だけです。"));

        // STEP 1
        var step1 = UiTheme.Group("STEP 1　取得する（取得元と最終取得）");
        step1.Dock = DockStyle.Fill;
        UiTheme.AddColumn(_sources, "有効", nameof(SourceRow.EnabledText), 50);
        UiTheme.AddColumn(_sources, "取得元", nameof(SourceRow.Name), 230, fillWeight: 40);
        UiTheme.AddColumn(_sources, "発行者", nameof(SourceRow.Publisher), 160, fillWeight: 25);
        UiTheme.AddColumn(_sources, "最終取得", nameof(SourceRow.LastFetched), 120);
        UiTheme.AddColumn(_sources, "結果", nameof(SourceRow.Status), 300, fillWeight: 60);
        _sources.CellDoubleClick += (_, e) => OpenSource(e.RowIndex);
        var step1Buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, WrapContents = true };
        step1Buttons.Controls.Add(_fetchButton);
        var toggle = UiTheme.SecondaryButton("有効/無効を切り替え", 150);
        toggle.Click += (_, _) => ToggleSource();
        step1Buttons.Controls.Add(toggle);
        _fetchResult.Margin = new Padding(8, 8, 0, 0);
        step1Buttons.Controls.Add(_fetchResult);
        step1.Controls.Add(_sources);
        step1.Controls.Add(step1Buttons);

        // STEP 2
        var step2 = UiTheme.Group("STEP 2　反映する（見直し案）");
        step2.Dock = DockStyle.Fill;
        _proposals.Columns.Add(new DataGridViewCheckBoxColumn { HeaderText = "選ぶ", DataPropertyName = nameof(ProposalRow.Selected), Width = 44 });
        UiTheme.AddColumn(_proposals, "種類", nameof(ProposalRow.Kind), 110);
        UiTheme.AddColumn(_proposals, "見直し案", nameof(ProposalRow.Title), 360, fillWeight: 60);
        UiTheme.AddColumn(_proposals, "根拠", nameof(ProposalRow.Detail), 300, fillWeight: 45);
        UiTheme.AddColumn(_proposals, "情報源", nameof(ProposalRow.Source), 120);
        _proposals.CellContentClick += (_, e) => ToggleProposal(e.RowIndex, e.ColumnIndex);
        _proposals.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Space && _proposals.CurrentRow is not null)
            {
                ToggleProposal(_proposals.CurrentRow.Index, 0);
                e.Handled = true;
            }
        };
        var step2Buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, WrapContents = true };
        step2Buttons.Controls.Add(_applyButton);
        step2Buttons.Controls.Add(_rejectButton);
        step2Buttons.Controls.Add(_selectAllButton);
        step2Buttons.Controls.Add(_selectNoneButton);
        _applyResult.Margin = new Padding(8, 8, 0, 0);
        step2Buttons.Controls.Add(_applyResult);
        step2.Controls.Add(_proposals);
        step2.Controls.Add(step2Buttons);

        var steps = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Vertical };
        steps.Panel1.Controls.Add(step1);
        steps.Panel2.Controls.Add(step2);
        UiTheme.ApplySplitRatio(steps, 0.42, 300);

        // 下: 傾向・記録・ログ
        var signalPage = new TabPage("取得した傾向") { Padding = new Padding(6) };
        var signalTop = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true };
        signalTop.Controls.Add(UiTheme.FieldLabel("取得元:"));
        signalTop.Controls.Add(_signalSource);
        signalTop.Controls.Add(UiTheme.Caption("　KEV・Top 25 は CWE ごとの件数と順位、OWASP は分類と対応 CWE、Microsoft はルールの一覧です。行をダブルクリックで出典を開きます。"));
        UiTheme.AddColumn(_signals, "順位", nameof(TrendSignal.Rank), 50, rightAligned: true);
        UiTheme.AddColumn(_signals, "キー", nameof(TrendSignal.Key), 110);
        UiTheme.AddColumn(_signals, "名前", nameof(TrendSignal.Title), 320, fillWeight: 45);
        UiTheme.AddColumn(_signals, "値", nameof(TrendSignal.Value), 70, rightAligned: true);
        UiTheme.AddColumn(_signals, "詳細", nameof(TrendSignal.Detail), 400, fillWeight: 55);
        _signals.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0 && _signals.Rows[e.RowIndex].DataBoundItem is TrendSignal signal)
            {
                OpenUrl(signal.Url);
            }
        };
        _signalSource.SelectedIndexChanged += (_, _) => LoadSignals();
        signalPage.Controls.Add(_signals);
        signalPage.Controls.Add(signalTop);

        var logPage = new TabPage("取得の記録") { Padding = new Padding(6) };
        UiTheme.AddColumn(_log, "日時", "FetchedAt", 140);
        UiTheme.AddColumn(_log, "取得元", "Code", 160);
        UiTheme.AddColumn(_log, "成否", "Result", 60);
        UiTheme.AddColumn(_log, "変化", "Changed", 60);
        UiTheme.AddColumn(_log, "内容", "Message", 600, fillWeight: 100);
        logPage.Controls.Add(_log);

        var outputPage = new TabPage("実行ログ") { Padding = new Padding(6) };
        _output.Dock = DockStyle.Fill;
        _output.Font = UiTheme.CodeFont;
        outputPage.Controls.Add(_output);

        var languagePage = new TabPage("対応言語と仕様の版") { Padding = new Padding(6) };
        var languageTop = UiTheme.Caption(
            "同梱の解析器・ルールを確認した版と、STEP 1 で取得した最新の版です。新しい版が出ると「言語仕様の確認」の見直し案が出ます。"
            + "確認して反映すると「確認済みの版」が上がります。C# は dotnet/csharplang、SQL 方言は各 RDBMS のサポート期限の一覧（endoflife.date）から最新の版を取ります。行をダブルクリックで仕様を開きます。");
        languageTop.Dock = DockStyle.Top;
        UiTheme.AddColumn(_languages, "言語・方言", nameof(LanguageRow.Name), 200, fillWeight: 22);
        UiTheme.AddColumn(_languages, "検査している内容", nameof(LanguageRow.What), 360, fillWeight: 45);
        UiTheme.AddColumn(_languages, "確認済みの版", nameof(LanguageRow.Reviewed), 100);
        UiTheme.AddColumn(_languages, "取得した最新の版", nameof(LanguageRow.Latest), 120);
        UiTheme.AddColumn(_languages, "状態", nameof(LanguageRow.Status), 220, fillWeight: 25);
        _languages.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0 && _languages.Rows[e.RowIndex].DataBoundItem is LanguageRow row)
            {
                OpenUrl(row.Url);
            }
        };
        languagePage.Controls.Add(_languages);
        languagePage.Controls.Add(languageTop);

        _bottomTabs.TabPages.Add(signalPage);
        _bottomTabs.TabPages.Add(languagePage);
        _bottomTabs.TabPages.Add(logPage);
        _bottomTabs.TabPages.Add(outputPage);

        var main = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal };
        main.Panel1.Controls.Add(steps);
        main.Panel2.Controls.Add(_bottomTabs);
        UiTheme.ApplySplitRatio(main, 0.55, 180);

        var goRules = UiTheme.PrimaryButton("② 検証ルールを確かめる", 200);
        goRules.Click += (_, _) => GoTo(AppTab.Rules);
        var goRun = UiTheme.SecondaryButton("③ すぐ検証する", 130);
        goRun.Click += (_, _) => GoTo(AppTab.Run);
        _nextBar = UiTheme.NextStepBar("見直し案を反映したら、ルールを確かめるか、そのまま検証へ。", goRules, goRun);

        Controls.Add(main);
        Controls.Add(header);
        Controls.Add(_nextBar);

        _fetchButton.Click += async (_, _) => await FetchAsync();
        _applyButton.Click += (_, _) => Apply();
        _rejectButton.Click += (_, _) => Reject();
        _selectAllButton.Click += (_, _) => SelectAll(true);
        _selectNoneButton.Click += (_, _) => SelectAll(false);
    }

    public override void OnActivated()
    {
        LoadSources();
        LoadProposals();
        LoadSignalSources();
        LoadLanguages();
        LoadLog();
    }

    private void LoadLanguages()
    {
        var signals = Services.Trends.ListSignals("csharp-language").Concat(Services.Trends.ListSignals("product-lifecycle")).ToList();
        var settings = Services.Rules.GetSettings();
        _languages.DataSource = LanguageCatalog.Languages.Select(language =>
        {
            var reviewed = TrendAnalyzer.ReviewedVersion(language, settings);
            var (latest, _) = TrendAnalyzer.FindLatest(language, signals, reviewed);
            string status;
            if (reviewed.Length == 0)
            {
                status = language.SpecSource.Length > 0 ? "一覧の追加を見直し案で確認" : "版の区別なし";
            }
            else if (latest is null)
            {
                status = "未取得（STEP 1 で取得）";
            }
            else
            {
                status = Core.Platform.ProductVersion.Compare(latest, reviewed) > 0 ? "新しい版あり（見直し案を確認）" : "最新まで確認済み";
            }

            return new LanguageRow(language.Name, language.What, reviewed.Length > 0 ? reviewed : "－", latest ?? "－", status, language.ReferenceUrl);
        }).ToList();
    }

    public override void OnNavigatedTo() => _fetchButton.Focus();

    private void LoadSources()
    {
        _sources.DataSource = Services.Trends.ListSources().Select(s => new SourceRow(s)).ToList();
        var last = Services.Trends.ListSources().Where(s => s.LastFetchedAt is not null).Select(s => s.LastFetchedAt).Max();
        _fetchResult.Text = last is null ? "まだ一度も取得していません。" : $"最終取得: {last:yyyy-MM-dd HH:mm}";
    }

    private void LoadProposals()
    {
        _proposalRows = new BindingList<ProposalRow>(Services.Trends.ListProposals(pendingOnly: true).Select(p => new ProposalRow(p)).ToList());
        _proposals.DataSource = _proposalRows;
        UpdateApplyState();
    }

    private void LoadSignalSources()
    {
        var current = (_signalSource.SelectedItem as SourceChoice)?.Code;
        _signalSource.Items.Clear();
        foreach (var source in Services.Trends.ListSources())
        {
            _signalSource.Items.Add(new SourceChoice(source.Code, source.Name));
        }

        if (_signalSource.Items.Count > 0)
        {
            var index = _signalSource.Items.Cast<SourceChoice>().ToList().FindIndex(c => c.Code == current);
            _signalSource.SelectedIndex = Math.Max(0, index);
        }
    }

    private void LoadSignals()
    {
        if (_signalSource.SelectedItem is SourceChoice choice)
        {
            _signals.DataSource = Services.Trends.ListSignals(choice.Code);
        }
    }

    private void LoadLog() =>
        _log.DataSource = Services.Trends.ListFetchLog().Select(l => new
        {
            FetchedAt = l.FetchedAt.ToString("yyyy-MM-dd HH:mm:ss"),
            l.Code,
            Result = l.Succeeded ? "成功" : "失敗",
            Changed = l.Changed ? "あり" : "-",
            l.Message,
        }).ToList();

    private async Task FetchAsync()
    {
        _fetchButton.Enabled = false;
        _applyButton.Enabled = false;
        _output.Clear();
        _bottomTabs.SelectedIndex = 2;
        _fetchResult.Text = "取得しています…";
        SetStatus("最新のトレンドを取得しています…");
        try
        {
            var progress = new Progress<string>(line => _output.AppendText(line + Environment.NewLine));
            var result = await Services.TrendUpdate.FetchAsync(progress);
            _fetchResult.Text = $"成功 {result.SucceededCount} 件・失敗 {result.FailedCount} 件（{result.FetchedAt:HH:mm}）";
            _fetchResult.ForeColor = result.FailedCount == 0 ? UiTheme.OkFore : UiTheme.WarnFore;
            SetStatus($"取得が終わりました。見直し案 {result.Proposals.Count} 件。STEP 2 で反映する案を選んでください。");
            OnActivated();
            State.NotifyRulesChanged();

            // 失敗があれば記録、無ければ傾向のタブを見せる
            _bottomTabs.SelectedIndex = result.FailedCount > 0 ? 1 : 0;
        }
        catch (Exception ex) when (ex is Microsoft.Data.SqlClient.SqlException or InvalidOperationException or HttpRequestException)
        {
            ShowError("トレンドの取得", ex);
        }
        finally
        {
            _fetchButton.Enabled = true;
            UpdateApplyState();
        }
    }

    private void ToggleProposal(int rowIndex, int columnIndex)
    {
        if (rowIndex < 0 || columnIndex != 0 || rowIndex >= _proposalRows.Count)
        {
            return;
        }

        _proposalRows[rowIndex].Selected = !_proposalRows[rowIndex].Selected;
        _proposals.InvalidateRow(rowIndex);
        UpdateApplyState();
    }

    private void SelectAll(bool selected)
    {
        foreach (var row in _proposalRows)
        {
            row.Selected = selected;
        }

        _proposals.Invalidate();
        UpdateApplyState();
    }

    /// <summary>押せないボタンには、押せない理由を文字で出す。</summary>
    private void UpdateApplyState()
    {
        var selected = _proposalRows.Count(r => r.Selected);
        _applyButton.Enabled = selected > 0;
        _rejectButton.Enabled = selected > 0;
        _applyResult.ForeColor = UiTheme.Muted;
        _applyResult.Text = _proposalRows.Count == 0
            ? "未決定の見直し案はありません（STEP 1 を実行すると作られます）。"
            : selected == 0
                ? $"見直し案 {_proposalRows.Count} 件。反映する案の「選ぶ」にチェックを入れてください。"
                : $"{selected} 件を選んでいます。";
    }

    private void Apply()
    {
        var selected = _proposalRows.Where(r => r.Selected).ToList();
        if (selected.Count == 0)
        {
            return;
        }

        var answer = MessageBox.Show(this,
            $"選んだ見直し案 {selected.Count} 件をルールに反映します。" + Environment.NewLine
            + "変更は「② 検証ルールの定義」の変更履歴に、反映した人と根拠つきで残ります。" + Environment.NewLine + Environment.NewLine + "反映しますか？",
            "STEP 2　反映", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
        if (answer != DialogResult.Yes)
        {
            return;
        }

        try
        {
            var count = Services.TrendUpdate.Apply(selected.Select(r => r.Proposal.ProposalId), Environment.UserName);
            LoadProposals();
            LoadLanguages();
            State.NotifyRulesChanged();
            _applyResult.ForeColor = UiTheme.OkFore;
            _applyResult.Text = $"{count} 件を反映しました。次は ② でルールを確かめるか、③ で検証してください。";
            SetStatus($"見直し案 {count} 件を反映しました。");
        }
        catch (Exception ex) when (ex is Microsoft.Data.SqlClient.SqlException or InvalidOperationException or System.Text.Json.JsonException)
        {
            ShowError("見直し案の反映", ex);
        }
    }

    private void Reject()
    {
        foreach (var row in _proposalRows.Where(r => r.Selected).ToList())
        {
            Services.Trends.RejectProposal(row.Proposal.ProposalId);
        }

        LoadProposals();
        State.NotifyRulesChanged();
        SetStatus("選んだ見直し案を見送りました（次に STEP 1 を実行すると、条件が同じなら再び案に出ます）。");
    }

    private void ToggleSource()
    {
        if (_sources.CurrentRow?.DataBoundItem is SourceRow row)
        {
            Services.Trends.SetSourceEnabled(row.Source.Code, !row.Source.Enabled);
            LoadSources();
        }
    }

    private void OpenSource(int rowIndex)
    {
        if (rowIndex >= 0 && _sources.Rows[rowIndex].DataBoundItem is SourceRow row)
        {
            MessageBox.Show(this,
                row.Source.Name + Environment.NewLine + Environment.NewLine
                + "発行者: " + row.Source.Publisher + Environment.NewLine
                + "取得先: " + row.Source.Url + Environment.NewLine
                + "公式ページ: " + row.Source.HomeUrl + Environment.NewLine + Environment.NewLine
                + "信頼できる理由: " + row.Source.TrustNote + Environment.NewLine + Environment.NewLine
                + "前回の結果: " + row.Source.LastStatus,
                "取得元の詳細", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }

    private static void OpenUrl(string url)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps)
        {
            Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true });
        }
    }

    private sealed record SourceChoice(string Code, string Name)
    {
        public override string ToString() => Name;
    }

    private sealed record LanguageRow(string Name, string What, string Reviewed, string Latest, string Status, string Url);

    private sealed class SourceRow
    {
        public SourceRow(TrendSource source)
        {
            Source = source;
        }

        public TrendSource Source { get; }
        public string EnabledText => Source.Enabled ? "○" : "－";
        public string Name => Source.Name;
        public string Publisher => Source.Publisher;
        public string LastFetched => Source.LastFetchedAt?.ToString("yyyy-MM-dd HH:mm") ?? "未取得";
        public string Status => Source.LastStatus;
    }

    private sealed class ProposalRow
    {
        public ProposalRow(RuleProposal proposal)
        {
            Proposal = proposal;
        }

        public RuleProposal Proposal { get; }
        public bool Selected { get; set; }
        public string Kind => Labels.Of(Proposal.Kind);
        public string Title => Proposal.Title;
        public string Detail => Proposal.Detail;
        public string Source => Proposal.SourceCode;
    }
}
