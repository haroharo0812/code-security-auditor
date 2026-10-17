using System.Windows.Forms;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Services;

namespace CodeSecAudit.App.Views;

/// <summary>タブの並び。「次へ進む」ボタンからタブを切り替えるときに使う。</summary>
internal enum AppTab
{
    Trends = 0,
    Rules = 1,
    Run = 2,
    Results = 3,
    Reports = 4,
    History = 5,
    Environment = 6,
}

/// <summary>画面間で共有する状態（いま見ている検証など）。</summary>
internal sealed class AppState
{
    /// <summary>検証が増えた／判定が変わった。</summary>
    public event EventHandler? ScansChanged;

    /// <summary>ルール・トレンドが変わった（画面上端の帯を書き直す）。</summary>
    public event EventHandler? RulesChanged;

    public event EventHandler<AppTab>? TabRequested;

    /// <summary>いま選んでいる検証。</summary>
    public int? ScanId { get; set; }

    /// <summary>直前に検証したフォルダー（③ の初期値）。</summary>
    public string LastTargetPath { get; set; } = string.Empty;

    public void NotifyScansChanged() => ScansChanged?.Invoke(this, EventArgs.Empty);

    public void NotifyRulesChanged() => RulesChanged?.Invoke(this, EventArgs.Empty);

    public void RequestTab(AppTab tab) => TabRequested?.Invoke(this, tab);
}

/// <summary>各タブの共通処理。</summary>
internal abstract class ViewBase : UserControl
{
    protected ViewBase(AppServices services, AppState state)
    {
        Services = services;
        State = state;
        Dock = DockStyle.Fill;
        Padding = new Padding(12);
        BackColor = UiTheme.Surface;
        Font = UiTheme.BaseFont;
    }

    protected AppServices Services { get; }
    protected AppState State { get; }

    public event EventHandler<string>? StatusChanged;

    /// <summary>タブが表示されたときに呼ばれる。</summary>
    public virtual void OnActivated()
    {
    }

    /// <summary>他のタブの「次へ進む」ボタンから移ってきたとき。次に押すボタンにフォーカスを当てる。</summary>
    public virtual void OnNavigatedTo()
    {
    }

    protected void SetStatus(string message) => StatusChanged?.Invoke(this, message);

    protected void GoTo(AppTab tab) => State.RequestTab(tab);

    protected void ShowError(string title, Exception ex)
    {
        SetStatus($"エラー: {ex.Message}");
        MessageBox.Show(this, ex.Message, title, MessageBoxButtons.OK, MessageBoxIcon.Error);
    }

    /// <summary>検証を選ぶコンボボックス。</summary>
    protected static ComboBox ScanSelector() => new()
    {
        DropDownStyle = ComboBoxStyle.DropDownList,
        Width = 560,
        Font = UiTheme.BaseFont,
    };

    /// <summary>コンボボックスに検証の一覧を読み込む。State.ScanId を選ぶ。</summary>
    protected void LoadScans(ComboBox combo)
    {
        var selected = State.ScanId;
        combo.BeginUpdate();
        try
        {
            combo.Items.Clear();
            foreach (var scan in Services.Scans.ListScans())
            {
                combo.Items.Add(new ScanItem(scan));
            }

            if (combo.Items.Count == 0)
            {
                return;
            }

            var index = 0;
            for (var i = 0; i < combo.Items.Count; i++)
            {
                if (combo.Items[i] is ScanItem item && item.Scan.ScanId == selected)
                {
                    index = i;
                    break;
                }
            }

            combo.SelectedIndex = index;
        }
        finally
        {
            combo.EndUpdate();
        }
    }

    protected sealed class ScanItem
    {
        public ScanItem(ScanRun scan)
        {
            Scan = scan;
        }

        public ScanRun Scan { get; }

        public override string ToString() =>
            $"#{Scan.ScanId}  {Scan.TargetName}　{Scan.StartedAt:yyyy-MM-dd HH:mm}　【{Labels.Of(Scan.Verdict)}】"
            + $"　緊急 {Scan.CriticalCount} / 高 {Scan.HighCount} / 中 {Scan.MediumCount} / 低 {Scan.LowCount}";
    }
}
