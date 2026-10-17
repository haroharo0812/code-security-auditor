using System.Windows.Forms;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Services;

namespace CodeSecAudit.App.Views;

/// <summary>⑥ 履歴と例外。過去の検証の推移と、登録した例外（誤検知・リスク受容）の一覧。</summary>
internal sealed class HistoryView : ViewBase
{
    private readonly DataGridView _scans = UiTheme.Grid();
    private readonly DataGridView _suppressions = UiTheme.Grid();
    private readonly Label _compare = UiTheme.Caption("検証を選ぶと、同じ対象の 1 つ前の検証との差が出ます。");

    public HistoryView(AppServices services, AppState state)
        : base(services, state)
    {
        var header = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false };
        header.Controls.Add(UiTheme.Heading("⑥ 履歴と例外"));
        header.Controls.Add(UiTheme.Caption("同じ名前の対象は、検証のたびに比較できます。例外は対象ごとに指紋で記録され、次回以降の検証にも引き継がれます（期限を過ぎると未対応に戻ります）。"));

        UiTheme.AddColumn(_scans, "#", nameof(ScanRow.ScanId), 50, rightAligned: true);
        UiTheme.AddColumn(_scans, "対象", nameof(ScanRow.TargetName), 180, fillWeight: 25);
        UiTheme.AddColumn(_scans, "日時", nameof(ScanRow.StartedAt), 130);
        UiTheme.AddColumn(_scans, "判定", nameof(ScanRow.VerdictText), 100);
        UiTheme.AddColumn(_scans, "緊急", nameof(ScanRow.Critical), 50, rightAligned: true);
        UiTheme.AddColumn(_scans, "高", nameof(ScanRow.High), 50, rightAligned: true);
        UiTheme.AddColumn(_scans, "中", nameof(ScanRow.Medium), 50, rightAligned: true);
        UiTheme.AddColumn(_scans, "低", nameof(ScanRow.Low), 50, rightAligned: true);
        UiTheme.AddColumn(_scans, "例外", nameof(ScanRow.Exceptions), 50, rightAligned: true);
        UiTheme.AddColumn(_scans, "段階（ビルド/成果物/依存/環境）", nameof(ScanRow.Stages), 250);
        UiTheme.AddColumn(_scans, "ルール一式の指紋", nameof(ScanRow.RuleSet), 140);
        UiTheme.AddColumn(_scans, "実施者", nameof(ScanRow.Operator), 100);
        _scans.SelectionChanged += (_, _) => Compare();
        _scans.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0 && _scans.Rows[e.RowIndex].DataBoundItem is ScanRow row)
            {
                State.ScanId = row.ScanId;
                GoTo(AppTab.Results);
            }
        };
        _scans.CellFormatting += (_, e) =>
        {
            if (e.RowIndex >= 0 && _scans.Rows[e.RowIndex].DataBoundItem is ScanRow row && _scans.Columns[e.ColumnIndex].Name == nameof(ScanRow.VerdictText))
            {
                e.CellStyle!.ForeColor = UiTheme.VerdictColor(row.Scan.Verdict);
                e.CellStyle.Font = UiTheme.BoldFont;
            }
        };

        var scanButtons = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true };
        var open = UiTheme.SecondaryButton("④ で開く", 90);
        open.Click += (_, _) =>
        {
            if (_scans.CurrentRow?.DataBoundItem is ScanRow row)
            {
                State.ScanId = row.ScanId;
                GoTo(AppTab.Results);
            }
        };
        var delete = UiTheme.SecondaryButton("この検証を削除", 120);
        delete.Click += (_, _) => DeleteScan();
        scanButtons.Controls.AddRange(new Control[] { open, delete, _compare });

        var scanGroup = UiTheme.Group("検証の履歴");
        scanGroup.Dock = DockStyle.Fill;
        scanGroup.Controls.Add(_scans);
        scanGroup.Controls.Add(scanButtons);

        UiTheme.AddColumn(_suppressions, "対象", nameof(Suppression.TargetName), 150);
        UiTheme.AddColumn(_suppressions, "扱い", "StatusText", 90);
        UiTheme.AddColumn(_suppressions, "ルール", nameof(Suppression.RuleId), 120);
        UiTheme.AddColumn(_suppressions, "場所", nameof(Suppression.FilePath), 200, fillWeight: 20);
        UiTheme.AddColumn(_suppressions, "理由", nameof(Suppression.Reason), 360, fillWeight: 50);
        UiTheme.AddColumn(_suppressions, "承認者", nameof(Suppression.ApprovedBy), 100);
        UiTheme.AddColumn(_suppressions, "登録日", "Created", 100);
        UiTheme.AddColumn(_suppressions, "期限", "Expires", 100);
        _suppressions.CellFormatting += (_, e) =>
        {
            if (e.RowIndex >= 0 && _suppressions.Rows[e.RowIndex].DataBoundItem is SuppressionRow row && row.Expired)
            {
                e.CellStyle!.ForeColor = UiTheme.WarnFore;
            }
        };
        var suppressionButtons = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true };
        var revoke = UiTheme.SecondaryButton("例外を取り消す", 120);
        revoke.Click += (_, _) => RevokeSuppression();
        suppressionButtons.Controls.AddRange(new Control[] { revoke, UiTheme.Caption("赤字は期限切れ（次回の検証では未対応に戻ります）。") });
        var suppressionGroup = UiTheme.Group("登録済みの例外");
        suppressionGroup.Dock = DockStyle.Fill;
        suppressionGroup.Controls.Add(_suppressions);
        suppressionGroup.Controls.Add(suppressionButtons);

        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal };
        split.Panel1.Controls.Add(scanGroup);
        split.Panel2.Controls.Add(suppressionGroup);
        UiTheme.ApplySplitRatio(split, 0.55, 160);

        Controls.Add(split);
        Controls.Add(header);
    }

    public override void OnActivated()
    {
        _scans.DataSource = Services.Scans.ListScans().Select(s => new ScanRow(s)).ToList();
        _suppressions.DataSource = Services.Scans.ListSuppressions().Select(s => new SuppressionRow(s)).ToList();
    }

    private void Compare()
    {
        if (_scans.CurrentRow?.DataBoundItem is not ScanRow row)
        {
            return;
        }

        var previous = Services.Scans.GetPreviousScan(row.Scan.TargetName, row.ScanId);
        if (previous is null)
        {
            _compare.Text = $"#{row.ScanId} は「{row.Scan.TargetName}」の最初の検証です。";
            return;
        }

        var now = Services.Scans.ListFindings(row.ScanId);
        var before = Services.Scans.GetFingerprints(previous.ScanId);
        var added = now.Count(f => !before.Contains(f.Fingerprint));
        var nowSet = now.Select(f => f.Fingerprint).ToHashSet(StringComparer.Ordinal);
        var resolved = before.Count(fp => !nowSet.Contains(fp));
        _compare.Text = $"前回 #{previous.ScanId}（{Labels.Of(previous.Verdict)}）→ 今回 #{row.ScanId}（{Labels.Of(row.Scan.Verdict)}）: 新しい指摘 {added} 件・解消 {resolved} 件";
    }

    private void DeleteScan()
    {
        if (_scans.CurrentRow?.DataBoundItem is not ScanRow row)
        {
            return;
        }

        if (MessageBox.Show(this, $"検証 #{row.ScanId}（{row.TargetName}）の結果を削除しますか？ 元に戻せません。例外の登録は残ります。", "検証の削除",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
        {
            return;
        }

        Services.Scans.DeleteScan(row.ScanId);
        if (State.ScanId == row.ScanId)
        {
            State.ScanId = null;
        }

        State.NotifyScansChanged();
        OnActivated();
    }

    private void RevokeSuppression()
    {
        if (_suppressions.CurrentRow?.DataBoundItem is not SuppressionRow row)
        {
            return;
        }

        if (MessageBox.Show(this, $"{row.RuleId}（{row.FilePath}）の例外を取り消しますか？ 次回の検証から未対応として数えます。", "例外の取り消し",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
        {
            return;
        }

        Services.Scans.DeleteSuppression(row.TargetName, row.Fingerprint);
        OnActivated();
        SetStatus("例外を取り消しました（すでに書き出したレポートは変わりません。再検証してください）。");
    }

    private sealed class ScanRow
    {
        public ScanRow(ScanRun scan)
        {
            Scan = scan;
        }

        public ScanRun Scan { get; }
        public int ScanId => Scan.ScanId;
        public string TargetName => Scan.TargetName;
        public string StartedAt => Scan.StartedAt.ToString("yyyy-MM-dd HH:mm");
        public string VerdictText => Labels.Of(Scan.Verdict);
        public int Critical => Scan.CriticalCount;
        public int High => Scan.HighCount;
        public int Medium => Scan.MediumCount;
        public int Low => Scan.LowCount;
        public int Exceptions => Scan.ExceptionCount;
        public string Stages => $"{Labels.Of(Scan.BuildCheck)} / {Labels.Of(Scan.BinaryCheck)} / {Labels.Of(Scan.DependencyCheck)} / {Labels.Of(Scan.EnvironmentCheck)}";
        public string RuleSet => Scan.RuleSetHash.Length > 12 ? Scan.RuleSetHash[..12] + "…" : Scan.RuleSetHash;
        public string Operator => Scan.Operator;
    }

    private sealed class SuppressionRow
    {
        public SuppressionRow(Suppression suppression)
        {
            Suppression = suppression;
        }

        public Suppression Suppression { get; }
        public string TargetName => Suppression.TargetName;
        public string Fingerprint => Suppression.Fingerprint;
        public string StatusText => Labels.Of(Suppression.Status);
        public string RuleId => Suppression.RuleId;
        public string FilePath => Suppression.FilePath;
        public string Reason => Suppression.Reason;
        public string ApprovedBy => Suppression.ApprovedBy;
        public string Created => Suppression.CreatedAt.ToString("yyyy-MM-dd");
        public string Expires => Suppression.ExpiresAt?.ToString("yyyy-MM-dd") ?? "なし";
        public bool Expired => Suppression.ExpiresAt is { } e && e.Date < DateTime.Today;
    }
}
