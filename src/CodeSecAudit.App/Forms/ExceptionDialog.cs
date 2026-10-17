using System.Windows.Forms;
using CodeSecAudit.Core.Models;

namespace CodeSecAudit.App.Forms;

/// <summary>
/// 例外（リスク受容・誤検知）の登録画面。
/// 理由と承認者は必須で、そのまま担保報告書に載る。期限を付けると、過ぎた後の検証では未対応に戻る。
/// </summary>
internal sealed class ExceptionDialog : Form
{
    private readonly TextBox _reason = new() { Multiline = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Vertical };
    private readonly TextBox _approver = new() { Width = 260 };
    private readonly CheckBox _useExpiry = new() { Text = "期限を付ける:", AutoSize = true, Checked = true };
    private readonly DateTimePicker _expiry = new() { Format = DateTimePickerFormat.Short, Width = 130 };
    private readonly Label _error = UiTheme.Caption(string.Empty);

    public ExceptionDialog(Finding finding, FindingStatus status)
    {
        Status = status;
        Text = status == FindingStatus.Accepted ? "リスク受容として登録" : "誤検知として登録";
        StartPosition = FormStartPosition.CenterParent;
        Size = new Size(720, 480);
        MinimizeBox = false;
        MaximizeBox = false;
        Font = UiTheme.BaseFont;
        UiTheme.ApplyAppIcon(this);

        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false, Padding = new Padding(10) };
        top.Controls.Add(UiTheme.Heading(Text));
        top.Controls.Add(new Label { Text = $"{finding.RuleId} {finding.Title}", AutoSize = true, Font = UiTheme.BoldFont });
        top.Controls.Add(new Label { Text = $"{finding.FilePath}{(finding.Line > 0 ? ":" + finding.Line : string.Empty)}　{finding.Snippet}", AutoSize = true, MaximumSize = new Size(680, 0), Font = UiTheme.CodeFont });
        top.Controls.Add(UiTheme.Caption(status == FindingStatus.Accepted
            ? "問題は実在するが、対策を取らない（取れない）ことを承認します。なぜ許容できるか（影響が限定される理由・代わりの対策）を具体的に書いてください。"
            : "規則には当たるが、実際には問題ではないことを記録します。なぜ安全か（値の出どころ・固定値である 等）を具体的に書いてください。"));
        top.Controls.Add(UiTheme.Caption("理由と承認者は「セキュリティ担保報告書」にそのまま載ります。"));

        var middle = new Panel { Dock = DockStyle.Fill, Padding = new Padding(10, 0, 10, 0) };
        middle.Controls.Add(_reason);
        middle.Controls.Add(new Label { Text = "理由（10 文字以上）", Dock = DockStyle.Top, Height = 20 });

        _approver.Text = Environment.UserName;
        _expiry.Value = DateTime.Today.AddDays(status == FindingStatus.Accepted ? 90 : 365);
        _useExpiry.CheckedChanged += (_, _) => _expiry.Enabled = _useExpiry.Checked;
        _error.ForeColor = UiTheme.WarnFore;

        var bottom = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, Padding = new Padding(10) };
        var ok = UiTheme.PrimaryButton("登録", 100);
        var cancel = UiTheme.SecondaryButton("やめる", 90);
        cancel.DialogResult = DialogResult.Cancel;
        ok.Click += (_, _) => Confirm();
        bottom.Controls.Add(UiTheme.FieldLabel("承認者:"));
        bottom.Controls.Add(_approver);
        bottom.Controls.Add(_useExpiry);
        bottom.Controls.Add(_expiry);
        bottom.Controls.Add(ok);
        bottom.Controls.Add(cancel);
        bottom.Controls.Add(_error);

        Controls.Add(middle);
        Controls.Add(top);
        Controls.Add(bottom);
        AcceptButton = null;
        CancelButton = cancel;
    }

    public FindingStatus Status { get; }
    public string Reason => _reason.Text.Trim();
    public string Approver => _approver.Text.Trim();
    public DateTime? ExpiresAt => _useExpiry.Checked ? _expiry.Value.Date : null;

    private void Confirm()
    {
        if (Reason.Length < 10)
        {
            _error.Text = "理由は 10 文字以上で具体的に書いてください。";
            return;
        }

        if (Approver.Length == 0)
        {
            _error.Text = "承認者を入力してください。";
            return;
        }

        if (ExpiresAt is { } expires && expires < DateTime.Today)
        {
            _error.Text = "期限は今日以降にしてください。";
            return;
        }

        DialogResult = DialogResult.OK;
        Close();
    }
}
