using System.Drawing;
using System.Windows.Forms;
using CodeSecAudit.Core.Models;

namespace CodeSecAudit.App;

/// <summary>画面全体で使う色とフォント、そして繰り返し使う部品の作り方をまとめる。</summary>
internal static class UiTheme
{
    public static readonly Color Accent = Color.FromArgb(11, 83, 148);
    public static readonly Color AccentLight = Color.FromArgb(232, 240, 250);
    public static readonly Color Border = Color.FromArgb(214, 220, 228);
    public static readonly Color Surface = Color.White;
    public static readonly Color Muted = Color.FromArgb(105, 112, 122);
    public static readonly Color GeneratedBack = Color.FromArgb(255, 248, 225);
    public static readonly Color GeneratedFore = Color.FromArgb(138, 109, 31);
    public static readonly Color WarnFore = Color.FromArgb(176, 42, 42);
    public static readonly Color OkFore = Color.FromArgb(20, 120, 70);

    public static Font BaseFont { get; } = new("Yu Gothic UI", 9F);
    public static Font BoldFont { get; } = new("Yu Gothic UI", 9F, FontStyle.Bold);
    public static Font HeadingFont { get; } = new("Yu Gothic UI", 12F, FontStyle.Bold);
    public static Font SubHeadingFont { get; } = new("Yu Gothic UI", 10F, FontStyle.Bold);
    public static Font CodeFont { get; } = new("Consolas", 9.5F);

    /// <summary>
    /// 実行ファイルに埋め込んだアイコン（.csproj の ApplicationIcon）を、ウィンドウにも使う。
    /// タイトルバー・タスクバー・Alt+Tab の絵をエクスプローラーと同じにするため。
    /// 取り出せない環境では既定のアイコンのままにする。
    /// </summary>
    public static void ApplyAppIcon(Form form)
    {
        try
        {
            AppIcon ??= Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            if (AppIcon is not null)
            {
                form.Icon = AppIcon;
            }
        }
        catch (Exception)
        {
            // アイコンが取れなくても、動作には影響させない
        }
    }

    private static Icon? AppIcon;

    public static Label Heading(string text) => new()
    {
        Text = text,
        Font = HeadingFont,
        ForeColor = Accent,
        AutoSize = true,
        Margin = new Padding(0, 0, 0, 6),
    };

    public static Label Caption(string text) => new()
    {
        Text = text,
        Font = BaseFont,
        ForeColor = Muted,
        AutoSize = true,
    };

    public static Label SubHeadingLabel(string text) => new()
    {
        Text = text,
        Font = SubHeadingFont,
        ForeColor = Accent,
        AutoSize = true,
        Margin = new Padding(0, 12, 0, 4),
    };

    public static Label FieldLabel(string text) => new()
    {
        Text = text,
        Font = BaseFont,
        AutoSize = true,
        TextAlign = ContentAlignment.MiddleLeft,
        Anchor = AnchorStyles.Left,
        Margin = new Padding(0, 6, 8, 6),
    };

    public static Button PrimaryButton(string text, int width = 140)
    {
        var button = new Button
        {
            Text = text,
            Width = width,
            Height = 30,

            // FlatStyle.Flat にすると、標準の BM_CLICK メッセージに反応しなくなり、
            // 自動操作や支援技術から押せないボタンになってしまう。Standard なら色は付けられる
            FlatStyle = FlatStyle.Standard,
            Font = BoldFont,
            UseVisualStyleBackColor = false,
        };

        // 色を自分で塗るボタンは、無効にしても見た目が変わらず「押せそう」に見えてしまう。
        // 有効・無効に合わせて塗り替える
        void ApplyColors()
        {
            button.BackColor = button.Enabled ? Accent : Color.FromArgb(206, 212, 220);
            button.ForeColor = button.Enabled ? Color.White : Color.FromArgb(118, 124, 132);
        }

        button.EnabledChanged += (_, _) => ApplyColors();
        ApplyColors();
        return button;
    }

    public static Button SecondaryButton(string text, int width = 120) => new()
    {
        Text = text,
        Width = width,
        Height = 30,
        FlatStyle = FlatStyle.System,
        Font = BaseFont,
    };

    /// <summary>
    /// 画面の一番下に置く「次にやること」の帯。
    /// どのタブでも同じ位置・同じ色に出すことで、次に押すボタンを迷わないようにする。
    /// </summary>
    public static Panel NextStepBar(string guidance, params Control[] buttons)
    {
        var panel = new Panel
        {
            Dock = DockStyle.Bottom,
            Height = 52,
            BackColor = AccentLight,
            Padding = new Padding(10, 8, 10, 8),
            Margin = new Padding(0, 8, 0, 0),
        };

        var flow = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            WrapContents = false,
            AutoScroll = false,
        };

        var label = new Label
        {
            Text = "次にやること：" + guidance,
            Font = BoldFont,
            ForeColor = Accent,
            AutoSize = true,
            Margin = new Padding(0, 9, 12, 0),
        };
        flow.Controls.Add(label);

        foreach (var button in buttons)
        {
            button.Margin = new Padding(0, 2, 8, 2);
            flow.Controls.Add(button);
        }

        panel.Controls.Add(flow);
        panel.Tag = label;
        return panel;
    }

    /// <summary>「次にやること」の帯の文言を差し替える。</summary>
    public static void SetGuidance(Panel bar, string guidance)
    {
        if (bar.Tag is Label label)
        {
            label.Text = "次にやること：" + guidance;
        }
    }

    public static GroupBox Group(string text) => new()
    {
        Text = text,
        Font = BoldFont,
        ForeColor = Accent,
        Padding = new Padding(10, 6, 10, 10),
    };

    public static TextBox ReadOnlyBox(bool multiline = false) => new()
    {
        ReadOnly = true,
        Multiline = multiline,
        BackColor = Color.FromArgb(248, 249, 251),
        BorderStyle = BorderStyle.FixedSingle,
        Font = BaseFont,
        ScrollBars = multiline ? ScrollBars.Vertical : ScrollBars.None,
    };

    /// <summary>一覧に使う DataGridView の見た目をそろえる。</summary>
    public static DataGridView Grid()
    {
        var grid = new DataGridView
        {
            Dock = DockStyle.Fill,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false,
            AutoGenerateColumns = false,
            BackgroundColor = Surface,
            BorderStyle = BorderStyle.FixedSingle,
            ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing,
            EditMode = DataGridViewEditMode.EditProgrammatically,
            Font = BaseFont,
            MultiSelect = false,
            ReadOnly = true,
            RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
        };

        grid.ColumnHeadersDefaultCellStyle.BackColor = AccentLight;
        grid.ColumnHeadersDefaultCellStyle.Font = BoldFont;
        grid.ColumnHeadersDefaultCellStyle.ForeColor = Accent;
        grid.DefaultCellStyle.SelectionBackColor = Accent;
        grid.DefaultCellStyle.SelectionForeColor = Color.White;
        grid.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(249, 250, 252);
        grid.EnableHeadersVisualStyles = false;
        return grid;
    }

    /// <summary>列を 1 つ足す。fillWeight を指定すると、残り幅を比率で分け合う。</summary>
    public static DataGridViewTextBoxColumn AddColumn(DataGridView grid, string header, string property,
        int width = 120, int fillWeight = 0, bool rightAligned = false)
    {
        var column = new DataGridViewTextBoxColumn
        {
            HeaderText = header,
            DataPropertyName = property,
            Name = property,
            Width = width,
            SortMode = DataGridViewColumnSortMode.Automatic,
        };

        if (fillWeight > 0)
        {
            column.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
            column.FillWeight = fillWeight;
        }

        if (rightAligned)
        {
            column.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight;
        }

        grid.Columns.Add(column);
        return column;
    }

    /// <summary>
    /// SplitContainer の位置を「割合」で決める。
    /// 生成直後は既定サイズのままなので、最初のサイズ確定時に一度だけ反映する
    /// （先に SplitterDistance や Panel1MinSize を入れると例外になることがある）。
    /// </summary>
    public static void ApplySplitRatio(SplitContainer container, double ratio, int minimum = 120)
    {
        void Apply(object? sender, EventArgs e)
        {
            var total = container.Orientation == Orientation.Vertical ? container.Width : container.Height;
            if (total <= minimum * 2)
            {
                return;
            }

            container.SizeChanged -= Apply;
            try
            {
                container.Panel1MinSize = minimum;
                container.Panel2MinSize = minimum;
                container.SplitterDistance = Math.Clamp((int)(total * ratio), minimum, total - minimum);
            }
            catch (InvalidOperationException)
            {
                // レイアウト確定前は設定できないことがあるので、そのときは既定位置のままにする
            }
        }

        container.SizeChanged += Apply;
    }

    /// <summary>重大度の色（一覧の文字色とバッジに使う）。レポートの HTML と同じ色にそろえている。</summary>
    public static Color SeverityColor(Severity severity) => severity switch
    {
        Severity.Critical => Color.FromArgb(142, 27, 27),
        Severity.High => Color.FromArgb(192, 57, 43),
        Severity.Medium => Color.FromArgb(185, 119, 14),
        Severity.Low => Color.FromArgb(46, 107, 138),
        _ => Color.FromArgb(95, 107, 118),
    };

    /// <summary>判定の色。</summary>
    public static Color VerdictColor(Verdict verdict) => verdict switch
    {
        Verdict.Pass => Color.FromArgb(30, 123, 77),
        Verdict.ConditionalPass => Color.FromArgb(47, 127, 95),
        Verdict.Fail => Color.FromArgb(192, 57, 43),
        _ => Color.FromArgb(185, 119, 14),
    };

    /// <summary>判定を大きく見せる帯（④ の上端・③ の結果に使う）。</summary>
    public static Label VerdictBadge() => new()
    {
        AutoSize = false,
        Width = 150,
        Dock = DockStyle.Left,
        TextAlign = ContentAlignment.MiddleCenter,
        Font = new Font("Yu Gothic UI", 16F, FontStyle.Bold),
        ForeColor = Color.White,
        BackColor = Color.Gray,
        Text = "―",
    };
}
