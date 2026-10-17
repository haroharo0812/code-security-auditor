using System.Windows.Forms;
using CodeSecAudit.Core.Analysis;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Rules;
using CodeSecAudit.Core.Services;
using CodeSecAudit.Core.Trends;

namespace CodeSecAudit.App.Views;

/// <summary>
/// ② 検証ルールの定義。
/// 「何を・どこで・どの重さで指摘し、どう直させるか」をルールとして持ち、ここで確認・編集・追加する。
/// 正規表現はその場でフォルダーに当てて試せる。判定基準（不合格の重さ・必須の段階）もここで決める。
/// </summary>
internal sealed class RuleView : ViewBase
{
    private readonly DataGridView _grid = UiTheme.Grid();
    private readonly TextBox _filter = new() { Width = 220, PlaceholderText = "ID・名前・CWE で絞り込み" };
    private readonly ComboBox _detectorFilter = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 170 };
    private readonly Label _countLabel = UiTheme.Caption(string.Empty);

    private readonly TextBox _ruleId = new() { Width = 200 };
    private readonly TextBox _title = new() { Dock = DockStyle.Fill };
    private readonly TextBox _category = new() { Width = 160 };
    private readonly TextBox _cwe = new() { Width = 160 };
    private readonly TextBox _owasp = new() { Width = 160 };
    private readonly TextBox _caRule = new() { Width = 200 };
    private readonly ComboBox _detector = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 220 };
    private readonly TextBox _pattern = new() { Dock = DockStyle.Fill, Multiline = true, Height = 60, ScrollBars = ScrollBars.Vertical, Font = UiTheme.CodeFont };
    private readonly Label _patternHint = UiTheme.Caption(string.Empty);
    private readonly TextBox _glob = new() { Dock = DockStyle.Fill };
    private readonly ComboBox _severity = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 100 };
    private readonly Label _baseSeverity = UiTheme.Caption(string.Empty);
    private readonly TextBox _message = Multi(40);
    private readonly TextBox _rationale = Multi(56);
    private readonly TextBox _fix = Multi(56);
    private readonly TextBox _ai = Multi(70);
    private readonly TextBox _url = new() { Dock = DockStyle.Fill };
    private readonly TextBox _trendNote = UiTheme.ReadOnlyBox(multiline: true);
    private readonly CheckBox _enabled = new() { Text = "有効", AutoSize = true };
    private readonly CheckBox _mask = new() { Text = "見つけた値を伏せる（秘密情報）", AutoSize = true };
    private readonly CheckBox _skipTests = new() { Text = "テストコードは対象外", AutoSize = true };
    private readonly Label _origin = UiTheme.Caption(string.Empty);
    private readonly TextBox _testResult = UiTheme.ReadOnlyBox(multiline: true);

    private readonly ComboBox _failThreshold = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 100 };
    private readonly ComboBox _warnThreshold = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 100 };
    private readonly CheckBox _requireBuild = new() { Text = "ビルド解析を必須にする", AutoSize = true };
    private readonly CheckBox _requireBinary = new() { Text = "ビルド成果物の検査を必須にする", AutoSize = true };
    private readonly CheckBox _requireDependency = new() { Text = "依存パッケージの検査を必須にする", AutoSize = true };
    private readonly CheckBox _requireEnvironment = new() { Text = "稼働環境（OS・DB・.NET）の検査を必須にする（⑦ の登録・CVE の取り込み・確認ポイントがすべて済んでいること）", AutoSize = true };
    private readonly NumericUpDown _feedAge = new() { Minimum = 1, Maximum = 90, Width = 70 };
    private readonly NumericUpDown _pbkdf2 = new() { Minimum = 10_000, Maximum = 10_000_000, Increment = 10_000, Width = 110, ThousandsSeparator = true };
    private readonly DataGridView _settingsGrid = UiTheme.Grid();
    private readonly DataGridView _history = UiTheme.Grid();

    private List<RuleDefinition> _rules = new();
    private RuleDefinition? _current;
    private bool _isNew;

    public RuleView(AppServices services, AppState state)
        : base(services, state)
    {
        var header = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false };
        header.Controls.Add(UiTheme.Heading("② 検証ルールの定義（検証方式）"));
        header.Controls.Add(UiTheme.Caption("ルール 1 本 =「どこを・何で探すか（種類とパターン）」「重さ」「なぜ危ないか」「どう直すか」「AI への修正指示」。"
                                           + "同梱のルールと、トレンドから追加したルール、自分で追加したルールがあります。"));

        // 左: 一覧
        foreach (var kind in Enum.GetValues<Severity>().Reverse())
        {
            _severity.Items.Add(Labels.Of(kind));
            _failThreshold.Items.Add(Labels.Of(kind));
            _warnThreshold.Items.Add(Labels.Of(kind));
        }

        _detectorFilter.Items.Add("すべての種類");
        foreach (var kind in Enum.GetValues<DetectorKind>())
        {
            _detectorFilter.Items.Add(Labels.Of(kind));
            _detector.Items.Add(new KindItem(kind));
        }

        _detectorFilter.SelectedIndex = 0;
        var filterBar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = false };
        filterBar.Controls.Add(_filter);
        filterBar.Controls.Add(_detectorFilter);
        filterBar.Controls.Add(_countLabel);
        _filter.TextChanged += (_, _) => ApplyFilter();
        _detectorFilter.SelectedIndexChanged += (_, _) => ApplyFilter();

        UiTheme.AddColumn(_grid, "有効", nameof(RuleRow.EnabledText), 40);
        UiTheme.AddColumn(_grid, "ID", nameof(RuleRow.RuleId), 112);
        UiTheme.AddColumn(_grid, "重大度", nameof(RuleRow.SeverityText), 58);
        UiTheme.AddColumn(_grid, "名前", nameof(RuleRow.Title), 260, fillWeight: 100);
        UiTheme.AddColumn(_grid, "種類", nameof(RuleRow.Kind), 104);
        UiTheme.AddColumn(_grid, "CWE", nameof(RuleRow.Cwe), 72);
        UiTheme.AddColumn(_grid, "OWASP", nameof(RuleRow.Owasp), 72);
        UiTheme.AddColumn(_grid, "由来", nameof(RuleRow.Origin), 54);
        _grid.SelectionChanged += (_, _) => ShowSelected();
        _grid.CellFormatting += (_, e) =>
        {
            if (e.RowIndex >= 0 && _grid.Rows[e.RowIndex].DataBoundItem is RuleRow row && _grid.Columns[e.ColumnIndex].Name == nameof(RuleRow.SeverityText))
            {
                e.CellStyle!.ForeColor = UiTheme.SeverityColor(row.Rule.Severity);
                e.CellStyle.Font = UiTheme.BoldFont;
            }
        };

        var left = new Panel { Dock = DockStyle.Fill };
        left.Controls.Add(_grid);
        left.Controls.Add(filterBar);

        // 右: 編集
        var editorTabs = new TabControl { Dock = DockStyle.Fill };
        editorTabs.TabPages.Add(BuildEditorPage());
        editorTabs.TabPages.Add(BuildPolicyPage());
        editorTabs.TabPages.Add(BuildHistoryPage());

        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Vertical };
        split.Panel1.Controls.Add(left);
        split.Panel2.Controls.Add(editorTabs);
        UiTheme.ApplySplitRatio(split, 0.52, 380);

        var goRun = UiTheme.PrimaryButton("③ このルールで検証する", 200);
        goRun.Click += (_, _) => GoTo(AppTab.Run);
        var bar = UiTheme.NextStepBar("ルールと判定基準を確かめたら、検証へ。", goRun);

        Controls.Add(split);
        Controls.Add(header);
        Controls.Add(bar);

        _detector.SelectedIndexChanged += (_, _) => UpdatePatternHint();
    }

    private static TextBox Multi(int height) => new()
    {
        Dock = DockStyle.Fill,
        Multiline = true,
        Height = height,
        ScrollBars = ScrollBars.Vertical,
    };

    private TabPage BuildEditorPage()
    {
        var page = new TabPage("ルールの定義") { Padding = new Padding(6), AutoScroll = true };
        var table = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2 };
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 120));
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        void AddRow(string label, Control control)
        {
            table.Controls.Add(UiTheme.FieldLabel(label));
            control.Margin = new Padding(0, 3, 0, 3);
            table.Controls.Add(control);
        }

        Flow RowOf(params Control[] controls)
        {
            var flow = new Flow();
            flow.Controls.AddRange(controls);
            return flow;
        }

        AddRow("ルール ID", RowOf(_ruleId, _enabled, _origin));
        AddRow("名前", _title);
        AddRow("分類", RowOf(_category, UiTheme.FieldLabel("CWE"), _cwe, UiTheme.FieldLabel("OWASP"), _owasp));
        AddRow("公式ルール", RowOf(_caRule, UiTheme.Caption("Microsoft の CA 番号（; 区切り）")));
        AddRow("調べ方", RowOf(_detector, _mask, _skipTests));
        AddRow("パターン", _pattern);
        AddRow(string.Empty, _patternHint);
        AddRow("対象ファイル", _glob);
        AddRow("重大度", RowOf(_severity, _baseSeverity));
        AddRow("指摘の文", _message);
        AddRow("なぜ危ないか", _rationale);
        AddRow("直し方", _fix);
        AddRow("AI への指示", _ai);
        AddRow("参考 URL", _url);
        _trendNote.Height = 40;
        _trendNote.Dock = DockStyle.Fill;
        AddRow("トレンドの根拠", _trendNote);

        var buttons = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true };
        var save = UiTheme.PrimaryButton("保存", 90);
        save.Click += (_, _) => Save();
        var add = UiTheme.SecondaryButton("新しいルール", 110);
        add.Click += (_, _) => StartNew(null);
        var copy = UiTheme.SecondaryButton("複製して新規", 110);
        copy.Click += (_, _) => StartNew(_current);
        var delete = UiTheme.SecondaryButton("削除", 70);
        delete.Click += (_, _) => Delete();
        var test = UiTheme.SecondaryButton("フォルダーに当てて試す…", 180);
        test.Click += (_, _) => TestRule();
        buttons.Controls.AddRange(new Control[] { save, add, copy, delete, test });

        _testResult.Dock = DockStyle.Top;
        _testResult.Height = 150;
        _testResult.Font = UiTheme.CodeFont;
        _testResult.Text = "［フォルダーに当てて試す…］で、保存前のパターンを実際のソースに当てた結果がここに出ます。";

        page.Controls.Add(_testResult);
        page.Controls.Add(buttons);
        page.Controls.Add(table);
        return page;
    }

    private TabPage BuildPolicyPage()
    {
        var page = new TabPage("判定基準") { Padding = new Padding(10), AutoScroll = true };
        var flow = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false };
        flow.Controls.Add(UiTheme.SubHeadingLabel("合格・不合格の決め方"));
        flow.Controls.Add(UiTheme.Caption("不合格の閾値以上の未対応が 1 件でもあれば不合格。必須の段階を実施していなければ「判定保留」（担保できない）。"));
        flow.Controls.Add(new Flow { Controls = { UiTheme.FieldLabel("不合格にする重さ:"), _failThreshold, UiTheme.Caption("以上の未対応が 1 件でもあれば不合格") } });
        flow.Controls.Add(new Flow { Controls = { UiTheme.FieldLabel("条件付きにする重さ:"), _warnThreshold, UiTheme.Caption("以上の未対応があれば条件付き合格") } });
        flow.Controls.Add(_requireBuild);
        flow.Controls.Add(_requireBinary);
        flow.Controls.Add(_requireDependency);
        flow.Controls.Add(_requireEnvironment);
        flow.Controls.Add(new Flow { Controls = { UiTheme.FieldLabel("脆弱性データの有効期間:"), _feedAge, UiTheme.Caption("日（これより古いフィードでは依存の検査を実施済みとみなさない）") } });
        flow.Controls.Add(new Flow { Controls = { UiTheme.FieldLabel("PBKDF2(SHA-256) の最小反復:"), _pbkdf2, UiTheme.Caption("回（OWASP Password Storage Cheat Sheet: 600,000）") } });
        var save = UiTheme.PrimaryButton("判定基準を保存", 140);
        save.Click += (_, _) => SavePolicy();
        flow.Controls.Add(save);
        flow.Controls.Add(UiTheme.SubHeadingLabel("すべての設定（参照）"));

        UiTheme.AddColumn(_settingsGrid, "キー", "Key", 200);
        UiTheme.AddColumn(_settingsGrid, "値", "Value", 260, fillWeight: 40);
        UiTheme.AddColumn(_settingsGrid, "説明", "Description", 300, fillWeight: 60);
        _settingsGrid.Dock = DockStyle.Fill;
        page.Controls.Add(_settingsGrid);
        page.Controls.Add(flow);
        return page;
    }

    private TabPage BuildHistoryPage()
    {
        var page = new TabPage("変更履歴") { Padding = new Padding(6) };
        UiTheme.AddColumn(_history, "日時", "ChangedAt", 140);
        UiTheme.AddColumn(_history, "ルール", "RuleId", 130);
        UiTheme.AddColumn(_history, "変更", "Kind", 120);
        UiTheme.AddColumn(_history, "理由", "Reason", 400, fillWeight: 100);
        UiTheme.AddColumn(_history, "変更者", "ChangedBy", 120);
        page.Controls.Add(_history);
        page.Controls.Add(UiTheme.Caption("ルールの追加・編集・トレンドの反映はすべてここに残ります（担保レポートの説明責任のため）。"));
        return page;
    }

    public override void OnActivated()
    {
        var selected = _current?.RuleId;
        _rules = Services.Rules.ListRules();
        ApplyFilter();
        SelectRule(selected);
        LoadPolicy();
        _history.DataSource = Services.Rules.ListHistory().Select(h => new
        {
            ChangedAt = h.ChangedAt.ToString("yyyy-MM-dd HH:mm"),
            h.RuleId,
            h.Kind,
            h.Reason,
            h.ChangedBy,
        }).ToList();
    }

    private void ApplyFilter()
    {
        var text = _filter.Text.Trim();
        var kindIndex = _detectorFilter.SelectedIndex - 1;
        var rows = _rules
            .Where(r => text.Length == 0 || r.RuleId.Contains(text, StringComparison.OrdinalIgnoreCase)
                                         || r.Title.Contains(text, StringComparison.OrdinalIgnoreCase)
                                         || r.Cwe.Contains(text, StringComparison.OrdinalIgnoreCase)
                                         || r.Category.Contains(text, StringComparison.OrdinalIgnoreCase))
            .Where(r => kindIndex < 0 || (int)r.Detector == kindIndex)
            .Select(r => new RuleRow(r))
            .ToList();
        _grid.DataSource = rows;
        _countLabel.Text = $"　{rows.Count} / {_rules.Count} 本（有効 {_rules.Count(r => r.Enabled)} 本）";
    }

    private void SelectRule(string? ruleId)
    {
        if (ruleId is null)
        {
            return;
        }

        foreach (DataGridViewRow row in _grid.Rows)
        {
            if (row.DataBoundItem is RuleRow item && item.RuleId == ruleId)
            {
                row.Selected = true;
                _grid.CurrentCell = row.Cells[1];
                return;
            }
        }
    }

    private void ShowSelected()
    {
        if (_grid.CurrentRow?.DataBoundItem is not RuleRow row)
        {
            return;
        }

        _isNew = false;
        Bind(row.Rule.Clone());
    }

    private void Bind(RuleDefinition rule)
    {
        _current = rule;
        _ruleId.Text = rule.RuleId;
        _ruleId.ReadOnly = !_isNew;
        _title.Text = rule.Title;
        _category.Text = rule.Category;
        _cwe.Text = rule.Cwe;
        _owasp.Text = rule.Owasp;
        _caRule.Text = rule.CaRule;
        _detector.SelectedIndex = (int)rule.Detector;
        _pattern.Text = rule.Pattern;
        _glob.Text = rule.FileGlob;
        _glob.PlaceholderText = "空なら既定: " + RuleEngine.DefaultGlob(rule);
        _severity.SelectedIndex = 4 - (int)rule.Severity;
        _baseSeverity.Text = rule.Severity == rule.BaseSeverity
            ? $"（定義時と同じ）"
            : $"（定義時は {Labels.Of(rule.BaseSeverity)}。トレンドの反映で変更）";
        _message.Text = rule.Message;
        _rationale.Text = rule.Rationale;
        _fix.Text = rule.FixGuidance;
        _ai.Text = rule.AiInstruction;
        _url.Text = rule.ReferenceUrl;
        _trendNote.Text = rule.TrendNote.Length == 0 ? "（トレンドの根拠はまだありません）" : rule.TrendNote;
        _enabled.Checked = rule.Enabled;
        _mask.Checked = rule.MaskSnippet;
        _skipTests.Checked = rule.SkipTests;
        _origin.Text = rule.Origin switch
        {
            "builtin" => "同梱のルール",
            "trend" => "トレンドから追加",
            _ => "利用者が追加",
        } + (rule.UpdatedAt == default ? string.Empty : $"　更新 {rule.UpdatedAt:yyyy-MM-dd HH:mm}");
        UpdatePatternHint();
    }

    private void UpdatePatternHint()
    {
        if (_detector.SelectedItem is not KindItem kind)
        {
            return;
        }

        _patternHint.Text = kind.Kind switch
        {
            DetectorKind.Analyzer => "組み込み解析器の名前: " + string.Join(" / ", RuleEngine.Analyzers.Select(a => a.Name)),
            DetectorKind.BuildDiagnostic => "dotnet build の診断 ID の正規表現（例: ^CA2100$）。ビルドは AnalysisModeSecurity=All で行います。",
            DetectorKind.BinaryApi => "参照している型・メンバー名の正規表現（例: ^System\\.Security\\.Cryptography\\.MD5）。@debug-build / @unsigned は特別な検査。",
            DetectorKind.BinaryString => "成果物に埋め込まれた文字列の正規表現。",
            DetectorKind.Dependency => "vulnerable / deprecated / unknown-package / unknown-version のどれか。",
            DetectorKind.CodePattern => "正規表現。コメントと文字列の中身は空白にしてから当てます（\"   \" のように引用符は残ります）。",
            DetectorKind.TextPattern => "正規表現。コメントだけ空白にしてから当てます（文字列の中身も対象）。",
            _ => "正規表現。コメントは空白にしてから当てます。",
        };

        if (kind.Kind == DetectorKind.Analyzer)
        {
            var analyzer = RuleEngine.Analyzers.FirstOrDefault(a => string.Equals(a.Name, _pattern.Text.Trim(), StringComparison.OrdinalIgnoreCase));
            if (analyzer is not null)
            {
                _patternHint.Text += Environment.NewLine + analyzer.Description;
            }
        }
    }

    private RuleDefinition ReadEditor()
    {
        var rule = _current?.Clone() ?? new RuleDefinition();
        rule.RuleId = _ruleId.Text.Trim();
        rule.Title = _title.Text.Trim();
        rule.Category = _category.Text.Trim();
        rule.Cwe = _cwe.Text.Trim();
        rule.Owasp = _owasp.Text.Trim();
        rule.CaRule = _caRule.Text.Trim();
        rule.Detector = (_detector.SelectedItem as KindItem)?.Kind ?? DetectorKind.CodePattern;
        rule.Pattern = _pattern.Text.Trim();
        rule.FileGlob = _glob.Text.Trim();
        rule.Severity = (Severity)(4 - Math.Max(0, _severity.SelectedIndex));
        if (_isNew)
        {
            rule.BaseSeverity = rule.Severity;
            rule.Origin = "user";
        }

        rule.Message = _message.Text.Trim();
        rule.Rationale = _rationale.Text.Trim();
        rule.FixGuidance = _fix.Text.Trim();
        rule.AiInstruction = _ai.Text.Trim();
        rule.ReferenceUrl = _url.Text.Trim();
        rule.Enabled = _enabled.Checked;
        rule.MaskSnippet = _mask.Checked;
        rule.SkipTests = _skipTests.Checked;
        return rule;
    }

    private void Save()
    {
        var rule = ReadEditor();
        var problem = RuleEngine.Validate(rule);
        if (problem is null && rule.ReferenceUrl.Length > 0 && !HttpUrl(rule.ReferenceUrl))
        {
            problem = "参考 URL は https:// で始まる URL にしてください。";
        }

        if (problem is null && _isNew && _rules.Any(r => string.Equals(r.RuleId, rule.RuleId, StringComparison.OrdinalIgnoreCase)))
        {
            problem = $"ルール ID {rule.RuleId} はもうあります。";
        }

        if (problem is not null)
        {
            MessageBox.Show(this, problem, "ルールの保存", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        var reason = _isNew ? "利用者が追加" : "画面から編集";
        if (!_isNew && _current is not null && rule.Severity != _current.Severity)
        {
            reason += $"（重大度 {Labels.Of(_current.Severity)} → {Labels.Of(rule.Severity)}）";
        }

        Services.Rules.SaveRule(rule, _isNew ? "add" : "edit", reason, Environment.UserName);
        _isNew = false;
        _current = rule;
        OnActivated();
        State.NotifyRulesChanged();
        SetStatus($"ルール {rule.RuleId} を保存しました。");
    }

    private void StartNew(RuleDefinition? template)
    {
        _isNew = true;
        var rule = template?.Clone() ?? new RuleDefinition
        {
            Detector = DetectorKind.CodePattern,
            Severity = Severity.Medium,
            BaseSeverity = Severity.Medium,
            Enabled = true,
            Category = "独自",
        };
        rule.RuleId = "USR-" + DateTime.Now.ToString("yyMMddHHmm");
        rule.Origin = "user";
        rule.TrendNote = string.Empty;
        rule.UpdatedAt = default;
        if (template is not null)
        {
            rule.Title += "（複製）";
        }

        Bind(rule);
        _ruleId.Focus();
        SetStatus("新しいルールを入力して［保存］を押してください。");
    }

    private void Delete()
    {
        if (_current is null || _isNew)
        {
            return;
        }

        var message = _current.Origin == "builtin"
            ? "同梱のルールです。消す代わりに「有効」のチェックを外すこともできます。それでも削除しますか？"
            : $"ルール {_current.RuleId} を削除しますか？（変更履歴には残ります）";
        if (MessageBox.Show(this, message, "ルールの削除", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
        {
            return;
        }

        Services.Rules.DeleteRule(_current.RuleId, "画面から削除", Environment.UserName);
        _current = null;
        OnActivated();
        State.NotifyRulesChanged();
    }

    /// <summary>保存前のルールを、選んだフォルダーのソースに当ててみる（ソース段階のルールだけ）。</summary>
    private void TestRule()
    {
        var rule = ReadEditor();
        var problem = RuleEngine.Validate(rule);
        if (problem is not null)
        {
            _testResult.Text = problem;
            return;
        }

        if (!RuleEngine.IsSourceStage(rule.Detector))
        {
            _testResult.Text = $"「{Labels.Of(rule.Detector)}」のルールはビルド・成果物・依存の段階で動くため、ここでは試せません。③ で検証してください。";
            return;
        }

        using var dialog = new FolderBrowserDialog { Description = "ルールを試すフォルダー", UseDescriptionForTitle = true, SelectedPath = State.LastTargetPath };
        if (dialog.ShowDialog(this) != DialogResult.OK)
        {
            return;
        }

        try
        {
            Cursor = Cursors.WaitCursor;
            var files = SourceScanner.Scan(dialog.SelectedPath, new ScanOptions());
            var map = Services.Rules.GetSettings();
            var context = new AnalysisContext(dialog.SelectedPath, files, AuditService.LoadAuditSettings(map), TrendService.LoadFrameworks(map));
            var hits = new RuleEngine().RunRule(rule, context).ToList();
            var lines = new List<string> { $"{files.Count} ファイルに当てて {hits.Count} 件ヒットしました。" };
            lines.AddRange(hits.Take(200).Select(h => $"{h.FilePath}:{h.Line}  {h.Snippet}" + (h.Message != rule.Message ? $"  ← {h.Message}" : string.Empty)));
            if (hits.Count > 200)
            {
                lines.Add($"…ほか {hits.Count - 200} 件");
            }

            _testResult.Text = string.Join(Environment.NewLine, lines);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            _testResult.Text = "試せませんでした: " + ex.Message;
        }
        finally
        {
            Cursor = Cursors.Default;
        }
    }

    private void LoadPolicy()
    {
        var settings = AuditService.LoadAuditSettings(Services.Rules.GetSettings());
        _failThreshold.SelectedIndex = 4 - (int)settings.FailThreshold;
        _warnThreshold.SelectedIndex = 4 - (int)settings.WarnThreshold;
        _requireBuild.Checked = settings.RequireBuildCheck;
        _requireBinary.Checked = settings.RequireBinaryCheck;
        _requireDependency.Checked = settings.RequireDependencyCheck;
        _requireEnvironment.Checked = settings.RequireEnvironmentCheck;
        _feedAge.Value = Math.Clamp(TrendService.GetInt(Services.Rules.GetSettings(), "verdict.feed_max_age_days", 7), 1, 90);
        _pbkdf2.Value = Math.Clamp(settings.Pbkdf2MinSha256, (int)_pbkdf2.Minimum, (int)_pbkdf2.Maximum);
        _settingsGrid.DataSource = Services.Rules.ListSettings()
            .Select(s => new { s.Key, Value = s.Value.Length > 120 ? s.Value[..120] + "…" : s.Value, s.Description }).ToList();
    }

    private void SavePolicy()
    {
        var fail = (Severity)(4 - _failThreshold.SelectedIndex);
        var warn = (Severity)(4 - _warnThreshold.SelectedIndex);
        if (warn > fail)
        {
            MessageBox.Show(this, "「条件付きにする重さ」は「不合格にする重さ」以下にしてください。", "判定基準", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        if (!_requireBuild.Checked || !_requireBinary.Checked || !_requireDependency.Checked)
        {
            var answer = MessageBox.Show(this,
                "必須の段階を外すと、その段階を実施しなくても「合格」になります。" + Environment.NewLine
                + "担保報告書の「検証の基準」にも、外したことがそのまま載ります。保存しますか？",
                "判定基準", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
            if (answer != DialogResult.Yes)
            {
                return;
            }
        }

        Services.Rules.SaveSetting("verdict.fail_threshold", fail.ToString());
        Services.Rules.SaveSetting("verdict.warn_threshold", warn.ToString());
        Services.Rules.SaveSetting("verdict.require_build", _requireBuild.Checked ? "true" : "false");
        Services.Rules.SaveSetting("verdict.require_binary", _requireBinary.Checked ? "true" : "false");
        Services.Rules.SaveSetting("verdict.require_dependency", _requireDependency.Checked ? "true" : "false");
        Services.Rules.SaveSetting("verdict.require_environment", _requireEnvironment.Checked ? "true" : "false");
        Services.Rules.SaveSetting("verdict.feed_max_age_days", ((int)_feedAge.Value).ToString(System.Globalization.CultureInfo.InvariantCulture));
        Services.Rules.SaveSetting("crypto.pbkdf2_min_sha256", ((int)_pbkdf2.Value).ToString(System.Globalization.CultureInfo.InvariantCulture));
        LoadPolicy();
        SetStatus("判定基準を保存しました（次の検証から使われます。過去の検証の判定は、例外を登録・取り消したときに新しい基準でやり直されます）。");
    }

    private static bool HttpUrl(string url) => Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps;

    private sealed class Flow : FlowLayoutPanel
    {
        public Flow()
        {
            AutoSize = true;
            WrapContents = false;
            Margin = new Padding(0);
        }
    }

    private sealed record KindItem(DetectorKind Kind)
    {
        public override string ToString() => Labels.Of(Kind);
    }

    private sealed class RuleRow
    {
        public RuleRow(RuleDefinition rule)
        {
            Rule = rule;
        }

        public RuleDefinition Rule { get; }
        public string EnabledText => Rule.Enabled ? "○" : "－";
        public string RuleId => Rule.RuleId;
        public string SeverityText => Labels.Of(Rule.Severity) + (Rule.Severity != Rule.BaseSeverity ? " ↑" : string.Empty);
        public string Title => Rule.Title;
        public string Kind => Labels.Of(Rule.Detector);
        public string Cwe => Rule.Cwe;
        public string Owasp => Rule.Owasp;
        public string Origin => Rule.Origin switch
        {
            "builtin" => "同梱",
            "trend" => "トレンド",
            _ => "利用者",
        };
    }
}
