using System.Diagnostics;
using System.Windows.Forms;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Platform;
using CodeSecAudit.Core.Services;

namespace CodeSecAudit.App.Views;

/// <summary>
/// ⑦ 稼働環境（OS・DB・.NET）。
/// 検証対象ごとに「どの OS・どの RDBMS・どの .NET ランタイムの、どの版で動かすか」を登録し、
/// サポート期限・最新パッチ・CVE（NVD）を照合する。OS・DB ごとの確認ポイントの結果もここで記録する。
/// </summary>
internal sealed class EnvironmentView : ViewBase
{
    private readonly ComboBox _target = new() { Width = 300, DropDownStyle = ComboBoxStyle.DropDown };
    private readonly ListBox _items = new() { Dock = DockStyle.Fill, IntegralHeight = false, Font = UiTheme.BaseFont };
    private readonly ComboBox _category = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 150 };
    private readonly ComboBox _product = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 260 };
    private readonly ComboBox _cycle = new() { DropDownStyle = ComboBoxStyle.DropDown, Width = 150 };
    private readonly TextBox _version = new() { Width = 170, PlaceholderText = "例: 16.4 / 16.0.4135.4" };
    private readonly TextBox _note = new() { Width = 260 };
    private readonly Label _productInfo = UiTheme.Caption(string.Empty);
    private readonly DataGridView _cves = UiTheme.Grid();
    private readonly Label _cveCaption = UiTheme.Caption(string.Empty);
    private readonly DataGridView _checkpoints = UiTheme.Grid();
    private readonly TextBox _checkpointDetail = UiTheme.ReadOnlyBox(multiline: true);
    private readonly TextBox _checkpointNote = new() { Width = 360, PlaceholderText = "確認した内容・対応予定などのメモ" };
    private readonly Label _detected = UiTheme.Caption(string.Empty);
    private readonly Button _refreshCve = UiTheme.SecondaryButton("この製品の CVE を今すぐ取り込む", 230);
    private EnvironmentProfile _profile = new();
    private List<PlatformProduct> _products = new();
    private Dictionary<string, List<LifecycleCycle>> _lifecycle = new(StringComparer.OrdinalIgnoreCase);

    public EnvironmentView(AppServices services, AppState state)
        : base(services, state)
    {
        var header = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false };
        header.Controls.Add(UiTheme.Heading("⑦ 稼働環境（OS・データベース・.NET ランタイム）"));
        header.Controls.Add(UiTheme.Caption("プログラムを動かす OS・RDBMS・.NET ランタイムの版とバージョンを登録すると、検証のたびにサポート期限・最新パッチ・既知の CVE（NVD、実際に悪用されたものは CISA KEV）と照合します。"));
        header.Controls.Add(UiTheme.Caption("OS・DB ごとの確認ポイント（設定の確認など手作業のもの）は右で結果を記録します。記録は検証のたびに担保報告書の根拠として写されます。"));

        var targetBar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = false, Padding = new Padding(0, 4, 0, 4) };
        var load = UiTheme.SecondaryButton("読み込む", 90);
        load.Click += (_, _) => LoadProfile(_target.Text.Trim());
        var save = UiTheme.PrimaryButton("稼働環境を保存", 140);
        save.Click += (_, _) => SaveProfile();
        var detect = UiTheme.SecondaryButton("フォルダーから DB を見つける…", 210);
        detect.Click += (_, _) => DetectDatabases();
        targetBar.Controls.AddRange(new Control[] { UiTheme.FieldLabel("検証対象の名前:"), _target, load, save, detect });
        _target.SelectedIndexChanged += (_, _) => LoadProfile(_target.Text.Trim());

        // 左: 登録内容
        var editor = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2 };
        editor.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 90));
        editor.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        foreach (var category in Enum.GetValues<ProductCategory>())
        {
            _category.Items.Add(new CategoryItem(category));
        }

        editor.Controls.Add(UiTheme.FieldLabel("分類"));
        editor.Controls.Add(_category);
        editor.Controls.Add(UiTheme.FieldLabel("製品"));
        editor.Controls.Add(_product);
        editor.Controls.Add(UiTheme.FieldLabel("版（サイクル）"));
        editor.Controls.Add(_cycle);
        editor.Controls.Add(UiTheme.FieldLabel("バージョン"));
        editor.Controls.Add(Row(_version, UiTheme.Caption("パッチ・ビルドまで（CVE の照合に使う）")));
        editor.Controls.Add(UiTheme.FieldLabel("メモ"));
        editor.Controls.Add(_note);
        var itemButtons = new FlowLayoutPanel { AutoSize = true, WrapContents = false };
        var add = UiTheme.SecondaryButton("追加", 70);
        add.Click += (_, _) => AddOrUpdate(update: false);
        var update = UiTheme.SecondaryButton("選んだ行を更新", 120);
        update.Click += (_, _) => AddOrUpdate(update: true);
        var remove = UiTheme.SecondaryButton("削除", 70);
        remove.Click += (_, _) => RemoveSelected();
        itemButtons.Controls.AddRange(new Control[] { add, update, remove });
        editor.Controls.Add(UiTheme.FieldLabel(string.Empty));
        editor.Controls.Add(itemButtons);

        _category.SelectedIndexChanged += (_, _) => FillProducts();
        _product.SelectedIndexChanged += (_, _) => FillCycles();
        _items.SelectedIndexChanged += (_, _) => ShowItem();

        UiTheme.AddColumn(_cves, "CVE", nameof(CveRow.CveId), 130);
        UiTheme.AddColumn(_cves, "KEV", nameof(CveRow.Kev), 44);
        UiTheme.AddColumn(_cves, "CVSS", nameof(CveRow.Score), 50, rightAligned: true);
        UiTheme.AddColumn(_cves, "重大度", nameof(CveRow.SeverityText), 56);
        UiTheme.AddColumn(_cves, "公開日", nameof(CveRow.Published), 86);
        UiTheme.AddColumn(_cves, "概要", nameof(CveRow.Summary), 300, fillWeight: 100);
        _cves.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0 && _cves.Rows[e.RowIndex].DataBoundItem is CveRow row)
            {
                Open($"https://nvd.nist.gov/vuln/detail/{row.CveId}");
            }
        };
        _refreshCve.Click += async (_, _) => await RefreshCveAsync();

        var left = new Panel { Dock = DockStyle.Fill };
        var cvePanel = new Panel { Dock = DockStyle.Fill };
        var cveTop = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true };
        cveTop.Controls.AddRange(new Control[] { _refreshCve, _cveCaption });
        cvePanel.Controls.Add(_cves);
        cvePanel.Controls.Add(cveTop);
        cvePanel.Controls.Add(_productInfo);
        _productInfo.Dock = DockStyle.Top;
        _productInfo.Padding = new Padding(0, 6, 0, 4);
        var leftSplit = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal };
        var itemsPanel = new Panel { Dock = DockStyle.Fill };
        itemsPanel.Controls.Add(_items);
        itemsPanel.Controls.Add(editor);
        itemsPanel.Controls.Add(_detected);
        _detected.Dock = DockStyle.Bottom;
        leftSplit.Panel1.Controls.Add(itemsPanel);
        leftSplit.Panel2.Controls.Add(cvePanel);
        UiTheme.ApplySplitRatio(leftSplit, 0.5, 160);
        left.Controls.Add(leftSplit);

        // 右: 確認ポイント
        UiTheme.AddColumn(_checkpoints, "範囲", nameof(CheckpointRow.Scope), 100);
        UiTheme.AddColumn(_checkpoints, "確認ポイント", nameof(CheckpointRow.Title), 260, fillWeight: 100);
        UiTheme.AddColumn(_checkpoints, "重さ", nameof(CheckpointRow.SeverityText), 44);
        UiTheme.AddColumn(_checkpoints, "結果", nameof(CheckpointRow.StatusText), 70);
        UiTheme.AddColumn(_checkpoints, "確認者", nameof(CheckpointRow.CheckedBy), 90);
        UiTheme.AddColumn(_checkpoints, "日時", nameof(CheckpointRow.CheckedAt), 110);
        _checkpoints.SelectionChanged += (_, _) => ShowCheckpoint();
        _checkpoints.CellFormatting += (_, e) =>
        {
            if (e.RowIndex >= 0 && _checkpoints.Rows[e.RowIndex].DataBoundItem is CheckpointRow row && _checkpoints.Columns[e.ColumnIndex].Name == nameof(CheckpointRow.StatusText))
            {
                e.CellStyle!.ForeColor = row.Status switch
                {
                    CheckpointStatus.Ok => UiTheme.OkFore,
                    CheckpointStatus.NeedsAction => UiTheme.WarnFore,
                    _ => UiTheme.Muted,
                };
                e.CellStyle.Font = UiTheme.BoldFont;
            }
        };
        _checkpointDetail.Dock = DockStyle.Fill;
        _checkpointDetail.Font = UiTheme.CodeFont;
        _checkpointDetail.ScrollBars = ScrollBars.Both;
        var statusButtons = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true };
        foreach (var status in new[] { CheckpointStatus.Ok, CheckpointStatus.NeedsAction, CheckpointStatus.NotApplicable, CheckpointStatus.Unchecked })
        {
            var button = UiTheme.SecondaryButton(Labels.Of(status), 80);
            button.Click += (_, _) => SetCheckpoint(status);
            statusButtons.Controls.Add(button);
        }

        statusButtons.Controls.Add(_checkpointNote);
        var open = UiTheme.SecondaryButton("参考ページ", 90);
        open.Click += (_, _) =>
        {
            if (_checkpoints.CurrentRow?.DataBoundItem is CheckpointRow row)
            {
                Open(row.Checkpoint.ReferenceUrl);
            }
        };
        statusButtons.Controls.Add(open);

        var rightSplit = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal };
        rightSplit.Panel1.Controls.Add(_checkpoints);
        var detailPanel = new Panel { Dock = DockStyle.Fill };
        detailPanel.Controls.Add(_checkpointDetail);
        detailPanel.Controls.Add(statusButtons);
        rightSplit.Panel2.Controls.Add(detailPanel);
        UiTheme.ApplySplitRatio(rightSplit, 0.55, 140);
        var rightGroup = UiTheme.Group("OS・DB の確認ポイント（登録した製品に当てはまるもの）");
        rightGroup.Dock = DockStyle.Fill;
        rightGroup.Controls.Add(rightSplit);

        var leftGroup = UiTheme.Group("稼働環境の製品（サポート期限・パッチ・CVE を照合）");
        leftGroup.Dock = DockStyle.Fill;
        leftGroup.Controls.Add(left);

        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Vertical };
        split.Panel1.Controls.Add(leftGroup);
        split.Panel2.Controls.Add(rightGroup);
        UiTheme.ApplySplitRatio(split, 0.5, 380);

        var goRun = UiTheme.PrimaryButton("③ この環境で検証する", 190);
        goRun.Click += (_, _) => GoTo(AppTab.Run);
        var bar = UiTheme.NextStepBar("製品と版を登録して保存し、確認ポイントの結果を記録したら検証へ。", goRun);

        Controls.Add(split);
        Controls.Add(targetBar);
        Controls.Add(header);
        Controls.Add(bar);
    }

    private static FlowLayoutPanel Row(params Control[] controls)
    {
        var flow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        flow.Controls.AddRange(controls);
        return flow;
    }

    public override void OnActivated()
    {
        _products = Services.EnvironmentData.ListProducts();
        _lifecycle = Services.EnvironmentData.ListLifecycle().GroupBy(c => c.ProductCode).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);
        var current = _target.Text;
        _target.Items.Clear();
        var names = Services.EnvironmentData.ListProfiles().Select(p => p.TargetName)
            .Concat(Services.Scans.ListScans().Select(s => s.TargetName))
            .Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList();
        foreach (var name in names)
        {
            _target.Items.Add(name);
        }

        if (current.Length == 0)
        {
            current = State.ScanId is int id ? Services.Scans.GetScan(id)?.TargetName ?? string.Empty : names.FirstOrDefault() ?? string.Empty;
        }

        _target.Text = current;
        if (_category.SelectedIndex < 0)
        {
            _category.SelectedIndex = 2;
        }

        LoadProfile(current);
    }

    private void LoadProfile(string targetName)
    {
        _profile = (targetName.Length == 0 ? null : Services.Environment.GetProfile(targetName)) ?? new EnvironmentProfile { TargetName = targetName };
        _profile.TargetName = targetName;
        RefreshItems();
        RefreshCheckpoints();
        SetStatus(_profile.IsEmpty ? $"「{targetName}」の稼働環境はまだ登録されていません。" : $"「{targetName}」の稼働環境を読み込みました（{_profile.UpdatedAt:yyyy-MM-dd HH:mm} 更新）。");
    }

    private void RefreshItems()
    {
        var index = _items.SelectedIndex;
        _items.BeginUpdate();
        _items.Items.Clear();
        foreach (var item in _profile.Items)
        {
            _items.Items.Add(Describe(item));
        }

        _items.EndUpdate();
        if (_items.Items.Count > 0)
        {
            _items.SelectedIndex = Math.Clamp(index, 0, _items.Items.Count - 1);
        }
        else
        {
            _productInfo.Text = "製品を追加してください（左上の分類 → 製品 → 版 → バージョン →［追加］）。";
            _cves.DataSource = null;
        }
    }

    private string Describe(EnvironmentItem item)
    {
        var product = _products.FirstOrDefault(p => p.Code == item.ProductCode);
        var category = product is null ? string.Empty : $"[{Labels.Of(product.Category)}] ";
        return $"{category}{product?.Name ?? item.ProductCode}　版 {(item.Cycle.Length > 0 ? item.Cycle : "（自動）")}　バージョン {(item.Version.Length > 0 ? item.Version : "（未入力）")}"
               + (item.Note.Length > 0 ? $"　… {item.Note}" : string.Empty);
    }

    private void FillProducts()
    {
        if (_category.SelectedItem is not CategoryItem category)
        {
            return;
        }

        _product.Items.Clear();
        foreach (var product in _products.Where(p => p.Category == category.Category))
        {
            _product.Items.Add(new ProductItem(product));
        }

        if (_product.Items.Count > 0)
        {
            _product.SelectedIndex = 0;
        }
    }

    private void FillCycles()
    {
        _cycle.Items.Clear();
        if (_product.SelectedItem is not ProductItem product || !_lifecycle.TryGetValue(product.Product.Code, out var cycles))
        {
            return;
        }

        foreach (var cycle in cycles.OrderByDescending(c => c.ReleaseDate).Take(40))
        {
            _cycle.Items.Add(cycle.Cycle);
        }
    }

    private void ShowItem()
    {
        if (_items.SelectedIndex < 0 || _items.SelectedIndex >= _profile.Items.Count)
        {
            return;
        }

        var item = _profile.Items[_items.SelectedIndex];
        var product = _products.FirstOrDefault(p => p.Code == item.ProductCode);
        if (product is null)
        {
            return;
        }

        _category.SelectedIndex = (int)product.Category;
        _product.SelectedIndex = _product.Items.Cast<ProductItem>().ToList().FindIndex(p => p.Product.Code == product.Code);
        _cycle.Text = item.Cycle;
        _version.Text = item.Version;
        _note.Text = item.Note;
        ShowProductData(product, item);
    }

    /// <summary>選んだ製品のサポート期限・最新・CVE（入力したバージョンに当てはまるもの）を見せる。</summary>
    private void ShowProductData(PlatformProduct product, EnvironmentItem item)
    {
        _lifecycle.TryGetValue(product.Code, out var cycles);
        cycles ??= new List<LifecycleCycle>();
        var cycleName = EnvironmentChecker.ResolveCycle(product.Code, item, cycles);
        var cycle = cycles.FirstOrDefault(c => string.Equals(c.Cycle, cycleName, StringComparison.OrdinalIgnoreCase));
        var lifecycleText = product.LifecycleSlug.Length == 0 ? "サポート期限: 対象外"
            : cycles.Count == 0 ? "サポート期限: 未取り込み（① で取り込み）"
            : cycle is null ? $"サポート期限: 版「{cycleName}」が一覧にありません"
            : $"サポート期限: {(cycle.EolDate is null ? (cycle.EolReached ? "終了済み" : "未定") : cycle.EolDate.Value.ToString("yyyy-MM-dd"))}"
              + (cycle.ExtendedEolDate is null ? string.Empty : $"（延長 {cycle.ExtendedEolDate:yyyy-MM-dd}）")
              + $"　このサイクルの最新: {(cycle.Latest.Length > 0 ? cycle.Latest : "-")}";
        _productInfo.Text = $"{product.Name}　版 {cycleName}　{lifecycleText}";

        _refreshCve.Enabled = product.CpeMatch.Length > 0;
        if (product.CpeMatch.Length == 0)
        {
            _cveCaption.Text = "この製品は CVE の照合対象外です。";
            _cves.DataSource = null;
            return;
        }

        var all = Services.EnvironmentData.ListCves(product.Code);
        var prefixes = product.CpeMatch.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var hasVersion = Core.Platform.ProductVersion.IsValid(item.Version);
        var shown = hasVersion
            ? all.Where(c => c.Ranges.Any(r => EnvironmentChecker.RangeFitsCycle(r, prefixes, cycleName) && Core.Platform.ProductVersion.Affects(r, item.Version))).ToList()
            : all.Take(300).ToList();
        _cves.DataSource = shown.Select(c => new CveRow(c)).ToList();
        _cveCaption.Text = all.Count == 0
            ? "CVE をまだ取り込んでいません。"
            : hasVersion
                ? $"バージョン {item.Version} に当てはまる CVE {shown.Count} 件（KEV {shown.Count(c => c.InKev)} 件）／取り込み済み {all.Count} 件。ダブルクリックで NVD を開きます。"
                : $"取り込み済み {all.Count} 件（バージョンを入力すると当てはまるものだけに絞ります）。";
    }

    private EnvironmentItem? ReadEditor()
    {
        if (_product.SelectedItem is not ProductItem product)
        {
            MessageBox.Show(this, "製品を選んでください。", Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
            return null;
        }

        return new EnvironmentItem { ProductCode = product.Product.Code, Cycle = _cycle.Text.Trim(), Version = _version.Text.Trim(), Note = _note.Text.Trim() };
    }

    private void AddOrUpdate(bool update)
    {
        var item = ReadEditor();
        if (item is null)
        {
            return;
        }

        if (update && _items.SelectedIndex >= 0 && _items.SelectedIndex < _profile.Items.Count)
        {
            _profile.Items[_items.SelectedIndex] = item;
        }
        else
        {
            _profile.Items.Add(item);
        }

        RefreshItems();
        _items.SelectedIndex = update ? _items.SelectedIndex : _items.Items.Count - 1;
        RefreshCheckpoints();
        SetStatus("［稼働環境を保存］を押すと保存されます。");
    }

    private void RemoveSelected()
    {
        if (_items.SelectedIndex >= 0 && _items.SelectedIndex < _profile.Items.Count)
        {
            _profile.Items.RemoveAt(_items.SelectedIndex);
            RefreshItems();
            RefreshCheckpoints();
        }
    }

    private void SaveProfile()
    {
        var name = _target.Text.Trim();
        if (name.Length == 0)
        {
            MessageBox.Show(this, "検証対象の名前を入力してください（③ の「名前」と同じにします）。", Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        _profile.TargetName = name;
        _profile.UpdatedBy = System.Environment.UserName;
        Services.Environment.SaveProfile(_profile);
        Services.Environment.EnableCveFor(_profile);
        if (!_target.Items.Contains(name))
        {
            _target.Items.Add(name);
        }

        RefreshCheckpoints();
        SetStatus($"「{name}」の稼働環境を保存しました。使っている製品の CVE は、次の ① の取り込み（または［この製品の CVE を今すぐ取り込む］）で取り込まれます。");
    }

    private void DetectDatabases()
    {
        using var dialog = new FolderBrowserDialog { Description = "検証するフォルダー", UseDescriptionForTitle = true, SelectedPath = State.LastTargetPath };
        if (dialog.ShowDialog(this) != DialogResult.OK)
        {
            return;
        }

        var detected = EnvironmentService.Detect(dialog.SelectedPath);
        if (detected.Count == 0)
        {
            _detected.Text = "データベースの手がかりは見つかりませんでした。";
            return;
        }

        var added = 0;
        foreach (var d in detected)
        {
            if (_profile.Items.Any(i => i.ProductCode == d.ProductCode))
            {
                continue;
            }

            _profile.Items.Add(new EnvironmentItem { ProductCode = d.ProductCode, Version = d.Version, Note = "自動検出: " + Shorten(d.Evidence) });
            added++;
        }

        RefreshItems();
        RefreshCheckpoints();
        _detected.Text = $"見つかったもの: {string.Join("、", detected.Select(d => (_products.FirstOrDefault(p => p.Code == d.ProductCode)?.Name ?? d.ProductCode) + (d.Version.Length > 0 ? " " + d.Version : string.Empty)))}"
                         + $"（{added} 件を追加。版とバージョンを確かめて［稼働環境を保存］してください）";
    }

    private async Task RefreshCveAsync()
    {
        if (_product.SelectedItem is not ProductItem product)
        {
            return;
        }

        _refreshCve.Enabled = false;
        try
        {
            SetStatus($"{product.Product.Name} の CVE を NVD から取り込んでいます（API キーが無いと 1 回ごとに数秒待ちます）…");
            var lines = await Services.Environment.RefreshCvesAsync(product.Product.Code, new Progress<string>(SetStatus), CancellationToken.None);
            SetStatus(string.Join("　", lines));
            ShowItem();
        }
        catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or Microsoft.Data.SqlClient.SqlException)
        {
            ShowError("CVE の取り込み", ex);
        }
        finally
        {
            _refreshCve.Enabled = true;
        }
    }

    private void RefreshCheckpoints()
    {
        var scopes = _profile.Items
            .Select(i => _products.FirstOrDefault(p => p.Code == i.ProductCode)?.CheckpointScope ?? string.Empty)
            .SelectMany(s => s.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var results = _profile.TargetName.Length == 0
            ? new Dictionary<string, CheckpointResult>()
            : Services.EnvironmentData.ListCheckpointResults(_profile.TargetName).ToDictionary(r => r.CheckpointCode, StringComparer.OrdinalIgnoreCase);
        var rows = Services.EnvironmentData.ListCheckpoints()
            .Where(c => c.Enabled && scopes.Contains(c.Scope))
            .Select(c => new CheckpointRow(c, results.GetValueOrDefault(c.Code)))
            .ToList();
        var index = _checkpoints.CurrentRow?.Index ?? 0;
        _checkpoints.DataSource = rows;
        if (rows.Count > 0)
        {
            _checkpoints.CurrentCell = _checkpoints.Rows[Math.Clamp(index, 0, rows.Count - 1)].Cells[1];
        }
        else
        {
            _checkpointDetail.Text = "登録した製品に当てはまる確認ポイントはありません（OS・DB を登録すると出ます）。";
        }
    }

    private void ShowCheckpoint()
    {
        if (_checkpoints.CurrentRow?.DataBoundItem is not CheckpointRow row)
        {
            return;
        }

        var c = row.Checkpoint;
        _checkpointDetail.Text = string.Join(System.Environment.NewLine, new[]
        {
            $"[{c.Code}] {c.Title}（重さ: {Labels.Of(c.Severity)}）",
            string.Empty,
            c.Description,
            string.Empty,
            "■ 確かめ方",
            c.HowToCheck,
            string.Empty,
            "■ 問題なしと言える状態",
            c.Expected,
            string.Empty,
            "参考: " + c.ReferenceUrl,
            row.Result is null ? string.Empty : $"{System.Environment.NewLine}前回の記録: {Labels.Of(row.Result.Status)}（{row.Result.CheckedBy} {row.Result.CheckedAt:yyyy-MM-dd HH:mm}） {row.Result.Note}",
        }).Replace("\n", System.Environment.NewLine, StringComparison.Ordinal).Replace("\r\r", "\r", StringComparison.Ordinal);
        _checkpointNote.Text = row.Result?.Note ?? string.Empty;
    }

    private void SetCheckpoint(CheckpointStatus status)
    {
        if (_checkpoints.CurrentRow?.DataBoundItem is not CheckpointRow row || _profile.TargetName.Length == 0)
        {
            return;
        }

        if (status == CheckpointStatus.NotApplicable && _checkpointNote.Text.Trim().Length == 0)
        {
            MessageBox.Show(this, "「対象外」にする理由をメモに書いてください。", Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        Services.Environment.SaveCheckpointResult(_profile.TargetName, row.Checkpoint.Code, status, _checkpointNote.Text.Trim(), System.Environment.UserName);
        RefreshCheckpoints();
        SetStatus($"確認ポイント {row.Checkpoint.Code} を「{Labels.Of(status)}」として記録しました（次の検証から担保報告書に載ります）。");
    }

    private static void Open(string url)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps)
        {
            Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true });
        }
    }

    private static string Shorten(string text) => text.Length <= 60 ? text : text[..60] + "…";

    private sealed record CategoryItem(ProductCategory Category)
    {
        public override string ToString() => Labels.Of(Category);
    }

    private sealed record ProductItem(PlatformProduct Product)
    {
        public override string ToString() => Product.Name;
    }

    private sealed class CveRow
    {
        public CveRow(CveRecord cve)
        {
            Cve = cve;
        }

        public CveRecord Cve { get; }
        public string CveId => Cve.CveId;
        public string Kev => Cve.InKev ? "●" : string.Empty;
        public string Score => Cve.Score > 0 ? Cve.Score.ToString("0.0", System.Globalization.CultureInfo.InvariantCulture) : "-";
        public string SeverityText => Labels.Of(Cve.Severity);
        public string Published => Cve.Published.ToString("yyyy-MM-dd");
        public string Summary => Cve.Summary;
    }

    private sealed class CheckpointRow
    {
        public CheckpointRow(Checkpoint checkpoint, CheckpointResult? result)
        {
            Checkpoint = checkpoint;
            Result = result;
        }

        public Checkpoint Checkpoint { get; }
        public CheckpointResult? Result { get; }
        public CheckpointStatus Status => Result?.Status ?? CheckpointStatus.Unchecked;
        public string Scope => Checkpoint.Scope;
        public string Title => Checkpoint.Title;
        public string SeverityText => Labels.Of(Checkpoint.Severity);
        public string StatusText => Labels.Of(Status);
        public string CheckedBy => Result?.CheckedBy ?? string.Empty;
        public string CheckedAt => Result?.CheckedAt?.ToString("yyyy-MM-dd HH:mm") ?? string.Empty;
    }
}
