using System.Drawing.Imaging;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

namespace CodeSecAudit.App.Forms;

/// <summary>
/// 仕様書用の画面撮影（--shots フォルダー [--sample 対象名] [--scan-target フォルダー]）。
/// メイン画面を実際に操作して（タブ・下段のタブ・行の選択・検証の実行・例外の登録画面・メニュー・メッセージ）、
/// 状態ごとに PNG を保存する。データベースの内容は変えない操作だけを行う
/// （③ の検証と ⑤ の書き出しは実際に行うが、検証の履歴とレポートの記録が 1 件増えるだけ）。
/// </summary>
internal sealed class ScreenTour
{
    private readonly MainForm _form;
    private readonly string _folder;
    private readonly string _sample;
    private readonly string _scanTarget;
    private readonly string _exportFolder;
    private int _number;

    public ScreenTour(MainForm form, string folder, string sample, string scanTarget)
    {
        _form = form;
        _folder = folder;
        _sample = sample;
        _scanTarget = scanTarget;
        _exportFolder = Path.Combine(Path.GetTempPath(), "CodeSecAudit-shots-export");
        Directory.CreateDirectory(folder);
    }

    public async Task RunAsync()
    {
        try
        {
            await Task.Delay(2500);
            var tabs = MainTabs();

            // ---------- ① トレンド ----------
            tabs.SelectedIndex = 0;
            await Settle();
            var trend = View(0);
            SelectCombo(Field<ComboBox>(trend, "_signalSource"), "Known Exploited");
            await Shot("trend_kev", "① トレンドの取り込み（取得元・見直し案・KEV の傾向）");
            SelectRow(Field<DataGridView>(trend, "_proposals"), r => Cell(r, "Kind").Contains("言語"));
            await Shot("trend_proposal_language", "① 見直し案（言語仕様の確認）を選んだ状態");
            SelectRow(Field<DataGridView>(trend, "_proposals"), r => Cell(r, "Kind").Contains("検出パターン"));
            await Shot("trend_proposal_obsolete", "① 見直し案（廃止 API の検出パターン更新）");
            SelectCombo(Field<ComboBox>(trend, "_signalSource"), "OS・RDBMS");
            await Shot("trend_lifecycle", "① 取得した傾向（OS・RDBMS のサポート期限と最新版）");
            SelectCombo(Field<ComboBox>(trend, "_signalSource"), "NVD");
            await Shot("trend_nvd", "① 取得した傾向（NVD の CVE 取り込み状況）");
            SelectCombo(Field<ComboBox>(trend, "_signalSource"), ".NET の廃止 API");
            await Shot("trend_obsoletions", "① 取得した傾向（.NET の廃止 API）");
            SelectInnerTab(trend, "対応言語と仕様の版");
            await Shot("trend_languages", "① 対応言語と仕様の版");
            SelectInnerTab(trend, "取得の記録");
            await Shot("trend_log", "① 取得の記録");
            SelectInnerTab(trend, "取得した傾向");

            // ---------- ② ルール ----------
            tabs.SelectedIndex = 1;
            await Settle();
            var rule = View(1);
            var ruleGrid = Field<DataGridView>(rule, "_grid");
            SelectRow(ruleGrid, r => RowText(r).Contains("CSA-SQL-001"));
            await Shot("rule_sql001", "② 検証ルールの定義（CSA-SQL-001 SQL インジェクション）");
            SelectRow(ruleGrid, r => RowText(r).Contains("CSA-PG-006"));
            await Shot("rule_analyzer", "② 組み込み解析器のルール（CSA-PG-006 SECURITY DEFINER）");
            SelectRow(ruleGrid, r => RowText(r).Contains("CSA-PGCF-001"));
            await Shot("rule_config", "② 設定ファイルのルール（CSA-PGCF-001 pg_hba.conf）");
            SelectRow(ruleGrid, r => RowText(r).Contains("CSA-ENV-003"));
            await Shot("rule_env", "② 稼働環境のルール（CSA-ENV-003 既知の CVE）");
            SelectInnerTab(rule, "判定基準");
            await Shot("rule_policy", "② 判定基準");
            SelectInnerTab(rule, "変更履歴");
            await Shot("rule_history", "② 変更履歴");
            SelectInnerTab(rule, "ルールの定義");

            // ---------- ③ 検証の実行（実際に検証する） ----------
            tabs.SelectedIndex = 2;
            await Settle();
            var run = View(2);
            Field<TextBox>(run, "_target").Text = _scanTarget;
            Field<TextBox>(run, "_name").Text = "VulnerableWinFormsApp";
            await Shot("run_ready", "③ 検証の実行（開始前）");
            var start = Field<Button>(run, "_start");
            start.PerformClick();
            await WaitUntil(() => Field<ProgressBar>(run, "_progress").Value >= 40, 120);
            await Shot("run_progress", "③ 検証の実行（ビルド解析の段階）");
            await WaitUntil(() => start.Enabled, 900);
            await Settle(1500);
            await Shot("run_done", "③ 検証の実行（完了・判定）");

            // ---------- ④ 検証結果 ----------
            tabs.SelectedIndex = 3;
            await Settle();
            var result = View(3);
            var grid = Field<DataGridView>(result, "_grid");
            SelectRow(grid, r => RowText(r).Contains("CSA-SQL-001"));
            await Shot("result_sql", "④ 検証結果（SQL インジェクションの指摘と直し方・前後のコード）");
            SelectRow(grid, r => RowText(r).Contains("CSA-SEC-001"));
            await Shot("result_secret", "④ 検証結果（秘密情報の直書き。値は伏せ字）");
            SelectRow(grid, r => RowText(r).Contains("CSA-BLD-"));
            await Shot("result_build", "④ 検証結果（ビルド解析の診断）");
            SelectRow(grid, r => RowText(r).Contains("CSA-SQL-001"));
            await ShotDialog("result_exception_dialog", "④ 例外（誤検知）の登録画面", () => Field<Button>(result, "_falsePositive").PerformClick());
            SelectInnerTab(result, "依存パッケージ");
            await Shot("result_dependencies", "④ 依存パッケージ（既知の脆弱性・存在しないパッケージ）");
            SelectInnerTab(result, "ビルド成果物");
            await Shot("result_artifacts", "④ ビルド成果物（SHA-256・署名・Debug）");
            SelectInnerTab(result, "ビルドログ");
            await Settle(500);
            Field<TextBox>(result, "_buildLog").Select(0, 0);
            await Shot("result_buildlog", "④ ビルドログ");
            SelectInnerTab(result, "指摘");

            // ---------- ⑤ レポート ----------
            tabs.SelectedIndex = 4;
            await Settle();
            var report = View(4);
            var kinds = Field<CheckedListBox>(report, "_kinds");
            for (var i = 0; i < kinds.Items.Count; i++)
            {
                kinds.SetItemChecked(i, true);
            }

            if (Directory.Exists(_exportFolder))
            {
                Directory.Delete(_exportFolder, true);
            }

            Field<TextBox>(report, "_folder").Text = _exportFolder;
            await Shot("report_ready", "⑤ レポート・AI 修正指示（書き出す前）");
            Field<Button>(report, "_export").PerformClick();
            await Settle(3000);
            var files = Field<DataGridView>(report, "_files");
            SelectRow(files, r => RowText(r).Contains("AI修正指示"));
            await Settle(800);
            await Shot("report_ai", "⑤ 書き出したファイルと AI 修正指示のプレビュー");
            SelectRow(files, r => RowText(r).Contains("担保報告書"));
            await Settle(800);
            await Shot("report_assurance", "⑤ 担保報告書（プレビュー）");

            // ---------- ⑥ 履歴と例外 ----------
            tabs.SelectedIndex = 5;
            await Settle();
            var history = View(5);
            var scans = Field<DataGridView>(history, "_scans");
            SelectRow(scans, r => RowText(r).Contains("VulnerableWinFormsApp"));
            await Shot("history", "⑥ 履歴（前回との比較）と登録済みの例外");

            // ---------- ⑦ 稼働環境 ----------
            tabs.SelectedIndex = 6;
            await Settle();
            var environment = View(6);
            await LoadTarget(environment, _sample);
            SelectList(Field<ListBox>(environment, "_items"), "PostgreSQL");
            await Settle(1500);
            SelectRow(Field<DataGridView>(environment, "_checkpoints"), r => RowText(r).Contains("pg_hba"));
            await Shot("env_sample_pg", "⑦ 稼働環境（説明用: PostgreSQL 16.2 に当てはまる CVE）");
            SelectList(Field<ListBox>(environment, "_items"), ".NET");
            await Settle(1500);
            await Shot("env_sample_dotnet", "⑦ 稼働環境（説明用: .NET 8 のサポート終了が近い）");
            await LoadTarget(environment, "CodeSecAudit");
            SelectList(Field<ListBox>(environment, "_items"), "SQL Server");
            await Settle(1500);
            SelectRow(Field<DataGridView>(environment, "_checkpoints"), r => RowText(r).Contains("TLS 1.0"));
            await Shot("env_pc", "⑦ 稼働環境（この PC の実構成と確認ポイントの結果）");

            // ④ に戻り、説明用の検証の稼働環境の指摘を出す
            tabs.SelectedIndex = 5;
            await Settle();
            SelectRow(scans, r => RowText(r).Contains(_sample));
            ClickButton(history, "④ で開く");
            await Settle(2000);
            SelectRow(grid, r => RowText(r).Contains("CSA-ENV-003"));
            await Shot("result_env", "④ 検証結果（稼働環境: 既知の CVE・サポート終了・最新パッチ）");

            // ---------- メニューとメッセージ ----------
            tabs.SelectedIndex = 0;
            await Settle();
            var menu = _form.MainMenuStrip!;
            foreach (ToolStripMenuItem item in menu.Items)
            {
                var key = item.Text!.StartsWith("ファイル", StringComparison.Ordinal) ? "file" : item.Text.StartsWith("ツール", StringComparison.Ordinal) ? "tools" : "help";
                item.ShowDropDown();
                await Settle(700);
                ShotWithDropDown("menu_" + key, item.DropDown);
                item.HideDropDown();
                await Settle(300);
            }

            var tools = (ToolStripMenuItem)menu.Items[1];
            var help = (ToolStripMenuItem)menu.Items[2];
            await ShotDialog("msg_connection", "接続の確認", () => Item(tools, "接続の確認").PerformClick());
            await ShotDialog("msg_usage", "使い方", () => Item(help, "使い方").PerformClick());
            await ShotDialog("msg_command", "コマンドでの使い方", () => Item(help, "コマンド").PerformClick());
            await ShotDialog("msg_version", "バージョン情報", () => Item(help, "バージョン").PerformClick());
        }
        catch (Exception ex)
        {
            File.WriteAllText(Path.Combine(_folder, "_error.txt"), ex.ToString(), Encoding.UTF8);
        }
        finally
        {
            File.WriteAllText(Path.Combine(_folder, "_done.txt"), _number.ToString(System.Globalization.CultureInfo.InvariantCulture), Encoding.UTF8);
            _form.Close();
        }
    }

    // ---------------------------------------------------------------- 操作

    private TabControl MainTabs() => _form.Controls.OfType<TabControl>().First();

    private Control View(int index) => MainTabs().TabPages[index].Controls[0];

    private static T Field<T>(Control view, string name)
        where T : class =>
        view.GetType().GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)?.GetValue(view) as T
        ?? throw new InvalidOperationException($"{view.GetType().Name}.{name} が見つかりません。");

    private static void SelectCombo(ComboBox combo, string contains)
    {
        for (var i = 0; i < combo.Items.Count; i++)
        {
            if (combo.GetItemText(combo.Items[i]).Contains(contains, StringComparison.Ordinal))
            {
                combo.SelectedIndex = i;
                return;
            }
        }
    }

    private static void SelectList(ListBox list, string contains)
    {
        for (var i = 0; i < list.Items.Count; i++)
        {
            if (list.GetItemText(list.Items[i]).Contains(contains, StringComparison.Ordinal))
            {
                list.SelectedIndex = i;
                return;
            }
        }
    }

    private static string RowText(DataGridViewRow row) =>
        string.Join(" ", row.Cells.Cast<DataGridViewCell>().Select(c => c.FormattedValue?.ToString() ?? string.Empty));

    private static string Cell(DataGridViewRow row, string property)
    {
        var column = row.DataGridView!.Columns.Cast<DataGridViewColumn>().FirstOrDefault(c => c.DataPropertyName == property);
        return column is null ? RowText(row) : row.Cells[column.Index].FormattedValue?.ToString() ?? string.Empty;
    }

    private static void SelectRow(DataGridView grid, Func<DataGridViewRow, bool> predicate)
    {
        foreach (DataGridViewRow row in grid.Rows)
        {
            if (row.Visible && predicate(row))
            {
                // 先に現在の行を移してから選択し直す（画面は SelectionChanged で CurrentRow を読むため、この順でないと 1 つ前の行の詳細が出る）
                var cell = row.Cells.Cast<DataGridViewCell>().FirstOrDefault(c => c.Visible);
                if (cell is not null)
                {
                    grid.CurrentCell = cell;
                }

                grid.ClearSelection();
                row.Selected = true;
                grid.FirstDisplayedScrollingRowIndex = Math.Max(0, row.Index - 2);
                return;
            }
        }
    }

    private static void SelectInnerTab(Control view, string text)
    {
        foreach (var tabs in Descendants(view).OfType<TabControl>())
        {
            var page = tabs.TabPages.Cast<TabPage>().FirstOrDefault(p => p.Text == text);
            if (page is not null)
            {
                tabs.SelectedTab = page;
                return;
            }
        }
    }

    private static void ClickButton(Control view, string text) =>
        Descendants(view).OfType<Button>().First(b => b.Text == text).PerformClick();

    private static ToolStripItem Item(ToolStripMenuItem menu, string contains) =>
        menu.DropDownItems.Cast<ToolStripItem>().First(i => (i.Text ?? string.Empty).Contains(contains, StringComparison.Ordinal));

    private static IEnumerable<Control> Descendants(Control root)
    {
        foreach (Control child in root.Controls)
        {
            yield return child;
            foreach (var grandChild in Descendants(child))
            {
                yield return grandChild;
            }
        }
    }

    private async Task LoadTarget(Control environment, string target)
    {
        var combo = Field<ComboBox>(environment, "_target");
        combo.Text = target;
        SelectCombo(combo, target);
        ClickButton(environment, "読み込む");
        await Settle(1500);
    }

    private static async Task Settle(int milliseconds = 900)
    {
        Application.DoEvents();
        await Task.Delay(milliseconds);
    }

    private static async Task WaitUntil(Func<bool> condition, int seconds)
    {
        var deadline = DateTime.Now.AddSeconds(seconds);
        while (!condition() && DateTime.Now < deadline)
        {
            await Task.Delay(300);
        }
    }

    // ---------------------------------------------------------------- 撮影

    private async Task Shot(string name, string title)
    {
        await Settle(400);
        Save(Capture(_form.Handle), name);
        _ = title;
    }

    /// <summary>モーダルの画面を開く操作をし、開いた画面（フォームまたはメッセージ）を撮って閉じる。</summary>
    private async Task ShotDialog(string name, string title, Action open)
    {
        _ = title;
        var captured = false;
        var watcher = Task.Run(async () =>
        {
            for (var i = 0; i < 40 && !captured; i++)
            {
                await Task.Delay(250);
                var handle = FindDialog();
                if (handle == IntPtr.Zero)
                {
                    continue;
                }

                await Task.Delay(700);
                Save(Capture(handle), name);
                captured = true;
                PostMessage(handle, 0x0010, IntPtr.Zero, IntPtr.Zero); // WM_CLOSE
            }
        });

        open();
        await watcher;
        await Settle(500);
    }

    private void ShotWithDropDown(string name, ToolStripDropDown dropDown)
    {
        using var main = Capture(_form.Handle);
        using var drop = Capture(dropDown.Handle);
        GetWindowRect(_form.Handle, out var formRect);
        GetWindowRect(dropDown.Handle, out var dropRect);
        using var g = Graphics.FromImage(main);
        g.DrawImage(drop, dropRect.Left - formRect.Left, dropRect.Top - formRect.Top);
        Save((Bitmap)main.Clone(), name);
    }

    private void Save(Bitmap bitmap, string name)
    {
        using (bitmap)
        {
            _number++;
            bitmap.Save(Path.Combine(_folder, $"{_number:D2}_{name}.png"), ImageFormat.Png);
        }
    }

    private static Bitmap Capture(IntPtr handle)
    {
        GetWindowRect(handle, out var rect);
        var bitmap = new Bitmap(Math.Max(1, rect.Right - rect.Left), Math.Max(1, rect.Bottom - rect.Top));
        using var g = Graphics.FromImage(bitmap);
        var hdc = g.GetHdc();
        PrintWindow(handle, hdc, 2);
        g.ReleaseHdc(hdc);
        return bitmap;
    }

    /// <summary>このプロセスの、メイン画面以外の表示中のトップレベルの窓（ダイアログ・メッセージ）。</summary>
    private IntPtr FindDialog()
    {
        var main = _form.Handle;
        var found = IntPtr.Zero;
        var pid = (uint)Environment.ProcessId;
        EnumWindows((hwnd, _) =>
        {
            GetWindowThreadProcessId(hwnd, out var owner);
            if (owner == pid && hwnd != main && IsWindowVisible(hwnd) && GetWindow(hwnd, 4) == main)
            {
                found = hwnd;
                return false;
            }

            return true;
        }, IntPtr.Zero);
        return found;
    }

    private delegate bool EnumWindowsProc(IntPtr hwnd, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential)]
    private struct Rect
    {
        public int Left, Top, Right, Bottom;
    }

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PrintWindow(IntPtr hwnd, IntPtr hdc, uint flags);

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetWindowRect(IntPtr hwnd, out Rect rect);

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint processId);

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowVisible(IntPtr hwnd);

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr GetWindow(IntPtr hwnd, uint command);

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostMessage(IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam);
}
