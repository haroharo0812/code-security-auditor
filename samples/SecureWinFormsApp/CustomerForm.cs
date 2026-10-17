using Microsoft.Data.SqlClient;
using SecureWinFormsApp.Data;

namespace SecureWinFormsApp;

public class CustomerForm : Form
{
    private readonly TextBox txtKeyword = new() { Left = 12, Top = 12, Width = 240 };
    private readonly DataGridView grid = new() { Left = 12, Top = 80, Width = 560, Height = 300 };
    private readonly AppSettings settings = AppSettings.Load();

    public CustomerForm()
    {
        Text = "顧客管理";
        Width = 600;
        Height = 440;
        var search = new Button { Text = "検索", Left = 260, Top = 10 };
        search.Click += (_, _) => Search();
        var export = new Button { Text = "書き出し", Left = 260, Top = 42 };
        export.Click += (_, _) => Export();
        Controls.AddRange(new Control[] { txtKeyword, grid, search, export });
    }

    private void Search()
    {
        try
        {
            grid.DataSource = Db.SearchCustomers(txtKeyword.Text);
        }
        catch (SqlException ex)
        {
            var id = AppLog.Write(ex);
            MessageBox.Show($"検索に失敗しました（問い合わせ番号 {id}）。");
        }
    }

    /// <summary>保存先は SaveFileDialog で選ばせ、共有フォルダーへのコピーは File.Copy で行う（シェルを経由しない）。</summary>
    private void Export()
    {
        using var dialog = new SaveFileDialog { FileName = "customers.csv", Filter = "CSV ファイル|*.csv" };
        if (dialog.ShowDialog(this) != DialogResult.OK)
        {
            return;
        }

        try
        {
            File.WriteAllText(dialog.FileName, "id,name");
            var share = Path.GetFullPath(settings.ExportShare);
            var destination = Path.GetFullPath(Path.Combine(share, Path.GetFileName(dialog.FileName)));
            if (!destination.StartsWith(share, StringComparison.OrdinalIgnoreCase))
            {
                MessageBox.Show("書き出し先が正しくありません。");
                return;
            }

            File.Copy(dialog.FileName, destination, overwrite: true);
        }
        catch (IOException ex)
        {
            var id = AppLog.Write(ex);
            MessageBox.Show($"書き出しに失敗しました（問い合わせ番号 {id}）。");
        }
        catch (UnauthorizedAccessException ex)
        {
            var id = AppLog.Write(ex);
            MessageBox.Show($"書き出し先に書き込む権限がありません（問い合わせ番号 {id}）。");
        }
    }
}
