using System.Diagnostics;
using VulnerableWinFormsApp.Data;

namespace VulnerableWinFormsApp;

public class CustomerForm : Form
{
    private readonly TextBox txtKeyword = new() { Left = 12, Top = 12, Width = 240 };
    private readonly TextBox txtExportFolder = new() { Left = 12, Top = 44, Width = 240 };
    private readonly DataGridView grid = new() { Left = 12, Top = 80, Width = 560, Height = 300 };

    public CustomerForm()
    {
        Text = "顧客管理";
        Width = 600;
        Height = 440;
        var search = new Button { Text = "検索", Left = 260, Top = 10 };
        search.Click += (_, _) => Search();
        var export = new Button { Text = "書き出し", Left = 260, Top = 42 };
        export.Click += (_, _) => Export();
        Controls.AddRange(new Control[] { txtKeyword, txtExportFolder, grid, search, export });
    }

    private void Search()
    {
        try
        {
            grid.DataSource = Db.SearchCustomers(txtKeyword.Text);
        }
        catch (Exception ex)
        {
            MessageBox.Show("検索に失敗しました: " + ex.Message);
        }
    }

    private void Export()
    {
        var path = Path.Combine(txtExportFolder.Text, "customers.csv");
        File.WriteAllText(path, "id,name");
        try
        {
            Process.Start("cmd.exe", "/c copy " + path + " \\\\fileserver\\share\\");
        }
        catch
        {
        }
    }
}
