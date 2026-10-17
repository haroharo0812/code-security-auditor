using Microsoft.Data.SqlClient;
using SecureWinFormsApp.Data;

namespace SecureWinFormsApp;

public partial class LoginForm : Form
{
    public LoginForm()
    {
        InitializeComponent();
    }

    private void btnLogin_Click(object? sender, EventArgs e)
    {
        try
        {
            if (Db.Login(txtUserName.Text, txtPassword.Text))
            {
                Hide();
                new CustomerForm().Show();
            }
            else
            {
                MessageBox.Show("ユーザー名またはパスワードが違います。");
            }
        }
        catch (SqlException ex)
        {
            var id = AppLog.Write(ex);
            MessageBox.Show($"データベースに接続できませんでした。管理者に問い合わせてください（問い合わせ番号 {id}）。");
        }
        finally
        {
            txtPassword.Clear();
        }
    }
}
