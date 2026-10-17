using VulnerableWinFormsApp.Data;

namespace VulnerableWinFormsApp;

public partial class LoginForm : Form
{
    public LoginForm()
    {
        InitializeComponent();
    }

    private void btnLogin_Click(object sender, EventArgs e)
    {
        try
        {
            if (Db.Login(txtUserName.Text, txtPassword.Text))
            {
                Console.WriteLine("login ok: " + txtUserName.Text + " / password=" + txtPassword.Text);
                Properties.Settings.Default.LastPassword = txtPassword.Text;
                Hide();
                new CustomerForm().Show();
            }
            else
            {
                MessageBox.Show("ユーザー名またはパスワードが違います。");
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.ToString());
        }
    }
}
