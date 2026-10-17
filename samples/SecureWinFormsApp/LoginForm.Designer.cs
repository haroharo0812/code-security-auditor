namespace SecureWinFormsApp;

partial class LoginForm
{
    private System.ComponentModel.IContainer? components = null;

    protected override void Dispose(bool disposing)
    {
        if (disposing && (components != null))
        {
            components.Dispose();
        }
        base.Dispose(disposing);
    }

    private void InitializeComponent()
    {
        this.txtUserName = new System.Windows.Forms.TextBox();
        this.txtPassword = new System.Windows.Forms.TextBox();
        this.btnLogin = new System.Windows.Forms.Button();
        this.SuspendLayout();
        //
        // txtUserName
        //
        this.txtUserName.Location = new System.Drawing.Point(24, 24);
        this.txtUserName.Name = "txtUserName";
        this.txtUserName.Size = new System.Drawing.Size(240, 23);
        //
        // txtPassword
        //
        this.txtPassword.Location = new System.Drawing.Point(24, 60);
        this.txtPassword.Name = "txtPassword";
        this.txtPassword.Size = new System.Drawing.Size(240, 23);
        this.txtPassword.UseSystemPasswordChar = true;
        //
        // btnLogin
        //
        this.btnLogin.Location = new System.Drawing.Point(24, 96);
        this.btnLogin.Name = "btnLogin";
        this.btnLogin.Size = new System.Drawing.Size(120, 30);
        this.btnLogin.Text = "ログイン";
        this.btnLogin.Click += new System.EventHandler(this.btnLogin_Click);
        //
        // LoginForm
        //
        this.ClientSize = new System.Drawing.Size(290, 150);
        this.Controls.Add(this.txtUserName);
        this.Controls.Add(this.txtPassword);
        this.Controls.Add(this.btnLogin);
        this.Name = "LoginForm";
        this.Text = "ログイン";
        this.ResumeLayout(false);
        this.PerformLayout();
    }

    private System.Windows.Forms.TextBox txtUserName = null!;
    private System.Windows.Forms.TextBox txtPassword = null!;
    private System.Windows.Forms.Button btnLogin = null!;
}
