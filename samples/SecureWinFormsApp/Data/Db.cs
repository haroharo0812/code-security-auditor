using System.Data;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.SqlClient;

namespace SecureWinFormsApp.Data;

/// <summary>データベースまわり（パラメーター化クエリ・Windows 認証・暗号化接続）。</summary>
public static class Db
{
    private const int Pbkdf2Iterations = 600_000;
    private const int SaltSize = 16;
    private const int HashSize = 32;

    private static readonly AppSettings Settings = AppSettings.Load();

    /// <summary>接続文字列は SqlConnectionStringBuilder で組み立てる（Windows 認証・暗号化必須・証明書を検証）。</summary>
    public static string BuildConnectionString() => new SqlConnectionStringBuilder
    {
        DataSource = Settings.Database.Server,
        InitialCatalog = Settings.Database.Name,
        IntegratedSecurity = true,
        Encrypt = SqlConnectionEncryptOption.Mandatory,
        ApplicationName = "SecureWinFormsApp",
    }.ConnectionString;

    public static SqlConnection Open()
    {
        var connection = new SqlConnection(BuildConnectionString());
        connection.Open();
        return connection;
    }

    /// <summary>ユーザー名で 1 件取得し、保存されたソルトと反復回数で PBKDF2 を計算して照合する。</summary>
    public static bool Login(string userName, string password)
    {
        using var connection = Open();
        using var command = new SqlCommand("SELECT PasswordHash, PasswordSalt, Iterations FROM dbo.Users WHERE UserName = @userName", connection);
        command.Parameters.Add("@userName", SqlDbType.NVarChar, 50).Value = userName;
        using var reader = command.ExecuteReader();
        if (!reader.Read())
        {
            return false;
        }

        var storedHash = (byte[])reader["PasswordHash"];
        var salt = (byte[])reader["PasswordSalt"];
        var iterations = (int)reader["Iterations"];
        var actual = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, iterations, HashAlgorithmName.SHA256, HashSize);
        return CryptographicOperations.FixedTimeEquals(actual, storedHash);
    }

    /// <summary>新しいパスワードのハッシュとソルトを作る（ユーザー登録・変更用）。</summary>
    public static (byte[] Hash, byte[] Salt, int Iterations) CreatePasswordHash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var hash = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, HashSize);
        return (hash, salt, Pbkdf2Iterations);
    }

    public static DataTable SearchCustomers(string keyword)
    {
        using var connection = Open();
        using var command = new SqlCommand("SELECT Id, Name, Phone FROM dbo.Customers WHERE Name LIKE @keyword ORDER BY Name", connection);
        command.Parameters.Add("@keyword", SqlDbType.NVarChar, 102).Value = "%" + keyword + "%";
        using var adapter = new SqlDataAdapter(command);
        var table = new DataTable();
        adapter.Fill(table);
        return table;
    }

    public static void DeleteCustomer(int id)
    {
        using var connection = Open();
        using var command = new SqlCommand("DELETE FROM dbo.Customers WHERE Id = @id", connection);
        command.Parameters.Add("@id", SqlDbType.Int).Value = id;
        command.ExecuteNonQuery();
    }

    /// <summary>パスワード再発行用のトークン（暗号論的に安全な乱数）。</summary>
    public static string CreateResetToken() => RandomNumberGenerator.GetHexString(32);

    /// <summary>画面の状態の保存は System.Text.Json（型を固定）で行う。</summary>
    public static void SaveCache(string path, ScreenState state) =>
        File.WriteAllText(path, JsonSerializer.Serialize(state));

    public static ScreenState LoadCache(string path) =>
        JsonSerializer.Deserialize<ScreenState>(File.ReadAllText(path)) ?? new ScreenState();

    public static async Task<string> DownloadPriceListAsync()
    {
        using var handler = new HttpClientHandler { CheckCertificateRevocationList = true };
        using var client = new HttpClient(handler);
        return await client.GetStringAsync(new Uri(Settings.PriceListUrl));
    }
}

/// <summary>保存する画面の状態（必要な値だけ）。</summary>
public sealed class ScreenState
{
    public string LastKeyword { get; set; } = string.Empty;
    public int WindowWidth { get; set; }
    public int WindowHeight { get; set; }
}
