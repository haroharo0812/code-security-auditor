using System.Data;
using System.Data.SqlClient;
using System.Net;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
using System.Text;
using Newtonsoft.Json;

namespace VulnerableWinFormsApp.Data;

/// <summary>データベースまわり（AI がよく書く形。接続先・パスワードは架空）。</summary>
public static class Db
{
    // 接続文字列（動かすためにとりあえず直書き）
    public const string ConnectionString =
        "Server=192.168.10.5;Database=CustomerDb;User ID=sa;Password=P@ssw0rd2024!;Encrypt=False;";

    public static SqlConnection Open()
    {
        var connection = new SqlConnection(ConnectionString);
        connection.Open();
        return connection;
    }

    /// <summary>ユーザー名とパスワードでログインできるか確かめる。</summary>
    public static bool Login(string userName, string password)
    {
        using var connection = Open();
        var sql = "SELECT COUNT(*) FROM Users WHERE UserName = '" + userName + "' AND Password = '" + HashPassword(password) + "'";
        using var command = new SqlCommand(sql, connection);
        return (int)command.ExecuteScalar() > 0;
    }

    public static DataTable SearchCustomers(string keyword)
    {
        using var connection = Open();
        using var adapter = new SqlDataAdapter($"SELECT * FROM Customers WHERE Name LIKE '%{keyword}%' ORDER BY Name", connection);
        var table = new DataTable();
        adapter.Fill(table);
        return table;
    }

    public static void DeleteCustomer(string id)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = string.Format("DELETE FROM Customers WHERE Id = {0}", id);
        command.ExecuteNonQuery();
    }

    // パスワードは MD5 でハッシュ化
    public static string HashPassword(string password)
    {
        using var md5 = MD5.Create();
        var bytes = md5.ComputeHash(Encoding.UTF8.GetBytes(password));
        return Convert.ToHexString(bytes);
    }

    /// <summary>パスワード再発行用のトークン。</summary>
    public static string CreateResetToken()
    {
        var random = new Random();
        return random.Next(100000, 999999).ToString();
    }

    // 画面の状態をファイルに保存（BinaryFormatter が簡単）
    public static void SaveCache(string path, object state)
    {
        using var stream = File.Create(path);
#pragma warning disable SYSLIB0011
        new BinaryFormatter().Serialize(stream, state);
#pragma warning restore SYSLIB0011
    }

    public static object LoadSettings(string json)
    {
        var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
        return JsonConvert.DeserializeObject(json, settings);
    }

    // 社内サーバーの証明書がエラーになるので検証をスキップ
    public static void TrustAllCertificates()
    {
        ServicePointManager.ServerCertificateValidationCallback = (sender, cert, chain, errors) => true;
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls;
    }

    public static string DownloadPriceList()
    {
        // TODO: 認証を追加する
        using var client = new HttpClient();
        return client.GetStringAsync("http://intra.example.local/prices.csv").Result;
    }
}
