using CodeSecAudit.Core.Data;
using CodeSecAudit.Core.Services;
using Microsoft.Data.SqlClient;

namespace CodeSecAudit.Tests;

/// <summary>
/// 統合テスト用のデータベース（CodeSecAuditDb_Test）。毎回作り直し、本物の SQL Server に対して動かす。
/// 本番用の CodeSecAuditDb には触れない。
/// </summary>
public sealed class DatabaseFixture : IDisposable
{
    public const string TestDatabaseName = "CodeSecAuditDb_Test";
    private const string Server = @"localhost\SQLEXPRESS";

    public DatabaseFixture()
    {
        var master = $"Server={Server};Database=master;Trusted_Connection=True;Encrypt=True;TrustServerCertificate=True;";
        Execute(master, $"IF DB_ID(N'{TestDatabaseName}') IS NOT NULL BEGIN ALTER DATABASE [{TestDatabaseName}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{TestDatabaseName}]; END");

        // USE で切り替えたデータベースを後のバッチでも使うため、すべて同じ接続で流す
        var script = File.ReadAllText(Path.Combine(TestHelpers.RepositoryRoot, "db", "01_schema.sql")).Replace("CodeSecAuditDb", TestDatabaseName);
        using (var connection = new SqlConnection(master))
        {
            connection.Open();
            foreach (var batch in System.Text.RegularExpressions.Regex.Split(script, @"^\s*GO\s*$", System.Text.RegularExpressions.RegexOptions.Multiline))
            {
                var text = batch.Trim();
                if (text.Length == 0)
                {
                    continue;
                }

                using var command = connection.CreateCommand();
                command.CommandText = text;
                command.CommandTimeout = 120;
                command.ExecuteNonQuery();
            }
        }

        ConnectionString = $"Server={Server};Database={TestDatabaseName};Trusted_Connection=True;Encrypt=True;TrustServerCertificate=True;";
        Fetcher = FakeWebFetcher.WithTrendData();
        Services = new AppServices(new AppConfig { ConnectionString = ConnectionString, SourceDescription = "テスト" }, () => Fetcher);
        Services.Setup.EnsureSeeded("テスト");

        // NVD の間隔待ち・やり直し待ちはテストでは待たない
        Services.Environment.Data.Delay = (_, _) => Task.CompletedTask;
    }

    public string ConnectionString { get; }
    internal FakeWebFetcher Fetcher { get; }
    public AppServices Services { get; }

    private static void Execute(string connectionString, string sql)
    {
        using var connection = new SqlConnection(connectionString);
        connection.Open();

        // テストの準備用。SQL はこのクラスの定数とリポジトリ内のスクリプトだけで、外部入力は入らない
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.CommandTimeout = 120;
        command.ExecuteNonQuery();
    }

    public void Dispose()
    {
        SqlConnection.ClearAllPools();
    }
}

[CollectionDefinition("Database")]
public sealed class DatabaseCollection : ICollectionFixture<DatabaseFixture>
{
}
