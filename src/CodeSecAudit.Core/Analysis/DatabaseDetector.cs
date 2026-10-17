using System.Text.RegularExpressions;
using CodeSecAudit.Core.Models;

namespace CodeSecAudit.Core.Analysis;

/// <summary>
/// ソースから「どのデータベース製品を使っているか」を見つける。稼働環境の登録の手がかりにする。
/// ・参照しているデータプロバイダーのパッケージ（Npgsql → PostgreSQL など）
/// ・接続文字列の書き方（Data Source=…;DBA Privilege= → Oracle など）
/// ・コンテナーのイメージ名とタグ（postgres:16 → PostgreSQL 16）
/// </summary>
public static partial class DatabaseDetector
{
    /// <summary>パッケージ ID（前方一致）→ 製品コード。</summary>
    public static readonly (string Prefix, string Product)[] Packages =
    {
        ("Microsoft.Data.SqlClient", "mssqlserver"),
        ("System.Data.SqlClient", "mssqlserver"),
        ("Microsoft.EntityFrameworkCore.SqlServer", "mssqlserver"),
        ("Npgsql", "postgresql"),
        ("MySqlConnector", "mysql"),
        ("MySql.Data", "mysql"),
        ("MySql.EntityFrameworkCore", "mysql"),
        ("Pomelo.EntityFrameworkCore.MySql", "mysql"),
        ("Oracle.ManagedDataAccess", "oracle-database"),
        ("Oracle.EntityFrameworkCore", "oracle-database"),
        ("Oracle.DataAccess", "oracle-database"),
        ("Microsoft.Data.Sqlite", "sqlite"),
        ("System.Data.SQLite", "sqlite"),
        ("Microsoft.EntityFrameworkCore.Sqlite", "sqlite"),
        ("IBM.Data.Db2", "ibm-db2"),
        ("IBM.Data.DB2", "ibm-db2"),
        ("Net.IBM.Data.Db2", "ibm-db2"),
        ("IBM.EntityFrameworkCore", "ibm-db2"),
    };

    /// <summary>コンテナーのイメージ名 → 製品コード（タグの数字をバージョンとして読む）。</summary>
    private static readonly (Regex Image, string Product)[] Images =
    {
        (new Regex(@"(?<![\w/.-])(?:docker\.io/)?(?:library/)?postgres(?:ql)?:(?<tag>[\w.-]+)", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1)), "postgresql"),
        (new Regex(@"(?<![\w/.-])(?:docker\.io/)?(?:library/)?mysql:(?<tag>[\w.-]+)", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1)), "mysql"),
        (new Regex(@"(?<![\w/.-])(?:docker\.io/)?(?:library/)?mariadb:(?<tag>[\w.-]+)", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1)), "mariadb"),
        (new Regex(@"mcr\.microsoft\.com/mssql/server:(?<tag>[\w.-]+)", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1)), "mssqlserver"),
        (new Regex(@"(?:gvenzl/oracle-(?:free|xe)|container-registry\.oracle\.com/database/(?:free|enterprise|express)):(?<tag>[\w.-]+)", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1)), "oracle-database"),
        (new Regex(@"(?:icr\.io/db2_community/db2|ibmcom/db2):?(?<tag>[\w.-]*)", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1)), "ibm-db2"),
    };

    [GeneratedRegex(@"(?i)\bDBA\s+Privilege\s*=|\(DESCRIPTION\s*=|\bDATA\s+SOURCE\s*=\s*\(\s*DESCRIPTION", RegexOptions.CultureInvariant)]
    private static partial Regex OracleConnection();

    [GeneratedRegex(@"(?i)\bHost\s*=\s*[^;""]+;[^""]*\b(?:Username|User\s*Id)\s*=[^""]*\bSSL\s*Mode\s*=", RegexOptions.CultureInvariant)]
    private static partial Regex PostgresConnection();

    [GeneratedRegex(@"(?i)\bData\s+Source\s*=\s*[^;""]+\.(?:db|sqlite3?)\b", RegexOptions.CultureInvariant)]
    private static partial Regex SqliteConnection();

    [GeneratedRegex(@"(?i)\bCOMPATIBILITY_LEVEL\s*=\s*(?<level>\d{2,3})", RegexOptions.CultureInvariant)]
    private static partial Regex SqlServerCompatibility();

    public static List<DetectedDatabase> Detect(IEnumerable<SourceFile> files)
    {
        var found = new List<DetectedDatabase>();
        foreach (var file in files)
        {
            var name = Path.GetFileName(file.RelativePath);
            if (file.Kind == SourceKind.Project || name.Equals("packages.config", StringComparison.OrdinalIgnoreCase)
                || name.Equals("Directory.Packages.props", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var (prefix, product) in Packages)
                {
                    var match = Regex.Match(file.Text, "(?:Include|id)\\s*=\\s*\"" + Regex.Escape(prefix) + "[\\w.]*\"(?:[^>]*?Version\\s*=\\s*\"(?<v>[^\"]+)\")?",
                        RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));
                    if (match.Success)
                    {
                        found.Add(new DetectedDatabase(product, $"{file.RelativePath} で {prefix} を参照", string.Empty));
                    }
                }
            }

            if (file.Kind == SourceKind.Config || name.StartsWith("Dockerfile", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var (image, product) in Images)
                {
                    foreach (Match match in image.Matches(file.Text))
                    {
                        var tag = match.Groups["tag"].Value;
                        found.Add(new DetectedDatabase(product, $"{file.RelativePath} でコンテナーのイメージ {match.Value} を使用", VersionFromTag(tag)));
                    }
                }
            }

            if (file.Kind is SourceKind.CSharp or SourceKind.Config)
            {
                if (OracleConnection().IsMatch(file.Text))
                {
                    found.Add(new DetectedDatabase("oracle-database", $"{file.RelativePath} に Oracle の接続文字列", string.Empty));
                }

                if (PostgresConnection().IsMatch(file.Text))
                {
                    found.Add(new DetectedDatabase("postgresql", $"{file.RelativePath} に PostgreSQL の接続文字列", string.Empty));
                }

                if (SqliteConnection().IsMatch(file.Text))
                {
                    found.Add(new DetectedDatabase("sqlite", $"{file.RelativePath} に SQLite のデータベースファイル", string.Empty));
                }
            }

            if (file.Kind == SourceKind.Sql)
            {
                var level = SqlServerCompatibility().Match(file.Text);
                if (level.Success)
                {
                    found.Add(new DetectedDatabase("mssqlserver", $"{file.RelativePath} に互換性レベル {level.Groups["level"].Value}",
                        CompatibilityToCycle(level.Groups["level"].Value)));
                }
            }
        }

        // 同じ製品は 1 行にまとめ、バージョンが分かっているものを優先する
        return found
            .GroupBy(d => d.ProductCode)
            .Select(g =>
            {
                var withVersion = g.FirstOrDefault(d => d.Version.Length > 0);
                var evidence = string.Join(" / ", g.Select(d => d.Evidence).Distinct().Take(3));
                return new DetectedDatabase(g.Key, evidence, withVersion?.Version ?? string.Empty);
            })
            .OrderBy(d => d.ProductCode, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>"16.4-bookworm" → "16.4"、"2022-latest" → "2022"、"latest" → ""。</summary>
    internal static string VersionFromTag(string tag)
    {
        var match = Regex.Match(tag, @"^\d+(?:\.\d+)*", RegexOptions.None, TimeSpan.FromSeconds(1));
        return match.Success ? match.Value : string.Empty;
    }

    /// <summary>SQL Server の互換性レベル → 製品のサイクル（160 → 2022 など）。</summary>
    internal static string CompatibilityToCycle(string level) => level switch
    {
        "170" => "2025",
        "160" => "2022",
        "150" => "2019",
        "140" => "2017",
        "130" => "2016",
        "120" => "2014",
        "110" => "2012",
        _ => string.Empty,
    };
}
