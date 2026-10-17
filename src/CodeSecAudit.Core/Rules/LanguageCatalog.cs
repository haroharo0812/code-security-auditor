namespace CodeSecAudit.Core.Rules;

/// <summary>対応している言語・SQL 方言 1 つ。</summary>
/// <param name="Code">識別子（m_setting の language.reviewed.{Code} に「確認済みの版」を保存する）。</param>
/// <param name="Name">表示名。</param>
/// <param name="What">このツールで何を検査しているか。</param>
/// <param name="ReviewedVersion">同梱のルール・解析器を確認した版（この版までの文法・機能を前提にしている）。</param>
/// <param name="SpecSource">最新の版を知る取得元（トレンドの取得元のコード）。</param>
/// <param name="LifecycleProduct">SQL 方言の場合、版を追う製品コード（m_platform_product）。</param>
/// <param name="ReferenceUrl">言語仕様の公式ページ。</param>
public sealed record SupportedLanguage(string Code, string Name, string What, string ReviewedVersion, string SpecSource, string LifecycleProduct, string ReferenceUrl);

/// <summary>
/// 対応している言語と、同梱のルールを確認した版。
/// 取得元から新しい版が見つかると「言語仕様の確認」の見直し案が出る。人が確認して反映すると、
/// 確認済みの版（m_setting）が新しい版に上がり、同じ案は出なくなる。
/// </summary>
public static class LanguageCatalog
{
    public static IReadOnlyList<SupportedLanguage> Languages { get; } = new List<SupportedLanguage>
    {
        new("csharp", "C#", "ソースコード（コメント・文字列・補間・生文字列を見分けて解析）とビルド時の解析", "14.0", "csharp-language", string.Empty,
            "https://learn.microsoft.com/dotnet/csharp/language-reference/"),
        new("dotnet-api", ".NET の API（廃止 API）", "セキュリティ上の理由で廃止された API（SYSLIB）の使用", string.Empty, "dotnet-obsoletions", string.Empty,
            "https://learn.microsoft.com/dotnet/fundamentals/syslib-diagnostics/obsoletions-overview"),
        new("tsql", "T-SQL（SQL Server）", "SQL スクリプトの危険な機能・権限・動的 SQL、接続文字列", "17.0", "product-lifecycle", "mssqlserver",
            "https://learn.microsoft.com/sql/t-sql/language-reference"),
        new("plsql", "PL/SQL（Oracle Database）", "EXECUTE IMMEDIATE の連結・PUBLIC への権限・UTL_* など", "23", "product-lifecycle", "oracle-database",
            "https://docs.oracle.com/en/database/oracle/oracle-database/"),
        new("plpgsql", "SQL / PL/pgSQL（PostgreSQL）", "EXECUTE の連結・COPY PROGRAM・SUPERUSER・SECURITY DEFINER・pg_hba.conf など", "18", "product-lifecycle", "postgresql",
            "https://www.postgresql.org/docs/current/"),
        new("mysql", "SQL（MySQL）", "PREPARE の連結・LOAD DATA LOCAL・INTO OUTFILE・権限・my.cnf など", "8.4", "product-lifecycle", "mysql",
            "https://dev.mysql.com/doc/"),
        new("mariadb", "SQL（MariaDB）", "MySQL と同じ観点（MariaDB 固有の設定を含む）", "11.4", "product-lifecycle", "mariadb",
            "https://mariadb.com/kb/en/documentation/"),
        new("sqlite", "SQL（SQLite）", "拡張機能の読み込み・ATTACH・暗号化の有無", "3.54", "product-lifecycle", "sqlite",
            "https://www.sqlite.org/lang.html"),
        new("db2", "SQL / SQL PL（IBM Db2）", "EXECUTE IMMEDIATE / PREPARE の連結・管理権限の付与", "12.1", "product-lifecycle", "ibm-db2",
            "https://www.ibm.com/docs/en/db2"),
        new("config", "設定ファイル", "App.config / appsettings.json / Settings / pg_hba.conf / postgresql.conf / my.cnf / sqlnet.ora / mssql.conf / Docker", string.Empty, string.Empty, string.Empty,
            "https://learn.microsoft.com/dotnet/core/extensions/configuration"),
    };

    public static string SettingKey(string code) => $"language.reviewed.{code}";
}
