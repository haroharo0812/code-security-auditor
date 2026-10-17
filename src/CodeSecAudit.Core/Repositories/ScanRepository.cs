using System.Data;
using System.Text.Json;
using CodeSecAudit.Core.Data;
using CodeSecAudit.Core.Models;
using Microsoft.Data.SqlClient;

namespace CodeSecAudit.Core.Repositories;

/// <summary>検証の実行結果（t_scan / t_finding / t_artifact / t_dependency / t_report）と例外（t_suppression）。</summary>
public sealed class ScanRepository
{
    private readonly SqlDatabase _db;

    public ScanRepository(SqlDatabase db)
    {
        _db = db;
    }

    private const string ScanColumns = """
        scan_id, target_path, target_name, started_at, finished_at, file_count, line_count, rule_count, rule_set_hash,
        trend_basis_at, build_check, binary_check, dependency_check, build_summary, binary_summary, dependency_summary,
        verdict, verdict_reason, critical_count, high_count, medium_count, low_count, info_count, exception_count,
        tool_version, operator_name, artifact_manifest_hash, environment_check, environment_summary
        """;

    /// <summary>検証 1 回分をまとめて保存し、採番した scan_id を返す。</summary>
    public int SaveScan(ScanRun scan, IReadOnlyList<Finding> findings, IReadOnlyList<ArtifactInfo> artifacts,
        IReadOnlyList<DependencyInfo> dependencies, string ruleSnapshot, string buildLog, string manifestHash, string environmentJson = "")
    {
        return _db.RunInTransaction((connection, transaction) =>
        {
            var scanId = SqlDatabase.ExecuteScalar<int>(connection, transaction, """
                INSERT INTO dbo.t_scan
                    (target_path, target_name, started_at, finished_at, file_count, line_count, rule_count, rule_set_hash, rule_snapshot,
                     trend_basis_at, build_check, binary_check, dependency_check, build_summary, binary_summary, dependency_summary,
                     build_log, artifact_manifest_hash, verdict, verdict_reason, critical_count, high_count, medium_count, low_count,
                     info_count, exception_count, tool_version, operator_name, environment_check, environment_summary, environment_json)
                OUTPUT INSERTED.scan_id
                VALUES
                    (@targetPath, @targetName, @startedAt, @finishedAt, @fileCount, @lineCount, @ruleCount, @ruleSetHash, @ruleSnapshot,
                     @trendBasisAt, @buildCheck, @binaryCheck, @dependencyCheck, @buildSummary, @binarySummary, @dependencySummary,
                     @buildLog, @manifestHash, @verdict, @verdictReason, @critical, @high, @medium, @low,
                     @info, @exceptions, @toolVersion, @operatorName, @environmentCheck, @environmentSummary, @environmentJson);
                """, new
            {
                targetPath = scan.TargetPath,
                targetName = scan.TargetName,
                startedAt = scan.StartedAt,
                finishedAt = scan.FinishedAt,
                fileCount = scan.FileCount,
                lineCount = scan.LineCount,
                ruleCount = scan.RuleCount,
                ruleSetHash = scan.RuleSetHash,
                ruleSnapshot,
                trendBasisAt = scan.TrendBasisAt,
                buildCheck = (byte)scan.BuildCheck,
                binaryCheck = (byte)scan.BinaryCheck,
                dependencyCheck = (byte)scan.DependencyCheck,
                buildSummary = scan.BuildSummary,
                binarySummary = scan.BinarySummary,
                dependencySummary = scan.DependencySummary,
                buildLog,
                manifestHash,
                verdict = (byte)scan.Verdict,
                verdictReason = scan.VerdictReason,
                critical = scan.CriticalCount,
                high = scan.HighCount,
                medium = scan.MediumCount,
                low = scan.LowCount,
                info = scan.InfoCount,
                exceptions = scan.ExceptionCount,
                toolVersion = scan.ToolVersion,
                operatorName = scan.Operator,
                environmentCheck = (byte)scan.EnvironmentCheck,
                environmentSummary = scan.EnvironmentSummary,
                environmentJson,
            });

            BulkInsertFindings(connection, transaction, scanId, findings);
            BulkInsertArtifacts(connection, transaction, scanId, artifacts);
            BulkInsertDependencies(connection, transaction, scanId, dependencies);
            scan.ScanId = scanId;
            return scanId;
        });
    }

    private static void BulkInsertFindings(SqlConnection connection, SqlTransaction transaction, int scanId, IReadOnlyList<Finding> findings)
    {
        using var table = new DataTable();
        table.Columns.Add("scan_id", typeof(int));
        table.Columns.Add("rule_id", typeof(string));
        table.Columns.Add("title", typeof(string));
        table.Columns.Add("severity", typeof(byte));
        table.Columns.Add("source", typeof(byte));
        table.Columns.Add("file_path", typeof(string));
        table.Columns.Add("line_no", typeof(int));
        table.Columns.Add("column_no", typeof(int));
        table.Columns.Add("snippet", typeof(string));
        table.Columns.Add("message", typeof(string));
        table.Columns.Add("fingerprint", typeof(string));
        table.Columns.Add("status", typeof(byte));
        table.Columns.Add("status_reason", typeof(string));
        table.Columns.Add("status_by", typeof(string));
        table.Columns.Add("is_new", typeof(bool));
        foreach (var f in findings)
        {
            table.Rows.Add(scanId, f.RuleId, Cut(f.Title, 200), (byte)f.Severity, (byte)f.Source, Cut(f.FilePath, 1000), f.Line, f.Column,
                Cut(f.Snippet, 1000), f.Message, f.Fingerprint, (byte)f.Status, Cut(f.StatusReason, 1000), Cut(f.StatusBy, 200), f.IsNew);
        }

        Bulk(connection, transaction, "dbo.t_finding", table);
    }

    private static void BulkInsertArtifacts(SqlConnection connection, SqlTransaction transaction, int scanId, IReadOnlyList<ArtifactInfo> artifacts)
    {
        using var table = new DataTable();
        table.Columns.Add("scan_id", typeof(int));
        table.Columns.Add("relative_path", typeof(string));
        table.Columns.Add("size_bytes", typeof(long));
        table.Columns.Add("sha256", typeof(string));
        table.Columns.Add("file_version", typeof(string));
        table.Columns.Add("is_own", typeof(bool));
        table.Columns.Add("has_signature", typeof(bool));
        table.Columns.Add("is_debug", typeof(bool));
        table.Columns.Add("target_framework", typeof(string));
        foreach (var a in artifacts)
        {
            table.Rows.Add(scanId, Cut(a.RelativePath, 1000), a.Size, a.Sha256, Cut(a.FileVersion, 100), a.IsOwnAssembly, a.HasSignature,
                a.IsDebugBuild, Cut(a.TargetFramework, 200));
        }

        Bulk(connection, transaction, "dbo.t_artifact", table);
    }

    private static void BulkInsertDependencies(SqlConnection connection, SqlTransaction transaction, int scanId, IReadOnlyList<DependencyInfo> dependencies)
    {
        using var table = new DataTable();
        table.Columns.Add("scan_id", typeof(int));
        table.Columns.Add("package_id", typeof(string));
        table.Columns.Add("version", typeof(string));
        table.Columns.Add("is_direct", typeof(bool));
        table.Columns.Add("declared_in", typeof(string));
        table.Columns.Add("max_severity", typeof(byte));
        table.Columns.Add("advisories", typeof(string));
        table.Columns.Add("is_deprecated", typeof(bool));
        table.Columns.Add("note", typeof(string));
        foreach (var d in dependencies)
        {
            var advisories = d.Advisories.Count == 0 ? string.Empty : JsonSerializer.Serialize(d.Advisories);
            table.Rows.Add(scanId, Cut(d.PackageId, 200), Cut(d.Version, 100), d.IsDirect, Cut(d.DeclaredIn, 1000),
                (byte)(d.Advisories.Count == 0 ? 0 : (int)d.MaxSeverity), advisories, d.IsDeprecated, Cut(d.DeprecationNote, 1000));
        }

        Bulk(connection, transaction, "dbo.t_dependency", table);
    }

    private static void Bulk(SqlConnection connection, SqlTransaction transaction, string destination, DataTable table)
    {
        if (table.Rows.Count == 0)
        {
            return;
        }

        using var bulk = new SqlBulkCopy(connection, SqlBulkCopyOptions.Default, transaction)
        {
            DestinationTableName = destination,
            BatchSize = 5000,
        };
        foreach (DataColumn column in table.Columns)
        {
            bulk.ColumnMappings.Add(column.ColumnName, column.ColumnName);
        }

        bulk.WriteToServer(table);
    }

    public List<ScanRun> ListScans(int top = 300) =>
        _db.Query($"SELECT TOP (@top) {ScanColumns} FROM dbo.t_scan ORDER BY scan_id DESC", MapScan, new { top });

    public ScanRun? GetScan(int scanId) =>
        _db.QuerySingle($"SELECT {ScanColumns} FROM dbo.t_scan WHERE scan_id = @scanId", MapScan, new { scanId });

    /// <summary>同じ対象の 1 つ前の検証（新規の指摘・解消した指摘の比較に使う）。</summary>
    public ScanRun? GetPreviousScan(string targetName, int beforeScanId) =>
        _db.QuerySingle($"""
            SELECT TOP (1) {ScanColumns} FROM dbo.t_scan
            WHERE target_name = @targetName AND scan_id < @beforeScanId ORDER BY scan_id DESC
            """, MapScan, new { targetName, beforeScanId });

    public string GetBuildLog(int scanId) =>
        _db.ExecuteScalar<string>("SELECT build_log FROM dbo.t_scan WHERE scan_id = @scanId", new { scanId }) ?? string.Empty;

    public string GetRuleSnapshot(int scanId) =>
        _db.ExecuteScalar<string>("SELECT rule_snapshot FROM dbo.t_scan WHERE scan_id = @scanId", new { scanId }) ?? string.Empty;

    /// <summary>検証時点の稼働環境（JSON）。</summary>
    public string GetEnvironmentJson(int scanId) =>
        _db.ExecuteScalar<string>("SELECT environment_json FROM dbo.t_scan WHERE scan_id = @scanId", new { scanId }) ?? string.Empty;

    public string GetManifestHash(int scanId) =>
        _db.ExecuteScalar<string>("SELECT artifact_manifest_hash FROM dbo.t_scan WHERE scan_id = @scanId", new { scanId }) ?? string.Empty;

    public List<Finding> ListFindings(int scanId) =>
        _db.Query("""
            SELECT finding_id, scan_id, rule_id, title, severity, source, file_path, line_no, column_no, snippet, message,
                   fingerprint, status, status_reason, status_by, is_new
            FROM dbo.t_finding WHERE scan_id = @scanId
            ORDER BY severity DESC, rule_id, file_path, line_no
            """, r => new Finding
        {
            FindingId = SqlDatabase.GetInt64(r, "finding_id"),
            ScanId = SqlDatabase.GetInt32(r, "scan_id"),
            RuleId = SqlDatabase.GetString(r, "rule_id"),
            Title = SqlDatabase.GetString(r, "title"),
            Severity = (Severity)r.GetByte(r.GetOrdinal("severity")),
            Source = (FindingSource)r.GetByte(r.GetOrdinal("source")),
            FilePath = SqlDatabase.GetString(r, "file_path"),
            Line = SqlDatabase.GetInt32(r, "line_no"),
            Column = SqlDatabase.GetInt32(r, "column_no"),
            Snippet = SqlDatabase.GetString(r, "snippet"),
            Message = SqlDatabase.GetString(r, "message"),
            Fingerprint = SqlDatabase.GetString(r, "fingerprint"),
            Status = (FindingStatus)r.GetByte(r.GetOrdinal("status")),
            StatusReason = SqlDatabase.GetString(r, "status_reason"),
            StatusBy = SqlDatabase.GetString(r, "status_by"),
            IsNew = SqlDatabase.GetBoolean(r, "is_new"),
        }, new { scanId });

    public List<ArtifactInfo> ListArtifacts(int scanId) =>
        _db.Query("""
            SELECT relative_path, size_bytes, sha256, file_version, is_own, has_signature, is_debug, target_framework
            FROM dbo.t_artifact WHERE scan_id = @scanId ORDER BY is_own DESC, relative_path
            """, r => new ArtifactInfo
        {
            RelativePath = SqlDatabase.GetString(r, "relative_path"),
            Size = SqlDatabase.GetInt64(r, "size_bytes"),
            Sha256 = SqlDatabase.GetString(r, "sha256"),
            FileVersion = SqlDatabase.GetString(r, "file_version"),
            IsOwnAssembly = SqlDatabase.GetBoolean(r, "is_own"),
            HasSignature = SqlDatabase.GetBoolean(r, "has_signature"),
            IsDebugBuild = SqlDatabase.GetBoolean(r, "is_debug"),
            TargetFramework = SqlDatabase.GetString(r, "target_framework"),
        }, new { scanId });

    public List<DependencyInfo> ListDependencies(int scanId) =>
        _db.Query("""
            SELECT package_id, version, is_direct, declared_in, advisories, is_deprecated, note
            FROM dbo.t_dependency WHERE scan_id = @scanId ORDER BY max_severity DESC, is_direct DESC, package_id
            """, r =>
        {
            var info = new DependencyInfo
            {
                PackageId = SqlDatabase.GetString(r, "package_id"),
                Version = SqlDatabase.GetString(r, "version"),
                IsDirect = SqlDatabase.GetBoolean(r, "is_direct"),
                DeclaredIn = SqlDatabase.GetString(r, "declared_in"),
                IsDeprecated = SqlDatabase.GetBoolean(r, "is_deprecated"),
                DeprecationNote = SqlDatabase.GetString(r, "note"),
            };
            var json = SqlDatabase.GetString(r, "advisories");
            if (json.Length > 0)
            {
                info.Advisories.AddRange(JsonSerializer.Deserialize<List<Advisory>>(json) ?? new List<Advisory>());
            }

            return info;
        }, new { scanId });

    /// <summary>指摘の扱いを変え、検証全体の件数と判定を書き直す（例外の登録・取り消しのたびに呼ぶ）。</summary>
    public void UpdateFindingStatus(long findingId, FindingStatus status, string reason, string by) =>
        _db.Execute("""
            UPDATE dbo.t_finding SET status = @status, status_reason = @reason, status_by = @by WHERE finding_id = @findingId
            """, new { findingId, status = (byte)status, reason, by });

    public void UpdateScanVerdict(ScanRun scan) =>
        _db.Execute("""
            UPDATE dbo.t_scan SET verdict = @verdict, verdict_reason = @reason, critical_count = @critical, high_count = @high,
                medium_count = @medium, low_count = @low, info_count = @info, exception_count = @exceptions
            WHERE scan_id = @scanId
            """, new
        {
            scanId = scan.ScanId,
            verdict = (byte)scan.Verdict,
            reason = scan.VerdictReason,
            critical = scan.CriticalCount,
            high = scan.HighCount,
            medium = scan.MediumCount,
            low = scan.LowCount,
            info = scan.InfoCount,
            exceptions = scan.ExceptionCount,
        });

    public void DeleteScan(int scanId) => _db.Execute("DELETE FROM dbo.t_scan WHERE scan_id = @scanId", new { scanId });

    /// <summary>直前の検証にあった指摘の指紋（新規かどうかの判定用）。</summary>
    public HashSet<string> GetFingerprints(int scanId) =>
        _db.Query("SELECT fingerprint FROM dbo.t_finding WHERE scan_id = @scanId", r => SqlDatabase.GetString(r, "fingerprint"), new { scanId })
            .ToHashSet(StringComparer.Ordinal);

    // ---------- 例外 ----------

    public List<Suppression> ListSuppressions(string? targetName = null) =>
        _db.Query("""
            SELECT suppression_id, target_name, rule_id, fingerprint, status, reason, approved_by, created_at, expires_at, file_path, snippet
            FROM dbo.t_suppression WHERE @targetName IS NULL OR target_name = @targetName
            ORDER BY target_name, created_at DESC
            """, r => new Suppression
        {
            SuppressionId = SqlDatabase.GetInt32(r, "suppression_id"),
            TargetName = SqlDatabase.GetString(r, "target_name"),
            RuleId = SqlDatabase.GetString(r, "rule_id"),
            Fingerprint = SqlDatabase.GetString(r, "fingerprint"),
            Status = (FindingStatus)r.GetByte(r.GetOrdinal("status")),
            Reason = SqlDatabase.GetString(r, "reason"),
            ApprovedBy = SqlDatabase.GetString(r, "approved_by"),
            CreatedAt = SqlDatabase.GetDateTime(r, "created_at"),
            ExpiresAt = r.IsDBNull(r.GetOrdinal("expires_at")) ? null : r.GetDateTime(r.GetOrdinal("expires_at")),
            FilePath = SqlDatabase.GetString(r, "file_path"),
            Snippet = SqlDatabase.GetString(r, "snippet"),
        }, new { targetName });

    public void SaveSuppression(Suppression s) =>
        _db.Execute("""
            MERGE dbo.t_suppression AS t
            USING (SELECT @targetName AS target_name, @fingerprint AS fingerprint) AS src
                ON t.target_name = src.target_name AND t.fingerprint = src.fingerprint
            WHEN MATCHED THEN UPDATE SET status = @status, reason = @reason, approved_by = @approvedBy, expires_at = @expiresAt,
                created_at = SYSDATETIME(), rule_id = @ruleId, file_path = @filePath, snippet = @snippet
            WHEN NOT MATCHED THEN INSERT (target_name, rule_id, fingerprint, status, reason, approved_by, expires_at, file_path, snippet)
                VALUES (@targetName, @ruleId, @fingerprint, @status, @reason, @approvedBy, @expiresAt, @filePath, @snippet);
            """, new
        {
            targetName = s.TargetName,
            ruleId = s.RuleId,
            fingerprint = s.Fingerprint,
            status = (byte)s.Status,
            reason = s.Reason,
            approvedBy = s.ApprovedBy,
            expiresAt = s.ExpiresAt,
            filePath = Cut(s.FilePath, 1000),
            snippet = Cut(s.Snippet, 1000),
        });

    public void DeleteSuppression(string targetName, string fingerprint) =>
        _db.Execute("DELETE FROM dbo.t_suppression WHERE target_name = @targetName AND fingerprint = @fingerprint",
            new { targetName, fingerprint });

    // ---------- レポート ----------

    public void SaveReport(int scanId, string kind, string filePath, string sha256) =>
        _db.Execute("INSERT INTO dbo.t_report (scan_id, kind, file_path, sha256) VALUES (@scanId, @kind, @filePath, @sha256)",
            new { scanId, kind, filePath, sha256 });

    public List<(DateTime CreatedAt, string Kind, string FilePath, string Sha256)> ListReports(int scanId) =>
        _db.Query("SELECT created_at, kind, file_path, sha256 FROM dbo.t_report WHERE scan_id = @scanId ORDER BY report_id DESC",
            r => (SqlDatabase.GetDateTime(r, "created_at"), SqlDatabase.GetString(r, "kind"), SqlDatabase.GetString(r, "file_path"),
                SqlDatabase.GetString(r, "sha256")), new { scanId });

    private static ScanRun MapScan(SqlDataReader r) => new()
    {
        ScanId = SqlDatabase.GetInt32(r, "scan_id"),
        TargetPath = SqlDatabase.GetString(r, "target_path"),
        TargetName = SqlDatabase.GetString(r, "target_name"),
        StartedAt = SqlDatabase.GetDateTime(r, "started_at"),
        FinishedAt = r.IsDBNull(r.GetOrdinal("finished_at")) ? null : r.GetDateTime(r.GetOrdinal("finished_at")),
        FileCount = SqlDatabase.GetInt32(r, "file_count"),
        LineCount = SqlDatabase.GetInt32(r, "line_count"),
        RuleCount = SqlDatabase.GetInt32(r, "rule_count"),
        RuleSetHash = SqlDatabase.GetString(r, "rule_set_hash"),
        TrendBasisAt = r.IsDBNull(r.GetOrdinal("trend_basis_at")) ? null : r.GetDateTime(r.GetOrdinal("trend_basis_at")),
        BuildCheck = (CheckState)r.GetByte(r.GetOrdinal("build_check")),
        BinaryCheck = (CheckState)r.GetByte(r.GetOrdinal("binary_check")),
        DependencyCheck = (CheckState)r.GetByte(r.GetOrdinal("dependency_check")),
        BuildSummary = SqlDatabase.GetString(r, "build_summary"),
        BinarySummary = SqlDatabase.GetString(r, "binary_summary"),
        DependencySummary = SqlDatabase.GetString(r, "dependency_summary"),
        Verdict = (Verdict)r.GetByte(r.GetOrdinal("verdict")),
        VerdictReason = SqlDatabase.GetString(r, "verdict_reason"),
        CriticalCount = SqlDatabase.GetInt32(r, "critical_count"),
        HighCount = SqlDatabase.GetInt32(r, "high_count"),
        MediumCount = SqlDatabase.GetInt32(r, "medium_count"),
        LowCount = SqlDatabase.GetInt32(r, "low_count"),
        InfoCount = SqlDatabase.GetInt32(r, "info_count"),
        ExceptionCount = SqlDatabase.GetInt32(r, "exception_count"),
        ToolVersion = SqlDatabase.GetString(r, "tool_version"),
        Operator = SqlDatabase.GetString(r, "operator_name"),
        EnvironmentCheck = (CheckState)r.GetByte(r.GetOrdinal("environment_check")),
        EnvironmentSummary = SqlDatabase.GetString(r, "environment_summary"),
    };

    private static string Cut(string? value, int length) =>
        string.IsNullOrEmpty(value) ? string.Empty : value.Length <= length ? value : value[..length];
}
