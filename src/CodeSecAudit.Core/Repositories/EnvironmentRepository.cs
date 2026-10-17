using System.Data;
using System.Text.Json;
using CodeSecAudit.Core.Data;
using CodeSecAudit.Core.Models;
using Microsoft.Data.SqlClient;

namespace CodeSecAudit.Core.Repositories;

/// <summary>稼働環境（製品・サポート期限・CVE・KEV・対象ごとの環境・確認ポイント）。</summary>
public sealed class EnvironmentRepository
{
    private readonly SqlDatabase _db;

    public EnvironmentRepository(SqlDatabase db)
    {
        _db = db;
    }

    // ---------- 製品 ----------

    public List<PlatformProduct> ListProducts() =>
        _db.Query("""
            SELECT code, name, category, lifecycle_slug, cpe_match, cve_window_days, cve_enabled, checkpoint_scope, sort_order
            FROM dbo.m_platform_product ORDER BY sort_order, code
            """, r => new PlatformProduct
        {
            Code = SqlDatabase.GetString(r, "code"),
            Name = SqlDatabase.GetString(r, "name"),
            Category = Enum.TryParse<ProductCategory>(SqlDatabase.GetString(r, "category"), out var c) ? c : ProductCategory.Database,
            LifecycleSlug = SqlDatabase.GetString(r, "lifecycle_slug"),
            CpeMatch = SqlDatabase.GetString(r, "cpe_match"),
            CveWindowDays = SqlDatabase.GetInt32(r, "cve_window_days"),
            CveEnabled = SqlDatabase.GetBoolean(r, "cve_enabled"),
            CheckpointScope = SqlDatabase.GetString(r, "checkpoint_scope"),
            SortOrder = SqlDatabase.GetInt32(r, "sort_order"),
        });

    public void SaveProduct(PlatformProduct p) =>
        _db.Execute("""
            MERGE dbo.m_platform_product AS t
            USING (SELECT @code AS code) AS s ON t.code = s.code
            WHEN MATCHED THEN UPDATE SET name = @name, category = @category, lifecycle_slug = @slug, cpe_match = @cpe,
                cve_window_days = @window, cve_enabled = @enabled, checkpoint_scope = @scope, sort_order = @sort
            WHEN NOT MATCHED THEN INSERT (code, name, category, lifecycle_slug, cpe_match, cve_window_days, cve_enabled, checkpoint_scope, sort_order)
                VALUES (@code, @name, @category, @slug, @cpe, @window, @enabled, @scope, @sort);
            """, new
        {
            code = p.Code,
            name = p.Name,
            category = p.Category.ToString(),
            slug = p.LifecycleSlug,
            cpe = p.CpeMatch,
            window = p.CveWindowDays,
            enabled = p.CveEnabled,
            scope = p.CheckpointScope,
            sort = p.SortOrder,
        });

    public void SetCveEnabled(string code, bool enabled) =>
        _db.Execute("UPDATE dbo.m_platform_product SET cve_enabled = @enabled WHERE code = @code", new { code, enabled });

    public int CountProducts() => _db.ExecuteScalar<int>("SELECT COUNT(*) FROM dbo.m_platform_product");

    // ---------- サポート期限 ----------

    public void ReplaceLifecycle(string productCode, IReadOnlyList<LifecycleCycle> cycles, DateTime fetchedAt)
    {
        _db.RunInTransaction((connection, transaction) =>
        {
            SqlDatabase.Execute(connection, transaction, "DELETE FROM dbo.t_lifecycle WHERE product_code = @productCode", new { productCode });
            foreach (var c in cycles.DistinctBy(c => c.Cycle, StringComparer.OrdinalIgnoreCase))
            {
                SqlDatabase.Execute(connection, transaction, """
                    INSERT INTO dbo.t_lifecycle (product_code, cycle, release_date, eol_date, eol_reached, extended_eol, latest, latest_gdr, lts, fetched_at)
                    VALUES (@productCode, @cycle, @release, @eol, @reached, @extended, @latest, @latestGdr, @lts, @fetchedAt);
                    """, new
                {
                    productCode,
                    cycle = Cut(c.Cycle, 50),
                    release = c.ReleaseDate,
                    eol = c.EolDate,
                    reached = c.EolReached,
                    extended = c.ExtendedEolDate,
                    latest = Cut(c.Latest, 100),
                    latestGdr = Cut(c.LatestGdr, 100),
                    lts = c.Lts,
                    fetchedAt,
                });
            }

            return 0;
        });
    }

    public List<LifecycleCycle> ListLifecycle(string? productCode = null) =>
        _db.Query("""
            SELECT product_code, cycle, release_date, eol_date, eol_reached, extended_eol, latest, latest_gdr, lts FROM dbo.t_lifecycle
            WHERE @productCode IS NULL OR product_code = @productCode
            ORDER BY product_code, release_date DESC, cycle DESC
            """, r => new LifecycleCycle
        {
            ProductCode = SqlDatabase.GetString(r, "product_code"),
            Cycle = SqlDatabase.GetString(r, "cycle"),
            ReleaseDate = NullableDate(r, "release_date"),
            EolDate = NullableDate(r, "eol_date"),
            EolReached = SqlDatabase.GetBoolean(r, "eol_reached"),
            ExtendedEolDate = NullableDate(r, "extended_eol"),
            Latest = SqlDatabase.GetString(r, "latest"),
            LatestGdr = SqlDatabase.GetString(r, "latest_gdr"),
            Lts = SqlDatabase.GetBoolean(r, "lts"),
        }, new { productCode });

    // ---------- CVE ----------

    /// <summary>CVE をまとめて入れる（同じ製品・同じ CVE は置き換える）。件数が多いので一時表と MERGE で行う。</summary>
    public void UpsertCves(string productCode, IReadOnlyList<CveRecord> cves)
    {
        if (cves.Count == 0)
        {
            return;
        }

        using var table = new DataTable();
        table.Columns.Add("product_code", typeof(string));
        table.Columns.Add("cve_id", typeof(string));
        table.Columns.Add("published", typeof(DateTime));
        table.Columns.Add("last_modified", typeof(DateTime));
        table.Columns.Add("score", typeof(double));
        table.Columns.Add("severity", typeof(byte));
        table.Columns.Add("cwes", typeof(string));
        table.Columns.Add("summary", typeof(string));
        table.Columns.Add("ranges", typeof(string));
        foreach (var c in cves.DistinctBy(c => c.CveId))
        {
            table.Rows.Add(productCode, Cut(c.CveId, 30), c.Published, c.LastModified, c.Score, (byte)c.Severity, Cut(c.Cwes, 400),
                c.Summary, JsonSerializer.Serialize(c.Ranges));
        }

        _db.RunInTransaction((connection, transaction) =>
        {
            SqlDatabase.Execute(connection, transaction, "SELECT TOP (0) * INTO #cve FROM dbo.t_cve;");
            using (var bulk = new SqlBulkCopy(connection, SqlBulkCopyOptions.Default, transaction) { DestinationTableName = "#cve", BatchSize = 5000 })
            {
                foreach (DataColumn column in table.Columns)
                {
                    bulk.ColumnMappings.Add(column.ColumnName, column.ColumnName);
                }

                bulk.WriteToServer(table);
            }

            SqlDatabase.Execute(connection, transaction, """
                MERGE dbo.t_cve AS t
                USING #cve AS s ON t.product_code = s.product_code AND t.cve_id = s.cve_id
                WHEN MATCHED THEN UPDATE SET published = s.published, last_modified = s.last_modified, score = s.score,
                    severity = s.severity, cwes = s.cwes, summary = s.summary, ranges = s.ranges
                WHEN NOT MATCHED THEN INSERT (product_code, cve_id, published, last_modified, score, severity, cwes, summary, ranges)
                    VALUES (s.product_code, s.cve_id, s.published, s.last_modified, s.score, s.severity, s.cwes, s.summary, s.ranges);
                DROP TABLE #cve;
                """);
            return 0;
        });
    }

    public List<CveRecord> ListCves(string productCode) =>
        _db.Query("""
            SELECT c.product_code, c.cve_id, c.published, c.last_modified, c.score, c.severity, c.cwes, c.summary, c.ranges,
                   CASE WHEN k.cve_id IS NULL THEN 0 ELSE 1 END AS in_kev
            FROM dbo.t_cve c LEFT JOIN dbo.t_kev k ON k.cve_id = c.cve_id
            WHERE c.product_code = @productCode
            ORDER BY c.published DESC
            """, r =>
        {
            var record = new CveRecord
            {
                ProductCode = SqlDatabase.GetString(r, "product_code"),
                CveId = SqlDatabase.GetString(r, "cve_id"),
                Published = SqlDatabase.GetDateTime(r, "published"),
                LastModified = SqlDatabase.GetDateTime(r, "last_modified"),
                Score = r.GetDouble(r.GetOrdinal("score")),
                Severity = (Severity)r.GetByte(r.GetOrdinal("severity")),
                Cwes = SqlDatabase.GetString(r, "cwes"),
                Summary = SqlDatabase.GetString(r, "summary"),
                InKev = SqlDatabase.GetInt32(r, "in_kev") == 1,
            };
            var json = SqlDatabase.GetString(r, "ranges");
            if (json.Length > 0)
            {
                record.Ranges = JsonSerializer.Deserialize<List<CveRange>>(json) ?? new List<CveRange>();
            }

            return record;
        }, new { productCode });

    public void SaveCveFetchState(string productCode, bool full, DateTime fetchedAt, string status)
    {
        _db.Execute("""
            MERGE dbo.t_cve_fetch_state AS t
            USING (SELECT @productCode AS product_code) AS s ON t.product_code = s.product_code
            WHEN MATCHED THEN UPDATE SET last_fetched_at = @fetchedAt,
                full_fetched_at = CASE WHEN @full = 1 THEN @fetchedAt ELSE t.full_fetched_at END,
                last_status = @status,
                cve_count = (SELECT COUNT(*) FROM dbo.t_cve WHERE product_code = @productCode)
            WHEN NOT MATCHED THEN INSERT (product_code, full_fetched_at, last_fetched_at, last_status, cve_count)
                VALUES (@productCode, CASE WHEN @full = 1 THEN @fetchedAt END, @fetchedAt, @status,
                        (SELECT COUNT(*) FROM dbo.t_cve WHERE product_code = @productCode));
            """, new { productCode, full, fetchedAt, status = Cut(status, 1000) });
    }

    public List<(string ProductCode, DateTime? FullFetchedAt, DateTime? LastFetchedAt, string Status, int Count)> ListCveFetchStates() =>
        _db.Query("SELECT product_code, full_fetched_at, last_fetched_at, last_status, cve_count FROM dbo.t_cve_fetch_state",
            r => (SqlDatabase.GetString(r, "product_code"), NullableDateTime(r, "full_fetched_at"), NullableDateTime(r, "last_fetched_at"),
                SqlDatabase.GetString(r, "last_status"), SqlDatabase.GetInt32(r, "cve_count")));

    // ---------- KEV ----------

    public void ReplaceKev(IReadOnlyList<(string CveId, string Vendor, string Product, DateTime? DateAdded, bool Ransomware)> items)
    {
        using var table = new DataTable();
        table.Columns.Add("cve_id", typeof(string));
        table.Columns.Add("vendor_project", typeof(string));
        table.Columns.Add("product", typeof(string));
        table.Columns.Add("date_added", typeof(DateTime));
        table.Columns.Add("ransomware", typeof(bool));
        foreach (var i in items.DistinctBy(i => i.CveId))
        {
            table.Rows.Add(Cut(i.CveId, 30), Cut(i.Vendor, 200), Cut(i.Product, 200), i.DateAdded is null ? DBNull.Value : i.DateAdded.Value, i.Ransomware);
        }

        _db.RunInTransaction((connection, transaction) =>
        {
            SqlDatabase.Execute(connection, transaction, "DELETE FROM dbo.t_kev");
            using var bulk = new SqlBulkCopy(connection, SqlBulkCopyOptions.Default, transaction) { DestinationTableName = "dbo.t_kev", BatchSize = 5000 };
            foreach (DataColumn column in table.Columns)
            {
                bulk.ColumnMappings.Add(column.ColumnName, column.ColumnName);
            }

            bulk.WriteToServer(table);
            return 0;
        });
    }

    public int CountKev() => _db.ExecuteScalar<int>("SELECT COUNT(*) FROM dbo.t_kev");

    // ---------- 対象ごとの稼働環境 ----------

    public EnvironmentProfile? GetProfile(string targetName) =>
        _db.QuerySingle("SELECT target_name, items_json, updated_at, updated_by FROM dbo.t_env_profile WHERE target_name = @targetName",
            MapProfile, new { targetName });

    public List<EnvironmentProfile> ListProfiles() =>
        _db.Query("SELECT target_name, items_json, updated_at, updated_by FROM dbo.t_env_profile ORDER BY target_name", MapProfile);

    public void SaveProfile(EnvironmentProfile profile) =>
        _db.Execute("""
            MERGE dbo.t_env_profile AS t
            USING (SELECT @targetName AS target_name) AS s ON t.target_name = s.target_name
            WHEN MATCHED THEN UPDATE SET items_json = @json, updated_at = SYSDATETIME(), updated_by = @by
            WHEN NOT MATCHED THEN INSERT (target_name, items_json, updated_by) VALUES (@targetName, @json, @by);
            """, new
        {
            targetName = profile.TargetName,
            json = JsonSerializer.Serialize(profile.Items.Where(i => !string.IsNullOrWhiteSpace(i.ProductCode)).ToList()),
            by = profile.UpdatedBy,
        });

    public void DeleteProfile(string targetName) =>
        _db.Execute("DELETE FROM dbo.t_env_profile WHERE target_name = @targetName", new { targetName });

    private static EnvironmentProfile MapProfile(SqlDataReader r) => new()
    {
        TargetName = SqlDatabase.GetString(r, "target_name"),
        Items = JsonSerializer.Deserialize<List<EnvironmentItem>>(SqlDatabase.GetString(r, "items_json")) ?? new List<EnvironmentItem>(),
        UpdatedAt = SqlDatabase.GetDateTime(r, "updated_at"),
        UpdatedBy = SqlDatabase.GetString(r, "updated_by"),
    };

    // ---------- 確認ポイント ----------

    public List<Checkpoint> ListCheckpoints() =>
        _db.Query("""
            SELECT code, scope, title, description, how_to_check, expected, reference_url, severity, sort_order, enabled
            FROM dbo.m_checkpoint ORDER BY scope, sort_order, code
            """, r => new Checkpoint
        {
            Code = SqlDatabase.GetString(r, "code"),
            Scope = SqlDatabase.GetString(r, "scope"),
            Title = SqlDatabase.GetString(r, "title"),
            Description = SqlDatabase.GetString(r, "description"),
            HowToCheck = SqlDatabase.GetString(r, "how_to_check"),
            Expected = SqlDatabase.GetString(r, "expected"),
            ReferenceUrl = SqlDatabase.GetString(r, "reference_url"),
            Severity = (Severity)r.GetByte(r.GetOrdinal("severity")),
            SortOrder = SqlDatabase.GetInt32(r, "sort_order"),
            Enabled = SqlDatabase.GetBoolean(r, "enabled"),
        });

    public int CountCheckpoints() => _db.ExecuteScalar<int>("SELECT COUNT(*) FROM dbo.m_checkpoint");

    public void SaveCheckpoint(Checkpoint c) =>
        _db.Execute("""
            MERGE dbo.m_checkpoint AS t
            USING (SELECT @code AS code) AS s ON t.code = s.code
            WHEN MATCHED THEN UPDATE SET scope = @scope, title = @title, description = @description, how_to_check = @how,
                expected = @expected, reference_url = @url, severity = @severity, sort_order = @sort, enabled = @enabled
            WHEN NOT MATCHED THEN INSERT (code, scope, title, description, how_to_check, expected, reference_url, severity, sort_order, enabled)
                VALUES (@code, @scope, @title, @description, @how, @expected, @url, @severity, @sort, @enabled);
            """, new
        {
            code = c.Code,
            scope = c.Scope,
            title = c.Title,
            description = c.Description,
            how = c.HowToCheck,
            expected = c.Expected,
            url = c.ReferenceUrl,
            severity = (byte)c.Severity,
            sort = c.SortOrder,
            enabled = c.Enabled,
        });

    public List<CheckpointResult> ListCheckpointResults(string targetName) =>
        _db.Query("""
            SELECT target_name, checkpoint_code, status, note, checked_by, checked_at FROM dbo.t_checkpoint_result
            WHERE target_name = @targetName
            """, r => new CheckpointResult
        {
            TargetName = SqlDatabase.GetString(r, "target_name"),
            CheckpointCode = SqlDatabase.GetString(r, "checkpoint_code"),
            Status = (CheckpointStatus)r.GetByte(r.GetOrdinal("status")),
            Note = SqlDatabase.GetString(r, "note"),
            CheckedBy = SqlDatabase.GetString(r, "checked_by"),
            CheckedAt = NullableDateTime(r, "checked_at"),
        }, new { targetName });

    public void SaveCheckpointResult(CheckpointResult result) =>
        _db.Execute("""
            MERGE dbo.t_checkpoint_result AS t
            USING (SELECT @targetName AS target_name, @code AS checkpoint_code) AS s
                ON t.target_name = s.target_name AND t.checkpoint_code = s.checkpoint_code
            WHEN MATCHED THEN UPDATE SET status = @status, note = @note, checked_by = @by, checked_at = SYSDATETIME()
            WHEN NOT MATCHED THEN INSERT (target_name, checkpoint_code, status, note, checked_by, checked_at)
                VALUES (@targetName, @code, @status, @note, @by, SYSDATETIME());
            """, new
        {
            targetName = result.TargetName,
            code = result.CheckpointCode,
            status = (byte)result.Status,
            note = Cut(result.Note, 1000),
            by = Cut(result.CheckedBy, 200),
        });

    /// <summary>検証時点の確認ポイントの結果を写す（担保報告書はこの写しを使う）。</summary>
    public void SaveScanCheckpoints(int scanId, IReadOnlyList<(Checkpoint Checkpoint, CheckpointResult? Result)> rows) =>
        _db.RunInTransaction((connection, transaction) =>
        {
            foreach (var (checkpoint, result) in rows)
            {
                SqlDatabase.Execute(connection, transaction, """
                    INSERT INTO dbo.t_scan_checkpoint (scan_id, checkpoint_code, scope, title, severity, status, note, checked_by, checked_at)
                    VALUES (@scanId, @code, @scope, @title, @severity, @status, @note, @by, @at);
                    """, new
                {
                    scanId,
                    code = checkpoint.Code,
                    scope = checkpoint.Scope,
                    title = Cut(checkpoint.Title, 300),
                    severity = (byte)checkpoint.Severity,
                    status = (byte)(result?.Status ?? CheckpointStatus.Unchecked),
                    note = Cut(result?.Note, 1000),
                    by = Cut(result?.CheckedBy, 200),
                    at = result?.CheckedAt,
                });
            }

            return 0;
        });

    public List<(string Code, string Scope, string Title, Severity Severity, CheckpointStatus Status, string Note, string CheckedBy, DateTime? CheckedAt)> ListScanCheckpoints(int scanId) =>
        _db.Query("""
            SELECT checkpoint_code, scope, title, severity, status, note, checked_by, checked_at FROM dbo.t_scan_checkpoint
            WHERE scan_id = @scanId ORDER BY scope, checkpoint_code
            """, r => (SqlDatabase.GetString(r, "checkpoint_code"), SqlDatabase.GetString(r, "scope"), SqlDatabase.GetString(r, "title"),
            (Severity)r.GetByte(r.GetOrdinal("severity")), (CheckpointStatus)r.GetByte(r.GetOrdinal("status")), SqlDatabase.GetString(r, "note"),
            SqlDatabase.GetString(r, "checked_by"), NullableDateTime(r, "checked_at")), new { scanId });

    private static DateTime? NullableDate(SqlDataReader r, string column)
    {
        var i = r.GetOrdinal(column);
        return r.IsDBNull(i) ? null : r.GetDateTime(i);
    }

    private static DateTime? NullableDateTime(SqlDataReader r, string column) => NullableDate(r, column);

    private static string Cut(string? value, int length) =>
        string.IsNullOrEmpty(value) ? string.Empty : value.Length <= length ? value : value[..length];
}
