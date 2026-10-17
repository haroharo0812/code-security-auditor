using System.Data;
using CodeSecAudit.Core.Data;
using CodeSecAudit.Core.Dependencies;
using CodeSecAudit.Core.Models;
using Microsoft.Data.SqlClient;

namespace CodeSecAudit.Core.Repositories;

/// <summary>トレンドの取得元・取得結果（傾向）・見直し案・脆弱性フィード。</summary>
public sealed class TrendRepository
{
    private readonly SqlDatabase _db;

    public TrendRepository(SqlDatabase db)
    {
        _db = db;
    }

    // ---------- 取得元 ----------

    public List<TrendSource> ListSources() =>
        _db.Query("""
            SELECT source_id, code, name, publisher, url, home_url, kind, trust_note, enabled, last_fetched_at, last_hash, last_status, sort_order
            FROM dbo.m_trend_source ORDER BY sort_order, source_id
            """, MapSource);

    public int CountSources() => _db.ExecuteScalar<int>("SELECT COUNT(*) FROM dbo.m_trend_source");

    public void SaveSource(TrendSource source)
    {
        if (!Trends.HttpWebFetcher.IsHttps(source.Url))
        {
            throw new ArgumentException("取得元の URL は https:// で始まる必要があります。");
        }

        _db.Execute("""
            MERGE dbo.m_trend_source AS t
            USING (SELECT @code AS code) AS s ON t.code = s.code
            WHEN MATCHED THEN UPDATE SET name = @name, publisher = @publisher, url = @url, home_url = @homeUrl,
                kind = @kind, trust_note = @trustNote, enabled = @enabled, sort_order = @sortOrder
            WHEN NOT MATCHED THEN INSERT (code, name, publisher, url, home_url, kind, trust_note, enabled, sort_order)
                VALUES (@code, @name, @publisher, @url, @homeUrl, @kind, @trustNote, @enabled, @sortOrder);
            """, new
        {
            code = source.Code,
            name = source.Name,
            publisher = source.Publisher,
            url = source.Url,
            homeUrl = source.HomeUrl,
            kind = source.Kind.ToString(),
            trustNote = source.TrustNote,
            enabled = source.Enabled,
            sortOrder = source.SortOrder,
        });
    }

    public void SetSourceEnabled(string code, bool enabled) =>
        _db.Execute("UPDATE dbo.m_trend_source SET enabled = @enabled WHERE code = @code", new { code, enabled });

    /// <summary>取得 1 回分を保存する（傾向の入れ替え・取得元の状態・記録）。まとめて 1 トランザクション。</summary>
    public void SaveFetch(string code, DateTime fetchedAt, bool succeeded, bool changed, string hash, string message,
        IReadOnlyList<TrendSignal>? signals)
    {
        _db.RunInTransaction((connection, transaction) =>
        {
            if (succeeded && signals is not null)
            {
                SqlDatabase.Execute(connection, transaction, "DELETE FROM dbo.t_trend_signal WHERE source_code = @code", new { code });
                foreach (var signal in signals)
                {
                    SqlDatabase.Execute(connection, transaction, """
                        INSERT INTO dbo.t_trend_signal (source_code, signal_key, title, value, rank_no, detail, url, fetched_at)
                        VALUES (@code, @key, @title, @value, @rank, @detail, @url, @fetchedAt);
                        """, new
                    {
                        code,
                        key = signal.Key,
                        title = Truncate(signal.Title, 400),
                        value = signal.Value,
                        rank = signal.Rank,
                        detail = signal.Detail,
                        url = Truncate(signal.Url, 1000),
                        fetchedAt,
                    });
                }

                SqlDatabase.Execute(connection, transaction, """
                    UPDATE dbo.m_trend_source SET last_fetched_at = @fetchedAt, last_hash = @hash, last_status = @message WHERE code = @code;
                    """, new { code, fetchedAt, hash, message = Truncate(message, 1000) });
            }
            else
            {
                SqlDatabase.Execute(connection, transaction, "UPDATE dbo.m_trend_source SET last_status = @message WHERE code = @code",
                    new { code, message = Truncate(message, 1000) });
            }

            SqlDatabase.Execute(connection, transaction, """
                INSERT INTO dbo.t_trend_fetch_log (source_code, fetched_at, succeeded, changed, content_hash, message)
                VALUES (@code, @fetchedAt, @succeeded, @changed, @hash, @message);
                """, new { code, fetchedAt, succeeded, changed, hash, message });
            return 0;
        });
    }

    public List<TrendSignal> ListSignals(string? sourceCode = null) =>
        _db.Query("""
            SELECT source_code, signal_key, title, value, rank_no, detail, url FROM dbo.t_trend_signal
            WHERE @code IS NULL OR source_code = @code
            ORDER BY source_code, CASE WHEN rank_no = 0 THEN 2147483647 ELSE rank_no END, value DESC, signal_key
            """, r => new TrendSignal
        {
            SourceCode = SqlDatabase.GetString(r, "source_code"),
            Key = SqlDatabase.GetString(r, "signal_key"),
            Title = SqlDatabase.GetString(r, "title"),
            Value = r.GetDouble(r.GetOrdinal("value")),
            Rank = SqlDatabase.GetInt32(r, "rank_no"),
            Detail = SqlDatabase.GetString(r, "detail"),
            Url = SqlDatabase.GetString(r, "url"),
        }, new { code = sourceCode });

    public List<(DateTime FetchedAt, string Code, bool Succeeded, bool Changed, string Message)> ListFetchLog(int top = 300) =>
        _db.Query("""
            SELECT TOP (@top) fetched_at, source_code, succeeded, changed, message FROM dbo.t_trend_fetch_log
            ORDER BY fetched_at DESC, log_id DESC
            """, r => (SqlDatabase.GetDateTime(r, "fetched_at"), SqlDatabase.GetString(r, "source_code"),
            SqlDatabase.GetBoolean(r, "succeeded"), SqlDatabase.GetBoolean(r, "changed"), SqlDatabase.GetString(r, "message")),
            new { top });

    // ---------- 見直し案 ----------

    /// <summary>未決定の見直し案を作り直す（決定済みのものは履歴として残す）。</summary>
    public void ReplacePendingProposals(IReadOnlyList<RuleProposal> proposals)
    {
        _db.RunInTransaction((connection, transaction) =>
        {
            SqlDatabase.Execute(connection, transaction, "DELETE FROM dbo.t_rule_proposal WHERE status = 0");
            foreach (var p in proposals)
            {
                SqlDatabase.Execute(connection, transaction, """
                    INSERT INTO dbo.t_rule_proposal (kind, rule_id, title, detail, source_code, current_severity, proposed_severity, payload)
                    VALUES (@kind, @ruleId, @title, @detail, @sourceCode, @current, @proposed, @payload);
                    """, new
                {
                    kind = p.Kind.ToString(),
                    ruleId = p.RuleId,
                    title = Truncate(p.Title, 400),
                    detail = p.Detail,
                    sourceCode = p.SourceCode,
                    current = p.CurrentSeverity is null ? (byte?)null : (byte)p.CurrentSeverity.Value,
                    proposed = p.ProposedSeverity is null ? (byte?)null : (byte)p.ProposedSeverity.Value,
                    payload = p.Payload,
                });
            }

            return 0;
        });
    }

    public List<RuleProposal> ListProposals(bool pendingOnly) =>
        _db.Query("""
            SELECT proposal_id, kind, rule_id, title, detail, source_code, current_severity, proposed_severity, payload, status, created_at, decided_at
            FROM dbo.t_rule_proposal WHERE @pendingOnly = 0 OR status = 0
            ORDER BY status, proposal_id
            """, r => new RuleProposal
        {
            ProposalId = SqlDatabase.GetInt32(r, "proposal_id"),
            Kind = Enum.TryParse<ProposalKind>(SqlDatabase.GetString(r, "kind"), out var kind) ? kind : ProposalKind.UpdateTrendNote,
            RuleId = SqlDatabase.GetString(r, "rule_id"),
            Title = SqlDatabase.GetString(r, "title"),
            Detail = SqlDatabase.GetString(r, "detail"),
            SourceCode = SqlDatabase.GetString(r, "source_code"),
            CurrentSeverity = r.IsDBNull(r.GetOrdinal("current_severity")) ? null : (Severity)r.GetByte(r.GetOrdinal("current_severity")),
            ProposedSeverity = r.IsDBNull(r.GetOrdinal("proposed_severity")) ? null : (Severity)r.GetByte(r.GetOrdinal("proposed_severity")),
            Payload = SqlDatabase.GetString(r, "payload"),
            Status = (ProposalStatus)r.GetByte(r.GetOrdinal("status")),
            CreatedAt = SqlDatabase.GetDateTime(r, "created_at"),
            DecidedAt = r.IsDBNull(r.GetOrdinal("decided_at")) ? null : r.GetDateTime(r.GetOrdinal("decided_at")),
        }, new { pendingOnly });

    internal static void SetProposalStatus(SqlConnection connection, SqlTransaction transaction, int proposalId, ProposalStatus status) =>
        SqlDatabase.Execute(connection, transaction,
            "UPDATE dbo.t_rule_proposal SET status = @status, decided_at = SYSDATETIME() WHERE proposal_id = @proposalId",
            new { proposalId, status = (byte)status });

    public void MarkApplied(int proposalId) =>
        _db.RunInTransaction((c, t) =>
        {
            SetProposalStatus(c, t, proposalId, ProposalStatus.Applied);
            return 0;
        });

    public void RejectProposal(int proposalId) =>
        _db.RunInTransaction((c, t) =>
        {
            SetProposalStatus(c, t, proposalId, ProposalStatus.Rejected);
            return 0;
        });

    // ---------- 脆弱性フィード ----------

    /// <summary>フィードを丸ごと入れ替える。件数が多いので SqlBulkCopy で一気に入れる。</summary>
    public void ReplaceVulnerabilityFeed(IReadOnlyList<VulnerabilityEntry> entries)
    {
        using var table = new DataTable();
        table.Columns.Add("package_id", typeof(string));
        table.Columns.Add("url", typeof(string));
        table.Columns.Add("severity", typeof(byte));
        table.Columns.Add("versions", typeof(string));
        foreach (var e in entries)
        {
            table.Rows.Add(Truncate(e.PackageId, 200), Truncate(e.Url, 500), (byte)Math.Clamp(e.Severity, 0, 3), Truncate(e.Versions, 400));
        }

        _db.RunInTransaction((connection, transaction) =>
        {
            SqlDatabase.Execute(connection, transaction, "DELETE FROM dbo.t_vuln_feed");
            using var bulk = new SqlBulkCopy(connection, SqlBulkCopyOptions.Default, transaction)
            {
                DestinationTableName = "dbo.t_vuln_feed",
                BatchSize = 5000,
            };
            foreach (DataColumn column in table.Columns)
            {
                bulk.ColumnMappings.Add(column.ColumnName, column.ColumnName);
            }

            bulk.WriteToServer(table);
            return 0;
        });
    }

    public List<VulnerabilityEntry> LoadVulnerabilityFeed() =>
        _db.Query("SELECT package_id, url, severity, versions FROM dbo.t_vuln_feed",
            r => new VulnerabilityEntry(SqlDatabase.GetString(r, "package_id"), SqlDatabase.GetString(r, "url"),
                r.GetByte(r.GetOrdinal("severity")), SqlDatabase.GetString(r, "versions")));

    public int CountVulnerabilityFeed() => _db.ExecuteScalar<int>("SELECT COUNT(*) FROM dbo.t_vuln_feed");

    private static TrendSource MapSource(SqlDataReader r) => new()
    {
        SourceId = SqlDatabase.GetInt32(r, "source_id"),
        Code = SqlDatabase.GetString(r, "code"),
        Name = SqlDatabase.GetString(r, "name"),
        Publisher = SqlDatabase.GetString(r, "publisher"),
        Url = SqlDatabase.GetString(r, "url"),
        HomeUrl = SqlDatabase.GetString(r, "home_url"),
        Kind = Enum.TryParse<TrendSourceKind>(SqlDatabase.GetString(r, "kind"), out var kind) ? kind : TrendSourceKind.CisaKev,
        TrustNote = SqlDatabase.GetString(r, "trust_note"),
        Enabled = SqlDatabase.GetBoolean(r, "enabled"),
        LastFetchedAt = r.IsDBNull(r.GetOrdinal("last_fetched_at")) ? null : r.GetDateTime(r.GetOrdinal("last_fetched_at")),
        LastHash = SqlDatabase.GetString(r, "last_hash"),
        LastStatus = SqlDatabase.GetString(r, "last_status"),
        SortOrder = SqlDatabase.GetInt32(r, "sort_order"),
    };

    private static string Truncate(string? value, int length) =>
        string.IsNullOrEmpty(value) ? string.Empty : value.Length <= length ? value : value[..length];
}
