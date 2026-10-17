using System.Text.Json;
using CodeSecAudit.Core.Data;
using CodeSecAudit.Core.Models;
using Microsoft.Data.SqlClient;

namespace CodeSecAudit.Core.Repositories;

/// <summary>設定（m_setting）と検証ルール（m_rule）、ルールの変更履歴。</summary>
public sealed class RuleRepository
{
    private readonly SqlDatabase _db;

    public RuleRepository(SqlDatabase db)
    {
        _db = db;
    }

    // ---------- 設定 ----------

    public Dictionary<string, string> GetSettings() =>
        _db.Query("SELECT setting_key, setting_value FROM dbo.m_setting",
                r => (Key: SqlDatabase.GetString(r, "setting_key"), Value: SqlDatabase.GetString(r, "setting_value")))
            .ToDictionary(x => x.Key, x => x.Value, StringComparer.OrdinalIgnoreCase);

    public List<(string Key, string Value, string Description, DateTime UpdatedAt)> ListSettings() =>
        _db.Query("SELECT setting_key, setting_value, description, updated_at FROM dbo.m_setting ORDER BY setting_key",
            r => (SqlDatabase.GetString(r, "setting_key"), SqlDatabase.GetString(r, "setting_value"),
                SqlDatabase.GetString(r, "description"), SqlDatabase.GetDateTime(r, "updated_at")));

    public void SaveSetting(string key, string value, string? description = null) =>
        _db.Execute("""
            MERGE dbo.m_setting AS t
            USING (SELECT @key AS setting_key) AS s ON t.setting_key = s.setting_key
            WHEN MATCHED THEN UPDATE SET setting_value = @value,
                description = CASE WHEN @description IS NULL THEN t.description ELSE @description END,
                updated_at = SYSDATETIME()
            WHEN NOT MATCHED THEN INSERT (setting_key, setting_value, description) VALUES (@key, @value, ISNULL(@description, N''));
            """, new { key, value, description });

    // ---------- ルール ----------

    private const string RuleColumns = """
        rule_id, title, category, cwe, owasp, ca_rule, detector, pattern, file_glob, severity, base_severity,
        message, rationale, fix_guidance, ai_instruction, reference_url, origin, trend_note, mask_snippet, skip_tests, enabled, updated_at
        """;

    public List<RuleDefinition> ListRules() =>
        _db.Query($"SELECT {RuleColumns} FROM dbo.m_rule ORDER BY rule_id", MapRule);

    public RuleDefinition? GetRule(string ruleId) =>
        _db.QuerySingle($"SELECT {RuleColumns} FROM dbo.m_rule WHERE rule_id = @ruleId", MapRule, new { ruleId });

    public int CountRules() => _db.ExecuteScalar<int>("SELECT COUNT(*) FROM dbo.m_rule");

    /// <summary>追加または更新し、変更前後を履歴に残す。</summary>
    public void SaveRule(RuleDefinition rule, string changeKind, string reason, string changedBy)
    {
        _db.RunInTransaction((connection, transaction) =>
        {
            var before = SqlDatabase.Query(connection, transaction, $"SELECT {RuleColumns} FROM dbo.m_rule WHERE rule_id = @id",
                MapRule, new { id = rule.RuleId }).FirstOrDefault();
            SaveRule(connection, transaction, rule);
            InsertHistory(connection, transaction, rule.RuleId, changeKind, before, rule, reason, changedBy);
            return 0;
        });
    }

    internal static void SaveRule(SqlConnection connection, SqlTransaction transaction, RuleDefinition rule)
    {
        SqlDatabase.Execute(connection, transaction, """
            MERGE dbo.m_rule AS t
            USING (SELECT @rule_id AS rule_id) AS s ON t.rule_id = s.rule_id
            WHEN MATCHED THEN UPDATE SET
                title = @title, category = @category, cwe = @cwe, owasp = @owasp, ca_rule = @ca_rule, detector = @detector,
                pattern = @pattern, file_glob = @file_glob, severity = @severity, base_severity = @base_severity,
                message = @message, rationale = @rationale, fix_guidance = @fix_guidance, ai_instruction = @ai_instruction,
                reference_url = @reference_url, origin = @origin, trend_note = @trend_note, mask_snippet = @mask_snippet,
                skip_tests = @skip_tests, enabled = @enabled, updated_at = SYSDATETIME()
            WHEN NOT MATCHED THEN INSERT
                (rule_id, title, category, cwe, owasp, ca_rule, detector, pattern, file_glob, severity, base_severity,
                 message, rationale, fix_guidance, ai_instruction, reference_url, origin, trend_note, mask_snippet, skip_tests, enabled)
            VALUES
                (@rule_id, @title, @category, @cwe, @owasp, @ca_rule, @detector, @pattern, @file_glob, @severity, @base_severity,
                 @message, @rationale, @fix_guidance, @ai_instruction, @reference_url, @origin, @trend_note, @mask_snippet, @skip_tests, @enabled);
            """, ToParameters(rule));
    }

    public void DeleteRule(string ruleId, string reason, string changedBy)
    {
        _db.RunInTransaction((connection, transaction) =>
        {
            var before = SqlDatabase.Query(connection, transaction, $"SELECT {RuleColumns} FROM dbo.m_rule WHERE rule_id = @ruleId",
                MapRule, new { ruleId }).FirstOrDefault();
            SqlDatabase.Execute(connection, transaction, "DELETE FROM dbo.m_rule WHERE rule_id = @ruleId", new { ruleId });
            InsertHistory(connection, transaction, ruleId, "delete", before, null, reason, changedBy);
            return 0;
        });
    }

    internal static void InsertHistory(SqlConnection connection, SqlTransaction transaction, string ruleId, string changeKind,
        RuleDefinition? before, RuleDefinition? after, string reason, string changedBy)
    {
        SqlDatabase.Execute(connection, transaction, """
            INSERT INTO dbo.t_rule_history (rule_id, change_kind, before_json, after_json, reason, changed_by)
            VALUES (@ruleId, @changeKind, @before, @after, @reason, @changedBy);
            """, new
        {
            ruleId,
            changeKind,
            before = before is null ? null : JsonSerializer.Serialize(before),
            after = after is null ? null : JsonSerializer.Serialize(after),
            reason,
            changedBy,
        });
    }

    public List<(DateTime ChangedAt, string RuleId, string Kind, string Reason, string ChangedBy)> ListHistory(int top = 500) =>
        _db.Query("""
            SELECT TOP (@top) changed_at, rule_id, change_kind, reason, changed_by
            FROM dbo.t_rule_history ORDER BY changed_at DESC, history_id DESC
            """, r => (SqlDatabase.GetDateTime(r, "changed_at"), SqlDatabase.GetString(r, "rule_id"),
            SqlDatabase.GetString(r, "change_kind"), SqlDatabase.GetString(r, "reason"), SqlDatabase.GetString(r, "changed_by")),
            new { top });

    internal static RuleDefinition MapRule(SqlDataReader r) => new()
    {
        RuleId = SqlDatabase.GetString(r, "rule_id"),
        Title = SqlDatabase.GetString(r, "title"),
        Category = SqlDatabase.GetString(r, "category"),
        Cwe = SqlDatabase.GetString(r, "cwe"),
        Owasp = SqlDatabase.GetString(r, "owasp"),
        CaRule = SqlDatabase.GetString(r, "ca_rule"),
        Detector = Enum.TryParse<DetectorKind>(SqlDatabase.GetString(r, "detector"), out var kind) ? kind : DetectorKind.CodePattern,
        Pattern = SqlDatabase.GetString(r, "pattern"),
        FileGlob = SqlDatabase.GetString(r, "file_glob"),
        Severity = (Severity)r.GetByte(r.GetOrdinal("severity")),
        BaseSeverity = (Severity)r.GetByte(r.GetOrdinal("base_severity")),
        Message = SqlDatabase.GetString(r, "message"),
        Rationale = SqlDatabase.GetString(r, "rationale"),
        FixGuidance = SqlDatabase.GetString(r, "fix_guidance"),
        AiInstruction = SqlDatabase.GetString(r, "ai_instruction"),
        ReferenceUrl = SqlDatabase.GetString(r, "reference_url"),
        Origin = SqlDatabase.GetString(r, "origin"),
        TrendNote = SqlDatabase.GetString(r, "trend_note"),
        MaskSnippet = SqlDatabase.GetBoolean(r, "mask_snippet"),
        SkipTests = SqlDatabase.GetBoolean(r, "skip_tests"),
        Enabled = SqlDatabase.GetBoolean(r, "enabled"),
        UpdatedAt = SqlDatabase.GetDateTime(r, "updated_at"),
    };

    private static object ToParameters(RuleDefinition rule) => new
    {
        rule_id = rule.RuleId,
        title = rule.Title,
        category = rule.Category,
        cwe = rule.Cwe,
        owasp = rule.Owasp,
        ca_rule = rule.CaRule,
        detector = rule.Detector.ToString(),
        pattern = rule.Pattern,
        file_glob = rule.FileGlob,
        severity = (byte)rule.Severity,
        base_severity = (byte)rule.BaseSeverity,
        message = rule.Message,
        rationale = rule.Rationale,
        fix_guidance = rule.FixGuidance,
        ai_instruction = rule.AiInstruction,
        reference_url = rule.ReferenceUrl,
        origin = rule.Origin,
        trend_note = rule.TrendNote,
        mask_snippet = rule.MaskSnippet,
        skip_tests = rule.SkipTests,
        enabled = rule.Enabled,
    };
}
