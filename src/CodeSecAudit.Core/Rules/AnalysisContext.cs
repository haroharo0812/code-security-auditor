using System.Text.Json;
using CodeSecAudit.Core.Analysis;
using CodeSecAudit.Core.Models;

namespace CodeSecAudit.Core.Rules;

/// <summary>
/// .NET のチャネル（8.0 など）ごとのサポート終了日。
/// 既定値は同梱し、トレンドの取り込み（.NET のリリース情報）で最新に置き換える。
/// </summary>
public sealed class FrameworkSupportTable
{
    private readonly Dictionary<string, (DateTime? Eol, string Phase)> _channels = new(StringComparer.OrdinalIgnoreCase);

    public DateTime? UpdatedAt { get; private set; }
    public string SourceDescription { get; private set; } = "同梱の既定値";

    public IReadOnlyDictionary<string, (DateTime? Eol, string Phase)> Channels => _channels;

    public void Set(string channel, DateTime? eol, string phase) => _channels[channel] = (eol, phase);

    public bool TryGet(string channel, out DateTime? eol, out string phase)
    {
        if (_channels.TryGetValue(channel, out var value))
        {
            eol = value.Eol;
            phase = value.Phase;
            return true;
        }

        eol = null;
        phase = string.Empty;
        return false;
    }

    /// <summary>m_setting に保存する JSON（{"8.0":{"eol":"2026-11-10","phase":"active"}}）。</summary>
    public string ToJson()
    {
        var map = _channels.ToDictionary(
            p => p.Key,
            p => new Dictionary<string, string?>
            {
                ["eol"] = p.Value.Eol?.ToString("yyyy-MM-dd"),
                ["phase"] = p.Value.Phase,
            });
        return JsonSerializer.Serialize(map);
    }

    public static FrameworkSupportTable FromJson(string? json, string sourceDescription, DateTime? updatedAt)
    {
        var table = CreateDefault();
        if (string.IsNullOrWhiteSpace(json))
        {
            return table;
        }

        try
        {
            using var document = JsonDocument.Parse(json);
            foreach (var property in document.RootElement.EnumerateObject())
            {
                DateTime? eol = null;
                var phase = string.Empty;
                if (property.Value.TryGetProperty("eol", out var eolValue)
                    && eolValue.ValueKind == JsonValueKind.String
                    && DateTime.TryParse(eolValue.GetString(), System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.None, out var parsed))
                {
                    eol = parsed;
                }

                if (property.Value.TryGetProperty("phase", out var phaseValue) && phaseValue.ValueKind == JsonValueKind.String)
                {
                    phase = phaseValue.GetString() ?? string.Empty;
                }

                table.Set(property.Name, eol, phase);
            }

            table.SourceDescription = sourceDescription;
            table.UpdatedAt = updatedAt;
        }
        catch (JsonException)
        {
            // 壊れた設定は捨てて既定値で動かす
        }

        return table;
    }

    /// <summary>
    /// 同梱の既定値（2026-10 時点、Microsoft の .NET サポートポリシーによる）。
    /// 取り込みに失敗しても古い前提で黙って動かないよう、レポートには「同梱の既定値」と出す。
    /// </summary>
    public static FrameworkSupportTable CreateDefault()
    {
        var table = new FrameworkSupportTable();
        table.Set("1.0", new DateTime(2019, 6, 27), "eol");
        table.Set("1.1", new DateTime(2019, 6, 27), "eol");
        table.Set("2.0", new DateTime(2018, 10, 1), "eol");
        table.Set("2.1", new DateTime(2021, 8, 21), "eol");
        table.Set("2.2", new DateTime(2019, 12, 23), "eol");
        table.Set("3.0", new DateTime(2020, 3, 3), "eol");
        table.Set("3.1", new DateTime(2022, 12, 13), "eol");
        table.Set("5.0", new DateTime(2022, 5, 10), "eol");
        table.Set("6.0", new DateTime(2024, 11, 12), "eol");
        table.Set("7.0", new DateTime(2024, 5, 14), "eol");
        table.Set("8.0", new DateTime(2026, 11, 10), "active");
        table.Set("9.0", new DateTime(2026, 11, 10), "active");
        table.Set("10.0", new DateTime(2028, 11, 14), "active");
        return table;
    }
}

/// <summary>検査の閾値など、マスタで変えられる値。</summary>
public sealed class AuditSettings
{
    /// <summary>PBKDF2 の最小反復回数（OWASP Password Storage Cheat Sheet の値）。</summary>
    public int Pbkdf2MinSha1 { get; set; } = 1_300_000;
    public int Pbkdf2MinSha256 { get; set; } = 600_000;
    public int Pbkdf2MinSha512 { get; set; } = 210_000;

    /// <summary>サポート終了まで何日を切ったら「間もなく終了」とするか。</summary>
    public int FrameworkWarnDays { get; set; } = 180;

    /// <summary>この重大度以上の未対応が 1 件でもあれば不合格。</summary>
    public Severity FailThreshold { get; set; } = Severity.High;

    /// <summary>この重大度以上の未対応があれば条件付き合格。</summary>
    public Severity WarnThreshold { get; set; } = Severity.Medium;

    /// <summary>担保（合格）に必須の段階。</summary>
    public bool RequireBuildCheck { get; set; } = true;
    public bool RequireBinaryCheck { get; set; } = true;
    public bool RequireDependencyCheck { get; set; } = true;

    /// <summary>稼働環境の検査（確認ポイントをすべて確かめること）を合格の条件にするか。既定は条件にしない。</summary>
    public bool RequireEnvironmentCheck { get; set; }

    /// <summary>判定の基準日（テストで固定するため差し替え可能）。</summary>
    public DateTime Today { get; set; } = DateTime.Today;
}

/// <summary>1 回の検査で共有する材料。マスク結果は使い回すので、ここで 1 回だけ作る。</summary>
public sealed class AnalysisContext
{
    private readonly Dictionary<string, MaskedSource> _csharp = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _scripts = new(StringComparer.OrdinalIgnoreCase);

    public AnalysisContext(string rootPath, IReadOnlyList<SourceFile> files, AuditSettings settings,
        FrameworkSupportTable frameworks)
    {
        RootPath = rootPath;
        Files = files;
        Settings = settings;
        Frameworks = frameworks;
    }

    public string RootPath { get; }
    public IReadOnlyList<SourceFile> Files { get; }
    public AuditSettings Settings { get; }
    public FrameworkSupportTable Frameworks { get; }

    public MaskedSource GetCSharp(SourceFile file)
    {
        if (!_csharp.TryGetValue(file.RelativePath, out var masked))
        {
            masked = CSharpMasker.Mask(file.Text);
            _csharp[file.RelativePath] = masked;
        }

        return masked;
    }

    /// <summary>SQL・設定・プロジェクトファイルのコメントを空白にした本文。</summary>
    public string GetMaskedScript(SourceFile file)
    {
        if (!_scripts.TryGetValue(file.RelativePath, out var masked))
        {
            masked = file.Kind == SourceKind.Sql
                ? ScriptMasker.MaskSql(file.Text)
                : ScriptMasker.MaskConfigByName(Path.GetFileName(file.RelativePath), file.Text);
            _scripts[file.RelativePath] = masked;
        }

        return masked;
    }
}
