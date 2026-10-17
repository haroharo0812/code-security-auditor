using CodeSecAudit.Core.Models;

namespace CodeSecAudit.Core.Reporting;

/// <summary>レポートを書くための材料一式。DB から読み直して作るので、過去の検証のレポートも同じ形で出せる。</summary>
public sealed class ReportData
{
    public ScanRun Scan { get; init; } = new();
    public List<Finding> Findings { get; init; } = new();
    public List<ArtifactInfo> Artifacts { get; init; } = new();
    public List<DependencyInfo> Dependencies { get; init; } = new();

    /// <summary>検証時点のルール（ID → 定義）。いまのルールが変わっていても、検証時の説明を出すため。</summary>
    public Dictionary<string, RuleDefinition> Rules { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    public List<TrendSource> TrendSources { get; init; } = new();
    public string ManifestHash { get; init; } = string.Empty;
    public Rules.AuditSettings Settings { get; init; } = new();

    /// <summary>前回の検証（比較用。無ければ null）。</summary>
    public ScanRun? Previous { get; init; }

    /// <summary>前回あって今回なくなった指摘の件数（＝解消した件数）。</summary>
    public int ResolvedSincePrevious { get; init; }

    /// <summary>検証時点の稼働環境（JSON：登録内容と製品ごとの照合結果）。</summary>
    public string EnvironmentJson { get; init; } = string.Empty;

    /// <summary>検証時点の確認ポイントの結果。</summary>
    public List<(string Code, string Scope, string Title, Severity Severity, CheckpointStatus Status, string Note, string CheckedBy, DateTime? CheckedAt)> Checkpoints { get; init; } = new();

    /// <summary>検証時点の稼働環境の、製品ごとの照合結果。</summary>
    public List<Platform.EnvironmentItemResult> EnvironmentItems
    {
        get
        {
            if (string.IsNullOrWhiteSpace(EnvironmentJson))
            {
                return new List<Platform.EnvironmentItemResult>();
            }

            try
            {
                using var document = System.Text.Json.JsonDocument.Parse(EnvironmentJson);
                return document.RootElement.TryGetProperty("Items", out var items)
                    ? System.Text.Json.JsonSerializer.Deserialize<List<Platform.EnvironmentItemResult>>(items.GetRawText()) ?? new()
                    : new List<Platform.EnvironmentItemResult>();
            }
            catch (System.Text.Json.JsonException)
            {
                return new List<Platform.EnvironmentItemResult>();
            }
        }
    }

    public IEnumerable<Finding> OpenFindings => Findings.Where(f => f.Status == FindingStatus.Open);
    public IEnumerable<Finding> ExceptionFindings => Findings.Where(f => f.Status != FindingStatus.Open);

    public RuleDefinition? RuleOf(Finding finding) => Rules.GetValueOrDefault(finding.RuleId);

    /// <summary>担保の宣言ができる判定か（合格・条件付き合格）。</summary>
    public bool CanAssure => Scan.Verdict is Verdict.Pass or Verdict.ConditionalPass;

    /// <summary>静的検証で分からないこと。どのレポートにも必ず載せる（「問題無し」の言い過ぎを防ぐ）。</summary>
    public static readonly string[] Limitations =
    {
        "このツールは静的な検証（ソース・ビルド時の解析・成果物のメタデータ・依存パッケージの照合）を行います。実行時にしか現れない問題（業務ロジックの誤り・権限設計の不備・競合状態など）は対象外です。",
        "画面の表示・非表示だけで権限を制御している、といった設計上の問題は、規則では見分けられません。権限・認証の設計は人によるレビューが必要です。",
        "規則に当たらない書き方の問題は検出できません（見逃しはゼロではありません）。逆に、規則に当たっても安全な書き方は誤検知になることがあり、その扱いは例外一覧に理由付きで記録しています。",
        "依存パッケージの検査は、取り込んだ時点の NuGet 脆弱性フィードに基づきます。その後に公開された脆弱性は含みません。定期的な再検証が必要です。",
        "担保の対象は、成果物一覧に SHA-256 を記載したファイルだけです。ハッシュが一致しないファイルは、この検証の対象ではありません。",
        "稼働環境（OS・DB・.NET）の CVE の照合は、登録されたバージョンと NVD の影響範囲（CPE）に基づきます。NVD の分析が済んでいない CVE（影響範囲が未登録のもの）は照合できず、ベンダー独自の修正版（バックポート）も区別できません。確認ポイントは人が確かめた結果をそのまま記録しています。",
    };
}
