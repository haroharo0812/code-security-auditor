namespace CodeSecAudit.Core.Models;

/// <summary>列挙値を画面・レポートに出す日本語にする。表記ゆれを防ぐため、文言はここだけに書く。</summary>
public static class Labels
{
    public static string Of(Severity severity) => severity switch
    {
        Severity.Critical => "緊急",
        Severity.High => "高",
        Severity.Medium => "中",
        Severity.Low => "低",
        _ => "情報",
    };

    public static string Of(Verdict verdict) => verdict switch
    {
        Verdict.Pass => "合格",
        Verdict.ConditionalPass => "条件付き合格",
        Verdict.Fail => "不合格",
        _ => "判定保留",
    };

    public static string Of(FindingStatus status) => status switch
    {
        FindingStatus.Accepted => "リスク受容",
        FindingStatus.FalsePositive => "誤検知",
        _ => "未対応",
    };

    public static string Of(FindingSource source) => source switch
    {
        FindingSource.Project => "プロジェクト設定",
        FindingSource.Config => "設定ファイル",
        FindingSource.Build => "ビルド解析",
        FindingSource.Binary => "ビルド成果物",
        FindingSource.Dependency => "依存パッケージ",
        FindingSource.Environment => "稼働環境",
        _ => "ソースコード",
    };

    public static string Of(CheckState state) => state switch
    {
        CheckState.Done => "実施済み",
        CheckState.Failed => "失敗",
        CheckState.NotApplicable => "対象なし",
        _ => "未実施",
    };

    public static string Of(DetectorKind kind) => kind switch
    {
        DetectorKind.CodePattern => "コード（文字列除く）",
        DetectorKind.TextPattern => "コード（文字列含む）",
        DetectorKind.ConfigPattern => "設定ファイル",
        DetectorKind.SqlScriptPattern => "SQL スクリプト",
        DetectorKind.ProjectPattern => "プロジェクトファイル",
        DetectorKind.Analyzer => "組み込み解析器",
        DetectorKind.BuildDiagnostic => "ビルド診断（CA 等）",
        DetectorKind.BinaryApi => "成果物の参照 API",
        DetectorKind.BinaryString => "成果物の埋め込み文字列",
        DetectorKind.Dependency => "依存パッケージ",
        DetectorKind.Environment => "稼働環境（OS・DB）",
        _ => kind.ToString(),
    };

    public static string Of(ProposalKind kind) => kind switch
    {
        ProposalKind.AdjustSeverity => "重大度を見直す",
        ProposalKind.AddBuildRule => "公式ルールを追加",
        ProposalKind.UpdateTrendNote => "根拠を更新",
        ProposalKind.UpdateFrameworkSupport => "サポート期限を更新",
        ProposalKind.UpdateClassification => "分類名を更新",
        ProposalKind.ReviewLanguageSupport => "言語仕様の確認",
        ProposalKind.UpdateRulePattern => "検出パターンを更新",
        _ => kind.ToString(),
    };

    public static string Of(ProposalStatus status) => status switch
    {
        ProposalStatus.Applied => "反映済み",
        ProposalStatus.Rejected => "見送り",
        _ => "未決定",
    };

    public static string Of(TrendSourceKind kind) => kind switch
    {
        TrendSourceKind.CisaKev => "実際に悪用された脆弱性",
        TrendSourceKind.CweTop25 => "危険な弱点の順位",
        TrendSourceKind.OwaspTop10 => "Web/アプリのリスク分類",
        TrendSourceKind.DotNetSecurityRules => ".NET 公式の解析ルール",
        TrendSourceKind.DotNetReleases => ".NET のサポート期限",
        TrendSourceKind.AiCodeGuidance => "AI 生成コードの指針",
        TrendSourceKind.NuGetVulnerabilities => "パッケージの既知の脆弱性",
        TrendSourceKind.ProductLifecycle => "OS・DB・.NET のサポート期限",
        TrendSourceKind.NvdCve => "製品の CVE（NVD）",
        TrendSourceKind.CSharpLanguage => "C# の言語仕様の版",
        TrendSourceKind.DotNetObsoletions => ".NET の廃止 API",
        _ => kind.ToString(),
    };

    public static string Of(ProductCategory category) => category switch
    {
        ProductCategory.ClientOs => "クライアント OS",
        ProductCategory.ServerOs => "サーバー OS",
        ProductCategory.Database => "データベース",
        _ => "ランタイム",
    };

    public static string Of(CheckpointStatus status) => status switch
    {
        CheckpointStatus.Ok => "問題なし",
        CheckpointStatus.NeedsAction => "要対応",
        CheckpointStatus.NotApplicable => "対象外",
        _ => "未確認",
    };

    public static bool TryParseSeverity(string text, out Severity severity)
    {
        foreach (var value in Enum.GetValues<Severity>())
        {
            if (string.Equals(Of(value), text, StringComparison.Ordinal)
                || string.Equals(value.ToString(), text, StringComparison.OrdinalIgnoreCase))
            {
                severity = value;
                return true;
            }
        }

        severity = Severity.Medium;
        return false;
    }
}
