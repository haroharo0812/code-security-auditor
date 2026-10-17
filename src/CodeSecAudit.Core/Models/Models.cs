namespace CodeSecAudit.Core.Models;

/// <summary>
/// 検証ルール 1 件。DB の m_rule が正で、画面から追加・編集できる。
/// 「何を見つけたら・なぜ危ないか・どう直すか・AI にどう頼むか」を 1 か所に持たせている。
/// </summary>
public sealed class RuleDefinition
{
    public string RuleId { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;

    /// <summary>CWE 番号（CWE-89 など）。トレンドとの突き合わせに使う。</summary>
    public string Cwe { get; set; } = string.Empty;

    /// <summary>OWASP Top 10 の分類（A05:2025 など）。</summary>
    public string Owasp { get; set; } = string.Empty;

    /// <summary>対応する Microsoft のコード分析ルール（CA2100 など）。無ければ空。</summary>
    public string CaRule { get; set; } = string.Empty;

    public DetectorKind Detector { get; set; }
    public string Pattern { get; set; } = string.Empty;

    /// <summary>対象ファイルの絞り込み（*.cs;*.config のようにセミコロン区切り）。空なら種類の既定。</summary>
    public string FileGlob { get; set; } = string.Empty;

    /// <summary>いまの重大度（トレンドの反映で上がることがある）。</summary>
    public Severity Severity { get; set; } = Severity.Medium;

    /// <summary>定義した時点の重大度。トレンドで上げた分を戻せるように残す。</summary>
    public Severity BaseSeverity { get; set; } = Severity.Medium;

    public string Message { get; set; } = string.Empty;
    public string Rationale { get; set; } = string.Empty;
    public string FixGuidance { get; set; } = string.Empty;

    /// <summary>AI への修正指示の本文。{file} {line} {snippet} を差し込める。</summary>
    public string AiInstruction { get; set; } = string.Empty;

    public string ReferenceUrl { get; set; } = string.Empty;

    /// <summary>builtin（同梱）/ trend（トレンドから追加）/ user（利用者が追加）。</summary>
    public string Origin { get; set; } = "builtin";

    /// <summary>トレンドから付いた「なぜ今重要か」の根拠。</summary>
    public string TrendNote { get; set; } = string.Empty;

    /// <summary>見つけた文字列を伏せて表示する（秘密情報のルール）。</summary>
    public bool MaskSnippet { get; set; }

    /// <summary>テストコードでの検出を除外する。</summary>
    public bool SkipTests { get; set; }

    public bool Enabled { get; set; } = true;
    public DateTime UpdatedAt { get; set; }

    public RuleDefinition Clone() => (RuleDefinition)MemberwiseClone();
}

/// <summary>読み込んだソースファイル 1 つ。</summary>
public sealed class SourceFile
{
    public string RelativePath { get; init; } = string.Empty;
    public string FullPath { get; init; } = string.Empty;
    public SourceKind Kind { get; init; }
    public string Text { get; init; } = string.Empty;
    public int LineCount { get; init; }

    /// <summary>テストプロジェクト配下か（パスに Test / Tests を含むフォルダーがある）。</summary>
    public bool IsTest { get; init; }

    /// <summary>IDE が自動生成したファイルか（*.Designer.cs など）。</summary>
    public bool IsGenerated { get; init; }
}

public enum SourceKind
{
    CSharp,
    Config,
    Sql,
    Project,
    Other,
}

/// <summary>指摘 1 件。</summary>
public sealed class Finding
{
    public long FindingId { get; set; }
    public int ScanId { get; set; }
    public string RuleId { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public Severity Severity { get; set; }
    public FindingSource Source { get; set; }
    public string FilePath { get; set; } = string.Empty;
    public int Line { get; set; }
    public int Column { get; set; }
    public string Snippet { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;

    /// <summary>行が動いても同じ指摘だと分かる指紋。例外（リスク受容・誤検知）はこれに紐づく。</summary>
    public string Fingerprint { get; set; } = string.Empty;

    public FindingStatus Status { get; set; } = FindingStatus.Open;
    public string StatusReason { get; set; } = string.Empty;
    public string StatusBy { get; set; } = string.Empty;

    /// <summary>前回の検証にも同じ指摘があったか（履歴の比較用）。</summary>
    public bool IsNew { get; set; } = true;
}

/// <summary>検証 1 回分。</summary>
public sealed class ScanRun
{
    public int ScanId { get; set; }
    public string TargetPath { get; set; } = string.Empty;
    public string TargetName { get; set; } = string.Empty;
    public DateTime StartedAt { get; set; }
    public DateTime? FinishedAt { get; set; }
    public int FileCount { get; set; }
    public int LineCount { get; set; }
    public int RuleCount { get; set; }

    /// <summary>使ったルール一式の指紋。同じ指紋なら同じ基準で検証したと言える。</summary>
    public string RuleSetHash { get; set; } = string.Empty;

    /// <summary>ルールの根拠にしたトレンドの最終取得日時。</summary>
    public DateTime? TrendBasisAt { get; set; }

    public CheckState BuildCheck { get; set; } = CheckState.NotRun;
    public CheckState BinaryCheck { get; set; } = CheckState.NotRun;
    public CheckState DependencyCheck { get; set; } = CheckState.NotRun;

    /// <summary>稼働環境（OS・DB・.NET ランタイムのサポート期限・CVE・確認ポイント）。稼働環境を登録していなければ「対象なし」。</summary>
    public CheckState EnvironmentCheck { get; set; } = CheckState.NotApplicable;
    public string EnvironmentSummary { get; set; } = string.Empty;
    public string BuildSummary { get; set; } = string.Empty;
    public string DependencySummary { get; set; } = string.Empty;
    public string BinarySummary { get; set; } = string.Empty;

    public Verdict Verdict { get; set; } = Verdict.Incomplete;
    public string VerdictReason { get; set; } = string.Empty;

    public int CriticalCount { get; set; }
    public int HighCount { get; set; }
    public int MediumCount { get; set; }
    public int LowCount { get; set; }
    public int InfoCount { get; set; }
    public int ExceptionCount { get; set; }

    public string ToolVersion { get; set; } = string.Empty;
    public string Operator { get; set; } = string.Empty;
}

/// <summary>検証の各段階の結果。</summary>
public enum CheckState
{
    /// <summary>実施していない。</summary>
    NotRun = 0,

    /// <summary>実施して問題なく終わった（指摘の有無は別）。</summary>
    Done = 1,

    /// <summary>実施しようとしたが失敗した（ビルドエラー・通信不可など）。</summary>
    Failed = 2,

    /// <summary>対象が無かった（ビルドするプロジェクトが無いなど）。</summary>
    NotApplicable = 3,
}

/// <summary>ビルド後の成果物 1 ファイル。担保レポートに SHA-256 を載せる。</summary>
public sealed class ArtifactInfo
{
    public string RelativePath { get; set; } = string.Empty;
    public long Size { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public string FileVersion { get; set; } = string.Empty;

    /// <summary>自分のプロジェクトのアセンブリか（パッケージ・ランタイムの DLL ではない）。</summary>
    public bool IsOwnAssembly { get; set; }

    /// <summary>Authenticode 署名の領域があるか。</summary>
    public bool HasSignature { get; set; }

    /// <summary>最適化なし（Debug）でビルドされているか。</summary>
    public bool IsDebugBuild { get; set; }

    public string TargetFramework { get; set; } = string.Empty;
}

/// <summary>依存パッケージ 1 件と、その既知の脆弱性。</summary>
public sealed class DependencyInfo
{
    public string PackageId { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;

    /// <summary>直接参照（csproj）か、推移的（deps.json / project.assets.json）か。</summary>
    public bool IsDirect { get; set; }

    public string DeclaredIn { get; set; } = string.Empty;
    public List<Advisory> Advisories { get; } = new();
    public bool IsDeprecated { get; set; }
    public string DeprecationNote { get; set; } = string.Empty;

    public Severity MaxSeverity =>
        Advisories.Count == 0 ? Severity.Info : Advisories.Max(a => a.Severity);
}

/// <summary>既知の脆弱性（OSV / GitHub Advisory）1 件。</summary>
public sealed class Advisory
{
    public string Id { get; set; } = string.Empty;
    public string Aliases { get; set; } = string.Empty;
    public string Summary { get; set; } = string.Empty;
    public Severity Severity { get; set; } = Severity.Medium;
    public string FixedVersion { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
}

/// <summary>トレンドの取得元。</summary>
public sealed class TrendSource
{
    public int SourceId { get; set; }
    public string Code { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Publisher { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;

    /// <summary>人が読むための公式ページ（取得先が生データの場合の案内用）。</summary>
    public string HomeUrl { get; set; } = string.Empty;

    public TrendSourceKind Kind { get; set; }

    /// <summary>なぜ信頼できるか（発行者・性質）。レポートの根拠欄にそのまま出す。</summary>
    public string TrustNote { get; set; } = string.Empty;

    public bool Enabled { get; set; } = true;
    public DateTime? LastFetchedAt { get; set; }
    public string LastHash { get; set; } = string.Empty;
    public string LastStatus { get; set; } = string.Empty;
    public int SortOrder { get; set; }
}

/// <summary>取得元から読み取った「傾向」1 件（CWE ごとの悪用件数・順位など）。</summary>
public sealed class TrendSignal
{
    public string SourceCode { get; set; } = string.Empty;

    /// <summary>突き合わせの鍵（CWE-89 / CA2100 / A05:2025 / net8.0 など）。</summary>
    public string Key { get; set; } = string.Empty;

    public string Title { get; set; } = string.Empty;

    /// <summary>件数・スコアなど（大きいほど重要）。</summary>
    public double Value { get; set; }

    /// <summary>順位（1 が最上位）。順位の無い取得元は 0。</summary>
    public int Rank { get; set; }

    public string Detail { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
}

/// <summary>トレンドから作った「ルールの見直し案」。反映するかどうかは人が決める。</summary>
public sealed class RuleProposal
{
    public int ProposalId { get; set; }
    public ProposalKind Kind { get; set; }
    public string RuleId { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Detail { get; set; } = string.Empty;

    /// <summary>根拠の取得元（cisa-kev など）。</summary>
    public string SourceCode { get; set; } = string.Empty;

    public Severity? CurrentSeverity { get; set; }
    public Severity? ProposedSeverity { get; set; }

    /// <summary>反映するときに書き込む値（根拠の文言・ルール ID・診断 ID など、種類による）。</summary>
    public string Payload { get; set; } = string.Empty;

    public ProposalStatus Status { get; set; } = ProposalStatus.Pending;
    public DateTime CreatedAt { get; set; }
    public DateTime? DecidedAt { get; set; }
}

/// <summary>例外（リスク受容・誤検知）の登録。指紋に紐づき、次回以降の検証にも引き継がれる。</summary>
public sealed class Suppression
{
    public int SuppressionId { get; set; }
    public string TargetName { get; set; } = string.Empty;
    public string RuleId { get; set; } = string.Empty;
    public string Fingerprint { get; set; } = string.Empty;
    public FindingStatus Status { get; set; }
    public string Reason { get; set; } = string.Empty;
    public string ApprovedBy { get; set; } = string.Empty;
    public DateTime CreatedAt { get; set; }

    /// <summary>期限。過ぎたら例外は無効になり、指摘は未対応に戻る。</summary>
    public DateTime? ExpiresAt { get; set; }

    public string FilePath { get; set; } = string.Empty;
    public string Snippet { get; set; } = string.Empty;
}

/// <summary>検証の進み具合（画面の進捗表示用）。</summary>
public sealed record AuditProgress(int Percent, string Stage, string Message);
