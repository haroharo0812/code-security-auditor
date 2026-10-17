namespace CodeSecAudit.Core.Models;

/// <summary>
/// 指摘の重大度。数値が大きいほど重い。
/// 判定（合格／不合格）の閾値はこの数値の大小で比べる。
/// </summary>
public enum Severity
{
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

/// <summary>
/// 検証ルールが「何を・どこで」調べるか。
/// ルールの定義画面で選べるのはこの種類だけで、種類ごとに Pattern の意味が変わる。
/// </summary>
public enum DetectorKind
{
    /// <summary>C# のコード（コメントと文字列を空白にしたもの）に正規表現を当てる。</summary>
    CodePattern,

    /// <summary>C# のコード（コメントだけ空白にし、文字列は残したもの）に正規表現を当てる。</summary>
    TextPattern,

    /// <summary>設定ファイル（.config / .json / .settings / .xml）の本文に正規表現を当てる。</summary>
    ConfigPattern,

    /// <summary>SQL スクリプト（.sql）に正規表現を当てる。コメントは空白にしてから当てる。</summary>
    SqlScriptPattern,

    /// <summary>プロジェクトファイル（.csproj / Directory.Build.props）に正規表現を当てる。</summary>
    ProjectPattern,

    /// <summary>組み込みの解析器を呼ぶ。Pattern には解析器の名前を書く（SqlInjection など）。</summary>
    Analyzer,

    /// <summary>dotnet build の診断 ID（CA2100 など）を拾う。Pattern は ID の正規表現。</summary>
    BuildDiagnostic,

    /// <summary>ビルド後のアセンブリが参照している型・メンバー名に正規表現を当てる。</summary>
    BinaryApi,

    /// <summary>ビルド後のアセンブリに埋め込まれた文字列リテラルに正規表現を当てる。</summary>
    BinaryString,

    /// <summary>依存パッケージの既知の脆弱性・非推奨。Pattern には vulnerable / deprecated を書く。</summary>
    Dependency,

    /// <summary>
    /// 稼働環境（OS・DB・.NET ランタイム）の検査。Pattern には eol（サポート終了）/ patch（最新パッチ未適用）/
    /// cve（既知の CVE）/ checkpoint（OS・DB の確認ポイント）のどれかを書く。
    /// </summary>
    Environment,
}

/// <summary>指摘の扱い。</summary>
public enum FindingStatus
{
    /// <summary>未対応。判定に数える。</summary>
    Open = 0,

    /// <summary>リスクを受け入れた（理由と承認者を残す）。判定には数えないが、レポートに必ず載せる。</summary>
    Accepted = 1,

    /// <summary>誤検知（理由を残す）。判定には数えない。</summary>
    FalsePositive = 2,
}

/// <summary>指摘がどの段階で見つかったか。</summary>
public enum FindingSource
{
    Source,
    Project,
    Config,
    Build,
    Binary,
    Dependency,
    Environment,
}

/// <summary>検証全体の判定。</summary>
public enum Verdict
{
    /// <summary>合格。不合格の閾値以上の未対応がなく、必須の検証もすべて実施した。</summary>
    Pass,

    /// <summary>条件付き合格。不合格ではないが、注意の閾値以上の未対応か、リスク受容がある。</summary>
    ConditionalPass,

    /// <summary>判定保留。不合格ではないが、必須の検証のどれかを実施していない（担保できない）。</summary>
    Incomplete,

    /// <summary>不合格。不合格の閾値以上の未対応がある。</summary>
    Fail,
}

/// <summary>トレンド取得元の種類。種類ごとに解析器が決まっている。</summary>
public enum TrendSourceKind
{
    /// <summary>CISA KEV（実際に悪用された脆弱性の一覧）。</summary>
    CisaKev,

    /// <summary>MITRE CWE Top 25。</summary>
    CweTop25,

    /// <summary>OWASP Top 10。</summary>
    OwaspTop10,

    /// <summary>Microsoft のコード分析ルール（セキュリティ）一覧。</summary>
    DotNetSecurityRules,

    /// <summary>.NET のリリース情報（サポート終了日）。</summary>
    DotNetReleases,

    /// <summary>AI 生成コード特有の弱点（OpenSSF などの指針）。</summary>
    AiCodeGuidance,

    /// <summary>NuGet の既知の脆弱性フィード（依存パッケージの検査に使うデータ）。</summary>
    NuGetVulnerabilities,

    /// <summary>製品のサポート期限（endoflife.date。OS・RDBMS・.NET）。</summary>
    ProductLifecycle,

    /// <summary>CVE（NVD。稼働環境の製品ごとに差分で取り込む）。</summary>
    NvdCve,

    /// <summary>C# の言語仕様の版（dotnet/csharplang）。</summary>
    CSharpLanguage,

    /// <summary>.NET で廃止（Obsolete）になった API の一覧（SYSLIB）。</summary>
    DotNetObsoletions,
}

/// <summary>トレンドから作った「ルールの見直し案」の種類。</summary>
public enum ProposalKind
{
    /// <summary>実際の悪用・順位に合わせてルールの重大度を上げる（下火になったら定義時の重さへ戻す）。</summary>
    AdjustSeverity,

    /// <summary>公式の解析ルールのうち、まだ定義に無いものを足す。</summary>
    AddBuildRule,

    /// <summary>ルールに「なぜ今重要か」の根拠を書き足す。</summary>
    UpdateTrendNote,

    /// <summary>サポート終了したフレームワークの一覧を更新する。</summary>
    UpdateFrameworkSupport,

    /// <summary>OWASP / CWE の分類名を最新に合わせる。</summary>
    UpdateClassification,

    /// <summary>言語・SQL 方言の新しい版が出た。解析器とルールの確認を促す（反映＝確認した記録）。</summary>
    ReviewLanguageSupport,

    /// <summary>ルールの検出パターンを公式の一覧に合わせて広げる（廃止 API の追加など）。</summary>
    UpdateRulePattern,
}

/// <summary>稼働環境の製品の分類。</summary>
public enum ProductCategory
{
    ClientOs,
    ServerOs,
    Database,
    Runtime,
}

/// <summary>OS・DB の確認ポイントの結果。</summary>
public enum CheckpointStatus
{
    /// <summary>まだ確かめていない。</summary>
    Unchecked = 0,

    /// <summary>確かめて問題なかった。</summary>
    Ok = 1,

    /// <summary>確かめた結果、対応が必要。</summary>
    NeedsAction = 2,

    /// <summary>この環境には当てはまらない（理由を残す）。</summary>
    NotApplicable = 3,
}

/// <summary>見直し案の状態。</summary>
public enum ProposalStatus
{
    Pending = 0,
    Applied = 1,
    Rejected = 2,
}
