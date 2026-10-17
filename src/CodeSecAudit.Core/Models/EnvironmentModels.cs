namespace CodeSecAudit.Core.Models;

/// <summary>
/// 稼働環境に出てくる製品（OS・RDBMS・.NET ランタイム）1 つ。m_platform_product が正。
/// サポート期限は endoflife.date の製品名、CVE は NVD の CPE で引く。
/// </summary>
public sealed class PlatformProduct
{
    public string Code { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public ProductCategory Category { get; set; }

    /// <summary>endoflife.date の製品名（空ならサポート期限を調べない）。</summary>
    public string LifecycleSlug { get; set; } = string.Empty;

    /// <summary>NVD で CVE を引く CPE（cpe:2.3:a:vendor:product の形。; 区切りで複数）。空なら CVE を取り込まない。</summary>
    public string CpeMatch { get; set; } = string.Empty;

    /// <summary>CVE を取り込む期間（日）。0 なら全期間（件数の多い OS は直近だけにする）。</summary>
    public int CveWindowDays { get; set; }

    /// <summary>CVE を取り込むか（使わない製品まで取り込むと NVD の制限にかかるため）。</summary>
    public bool CveEnabled { get; set; }

    /// <summary>確認ポイント（m_checkpoint.scope）の分類。windows / linux / sqlserver など。</summary>
    public string CheckpointScope { get; set; } = string.Empty;

    public int SortOrder { get; set; }
}

/// <summary>稼働環境の 1 項目（どの製品の・どの版・どのバージョンか）。</summary>
public sealed class EnvironmentItem
{
    public string ProductCode { get; set; } = string.Empty;

    /// <summary>サポートの単位（サイクル）。例: SQL Server 2022 → "2022"、PostgreSQL 16 → "16"、MySQL 8.4 → "8.4"。</summary>
    public string Cycle { get; set; } = string.Empty;

    /// <summary>入っているバージョン（パッチ・ビルドまで）。例: 16.4、8.4.2、16.0.4135.4。空なら CVE の照合はしない。</summary>
    public string Version { get; set; } = string.Empty;

    public string Note { get; set; } = string.Empty;
}

/// <summary>検証対象（名前）ごとの稼働環境。t_env_profile に JSON で保存する。</summary>
public sealed class EnvironmentProfile
{
    public string TargetName { get; set; } = string.Empty;
    public List<EnvironmentItem> Items { get; set; } = new();
    public DateTime UpdatedAt { get; set; }
    public string UpdatedBy { get; set; } = string.Empty;

    public bool IsEmpty => Items.All(i => string.IsNullOrWhiteSpace(i.ProductCode));
}

/// <summary>製品のサポート期限 1 サイクル分。</summary>
public sealed class LifecycleCycle
{
    public string ProductCode { get; set; } = string.Empty;
    public string Cycle { get; set; } = string.Empty;
    public DateTime? ReleaseDate { get; set; }

    /// <summary>サポート終了日。null で EolReached が false なら未定。</summary>
    public DateTime? EolDate { get; set; }

    /// <summary>日付が無く「終了済み」とだけ分かっている場合。</summary>
    public bool EolReached { get; set; }

    /// <summary>延長サポートの終了日（ある製品だけ）。</summary>
    public DateTime? ExtendedEolDate { get; set; }

    public string Latest { get; set; } = string.Empty;

    /// <summary>
    /// SQL Server の GDR（セキュリティ修正だけの系列）の最新。CU を当てずに GDR だけを当てる運用では、こちらが「最新」になる。
    /// </summary>
    public string LatestGdr { get; set; } = string.Empty;

    public bool Lts { get; set; }
}

/// <summary>CVE 1 件（ある製品について NVD から取り込んだもの）。</summary>
public sealed class CveRecord
{
    public string ProductCode { get; set; } = string.Empty;
    public string CveId { get; set; } = string.Empty;
    public DateTime Published { get; set; }
    public DateTime LastModified { get; set; }
    public double Score { get; set; }
    public Severity Severity { get; set; } = Severity.Medium;
    public string Cwes { get; set; } = string.Empty;
    public string Summary { get; set; } = string.Empty;

    /// <summary>CISA KEV に載っている（実際に悪用された）。</summary>
    public bool InKev { get; set; }

    /// <summary>影響を受けるバージョンの範囲（この製品の CPE に関係するものだけ）。</summary>
    public List<CveRange> Ranges { get; set; } = new();
}

/// <summary>NVD の cpeMatch 1 つ分（影響を受けるバージョンの範囲）。</summary>
public sealed class CveRange
{
    /// <summary>CPE（cpe:2.3:a:vendor:product:version:...）。version が * でなければその版だけ。</summary>
    public string Criteria { get; set; } = string.Empty;

    public string StartIncluding { get; set; } = string.Empty;
    public string StartExcluding { get; set; } = string.Empty;
    public string EndIncluding { get; set; } = string.Empty;
    public string EndExcluding { get; set; } = string.Empty;
}

/// <summary>OS・DB の確認ポイント（手作業で確かめる項目）。m_checkpoint が正。</summary>
public sealed class Checkpoint
{
    public string Code { get; set; } = string.Empty;

    /// <summary>当てはまる範囲（windows / windows-server / linux / sqlserver / postgresql など）。</summary>
    public string Scope { get; set; } = string.Empty;

    public string Title { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;

    /// <summary>確かめ方（実行するコマンドや SQL）。</summary>
    public string HowToCheck { get; set; } = string.Empty;

    /// <summary>「問題なし」と言える状態。</summary>
    public string Expected { get; set; } = string.Empty;

    public string ReferenceUrl { get; set; } = string.Empty;
    public Severity Severity { get; set; } = Severity.Medium;
    public int SortOrder { get; set; }
    public bool Enabled { get; set; } = true;
}

/// <summary>確認ポイントの結果（対象ごと。検証のたびに t_scan_checkpoint へ写す）。</summary>
public sealed class CheckpointResult
{
    public string TargetName { get; set; } = string.Empty;
    public string CheckpointCode { get; set; } = string.Empty;
    public CheckpointStatus Status { get; set; }
    public string Note { get; set; } = string.Empty;
    public string CheckedBy { get; set; } = string.Empty;
    public DateTime? CheckedAt { get; set; }
}

/// <summary>ソースから見つけたデータベース製品の手がかり。</summary>
public sealed record DetectedDatabase(string ProductCode, string Evidence, string Version);
