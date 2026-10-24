/*
    コードセキュリティ検証システム（CodeSecAuditDb）のテーブル定義。
    何度流しても安全なように「無ければ作る」書き方にしている。
    BOM 無し UTF-8 なので、sqlcmd では必ず -f 65001 を付けて実行する。

    m_  … マスタ（設定・検証ルール・トレンドの取得元）
    t_  … トランザクション（トレンドの取得結果・見直し案・検証の実行結果・例外・レポート）
*/
IF DB_ID(N'CodeSecAuditDb') IS NULL
BEGIN
    CREATE DATABASE CodeSecAuditDb;
END
GO

/* SQL Server Express は新しい DB を AUTO_CLOSE ON で作る。使っていない間に DB が閉じ、
   アプリを起動するたびに開き直して数秒遅れるので OFF にする（既にある DB にも効く） */
IF EXISTS (SELECT 1 FROM sys.databases WHERE name = N'CodeSecAuditDb' AND is_auto_close_on = 1)
    ALTER DATABASE [CodeSecAuditDb] SET AUTO_CLOSE OFF;
GO

USE CodeSecAuditDb;
GO

/* ---------- マスタ ---------- */

IF OBJECT_ID(N'dbo.m_setting') IS NULL
CREATE TABLE dbo.m_setting
(
    setting_key   NVARCHAR(100)  NOT NULL CONSTRAINT PK_m_setting PRIMARY KEY,
    setting_value NVARCHAR(MAX)  NOT NULL,
    description   NVARCHAR(400)  NOT NULL CONSTRAINT DF_m_setting_description DEFAULT (N''),
    updated_at    DATETIME2(0)   NOT NULL CONSTRAINT DF_m_setting_updated_at DEFAULT (SYSDATETIME())
);
GO

/* 検証ルール。画面から追加・編集でき、トレンドの反映でも更新される */
IF OBJECT_ID(N'dbo.m_rule') IS NULL
CREATE TABLE dbo.m_rule
(
    rule_id        NVARCHAR(40)   NOT NULL CONSTRAINT PK_m_rule PRIMARY KEY,
    title          NVARCHAR(200)  NOT NULL,
    category       NVARCHAR(100)  NOT NULL CONSTRAINT DF_m_rule_category DEFAULT (N''),
    cwe            NVARCHAR(100)  NOT NULL CONSTRAINT DF_m_rule_cwe DEFAULT (N''),
    owasp          NVARCHAR(100)  NOT NULL CONSTRAINT DF_m_rule_owasp DEFAULT (N''),
    ca_rule        NVARCHAR(100)  NOT NULL CONSTRAINT DF_m_rule_ca_rule DEFAULT (N''),
    detector       NVARCHAR(30)   NOT NULL,
    pattern        NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_m_rule_pattern DEFAULT (N''),
    file_glob      NVARCHAR(400)  NOT NULL CONSTRAINT DF_m_rule_file_glob DEFAULT (N''),
    severity       TINYINT        NOT NULL,
    base_severity  TINYINT        NOT NULL,
    message        NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_m_rule_message DEFAULT (N''),
    rationale      NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_m_rule_rationale DEFAULT (N''),
    fix_guidance   NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_m_rule_fix_guidance DEFAULT (N''),
    ai_instruction NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_m_rule_ai_instruction DEFAULT (N''),
    reference_url  NVARCHAR(1000) NOT NULL CONSTRAINT DF_m_rule_reference_url DEFAULT (N''),
    origin         NVARCHAR(20)   NOT NULL CONSTRAINT DF_m_rule_origin DEFAULT (N'builtin'),
    trend_note     NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_m_rule_trend_note DEFAULT (N''),
    mask_snippet   BIT            NOT NULL CONSTRAINT DF_m_rule_mask_snippet DEFAULT (0),
    skip_tests     BIT            NOT NULL CONSTRAINT DF_m_rule_skip_tests DEFAULT (0),
    enabled        BIT            NOT NULL CONSTRAINT DF_m_rule_enabled DEFAULT (1),
    updated_at     DATETIME2(0)   NOT NULL CONSTRAINT DF_m_rule_updated_at DEFAULT (SYSDATETIME()),
    CONSTRAINT CK_m_rule_severity CHECK (severity BETWEEN 0 AND 4 AND base_severity BETWEEN 0 AND 4)
);
GO

/* ルールの変更履歴（誰が・いつ・なぜ変えたか。担保レポートの説明責任のため） */
IF OBJECT_ID(N'dbo.t_rule_history') IS NULL
CREATE TABLE dbo.t_rule_history
(
    history_id  INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_t_rule_history PRIMARY KEY,
    rule_id     NVARCHAR(40)   NOT NULL,
    change_kind NVARCHAR(30)   NOT NULL,
    before_json NVARCHAR(MAX)  NULL,
    after_json  NVARCHAR(MAX)  NULL,
    reason      NVARCHAR(1000) NOT NULL CONSTRAINT DF_t_rule_history_reason DEFAULT (N''),
    changed_by  NVARCHAR(200)  NOT NULL CONSTRAINT DF_t_rule_history_changed_by DEFAULT (N''),
    changed_at  DATETIME2(0)   NOT NULL CONSTRAINT DF_t_rule_history_changed_at DEFAULT (SYSDATETIME())
);
GO

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_t_rule_history_rule')
    CREATE INDEX IX_t_rule_history_rule ON dbo.t_rule_history (rule_id, changed_at);
GO

/* トレンドの取得元（信頼できる発行者の機械可読データのみ） */
IF OBJECT_ID(N'dbo.m_trend_source') IS NULL
CREATE TABLE dbo.m_trend_source
(
    source_id       INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_m_trend_source PRIMARY KEY,
    code            NVARCHAR(50)   NOT NULL CONSTRAINT UQ_m_trend_source_code UNIQUE,
    name            NVARCHAR(200)  NOT NULL,
    publisher       NVARCHAR(200)  NOT NULL,
    url             NVARCHAR(1000) NOT NULL,
    home_url        NVARCHAR(1000) NOT NULL CONSTRAINT DF_m_trend_source_home_url DEFAULT (N''),
    kind            NVARCHAR(40)   NOT NULL,
    trust_note      NVARCHAR(1000) NOT NULL CONSTRAINT DF_m_trend_source_trust_note DEFAULT (N''),
    enabled         BIT            NOT NULL CONSTRAINT DF_m_trend_source_enabled DEFAULT (1),
    last_fetched_at DATETIME2(0)   NULL,
    last_hash       NVARCHAR(64)   NOT NULL CONSTRAINT DF_m_trend_source_last_hash DEFAULT (N''),
    last_status     NVARCHAR(1000) NOT NULL CONSTRAINT DF_m_trend_source_last_status DEFAULT (N''),
    sort_order      INT            NOT NULL CONSTRAINT DF_m_trend_source_sort_order DEFAULT (0),
    CONSTRAINT CK_m_trend_source_https CHECK (url LIKE N'https://%')
);
GO

/* ---------- トレンド ---------- */

/* 取得元から読み取った傾向（取得のたびに取得元ごとに入れ替える） */
IF OBJECT_ID(N'dbo.t_trend_signal') IS NULL
CREATE TABLE dbo.t_trend_signal
(
    signal_id   INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_t_trend_signal PRIMARY KEY,
    source_code NVARCHAR(50)   NOT NULL,
    signal_key  NVARCHAR(100)  NOT NULL,
    title       NVARCHAR(400)  NOT NULL CONSTRAINT DF_t_trend_signal_title DEFAULT (N''),
    value       FLOAT          NOT NULL CONSTRAINT DF_t_trend_signal_value DEFAULT (0),
    rank_no     INT            NOT NULL CONSTRAINT DF_t_trend_signal_rank_no DEFAULT (0),
    detail      NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_t_trend_signal_detail DEFAULT (N''),
    url         NVARCHAR(1000) NOT NULL CONSTRAINT DF_t_trend_signal_url DEFAULT (N''),
    fetched_at  DATETIME2(0)   NOT NULL
);
GO

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_t_trend_signal_source')
    CREATE INDEX IX_t_trend_signal_source ON dbo.t_trend_signal (source_code, signal_key);
GO

/* 取得の記録（いつ・どこから・何が取れたか） */
IF OBJECT_ID(N'dbo.t_trend_fetch_log') IS NULL
CREATE TABLE dbo.t_trend_fetch_log
(
    log_id       INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_t_trend_fetch_log PRIMARY KEY,
    source_code  NVARCHAR(50)   NOT NULL,
    fetched_at   DATETIME2(0)   NOT NULL,
    succeeded    BIT            NOT NULL,
    changed      BIT            NOT NULL CONSTRAINT DF_t_trend_fetch_log_changed DEFAULT (0),
    content_hash NVARCHAR(64)   NOT NULL CONSTRAINT DF_t_trend_fetch_log_content_hash DEFAULT (N''),
    message      NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_t_trend_fetch_log_message DEFAULT (N'')
);
GO

/* トレンドから作った「ルールの見直し案」。反映するかは人が決める */
IF OBJECT_ID(N'dbo.t_rule_proposal') IS NULL
CREATE TABLE dbo.t_rule_proposal
(
    proposal_id       INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_t_rule_proposal PRIMARY KEY,
    kind              NVARCHAR(40)   NOT NULL,
    rule_id           NVARCHAR(40)   NOT NULL CONSTRAINT DF_t_rule_proposal_rule_id DEFAULT (N''),
    title             NVARCHAR(400)  NOT NULL,
    detail            NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_t_rule_proposal_detail DEFAULT (N''),
    source_code       NVARCHAR(50)   NOT NULL CONSTRAINT DF_t_rule_proposal_source_code DEFAULT (N''),
    current_severity  TINYINT        NULL,
    proposed_severity TINYINT        NULL,
    payload           NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_t_rule_proposal_payload DEFAULT (N''),
    status            TINYINT        NOT NULL CONSTRAINT DF_t_rule_proposal_status DEFAULT (0),
    created_at        DATETIME2(0)   NOT NULL CONSTRAINT DF_t_rule_proposal_created_at DEFAULT (SYSDATETIME()),
    decided_at        DATETIME2(0)   NULL
);
GO

/* NuGet の既知の脆弱性フィード（取り込み時に丸ごと入れ替える。検証時は通信せずにこれと照合する） */
IF OBJECT_ID(N'dbo.t_vuln_feed') IS NULL
CREATE TABLE dbo.t_vuln_feed
(
    entry_id   INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_t_vuln_feed PRIMARY KEY,
    package_id NVARCHAR(200)  NOT NULL,
    url        NVARCHAR(500)  NOT NULL,
    severity   TINYINT        NOT NULL,
    versions   NVARCHAR(400)  NOT NULL
);
GO

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_t_vuln_feed_package')
    CREATE INDEX IX_t_vuln_feed_package ON dbo.t_vuln_feed (package_id);
GO

/* ---------- 検証の実行 ---------- */

IF OBJECT_ID(N'dbo.t_scan') IS NULL
CREATE TABLE dbo.t_scan
(
    scan_id                INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_t_scan PRIMARY KEY,
    target_path            NVARCHAR(1000) NOT NULL,
    target_name            NVARCHAR(200)  NOT NULL,
    started_at             DATETIME2(0)   NOT NULL,
    finished_at            DATETIME2(0)   NULL,
    file_count             INT            NOT NULL CONSTRAINT DF_t_scan_file_count DEFAULT (0),
    line_count             INT            NOT NULL CONSTRAINT DF_t_scan_line_count DEFAULT (0),
    rule_count             INT            NOT NULL CONSTRAINT DF_t_scan_rule_count DEFAULT (0),
    rule_set_hash          NVARCHAR(64)   NOT NULL CONSTRAINT DF_t_scan_rule_set_hash DEFAULT (N''),
    rule_snapshot          NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_t_scan_rule_snapshot DEFAULT (N''),
    trend_basis_at         DATETIME2(0)   NULL,
    build_check            TINYINT        NOT NULL CONSTRAINT DF_t_scan_build_check DEFAULT (0),
    binary_check           TINYINT        NOT NULL CONSTRAINT DF_t_scan_binary_check DEFAULT (0),
    dependency_check       TINYINT        NOT NULL CONSTRAINT DF_t_scan_dependency_check DEFAULT (0),
    build_summary          NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_t_scan_build_summary DEFAULT (N''),
    binary_summary         NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_t_scan_binary_summary DEFAULT (N''),
    dependency_summary     NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_t_scan_dependency_summary DEFAULT (N''),
    build_log              NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_t_scan_build_log DEFAULT (N''),
    artifact_manifest_hash NVARCHAR(64)   NOT NULL CONSTRAINT DF_t_scan_artifact_manifest_hash DEFAULT (N''),
    verdict                TINYINT        NOT NULL CONSTRAINT DF_t_scan_verdict DEFAULT (2),
    verdict_reason         NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_t_scan_verdict_reason DEFAULT (N''),
    critical_count         INT            NOT NULL CONSTRAINT DF_t_scan_critical_count DEFAULT (0),
    high_count             INT            NOT NULL CONSTRAINT DF_t_scan_high_count DEFAULT (0),
    medium_count           INT            NOT NULL CONSTRAINT DF_t_scan_medium_count DEFAULT (0),
    low_count              INT            NOT NULL CONSTRAINT DF_t_scan_low_count DEFAULT (0),
    info_count             INT            NOT NULL CONSTRAINT DF_t_scan_info_count DEFAULT (0),
    exception_count        INT            NOT NULL CONSTRAINT DF_t_scan_exception_count DEFAULT (0),
    tool_version           NVARCHAR(50)   NOT NULL CONSTRAINT DF_t_scan_tool_version DEFAULT (N''),
    operator_name          NVARCHAR(200)  NOT NULL CONSTRAINT DF_t_scan_operator_name DEFAULT (N'')
);
GO

IF OBJECT_ID(N'dbo.t_finding') IS NULL
CREATE TABLE dbo.t_finding
(
    finding_id    BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_t_finding PRIMARY KEY,
    scan_id       INT            NOT NULL CONSTRAINT FK_t_finding_scan REFERENCES dbo.t_scan (scan_id) ON DELETE CASCADE,
    rule_id       NVARCHAR(40)   NOT NULL,
    title         NVARCHAR(200)  NOT NULL,
    severity      TINYINT        NOT NULL,
    source        TINYINT        NOT NULL,
    file_path     NVARCHAR(1000) NOT NULL,
    line_no       INT            NOT NULL,
    column_no     INT            NOT NULL,
    snippet       NVARCHAR(1000) NOT NULL,
    message       NVARCHAR(MAX)  NOT NULL,
    fingerprint   NVARCHAR(64)   NOT NULL,
    status        TINYINT        NOT NULL CONSTRAINT DF_t_finding_status DEFAULT (0),
    status_reason NVARCHAR(1000) NOT NULL CONSTRAINT DF_t_finding_status_reason DEFAULT (N''),
    status_by     NVARCHAR(200)  NOT NULL CONSTRAINT DF_t_finding_status_by DEFAULT (N''),
    is_new        BIT            NOT NULL CONSTRAINT DF_t_finding_is_new DEFAULT (1)
);
GO

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_t_finding_scan')
    CREATE INDEX IX_t_finding_scan ON dbo.t_finding (scan_id, severity);
GO

/* 例外（リスク受容・誤検知）。指紋に紐づき、次回以降の検証にも引き継がれる */
IF OBJECT_ID(N'dbo.t_suppression') IS NULL
CREATE TABLE dbo.t_suppression
(
    suppression_id INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_t_suppression PRIMARY KEY,
    target_name    NVARCHAR(200)  NOT NULL,
    rule_id        NVARCHAR(40)   NOT NULL,
    fingerprint    NVARCHAR(64)   NOT NULL,
    status         TINYINT        NOT NULL,
    reason         NVARCHAR(1000) NOT NULL,
    approved_by    NVARCHAR(200)  NOT NULL,
    created_at     DATETIME2(0)   NOT NULL CONSTRAINT DF_t_suppression_created_at DEFAULT (SYSDATETIME()),
    expires_at     DATETIME2(0)   NULL,
    file_path      NVARCHAR(1000) NOT NULL CONSTRAINT DF_t_suppression_file_path DEFAULT (N''),
    snippet        NVARCHAR(1000) NOT NULL CONSTRAINT DF_t_suppression_snippet DEFAULT (N''),
    CONSTRAINT UQ_t_suppression UNIQUE (target_name, fingerprint),
    CONSTRAINT CK_t_suppression_reason CHECK (LEN(reason) > 0 AND LEN(approved_by) > 0)
);
GO

/* ビルド成果物（SHA-256 を担保レポートに載せる） */
IF OBJECT_ID(N'dbo.t_artifact') IS NULL
CREATE TABLE dbo.t_artifact
(
    artifact_id      INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_t_artifact PRIMARY KEY,
    scan_id          INT            NOT NULL CONSTRAINT FK_t_artifact_scan REFERENCES dbo.t_scan (scan_id) ON DELETE CASCADE,
    relative_path    NVARCHAR(1000) NOT NULL,
    size_bytes       BIGINT         NOT NULL,
    sha256           NVARCHAR(64)   NOT NULL,
    file_version     NVARCHAR(100)  NOT NULL CONSTRAINT DF_t_artifact_file_version DEFAULT (N''),
    is_own           BIT            NOT NULL CONSTRAINT DF_t_artifact_is_own DEFAULT (0),
    has_signature    BIT            NOT NULL CONSTRAINT DF_t_artifact_has_signature DEFAULT (0),
    is_debug         BIT            NOT NULL CONSTRAINT DF_t_artifact_is_debug DEFAULT (0),
    target_framework NVARCHAR(200)  NOT NULL CONSTRAINT DF_t_artifact_target_framework DEFAULT (N'')
);
GO

IF OBJECT_ID(N'dbo.t_dependency') IS NULL
CREATE TABLE dbo.t_dependency
(
    dependency_id INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_t_dependency PRIMARY KEY,
    scan_id       INT            NOT NULL CONSTRAINT FK_t_dependency_scan REFERENCES dbo.t_scan (scan_id) ON DELETE CASCADE,
    package_id    NVARCHAR(200)  NOT NULL,
    version       NVARCHAR(100)  NOT NULL,
    is_direct     BIT            NOT NULL,
    declared_in   NVARCHAR(1000) NOT NULL CONSTRAINT DF_t_dependency_declared_in DEFAULT (N''),
    max_severity  TINYINT        NOT NULL CONSTRAINT DF_t_dependency_max_severity DEFAULT (0),
    advisories    NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_t_dependency_advisories DEFAULT (N''),
    is_deprecated BIT            NOT NULL CONSTRAINT DF_t_dependency_is_deprecated DEFAULT (0),
    note          NVARCHAR(1000) NOT NULL CONSTRAINT DF_t_dependency_note DEFAULT (N'')
);
GO

/* 書き出したレポート（ファイルの SHA-256 も残し、後から改ざんを見分けられるようにする） */
IF OBJECT_ID(N'dbo.t_report') IS NULL
CREATE TABLE dbo.t_report
(
    report_id  INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_t_report PRIMARY KEY,
    scan_id    INT            NOT NULL CONSTRAINT FK_t_report_scan REFERENCES dbo.t_scan (scan_id) ON DELETE CASCADE,
    kind       NVARCHAR(40)   NOT NULL,
    file_path  NVARCHAR(1000) NOT NULL,
    sha256     NVARCHAR(64)   NOT NULL,
    created_at DATETIME2(0)   NOT NULL CONSTRAINT DF_t_report_created_at DEFAULT (SYSDATETIME())
);
GO

/* ---------- 稼働環境（OS・DB・.NET）と CVE ---------- */

/* 稼働環境に出てくる製品（サポート期限は endoflife.date、CVE は NVD の CPE で引く） */
IF OBJECT_ID(N'dbo.m_platform_product') IS NULL
CREATE TABLE dbo.m_platform_product
(
    code             NVARCHAR(50)   NOT NULL CONSTRAINT PK_m_platform_product PRIMARY KEY,
    name             NVARCHAR(200)  NOT NULL,
    category         NVARCHAR(20)   NOT NULL,
    lifecycle_slug   NVARCHAR(100)  NOT NULL CONSTRAINT DF_m_platform_product_lifecycle_slug DEFAULT (N''),
    cpe_match        NVARCHAR(1000) NOT NULL CONSTRAINT DF_m_platform_product_cpe_match DEFAULT (N''),
    cve_window_days  INT            NOT NULL CONSTRAINT DF_m_platform_product_cve_window_days DEFAULT (0),
    cve_enabled      BIT            NOT NULL CONSTRAINT DF_m_platform_product_cve_enabled DEFAULT (0),
    checkpoint_scope NVARCHAR(50)   NOT NULL CONSTRAINT DF_m_platform_product_checkpoint_scope DEFAULT (N''),
    sort_order       INT            NOT NULL CONSTRAINT DF_m_platform_product_sort_order DEFAULT (0)
);
GO

/* サポート期限（取り込みのたびに製品ごとに入れ替え） */
IF OBJECT_ID(N'dbo.t_lifecycle') IS NULL
CREATE TABLE dbo.t_lifecycle
(
    product_code     NVARCHAR(50)  NOT NULL,
    cycle            NVARCHAR(50)  NOT NULL,
    release_date     DATE          NULL,
    eol_date         DATE          NULL,
    eol_reached      BIT           NOT NULL CONSTRAINT DF_t_lifecycle_eol_reached DEFAULT (0),
    extended_eol     DATE          NULL,
    latest           NVARCHAR(100) NOT NULL CONSTRAINT DF_t_lifecycle_latest DEFAULT (N''),
    latest_gdr       NVARCHAR(100) NOT NULL CONSTRAINT DF_t_lifecycle_latest_gdr DEFAULT (N''),
    lts              BIT           NOT NULL CONSTRAINT DF_t_lifecycle_lts DEFAULT (0),
    fetched_at       DATETIME2(0)  NOT NULL,
    CONSTRAINT PK_t_lifecycle PRIMARY KEY (product_code, cycle)
);
GO

/* CVE（NVD から製品ごとに差分で取り込む） */
IF OBJECT_ID(N'dbo.t_cve') IS NULL
CREATE TABLE dbo.t_cve
(
    product_code  NVARCHAR(50)   NOT NULL,
    cve_id        NVARCHAR(30)   NOT NULL,
    published     DATETIME2(0)   NOT NULL,
    last_modified DATETIME2(0)   NOT NULL,
    score         FLOAT          NOT NULL CONSTRAINT DF_t_cve_score DEFAULT (0),
    severity      TINYINT        NOT NULL,
    cwes          NVARCHAR(400)  NOT NULL CONSTRAINT DF_t_cve_cwes DEFAULT (N''),
    summary       NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_t_cve_summary DEFAULT (N''),
    ranges        NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_t_cve_ranges DEFAULT (N''),
    CONSTRAINT PK_t_cve PRIMARY KEY (product_code, cve_id)
);
GO

/* CVE の取り込み状況（製品ごとに、どこまで取り込んだか） */
IF OBJECT_ID(N'dbo.t_cve_fetch_state') IS NULL
CREATE TABLE dbo.t_cve_fetch_state
(
    product_code     NVARCHAR(50)   NOT NULL CONSTRAINT PK_t_cve_fetch_state PRIMARY KEY,
    full_fetched_at  DATETIME2(0)   NULL,
    last_fetched_at  DATETIME2(0)   NULL,
    last_status      NVARCHAR(1000) NOT NULL CONSTRAINT DF_t_cve_fetch_state_last_status DEFAULT (N''),
    cve_count        INT            NOT NULL CONSTRAINT DF_t_cve_fetch_state_cve_count DEFAULT (0)
);
GO

/* CISA KEV に載っている CVE（CVE と突き合わせて「実際に悪用された」を示す） */
IF OBJECT_ID(N'dbo.t_kev') IS NULL
CREATE TABLE dbo.t_kev
(
    cve_id          NVARCHAR(30)  NOT NULL CONSTRAINT PK_t_kev PRIMARY KEY,
    vendor_project  NVARCHAR(200) NOT NULL CONSTRAINT DF_t_kev_vendor DEFAULT (N''),
    product         NVARCHAR(200) NOT NULL CONSTRAINT DF_t_kev_product DEFAULT (N''),
    date_added      DATE          NULL,
    ransomware      BIT           NOT NULL CONSTRAINT DF_t_kev_ransomware DEFAULT (0)
);
GO

/* 検証対象ごとの稼働環境（OS・DB・.NET のサイクルとバージョン） */
IF OBJECT_ID(N'dbo.t_env_profile') IS NULL
CREATE TABLE dbo.t_env_profile
(
    target_name NVARCHAR(200)  NOT NULL CONSTRAINT PK_t_env_profile PRIMARY KEY,
    items_json  NVARCHAR(MAX)  NOT NULL,
    updated_at  DATETIME2(0)   NOT NULL CONSTRAINT DF_t_env_profile_updated_at DEFAULT (SYSDATETIME()),
    updated_by  NVARCHAR(200)  NOT NULL CONSTRAINT DF_t_env_profile_updated_by DEFAULT (N'')
);
GO

/* OS・DB の確認ポイント（手作業で確かめる項目） */
IF OBJECT_ID(N'dbo.m_checkpoint') IS NULL
CREATE TABLE dbo.m_checkpoint
(
    code          NVARCHAR(50)   NOT NULL CONSTRAINT PK_m_checkpoint PRIMARY KEY,
    scope         NVARCHAR(50)   NOT NULL,
    title         NVARCHAR(300)  NOT NULL,
    description   NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_m_checkpoint_description DEFAULT (N''),
    how_to_check  NVARCHAR(MAX)  NOT NULL CONSTRAINT DF_m_checkpoint_how DEFAULT (N''),
    expected      NVARCHAR(1000) NOT NULL CONSTRAINT DF_m_checkpoint_expected DEFAULT (N''),
    reference_url NVARCHAR(1000) NOT NULL CONSTRAINT DF_m_checkpoint_url DEFAULT (N''),
    severity      TINYINT        NOT NULL,
    sort_order    INT            NOT NULL CONSTRAINT DF_m_checkpoint_sort DEFAULT (0),
    enabled       BIT            NOT NULL CONSTRAINT DF_m_checkpoint_enabled DEFAULT (1)
);
GO

/* 確認ポイントの結果（対象ごとの最新） */
IF OBJECT_ID(N'dbo.t_checkpoint_result') IS NULL
CREATE TABLE dbo.t_checkpoint_result
(
    target_name     NVARCHAR(200)  NOT NULL,
    checkpoint_code NVARCHAR(50)   NOT NULL,
    status          TINYINT        NOT NULL,
    note            NVARCHAR(1000) NOT NULL CONSTRAINT DF_t_checkpoint_result_note DEFAULT (N''),
    checked_by      NVARCHAR(200)  NOT NULL CONSTRAINT DF_t_checkpoint_result_by DEFAULT (N''),
    checked_at      DATETIME2(0)   NULL,
    CONSTRAINT PK_t_checkpoint_result PRIMARY KEY (target_name, checkpoint_code)
);
GO

/* 検証した時点の確認ポイントの結果（担保報告書の根拠として、検証ごとに写しを残す） */
IF OBJECT_ID(N'dbo.t_scan_checkpoint') IS NULL
CREATE TABLE dbo.t_scan_checkpoint
(
    scan_id         INT            NOT NULL CONSTRAINT FK_t_scan_checkpoint_scan REFERENCES dbo.t_scan (scan_id) ON DELETE CASCADE,
    checkpoint_code NVARCHAR(50)   NOT NULL,
    scope           NVARCHAR(50)   NOT NULL,
    title           NVARCHAR(300)  NOT NULL,
    severity        TINYINT        NOT NULL CONSTRAINT DF_t_scan_checkpoint_severity DEFAULT (2),
    status          TINYINT        NOT NULL,
    note            NVARCHAR(1000) NOT NULL CONSTRAINT DF_t_scan_checkpoint_note DEFAULT (N''),
    checked_by      NVARCHAR(200)  NOT NULL CONSTRAINT DF_t_scan_checkpoint_by DEFAULT (N''),
    checked_at      DATETIME2(0)   NULL,
    CONSTRAINT PK_t_scan_checkpoint PRIMARY KEY (scan_id, checkpoint_code)
);
GO

/* 既存のデータベースへの列の追加（稼働環境の段階） */
IF COL_LENGTH(N'dbo.t_scan', N'environment_check') IS NULL
    ALTER TABLE dbo.t_scan ADD environment_check TINYINT NOT NULL CONSTRAINT DF_t_scan_environment_check DEFAULT (3);
GO
IF COL_LENGTH(N'dbo.t_scan', N'environment_summary') IS NULL
    ALTER TABLE dbo.t_scan ADD environment_summary NVARCHAR(MAX) NOT NULL CONSTRAINT DF_t_scan_environment_summary DEFAULT (N'');
GO
IF COL_LENGTH(N'dbo.t_scan', N'environment_json') IS NULL
    ALTER TABLE dbo.t_scan ADD environment_json NVARCHAR(MAX) NOT NULL CONSTRAINT DF_t_scan_environment_json DEFAULT (N'');
GO
IF COL_LENGTH(N'dbo.t_lifecycle', N'latest_gdr') IS NULL
    ALTER TABLE dbo.t_lifecycle ADD latest_gdr NVARCHAR(100) NOT NULL CONSTRAINT DF_t_lifecycle_latest_gdr DEFAULT (N'');
GO

PRINT N'CodeSecAuditDb のテーブルを確認・作成しました。';
GO
