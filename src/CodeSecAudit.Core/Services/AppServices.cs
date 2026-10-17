using System.Security.Cryptography;
using System.Text;
using CodeSecAudit.Core.Data;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Reporting;
using CodeSecAudit.Core.Repositories;
using CodeSecAudit.Core.Rules;
using CodeSecAudit.Core.Trends;
using CodeSecAudit.Core.Platform;

namespace CodeSecAudit.Core.Services;

/// <summary>
/// アプリ全体で使い回す部品をまとめて作る場所（簡易 DI）。
/// 画面側は new AppServices(config) だけを知っていればよい。
/// </summary>
public sealed class AppServices
{
    public AppServices(AppConfig config, Func<IWebFetcher>? fetcherFactory = null)
    {
        Config = config;
        Database = new SqlDatabase(config.ConnectionString);
        Rules = new RuleRepository(Database);
        Trends = new TrendRepository(Database);
        Scans = new ScanRepository(Database);
        EnvironmentData = new EnvironmentRepository(Database);
        var factory = fetcherFactory ?? (() => new HttpWebFetcher());
        Environment = new EnvironmentService(EnvironmentData, factory);
        TrendUpdate = new TrendService(Trends, Rules, factory) { Platform = Environment };
        Audit = new AuditService(Rules, Scans, Trends, factory) { EnvironmentService = Environment };
        Reports = new ReportService(Scans, Rules, Trends) { EnvironmentData = EnvironmentData };
        Exceptions = new ExceptionService(Scans, Rules);
        Setup = new SetupService(Database, Rules, Trends) { EnvironmentData = EnvironmentData };
    }

    public AppConfig Config { get; }
    public SqlDatabase Database { get; }
    public RuleRepository Rules { get; }
    public TrendRepository Trends { get; }
    public ScanRepository Scans { get; }
    public EnvironmentRepository EnvironmentData { get; }

    /// <summary>⑦ 稼働環境（OS・DB・.NET）の登録・確認ポイント・サポート期限と CVE の取り込み。</summary>
    public EnvironmentService Environment { get; }

    /// <summary>① 最新トレンドの取り込みと、ルールの見直し案の反映。</summary>
    public TrendService TrendUpdate { get; }

    /// <summary>③ 検証の実行。</summary>
    public AuditService Audit { get; }

    /// <summary>⑤ レポートと AI 修正指示の書き出し。</summary>
    public ReportService Reports { get; }

    /// <summary>④ 例外（リスク受容・誤検知）の登録と判定のやり直し。</summary>
    public ExceptionService Exceptions { get; }

    public SetupService Setup { get; }
}

/// <summary>初期データの投入と、初期状態への戻し。</summary>
public sealed class SetupService
{
    private readonly SqlDatabase _db;
    private readonly RuleRepository _rules;
    private readonly TrendRepository _trends;

    public EnvironmentRepository? EnvironmentData { get; init; }

    public SetupService(SqlDatabase db, RuleRepository rules, TrendRepository trends)
    {
        _db = db;
        _rules = rules;
        _trends = trends;
    }

    /// <summary>ルール・取得元・設定が空なら、同梱の初期データを入れる。入れた件数を返す。</summary>
    public int EnsureSeeded(string changedBy = "初期データ")
    {
        var inserted = 0;
        var existing = _rules.GetSettings();
        foreach (var (key, value, description) in BuiltInCatalog.Settings)
        {
            if (!existing.ContainsKey(key))
            {
                _rules.SaveSetting(key, value, description);
                inserted++;
            }
        }

        // 取得元は「足りないものだけ足す」（版を上げたときに新しい取得元が増えるため）
        var existingSources = _trends.ListSources().Select(s => s.Code).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var source in BuiltInCatalog.TrendSources.Where(s => !existingSources.Contains(s.Code)))
        {
            _trends.SaveSource(source);
            inserted++;
        }

        if (EnvironmentData is not null)
        {
            var products = EnvironmentData.ListProducts().Select(p => p.Code).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var product in PlatformCatalog.Products.Where(p => !products.Contains(p.Code)))
            {
                EnvironmentData.SaveProduct(product);
                inserted++;
            }

            var checkpoints = EnvironmentData.ListCheckpoints().Select(c => c.Code).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var checkpoint in PlatformCatalog.Checkpoints.Where(c => !checkpoints.Contains(c.Code)))
            {
                EnvironmentData.SaveCheckpoint(checkpoint);
                inserted++;
            }
        }

        // 同梱ルールも「無いものだけ足す」（既存のルールの編集・トレンドの反映は残す）
        var existingRules = _rules.ListRules().Select(r => r.RuleId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (existingRules.Count > 0)
        {
            foreach (var rule in BuiltInCatalog.Rules.Where(r => !existingRules.Contains(r.RuleId)))
            {
                _rules.SaveRule(rule.Clone(), "seed", "同梱ルールの追加（版の更新）", changedBy);
                inserted++;
            }
        }

        if (_rules.CountRules() == 0)
        {
            _db.RunInTransaction((connection, transaction) =>
            {
                foreach (var rule in BuiltInCatalog.Rules)
                {
                    RuleRepository.SaveRule(connection, transaction, rule);
                    RuleRepository.InsertHistory(connection, transaction, rule.RuleId, "seed", null, rule, "同梱の初期ルール", changedBy);
                }

                return 0;
            });
            inserted += BuiltInCatalog.Rules.Count;
        }

        return inserted;
    }

    /// <summary>同梱のルールだけを工場出荷時の状態に戻す（利用者・トレンドで追加したルールは残す）。</summary>
    public int RestoreBuiltInRules(string changedBy)
    {
        foreach (var rule in BuiltInCatalog.Rules)
        {
            _rules.SaveRule(rule.Clone(), "restore", "同梱の初期状態に戻す", changedBy);
        }

        return BuiltInCatalog.Rules.Count;
    }
}

/// <summary>例外（リスク受容・誤検知）の登録・取り消し。登録したら、その検証の判定をやり直す。</summary>
public sealed class ExceptionService
{
    private readonly ScanRepository _scans;
    private readonly RuleRepository _rules;

    public ExceptionService(ScanRepository scans, RuleRepository rules)
    {
        _scans = scans;
        _rules = rules;
    }

    public ScanRun Register(int scanId, Finding finding, FindingStatus status, string reason, string approvedBy, DateTime? expiresAt)
    {
        if (status == FindingStatus.Open)
        {
            throw new ArgumentException("例外の種類（リスク受容・誤検知）を選んでください。", nameof(status));
        }

        if (string.IsNullOrWhiteSpace(reason) || reason.Trim().Length < 10)
        {
            throw new ArgumentException("理由は 10 文字以上で具体的に書いてください（担保レポートにそのまま載ります）。", nameof(reason));
        }

        if (string.IsNullOrWhiteSpace(approvedBy))
        {
            throw new ArgumentException("承認者を入力してください。", nameof(approvedBy));
        }

        var scan = _scans.GetScan(scanId) ?? throw new InvalidOperationException($"検証 #{scanId} がありません。");
        _scans.SaveSuppression(new Suppression
        {
            TargetName = scan.TargetName,
            RuleId = finding.RuleId,
            Fingerprint = finding.Fingerprint,
            Status = status,
            Reason = reason.Trim(),
            ApprovedBy = approvedBy.Trim(),
            ExpiresAt = expiresAt,
            FilePath = finding.FilePath,
            Snippet = finding.Snippet,
        });
        var shown = reason.Trim() + (expiresAt is null ? string.Empty : $"（期限 {expiresAt:yyyy-MM-dd}）");
        _scans.UpdateFindingStatus(finding.FindingId, status, shown, approvedBy.Trim());
        return Reevaluate(scan);
    }

    public ScanRun Revoke(int scanId, Finding finding)
    {
        var scan = _scans.GetScan(scanId) ?? throw new InvalidOperationException($"検証 #{scanId} がありません。");
        _scans.DeleteSuppression(scan.TargetName, finding.Fingerprint);
        _scans.UpdateFindingStatus(finding.FindingId, FindingStatus.Open, string.Empty, string.Empty);
        return Reevaluate(scan);
    }

    private ScanRun Reevaluate(ScanRun scan)
    {
        var settings = AuditService.LoadAuditSettings(_rules.GetSettings());
        VerdictEvaluator.Evaluate(scan, _scans.ListFindings(scan.ScanId), settings);
        _scans.UpdateScanVerdict(scan);
        return scan;
    }
}

/// <summary>書き出したファイル 1 つ。</summary>
public sealed record ExportedFile(string Kind, string Path, string Sha256);

/// <summary>レポートと AI 修正指示の書き出し。書き出したファイルの SHA-256 を DB に残す（後から改ざんを見分けるため）。</summary>
public sealed class ReportService
{
    public const string ResultHtml = "確認結果レポート(HTML)";
    public const string ResultMarkdown = "確認結果レポート(Markdown)";
    public const string AssuranceHtml = "担保報告書(HTML)";
    public const string AiInstructions = "AI修正指示(Markdown)";

    private readonly ScanRepository _scans;
    private readonly RuleRepository _rules;
    private readonly TrendRepository _trends;

    public EnvironmentRepository? EnvironmentData { get; init; }

    public ReportService(ScanRepository scans, RuleRepository rules, TrendRepository trends)
    {
        _scans = scans;
        _rules = rules;
        _trends = trends;
    }

    public ReportData Load(int scanId)
    {
        var scan = _scans.GetScan(scanId) ?? throw new InvalidOperationException($"検証 #{scanId} がありません。");
        var findings = _scans.ListFindings(scanId);
        var previous = _scans.GetPreviousScan(scan.TargetName, scanId);
        var resolved = 0;
        if (previous is not null)
        {
            var now = findings.Select(f => f.Fingerprint).ToHashSet(StringComparer.Ordinal);
            resolved = _scans.GetFingerprints(previous.ScanId).Count(fp => !now.Contains(fp));
        }

        return new ReportData
        {
            Scan = scan,
            Findings = findings,
            Artifacts = _scans.ListArtifacts(scanId),
            Dependencies = _scans.ListDependencies(scanId),
            Rules = _rules.ListRules().ToDictionary(r => r.RuleId, StringComparer.OrdinalIgnoreCase),
            TrendSources = _trends.ListSources(),
            ManifestHash = _scans.GetManifestHash(scanId),
            Settings = AuditService.LoadAuditSettings(_rules.GetSettings()),
            Previous = previous,
            ResolvedSincePrevious = resolved,
            EnvironmentJson = _scans.GetEnvironmentJson(scanId),
            Checkpoints = EnvironmentData?.ListScanCheckpoints(scanId) ?? new(),
        };
    }

    /// <summary>選んだ種類を書き出す。ファイル名は「対象名_種類_検証番号.拡張子」。</summary>
    public List<ExportedFile> Export(int scanId, string directory, IEnumerable<string> kinds, AiInstructionOptions? aiOptions = null)
    {
        var data = Load(scanId);
        Directory.CreateDirectory(directory);
        var safeName = string.Concat(data.Scan.TargetName.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c));
        var stamp = $"{data.Scan.StartedAt:yyyyMMdd}_#{scanId}";
        var files = new List<ExportedFile>();

        foreach (var kind in kinds)
        {
            var (name, content) = kind switch
            {
                ResultHtml => ($"{safeName}_セキュリティ確認結果レポート_{stamp}.html", HtmlReportWriter.WriteResultReport(data)),
                ResultMarkdown => ($"{safeName}_セキュリティ確認結果レポート_{stamp}.md", MarkdownReportWriter.WriteResultReport(data)),
                AssuranceHtml => ($"{safeName}_セキュリティ担保報告書_{stamp}.html", HtmlReportWriter.WriteAssuranceReport(data)),
                AiInstructions => ($"{safeName}_AI修正指示_{stamp}.md", MarkdownReportWriter.WriteAiInstructions(data, aiOptions)),
                _ => throw new ArgumentException($"未対応の種類です: {kind}"),
            };

            var path = Path.Combine(directory, name.Replace('#', 'n'));
            var bytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: true).GetBytes(content);
            File.WriteAllBytes(path, bytes);
            var hash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
            _scans.SaveReport(scanId, kind, path, hash);
            files.Add(new ExportedFile(kind, path, hash));
        }

        return files;
    }

    public static readonly string[] AllKinds = { ResultHtml, AssuranceHtml, AiInstructions, ResultMarkdown };
}
