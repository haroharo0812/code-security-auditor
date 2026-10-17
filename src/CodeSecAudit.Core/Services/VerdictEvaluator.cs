using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Rules;

namespace CodeSecAudit.Core.Services;

/// <summary>
/// 判定のしかた。結論（合格・条件付き合格・判定保留・不合格）と、その理由の文章を作る。
///
/// 1. 不合格の閾値（既定: 高）以上の「未対応」が 1 件でもあれば 不合格
/// 2. そうでなくても、必須の検証段階（ビルド解析・成果物の検査・依存パッケージの検査）を
///    実施できていなければ 判定保留（＝担保できない。黙って合格にしない）
/// 3. 注意の閾値（既定: 中）以上の未対応、またはリスク受容があれば 条件付き合格
/// 4. それ以外は 合格（低・情報の未対応は残ってよい）
///
/// 誤検知・リスク受容にした指摘は件数に数えないが、理由と承認者をレポートに必ず載せる。
/// </summary>
public static class VerdictEvaluator
{
    public static void Evaluate(ScanRun scan, IReadOnlyList<Finding> findings, AuditSettings settings)
    {
        var open = findings.Where(f => f.Status == FindingStatus.Open).ToList();
        scan.CriticalCount = open.Count(f => f.Severity == Severity.Critical);
        scan.HighCount = open.Count(f => f.Severity == Severity.High);
        scan.MediumCount = open.Count(f => f.Severity == Severity.Medium);
        scan.LowCount = open.Count(f => f.Severity == Severity.Low);
        scan.InfoCount = open.Count(f => f.Severity == Severity.Info);
        scan.ExceptionCount = findings.Count(f => f.Status != FindingStatus.Open);
        var accepted = findings.Count(f => f.Status == FindingStatus.Accepted);

        var reasons = new List<string>();
        var failing = open.Count(f => f.Severity >= settings.FailThreshold);
        if (failing > 0)
        {
            scan.Verdict = Verdict.Fail;
            reasons.Add($"{Labels.Of(settings.FailThreshold)}以上の未対応の指摘が {failing} 件あります"
                        + $"（緊急 {scan.CriticalCount} / 高 {scan.HighCount}）。修正するか、正当な理由がある場合のみ例外として登録してください。");
        }

        var missing = MissingChecks(scan, settings).ToList();
        if (missing.Count > 0)
        {
            reasons.Add("次の検証を実施できていないため、ビルド後のプログラムの安全性を担保できません: " + string.Join("、", missing) + "。");
            if (scan.Verdict != Verdict.Fail)
            {
                scan.Verdict = Verdict.Incomplete;
            }
        }

        if (failing == 0 && missing.Count == 0)
        {
            var warning = open.Count(f => f.Severity >= settings.WarnThreshold);
            if (warning > 0 || accepted > 0)
            {
                scan.Verdict = Verdict.ConditionalPass;
                if (warning > 0)
                {
                    reasons.Add($"不合格の基準には当たりませんが、{Labels.Of(settings.WarnThreshold)}以上の未対応が {warning} 件あります。計画的に修正してください。");
                }

                if (accepted > 0)
                {
                    reasons.Add($"リスクを受け入れた指摘が {accepted} 件あります（理由と承認者はレポートに記載）。");
                }
            }
            else
            {
                scan.Verdict = Verdict.Pass;
                reasons.Add($"{Labels.Of(settings.WarnThreshold)}以上の未対応の指摘はなく、必須の検証段階もすべて実施しました。");
            }
        }

        if (scan.ExceptionCount - accepted > 0)
        {
            reasons.Add($"誤検知として除外した指摘が {scan.ExceptionCount - accepted} 件あります（理由はレポートに記載）。");
        }

        scan.VerdictReason = string.Join(Environment.NewLine, reasons);
    }

    /// <summary>必須なのに実施できていない段階の名前。</summary>
    public static IEnumerable<string> MissingChecks(ScanRun scan, AuditSettings settings)
    {
        if (settings.RequireBuildCheck && scan.BuildCheck != CheckState.Done)
        {
            yield return $"ビルド解析（{Labels.Of(scan.BuildCheck)}）";
        }

        if (settings.RequireBinaryCheck && scan.BinaryCheck != CheckState.Done)
        {
            yield return $"ビルド成果物の検査（{Labels.Of(scan.BinaryCheck)}）";
        }

        if (settings.RequireDependencyCheck && scan.DependencyCheck != CheckState.Done)
        {
            yield return $"依存パッケージの検査（{Labels.Of(scan.DependencyCheck)}）";
        }

        if (settings.RequireEnvironmentCheck && scan.EnvironmentCheck != CheckState.Done)
        {
            yield return $"稼働環境の検査（{(scan.EnvironmentCheck == CheckState.NotApplicable ? "稼働環境が未登録" : Labels.Of(scan.EnvironmentCheck))}）";
        }
    }
}
