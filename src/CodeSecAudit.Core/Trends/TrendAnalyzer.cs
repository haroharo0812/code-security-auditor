using System.Text.Json;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Rules;

namespace CodeSecAudit.Core.Trends;

/// <summary>見直し案を作るときの基準。</summary>
public sealed class TrendCriteria
{
    /// <summary>KEV の順位がこれ以内の CWE を「いま狙われている」とみなす。</summary>
    public int KevRankLimit { get; set; } = 15;

    /// <summary>CWE Top 25 の順位がこれ以内の CWE を「特に危険」とみなす。</summary>
    public int Top25RankLimit { get; set; } = 10;
}

/// <summary>
/// 取り込んだ傾向（トレンド）と、いまの検証ルールを突き合わせて「見直し案」を作る。
/// 反映するかどうかは人が決める（勝手にルールを変えない）。どれも根拠の取得元と数字を説明に書く。
///
/// ・重大度の見直し … CWE が KEV の上位（実際に悪用が多い）か CWE Top 25 の上位なら 1 段上げる。
///                    どちらにも当たらなくなったら、定義時の重さへ戻す案を出す
/// ・根拠の更新     … ルールに「KEV 直近 1 年で n 件（m 位）／Top 25 の k 位」を書き込む
/// ・公式ルールの追加 … Microsoft のセキュリティ規則のうち、どの検証ルールにも対応づいていないもの
/// ・分類の更新     … OWASP の対応 CWE から見て、ルールの OWASP 分類が違っていれば直す
/// ・サポート期限の更新 … .NET のサポート終了日が同梱・前回の値と違っていれば置き換える
/// </summary>
public static class TrendAnalyzer
{
    public static List<RuleProposal> CreateProposals(
        IReadOnlyList<RuleDefinition> rules,
        IReadOnlyList<TrendSignal> signals,
        FrameworkSupportTable currentFrameworks,
        TrendCriteria criteria,
        IReadOnlyDictionary<string, string>? settings = null)
    {
        var proposals = new List<RuleProposal>();
        var kev = signals.Where(s => s.SourceCode == "cisa-kev" && s.Key.StartsWith("CWE-", StringComparison.Ordinal))
            .ToDictionary(s => s.Key, StringComparer.OrdinalIgnoreCase);
        var top25 = signals.Where(s => s.SourceCode == "cwe-top25").ToDictionary(s => s.Key, StringComparer.OrdinalIgnoreCase);
        var hasKev = signals.Any(s => s.SourceCode == "cisa-kev");
        var hasTop25 = top25.Count > 0;

        foreach (var rule in rules.Where(r => r.Enabled))
        {
            var cwes = SplitList(rule.Cwe);
            if (cwes.Count == 0)
            {
                continue;
            }

            var notes = new List<string>();
            var hot = false;
            foreach (var cwe in cwes)
            {
                if (kev.TryGetValue(cwe, out var k))
                {
                    notes.Add($"CISA KEV 直近の追加で {cwe} が {k.Value:0} 件（{k.Rank} 位）");
                    hot |= k.Rank > 0 && k.Rank <= criteria.KevRankLimit;
                }

                if (top25.TryGetValue(cwe, out var t))
                {
                    notes.Add($"CWE Top 25 で {cwe} は {t.Rank} 位");
                    hot |= t.Rank > 0 && t.Rank <= criteria.Top25RankLimit;
                }
            }

            var note = notes.Count == 0 ? string.Empty : string.Join("／", notes);
            if ((hasKev || hasTop25) && note != rule.TrendNote)
            {
                proposals.Add(new RuleProposal
                {
                    Kind = ProposalKind.UpdateTrendNote,
                    RuleId = rule.RuleId,
                    Title = $"{rule.RuleId} の根拠を更新",
                    Detail = note.Length == 0 ? "どの取得元の上位にも当たらなくなったため、根拠の記載を消します。" : note,
                    SourceCode = notes.Any(n => n.StartsWith("CISA", StringComparison.Ordinal)) ? "cisa-kev" : "cwe-top25",
                    Payload = note,
                });
            }

            // 重大度: 上位なら定義時の重さから 1 段上げる。上位から外れたら定義時へ戻す（上げすぎを放置しない）
            if (!hasKev && !hasTop25)
            {
                continue;
            }

            var target = hot ? (Severity)Math.Min((int)Severity.Critical, (int)rule.BaseSeverity + 1) : rule.BaseSeverity;
            if (rule.BaseSeverity <= Severity.Info)
            {
                target = rule.BaseSeverity; // 情報（棚卸し）のルールは上げない
            }

            if (target != rule.Severity)
            {
                proposals.Add(new RuleProposal
                {
                    Kind = ProposalKind.AdjustSeverity,
                    RuleId = rule.RuleId,
                    Title = hot
                        ? $"{rule.RuleId}「{rule.Title}」を {Labels.Of(rule.Severity)} → {Labels.Of(target)} に上げる"
                        : $"{rule.RuleId}「{rule.Title}」を定義時の {Labels.Of(target)} に戻す",
                    Detail = hot
                        ? $"根拠: {note}。実際の悪用・危険度の順位が上位のため、未対応のまま出荷しない重さにします。"
                        : "KEV・CWE Top 25 の上位から外れたため、トレンドで上げた分を戻します。",
                    SourceCode = hot && note.StartsWith("CISA", StringComparison.Ordinal) ? "cisa-kev" : "cwe-top25",
                    CurrentSeverity = rule.Severity,
                    ProposedSeverity = target,
                    Payload = ((int)target).ToString(System.Globalization.CultureInfo.InvariantCulture),
                });
            }
        }

        proposals.AddRange(CreateBuildRuleProposals(rules, signals));
        proposals.AddRange(CreateClassificationProposals(rules, signals));

        var frameworks = CreateFrameworkProposal(signals, currentFrameworks);
        if (frameworks is not null)
        {
            proposals.Add(frameworks);
        }

        proposals.AddRange(CreateLanguageProposals(signals, settings ?? new Dictionary<string, string>()));
        proposals.AddRange(CreateObsoletionProposals(rules, signals));

        var guidance = signals.FirstOrDefault(s => s.SourceCode == "openssf-ai-guide" && s.Key == "changed");
        if (guidance is not null)
        {
            proposals.Add(new RuleProposal
            {
                Kind = ProposalKind.UpdateTrendNote,
                Title = "AI 生成コードの指針（OpenSSF）が更新されました。内容を読み、検証ルールに足すべき観点がないか確認してください",
                Detail = guidance.Detail,
                SourceCode = "openssf-ai-guide",
                Payload = string.Empty,
            });
        }

        return proposals;
    }

    /// <summary>
    /// 言語・SQL 方言の新しい版が出たら、解析器とルールの確認を促す案。
    /// C# は dotnet/csharplang の版の一覧、SQL 方言は各 RDBMS のサポート期限の一覧の「最新の版」と、確認済みの版を比べる。
    /// </summary>
    public static IEnumerable<RuleProposal> CreateLanguageProposals(IReadOnlyList<TrendSignal> signals, IReadOnlyDictionary<string, string> settings)
    {
        foreach (var language in LanguageCatalog.Languages.Where(l => l.ReviewedVersion.Length > 0))
        {
            var reviewed = ReviewedVersion(language, settings);
            var (latest, detail) = FindLatest(language, signals, reviewed);

            if (latest is null || Platform.ProductVersion.Compare(latest, reviewed) <= 0)
            {
                continue;
            }

            yield return new RuleProposal
            {
                Kind = ProposalKind.ReviewLanguageSupport,
                Title = $"{language.Name} の新しい版 {latest} が出ています（同梱の解析器・ルールは {reviewed} まで確認済み）。新しい文法・機能で見逃しや誤検知が出ないか確認してください",
                Detail = $"{detail}　仕様: {language.ReferenceUrl}　反映すると「{latest} まで確認済み」として記録します。",
                SourceCode = language.SpecSource,
                Payload = $"{language.Code}|{latest}",
            };
        }
    }

    /// <summary>確認済みの版（人が反映して上げた版。無ければ同梱の版）。</summary>
    public static string ReviewedVersion(SupportedLanguage language, IReadOnlyDictionary<string, string> settings) =>
        settings.TryGetValue(LanguageCatalog.SettingKey(language.Code), out var stored) && stored.Length > 0 ? stored : language.ReviewedVersion;

    /// <summary>
    /// 取得した傾向から、その言語・SQL 方言の最新の版を探す（見つからなければ null）。
    /// C# は dotnet/csharplang の版の一覧の先頭、SQL 方言は製品のサポート期限の一覧で最も新しいサイクル。
    /// </summary>
    public static (string? Latest, string Detail) FindLatest(SupportedLanguage language, IReadOnlyList<TrendSignal> signals, string reviewed)
    {
        if (language.SpecSource == "csharp-language")
        {
            var top = signals.Where(s => s.SourceCode == "csharp-language").OrderBy(s => s.Rank).FirstOrDefault();
            return top is null ? (null, string.Empty) : (top.Key.Replace("C# ", string.Empty, StringComparison.Ordinal), $"新しい機能: {top.Detail}（{top.Title}。プレビュー中の版も載ります）");
        }

        if (language.LifecycleProduct.Length > 0)
        {
            var top = signals.FirstOrDefault(s => s.SourceCode == "product-lifecycle" && s.Key == language.LifecycleProduct);
            if (top is null)
            {
                return (null, string.Empty);
            }

            // Detail は「サイクル|最新バージョン」。確認済みの版の細かさ（3.54 なら 2 桁）に合わせて比べる
            var parts = top.Detail.Split('|');
            var latest = parts[0];
            if (parts.Length > 1 && Platform.ProductVersion.Tokens(reviewed).Count > Platform.ProductVersion.Tokens(parts[0]).Count)
            {
                latest = string.Join(".", Platform.ProductVersion.Tokens(parts[1]).Take(Platform.ProductVersion.Tokens(reviewed).Count));
            }

            return (latest, top.Title);
        }

        return (null, string.Empty);
    }

    /// <summary>.NET の廃止 API のうちセキュリティ関連で、どのビルド診断ルールにも当たらないものを CSA-BLD-OBS に足す案。</summary>
    public static IEnumerable<RuleProposal> CreateObsoletionProposals(IReadOnlyList<RuleDefinition> rules, IReadOnlyList<TrendSignal> signals)
    {
        var obsolete = signals.Where(s => s.SourceCode == "dotnet-obsoletions" && s.Value >= 1).ToList();
        var target = rules.FirstOrDefault(r => r.RuleId == "CSA-BLD-OBS");
        if (obsolete.Count == 0 || target is null)
        {
            yield break;
        }

        var regexes = rules.Where(r => r.Detector == DetectorKind.BuildDiagnostic)
            .Select(r =>
            {
                try
                {
                    return RuleEngine.CreateRegex(r.Pattern);
                }
                catch (ArgumentException)
                {
                    return null;
                }
            })
            .Where(r => r is not null)
            .ToList();
        var missing = obsolete.Where(s => !regexes.Any(r => r!.IsMatch(s.Key))).ToList();
        if (missing.Count == 0)
        {
            yield break;
        }

        var covered = obsolete.Where(s => RuleEngine.CreateRegex(target.Pattern).IsMatch(s.Key)).Select(s => s.Key);
        var all = covered.Concat(missing.Select(s => s.Key)).Distinct().OrderBy(k => k, StringComparer.Ordinal).ToList();
        yield return new RuleProposal
        {
            Kind = ProposalKind.UpdateRulePattern,
            RuleId = target.RuleId,
            Title = $"セキュリティ関連の廃止 API {missing.Count} 件（{string.Join("、", missing.Select(s => s.Key).Take(6))}{(missing.Count > 6 ? " ほか" : string.Empty)}）を {target.RuleId} の検出対象に追加",
            Detail = string.Join(" / ", missing.Select(s => $"{s.Key}: {s.Title}").Take(10)),
            SourceCode = "dotnet-obsoletions",
            Payload = "^(?:" + string.Join("|", all) + ")$",
        };
    }

    /// <summary>Microsoft のセキュリティ規則のうち、どのルールにも対応づいていないものを追加する案。</summary>
    private static IEnumerable<RuleProposal> CreateBuildRuleProposals(IReadOnlyList<RuleDefinition> rules, IReadOnlyList<TrendSignal> signals)
    {
        var covered = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in rules)
        {
            foreach (var ca in SplitList(rule.CaRule))
            {
                covered.Add(ca);
            }

            // 個別の BuildDiagnostic ルール（^CA1234$ の形）も対応済みとみなす。まとめて拾う汎用ルールは数えない
            if (rule.Detector == DetectorKind.BuildDiagnostic && System.Text.RegularExpressions.Regex.IsMatch(rule.Pattern, @"^\^CA\d{4}\$$"))
            {
                covered.Add(rule.Pattern.Trim('^', '$'));
            }
        }

        foreach (var signal in signals.Where(s => s.SourceCode == "dotnet-security-rules" && s.Key.StartsWith("CA", StringComparison.Ordinal)))
        {
            if (covered.Contains(signal.Key))
            {
                continue;
            }

            var severity = SuggestSeverity(signal.Key);
            yield return new RuleProposal
            {
                Kind = ProposalKind.AddBuildRule,
                RuleId = "CSA-BLD-" + signal.Key,
                Title = $"Microsoft 公式ルール {signal.Key}「{signal.Title}」を検証ルールに追加（{Labels.Of(severity)}）",
                Detail = $"{signal.Detail}（いまは汎用ルール CSA-BLD-OTHER でまとめて拾っています。個別に追加すると、重大度と説明を個別に持てます）",
                SourceCode = "dotnet-security-rules",
                ProposedSeverity = severity,
                Payload = JsonSerializer.Serialize(new { id = signal.Key, title = signal.Title, url = signal.Url, description = signal.Detail }),
            };
        }
    }

    /// <summary>規則の番号帯から重大度の目安を決める（インジェクション・デシリアライズは重く、それ以外は中）。</summary>
    public static Severity SuggestSeverity(string caId) => caId switch
    {
        "CA2100" => Severity.High,
        _ when caId.StartsWith("CA23", StringComparison.Ordinal) => Severity.High,
        _ when string.CompareOrdinal(caId, "CA3001") >= 0 && string.CompareOrdinal(caId, "CA3012") <= 0 => Severity.High,
        "CA3075" or "CA3077" or "CA5359" or "CA5390" or "CA5403" => Severity.High,
        _ => Severity.Medium,
    };

    /// <summary>OWASP の対応 CWE から見て、ルールの分類を直す案。</summary>
    private static IEnumerable<RuleProposal> CreateClassificationProposals(IReadOnlyList<RuleDefinition> rules, IReadOnlyList<TrendSignal> signals)
    {
        // OWASP の傾向: Key = A05:2025、Detail = 対応 CWE（空白区切り）
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var category in signals.Where(s => s.SourceCode == "owasp-top10" && s.Key.StartsWith('A')))
        {
            foreach (var cwe in category.Detail.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            {
                map.TryAdd(cwe, category.Key);
            }
        }

        if (map.Count == 0)
        {
            yield break;
        }

        foreach (var rule in rules)
        {
            var mapped = SplitList(rule.Cwe).Select(c => map.GetValueOrDefault(c)).FirstOrDefault(c => c is not null);
            if (mapped is null || string.Equals(mapped, rule.Owasp, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var name = signals.FirstOrDefault(s => s.SourceCode == "owasp-top10" && s.Key == mapped)?.Title ?? string.Empty;
            yield return new RuleProposal
            {
                Kind = ProposalKind.UpdateClassification,
                RuleId = rule.RuleId,
                Title = $"{rule.RuleId} の OWASP 分類を {(rule.Owasp.Length == 0 ? "（なし）" : rule.Owasp)} → {mapped} {name} に変更",
                Detail = $"OWASP Top 10 の対応 CWE の一覧で、{rule.Cwe} は {mapped} に分類されています。",
                SourceCode = "owasp-top10",
                Payload = mapped,
            };
        }
    }

    private static RuleProposal? CreateFrameworkProposal(IReadOnlyList<TrendSignal> signals, FrameworkSupportTable current)
    {
        var releases = signals.Where(s => s.SourceCode == "dotnet-releases").ToList();
        if (releases.Count == 0)
        {
            return null;
        }

        var table = FrameworkSupportTable.CreateDefault();
        foreach (var (channel, value) in current.Channels)
        {
            table.Set(channel, value.Eol, value.Phase);
        }

        var changes = new List<string>();
        foreach (var signal in releases)
        {
            // Detail = "phase|yyyy-MM-dd"
            var parts = signal.Detail.Split('|');
            var phase = parts.ElementAtOrDefault(0) ?? string.Empty;
            DateTime? eol = DateTime.TryParse(parts.ElementAtOrDefault(1), System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.None, out var parsed) ? parsed : null;

            current.TryGet(signal.Key, out var oldEol, out var oldPhase);
            if (oldEol != eol || !string.Equals(oldPhase, phase, StringComparison.OrdinalIgnoreCase))
            {
                changes.Add($".NET {signal.Key}: {Describe(oldEol, oldPhase)} → {Describe(eol, phase)}");
            }

            table.Set(signal.Key, eol, phase);
        }

        if (changes.Count == 0)
        {
            return null;
        }

        return new RuleProposal
        {
            Kind = ProposalKind.UpdateFrameworkSupport,
            Title = $".NET のサポート期限の一覧を更新（{changes.Count} 件の変更）",
            Detail = string.Join(Environment.NewLine, changes),
            SourceCode = "dotnet-releases",
            Payload = table.ToJson(),
        };
    }

    private static string Describe(DateTime? eol, string phase) =>
        (string.IsNullOrEmpty(phase) ? "未登録" : phase) + (eol is null ? string.Empty : $"（{eol:yyyy-MM-dd} まで）");

    public static List<string> SplitList(string text) =>
        text.Split(new[] { ';', ',', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
}
