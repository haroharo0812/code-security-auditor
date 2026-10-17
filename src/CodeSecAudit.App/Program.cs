using System.Runtime.InteropServices;
using System.Windows.Forms;
using CodeSecAudit.App.Forms;
using CodeSecAudit.Core.Data;
using CodeSecAudit.Core.Models;
using CodeSecAudit.Core.Reporting;
using CodeSecAudit.Core.Services;

namespace CodeSecAudit.App;

/// <summary>
/// アプリの入口。引数が無ければ画面を開き、--scan などが付いていればコマンドとして動く
/// （ビルドの後工程・CI から「担保レポートを作って、不合格なら止める」ために使う）。
/// </summary>
internal static class Program
{
    private const string Title = "コードセキュリティ検証";

    [STAThread]
    private static int Main(string[] args)
    {
        var config = AppConfig.Load();
        var services = new AppServices(config);

        var shots = Array.FindIndex(args, a => string.Equals(a, "--shots", StringComparison.OrdinalIgnoreCase));
        if (args.Length > 0 && shots < 0)
        {
            return RunCommand(services, args);
        }

        ApplicationConfiguration.Initialize();
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) => ShowFatal(e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, e) => ShowFatal(e.ExceptionObject as Exception);

        if (!services.Database.TryConnect(out var message))
        {
            MessageBox.Show(
                "データベースに接続できません。" + Environment.NewLine + Environment.NewLine
                + message + Environment.NewLine + Environment.NewLine
                + "接続先: " + services.Database.DescribeTarget() + Environment.NewLine
                + "設定元: " + config.SourceDescription + Environment.NewLine + Environment.NewLine
                + "build\\setup-database.ps1 を実行して、データベースを作成してください。",
                Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }

        try
        {
            services.Setup.EnsureSeeded(Environment.UserName);
        }
        catch (Exception ex) when (ex is Microsoft.Data.SqlClient.SqlException or InvalidOperationException)
        {
            MessageBox.Show("初期データを入れられませんでした: " + ex.Message + Environment.NewLine
                            + "build\\setup-database.ps1 を実行してテーブルを作成してください。", Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }

        var form = new MainForm(services);
        if (shots >= 0 && shots + 1 < args.Length)
        {
            // 仕様書用の画面撮影（--shots フォルダー [--sample 稼働環境の説明用の対象名] [--scan-target 検証するフォルダー]）
            string Arg(string name, string fallback)
            {
                var index = Array.FindIndex(args, a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase));
                return index >= 0 && index + 1 < args.Length ? args[index + 1] : fallback;
            }

            var tour = new ScreenTour(form, args[shots + 1], Arg("--sample", "説明用サンプル（旧版の環境）"), Arg("--scan-target", Environment.CurrentDirectory));
            form.Shown += async (_, _) => await tour.RunAsync();
        }

        Application.Run(form);
        return 0;
    }

    /// <summary>
    /// コマンドとしての実行。終了コード: 0=合格 / 1=条件付き合格 / 2=判定保留 / 3=不合格 / 9=実行できなかった。
    ///   --scan フォルダー [--name 名前] [--out 出力先] [--no-build] [--bin 成果物フォルダー] [--offline] [--exclude-tests] [--exclude a;b]
    ///   --update-trends [--apply-all]
    /// </summary>
    private static int RunCommand(AppServices services, string[] args)
    {
        AttachConsole(-1);
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        string? Option(string name)
        {
            var index = Array.FindIndex(args, a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase));
            return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
        }

        bool Flag(string name) => args.Any(a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase));

        try
        {
            if (!services.Database.TryConnect(out var message))
            {
                Console.Error.WriteLine("データベースに接続できません: " + message);
                return 9;
            }

            services.Setup.EnsureSeeded(Environment.UserName);

            // インストーラーの起動確認: DB に繋がり、初期データが入り、検証に要る道具があるかを確かめる（何も変えない）
            if (Flag("--selftest"))
            {
                return SelfTest(services);
            }

            if (Flag("--update-trends"))
            {
                var result = services.TrendUpdate.FetchAsync(new Progress<string>(Console.WriteLine)).GetAwaiter().GetResult();
                if (Flag("--apply-all"))
                {
                    var applied = services.TrendUpdate.Apply(result.Proposals.Select(p => p.ProposalId), Environment.UserName + "（コマンド）");
                    Console.WriteLine($"見直し案 {applied} 件を反映しました。");
                }

                return result.FailedCount == 0 ? 0 : 9;
            }

            var target = Option("--scan");
            if (target is null)
            {
                Console.Error.WriteLine("使い方: CodeSecAudit.App.exe --scan <フォルダー> [--name 名前] [--out 出力先] [--no-build] [--bin 成果物] [--offline] [--exclude-tests] [--exclude フォルダー名;…] [--env 製品:版:バージョン;…]");
                Console.Error.WriteLine("        CodeSecAudit.App.exe --update-trends [--apply-all]");
                return 9;
            }

            var request = new AuditRequest
            {
                TargetPath = target,
                TargetName = Option("--name") ?? string.Empty,
                RunBuild = !Flag("--no-build"),
                BinaryDirectory = Option("--bin") ?? string.Empty,
                CheckPackageExistence = !Flag("--offline"),
                IncludeTests = !Flag("--exclude-tests"),
                ExtraExcludeDirectories = Option("--exclude") ?? string.Empty,
                EnvironmentOverride = ParseEnvironment(Option("--env")),
                Operator = Environment.UserName + "（コマンド）",
            };

            // --env の製品は CVE の取り込み対象にし、名前があれば稼働環境として保存する（次の --update-trends で CVE を取り込む）
            if (request.EnvironmentOverride is { } profile)
            {
                services.Environment.EnableCveFor(profile);
                if (request.TargetName.Length > 0)
                {
                    profile.TargetName = request.TargetName;
                    profile.UpdatedBy = request.Operator;
                    services.Environment.SaveProfile(profile);
                }
            }

            var outcome = services.Audit.RunAsync(request, new Progress<AuditProgress>(p => Console.WriteLine($"[{p.Percent,3}%] {p.Stage}: {p.Message}")))
                .GetAwaiter().GetResult();
            var scan = outcome.Scan;
            Console.WriteLine();
            Console.WriteLine($"判定: {Labels.Of(scan.Verdict)}（緊急 {scan.CriticalCount} / 高 {scan.HighCount} / 中 {scan.MediumCount} / 低 {scan.LowCount} / 例外 {scan.ExceptionCount}）");
            Console.WriteLine(scan.VerdictReason);

            var output = Option("--out");
            if (output is not null)
            {
                foreach (var file in services.Reports.Export(scan.ScanId, output, ReportService.AllKinds, new AiInstructionOptions()))
                {
                    Console.WriteLine($"書き出し: {file.Path}（SHA-256 {file.Sha256[..16]}…）");
                }
            }

            return scan.Verdict switch
            {
                Verdict.Pass => 0,
                Verdict.ConditionalPass => 1,
                Verdict.Incomplete => 2,
                _ => 3,
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException
                                       or Microsoft.Data.SqlClient.SqlException or HttpRequestException or ArgumentException)
        {
            Console.Error.WriteLine("実行できませんでした: " + ex.Message);
            return 9;
        }
    }

    /// <summary>
    /// 起動確認（--selftest）。終了コード 0 = 使える / 4 = 初期データが足りない。
    /// .NET SDK が無いときもアプリは使える（ビルド解析の段階だけが「未実施」になる）ので、0 のまま注意として出す。
    /// </summary>
    private static int SelfTest(AppServices services)
    {
        var rules = services.Rules.ListRules().Count;
        var sources = services.Trends.ListSources().Count;
        var products = services.EnvironmentData.ListProducts().Count;
        var checkpoints = services.EnvironmentData.ListCheckpoints().Count;
        Console.WriteLine($"接続先: {services.Database.DescribeTarget()}");
        Console.WriteLine($"検証ルール: {rules} 本 / トレンドの取得元: {sources} 件 / 稼働環境の製品: {products} 件 / 確認ポイント: {checkpoints} 件");

        var sdk = Core.Build.BuildVerifier.DescribeSdk();
        Console.WriteLine(sdk.Length > 0
            ? $".NET SDK: {sdk}（ビルド解析を実行できます）"
            : ".NET SDK: 見つかりません（ビルド解析の段階は実施できません。それ以外の検証は使えます）");

        var ok = rules > 0 && sources > 0 && products > 0 && checkpoints > 0;
        Console.WriteLine(ok ? "SELFTEST=OK" : "SELFTEST=NG（初期データが入っていません）");
        return ok ? 0 : 4;
    }

    /// <summary>"製品:版:バージョン;…" を稼働環境にする（例: postgresql:16:16.4;mssqlserver:2022:16.0.4135.4）。</summary>
    private static EnvironmentProfile? ParseEnvironment(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        var profile = new EnvironmentProfile();
        foreach (var part in text.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var fields = part.Split(':');
            profile.Items.Add(new EnvironmentItem
            {
                ProductCode = fields[0].Trim(),
                Cycle = fields.Length > 1 ? fields[1].Trim() : string.Empty,
                Version = fields.Length > 2 ? string.Join(":", fields.Skip(2)).Trim() : string.Empty,
            });
        }

        return profile;
    }

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AttachConsole(int processId);

    private static void ShowFatal(Exception? ex)
    {
        if (ex is null)
        {
            return;
        }

        MessageBox.Show("予期しないエラーが発生しました。" + Environment.NewLine + Environment.NewLine + ex.Message,
            Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
    }
}
