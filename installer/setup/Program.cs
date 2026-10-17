using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace CodeSecAudit.Setup;

/// <summary>
/// セットアップの入口。
///   （引数なし）            … 画面で進める
///   --quiet [オプション]     … 画面を出さずに入れる（終了コード 0 = 成功 / 1 = 失敗）
///       --dir フォルダー / --server 接続先 / --no-sql / --no-sdk / --no-desktop / --no-launch / --close-after-check / --log ファイル
///   --download-only          … 必要なものをダウンロードして検証するだけ（何も入れない）
///   --elevated …             … セットアップ自身が昇格して呼ぶ内部用（SQL Server・.NET SDK の導入）
/// </summary>
internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Any(a => string.Equals(a, "--elevated", StringComparison.OrdinalIgnoreCase)))
        {
            return SetupEngine.RunElevated(args);
        }

        if (args.Any(a => string.Equals(a, "--quiet", StringComparison.OrdinalIgnoreCase))
            || args.Any(a => string.Equals(a, "--download-only", StringComparison.OrdinalIgnoreCase)))
        {
            return RunQuiet(args);
        }

        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new SetupForm());
        return 0;
    }

    private static int RunQuiet(string[] args)
    {
        string? Option(string name)
        {
            var index = Array.FindIndex(args, a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase));
            return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
        }

        bool Flag(string name) => args.Any(a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase));

        var options = new SetupOptions
        {
            InstallDirectory = Option("--dir") ?? SetupOptions.DefaultInstallDirectory,
            Server = Option("--server") ?? Prerequisites.DefaultServer,
            InstallSqlIfMissing = !Flag("--no-sql"),
            InstallSdkIfMissing = !Flag("--no-sdk"),
            DesktopShortcut = !Flag("--no-desktop"),
            LaunchAfterInstall = !Flag("--no-launch"),
            CloseAfterCheck = Flag("--close-after-check"),
            DownloadOnly = Flag("--download-only"),
        };

        var logPath = Option("--log") ?? Path.Combine(SetupEngine.CacheDirectory, $"setup-{DateTime.Now:yyyyMMdd-HHmmss}.log");
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(logPath))!);
        using var writer = new StreamWriter(logPath, append: false, new UTF8Encoding(false)) { AutoFlush = true };
        var engine = new SetupEngine(
            line => { lock (writer) { writer.WriteLine(line); } },
            (percent, message) => { lock (writer) { writer.WriteLine($"[{percent,3}%] {message}"); } });
        var result = engine.RunAsync(options, CancellationToken.None).GetAwaiter().GetResult();
        foreach (var warning in result.Warnings)
        {
            writer.WriteLine("注意: " + warning);
        }

        writer.WriteLine(result.Succeeded ? "SETUP=OK " + result.Summary : "SETUP=FAILED " + result.Summary);
        return result.Succeeded ? 0 : 1;
    }
}
