using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace CodeSecAudit.Setup;

/// <summary>インストールの設定。</summary>
public sealed class SetupOptions
{
    public string InstallDirectory { get; set; } = DefaultInstallDirectory;
    public string Server { get; set; } = Prerequisites.DefaultServer;
    public bool InstallSqlIfMissing { get; set; } = true;
    public bool InstallSdkIfMissing { get; set; } = true;
    public bool DesktopShortcut { get; set; } = true;
    public bool LaunchAfterInstall { get; set; } = true;

    /// <summary>起動確認のあと、起動したアプリを閉じる（自動テスト・無人インストール用）。</summary>
    public bool CloseAfterCheck { get; set; }

    /// <summary>ダウンロードと検証だけ行い、何も入れない。</summary>
    public bool DownloadOnly { get; set; }

    public static string DefaultInstallDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "CodeSecAudit");

    public bool UsesDefaultServer =>
        string.Equals(Server.Trim(), Prerequisites.DefaultServer, StringComparison.OrdinalIgnoreCase)
        || string.Equals(Server.Trim(), @".\SQLEXPRESS", StringComparison.OrdinalIgnoreCase)
        || string.Equals(Server.Trim(), @"(local)\SQLEXPRESS", StringComparison.OrdinalIgnoreCase);
}

/// <summary>インストールの結果。</summary>
public sealed class SetupResult
{
    public bool Succeeded { get; set; }
    public string Summary { get; set; } = string.Empty;
    public List<string> Warnings { get; } = new();
    public string SelfTestOutput { get; set; } = string.Empty;
    public bool LaunchConfirmed { get; set; }
}

/// <summary>
/// インストールの本体（画面と無人インストールの両方から使う）。
///
/// 1. 前提の確認と導入 … SQL Server Express・.NET SDK が無ければダウンロード・検証して入れる（その手順だけ昇格）
/// 2. 配置 … %LOCALAPPDATA%\Programs\CodeSecAudit（管理者権限不要）。既存の appsettings.json は残す
/// 3. データベース … db\01_schema.sql を流す（「無ければ作る」書き方なので何度流しても安全。データは消さない）
/// 4. ショートカット・アンインストールの登録（HKCU）
/// 5. 起動確認 … アプリの --selftest（DB・初期データ・.NET SDK）と、画面を実際に起動してウィンドウが出ることを確かめる
/// </summary>
public sealed class SetupEngine
{
    public const string AppExe = "CodeSecAudit.App.exe";
    public const string ProductName = "コードセキュリティ検証";
    public const string UninstallKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\CodeSecAudit";
    public const string Version = "1.0.0";
    public const string MainWindowTitlePrefix = "コードセキュリティ検証（";

    private readonly Action<string> _log;
    private readonly Action<int, string> _progress;

    public SetupEngine(Action<string> log, Action<int, string> progress)
    {
        _log = log;
        _progress = progress;
    }

    public static string CacheDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CodeSecAudit", "SetupCache");

    public static bool HasPayload => Assembly.GetExecutingAssembly().GetManifestResourceNames().Contains("payload.zip");

    public async Task<SetupResult> RunAsync(SetupOptions options, CancellationToken cancellationToken)
    {
        var result = new SetupResult();
        try
        {
            if (!options.DownloadOnly && !HasPayload)
            {
                throw new InvalidOperationException("このセットアップには配布物（payload.zip）が含まれていません。installer\\build-setup.ps1 で作り直してください。");
            }

            Directory.CreateDirectory(CacheDirectory);
            _progress(2, "環境を確認しています");
            _log($"{ProductName} セットアップ {Version}（{DateTime.Now:yyyy-MM-dd HH:mm}）");
            _log("Windows: " + Prerequisites.DescribeWindows());
            if (!Prerequisites.Is64BitWindows)
            {
                throw new InvalidOperationException("64 ビット版の Windows が必要です。");
            }

            await PrepareAsync(options, result, cancellationToken).ConfigureAwait(false);
            if (options.DownloadOnly)
            {
                result.Succeeded = true;
                result.Summary = "ダウンロードと検証だけを行いました（何も入れていません）。";
                return result;
            }

            _progress(55, "ファイルを配置しています");
            Deploy(options);

            _progress(70, "データベースを作成しています");
            await CreateDatabaseAsync(options, cancellationToken).ConfigureAwait(false);

            _progress(80, "ショートカットとアンインストールを登録しています");
            Register(options);

            _progress(88, "起動を確認しています");
            await VerifyLaunchAsync(options, result, cancellationToken).ConfigureAwait(false);

            result.Succeeded = true;
            result.Summary = result.LaunchConfirmed
                ? "インストールと起動確認が終わりました。"
                : "インストールが終わりました（画面の起動確認は行っていません）。";
            _progress(100, result.Summary);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            result.Succeeded = false;
            result.Summary = ex is OperationCanceledException ? "中止しました。" : ex.Message;
            _log("× " + result.Summary);
        }

        return result;
    }

    // ---------------------------------------------------------------- 1. 前提

    private async Task PrepareAsync(SetupOptions options, SetupResult result, CancellationToken cancellationToken)
    {
        var sqlState = options.UsesDefaultServer ? Prerequisites.GetSqlServiceState() : SqlServiceState.Unknown;
        if (options.UsesDefaultServer)
        {
            _log("SQL Server（SQLEXPRESS）: " + Prerequisites.Describe(sqlState));
        }
        else
        {
            _log($"SQL Server: 指定の接続先 {options.Server} を使います（このPCへの導入は行いません）。");
        }

        var sdk = Prerequisites.FindSdk();
        _log(".NET SDK: " + (sdk.Length > 0 ? sdk : "見つかりません"));
        _log(".NET ランタイム: アプリに同梱しています（別に入れる必要はありません）");

        var needSql = options.UsesDefaultServer && sqlState == SqlServiceState.NotInstalled;
        var needStart = options.UsesDefaultServer && sqlState is SqlServiceState.Stopped;
        var needSdk = sdk.Length == 0 && options.InstallSdkIfMissing;

        if (needSql && !options.InstallSqlIfMissing)
        {
            throw new InvalidOperationException("SQL Server（SQLEXPRESS）がありません。自動で入れる設定を有効にするか、既存の SQL Server を接続先に指定してください。");
        }

        if (sdk.Length == 0 && !options.InstallSdkIfMissing)
        {
            result.Warnings.Add(".NET SDK を入れていないため、検証の「ビルド解析」の段階は実施できません（それ以外の検証は使えます）。");
        }

        if (!needSql && !needStart && !needSdk && !options.DownloadOnly)
        {
            _progress(50, "動作に要るものはそろっています");
            return;
        }

        if ((needSql || needSdk || options.DownloadOnly) && !await Prerequisites.CanReachInternetAsync().ConfigureAwait(false))
        {
            throw new InvalidOperationException("インターネットに接続できないため、必要なもの（SQL Server Express / .NET SDK）をダウンロードできません。");
        }

        string? bootstrapper = null;
        if (needSql || (options.DownloadOnly && options.UsesDefaultServer))
        {
            _progress(8, "SQL Server Express のブートストラッパーをダウンロードしています");
            bootstrapper = Path.Combine(CacheDirectory, "SQLServer-SSEI-Expr.exe");
            await Prerequisites.DownloadAsync(Prerequisites.SqlExpressBootstrapperUrl, bootstrapper,
                new Progress<int>(p => _progress(8 + p / 20, $"SQL Server Express のブートストラッパー {p}%")), cancellationToken).ConfigureAwait(false);
            var problem = Prerequisites.VerifyMicrosoftSignature(bootstrapper);
            if (problem is not null)
            {
                File.Delete(bootstrapper);
                throw new InvalidOperationException("ダウンロードした SQL Server のブートストラッパーを使えません: " + problem);
            }

            _log($"ダウンロード: SQL Server Express ブートストラッパー（{FileVersionInfo.GetVersionInfo(bootstrapper).ProductVersion}、署名 Microsoft Corporation を確認）");
        }

        SdkDownload? sdkDownload = null;
        string? sdkInstaller = null;
        if (needSdk || options.DownloadOnly)
        {
            _progress(15, ".NET SDK のダウンロード先を確認しています");
            sdkDownload = await Prerequisites.ResolveSdkAsync(cancellationToken).ConfigureAwait(false);
            _log($".NET SDK {sdkDownload.Version}: {sdkDownload.Url}");
            sdkInstaller = Path.Combine(CacheDirectory, Path.GetFileName(new Uri(sdkDownload.Url).AbsolutePath));
            if (!File.Exists(sdkInstaller) || !string.Equals(Prerequisites.ComputeSha512(sdkInstaller), sdkDownload.Sha512, StringComparison.OrdinalIgnoreCase))
            {
                await Prerequisites.DownloadAsync(sdkDownload.Url, sdkInstaller,
                    new Progress<int>(p => _progress(15 + p / 4, $".NET SDK をダウンロードしています {p}%")), cancellationToken).ConfigureAwait(false);
            }

            if (!string.Equals(Prerequisites.ComputeSha512(sdkInstaller), sdkDownload.Sha512, StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(sdkInstaller);
                throw new InvalidOperationException("ダウンロードした .NET SDK の SHA-512 が公式のリリース情報と一致しません。");
            }

            var problem = Prerequisites.VerifyMicrosoftSignature(sdkInstaller);
            if (problem is not null)
            {
                throw new InvalidOperationException("ダウンロードした .NET SDK を使えません: " + problem);
            }

            _log("ダウンロード: .NET SDK（SHA-512 が公式のリリース情報と一致・署名 Microsoft Corporation を確認）");
        }

        if (options.DownloadOnly)
        {
            return;
        }

        // 管理者権限が要る導入をまとめて 1 回の昇格で行う
        var arguments = new List<string> { "--elevated" };
        var logPath = Path.Combine(CacheDirectory, $"elevated-{DateTime.Now:yyyyMMdd-HHmmss}.log");
        arguments.Add("--log");
        arguments.Add(logPath);
        if (needSql)
        {
            arguments.Add("--sql");
            arguments.Add(bootstrapper!);
            arguments.Add("--sysadmin");
            arguments.Add(CurrentAccount());
        }
        else if (needStart)
        {
            arguments.Add("--start-sql");
        }

        if (needSdk)
        {
            arguments.Add("--sdk");
            arguments.Add(sdkInstaller!);
            arguments.Add("--sdk-sha512");
            arguments.Add(sdkDownload!.Sha512);
        }

        _progress(42, "管理者権限で導入しています（確認の画面で「はい」を選んでください）");
        _log("管理者権限での導入を始めます: " + string.Join("・", new[]
        {
            needSql ? "SQL Server Express" : null,
            needStart ? "SQL Server の開始" : null,
            needSdk ? ".NET SDK" : null,
        }.Where(s => s is not null)));

        var ok = await RunElevatedAsync(arguments, logPath, cancellationToken).ConfigureAwait(false);
        if (!ok)
        {
            if (needSql || needStart)
            {
                throw new InvalidOperationException("SQL Server を用意できなかったため、インストールを中止しました（上の記録を見てください）。");
            }

            result.Warnings.Add(".NET SDK を入れられませんでした。検証の「ビルド解析」の段階は実施できません（それ以外の検証は使えます）。");
        }

        if (needSdk && ok)
        {
            var installed = Prerequisites.FindSdk();
            _log(".NET SDK: " + (installed.Length > 0 ? installed + "（入りました）" : "見つかりません"));
        }
    }

    /// <summary>セットアップを利用している人のアカウント（DOMAIN\user）。SQL Server の sysadmin に入れる。</summary>
    private static string CurrentAccount() => System.Security.Principal.WindowsIdentity.GetCurrent().Name;

    /// <summary>このセットアップ自身を昇格して起動し、記録を流しながら終わりを待つ。成功なら true。</summary>
    private async Task<bool> RunElevatedAsync(IReadOnlyList<string> arguments, string logPath, CancellationToken cancellationToken)
    {
        var self = Assembly.GetExecutingAssembly().Location;
        var psi = new ProcessStartInfo(self, string.Join(" ", arguments.Select(Quote)))
        {
            UseShellExecute = true,
            Verb = "runas",
            WindowStyle = ProcessWindowStyle.Hidden,
        };

        Process? process;
        try
        {
            process = Process.Start(psi);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            _log("× 管理者権限の確認が取り消されました。");
            return false;
        }

        if (process is null)
        {
            _log("× 管理者権限での導入を起動できませんでした。");
            return false;
        }

        using (process)
        {
            var shown = 0;
            while (true)
            {
                var exited = process.WaitForExit(1000);
                shown = ShowNewLines(logPath, shown);
                if (exited)
                {
                    break;
                }

                cancellationToken.ThrowIfCancellationRequested();
                await Task.Yield();
            }

            ShowNewLines(logPath, shown);
            var lines = File.Exists(logPath) ? File.ReadAllLines(logPath, Encoding.UTF8) : Array.Empty<string>();
            return process.ExitCode == 0 && lines.Any(l => l == "RESULT=OK");
        }
    }

    private int ShowNewLines(string logPath, int shown)
    {
        if (!File.Exists(logPath))
        {
            return shown;
        }

        string[] lines;
        try
        {
            using var stream = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var reader = new StreamReader(stream, Encoding.UTF8);
            lines = reader.ReadToEnd().Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
        }
        catch (IOException)
        {
            return shown;
        }

        for (var i = shown; i < lines.Length; i++)
        {
            if (!lines[i].StartsWith("RESULT=", StringComparison.Ordinal))
            {
                _log("  " + lines[i]);
            }
        }

        return Math.Max(shown, lines.Length);
    }

    private static string Quote(string value) => "\"" + value.Replace("\"", "\\\"") + "\"";

    /// <summary>昇格して動くとき（--elevated）の本体。終了コード 0 = 成功。</summary>
    public static int RunElevated(string[] args)
    {
        string? Option(string name)
        {
            var index = Array.FindIndex(args, a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase));
            return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
        }

        var logPath = Option("--log") ?? Path.Combine(Path.GetTempPath(), "CodeSecAudit-elevated.log");
        var writer = new StreamWriter(new FileStream(logPath, FileMode.Append, FileAccess.Write, FileShare.Read), new UTF8Encoding(false)) { AutoFlush = true };
        void Log(string line)
        {
            lock (writer)
            {
                writer.WriteLine(line);
            }
        }

        try
        {
            var sql = Option("--sql");
            if (sql is not null)
            {
                Prerequisites.InstallSqlExpress(RequireFile(sql), Option("--sysadmin") ?? CurrentAccount(), Log);
            }
            else if (args.Any(a => string.Equals(a, "--start-sql", StringComparison.OrdinalIgnoreCase)))
            {
                Prerequisites.StartSqlService(Log);
            }

            var sdk = Option("--sdk");
            if (sdk is not null)
            {
                Prerequisites.InstallSdk(RequireFile(sdk), Option("--sdk-sha512") ?? string.Empty, Log);
            }

            Log("RESULT=OK");
            return 0;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Log("× " + ex.Message);
            Log("RESULT=FAILED");
            return 1;
        }
        finally
        {
            writer.Dispose();
        }
    }

    private static string RequireFile(string path)
    {
        var full = Path.GetFullPath(path);
        if (!File.Exists(full))
        {
            throw new FileNotFoundException("導入するファイルが見つかりません: " + full);
        }

        return full;
    }

    // ---------------------------------------------------------------- 2. 配置

    private void Deploy(SetupOptions options)
    {
        var target = Path.GetFullPath(options.InstallDirectory);
        var running = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(AppExe))
            .Where(p => IsUnder(SafeMainModule(p), target))
            .ToList();
        if (running.Count > 0)
        {
            throw new InvalidOperationException("インストール先のアプリが起動しています。閉じてからもう一度実行してください。");
        }

        var staging = Path.Combine(Path.GetTempPath(), "CodeSecAudit-setup-" + Guid.NewGuid().ToString("N").Substring(0, 8));
        try
        {
            using (var resource = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip")!)
            using (var zip = new ZipArchive(resource, ZipArchiveMode.Read))
            {
                foreach (var entry in zip.Entries)
                {
                    var path = Path.GetFullPath(Path.Combine(staging, entry.FullName.Replace('\\', '/')));
                    if (!IsUnder(path, staging))
                    {
                        throw new InvalidDataException("配布物に不正なパスが含まれています: " + entry.FullName);
                    }

                    if (entry.FullName.EndsWith("/", StringComparison.Ordinal))
                    {
                        Directory.CreateDirectory(path);
                        continue;
                    }

                    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                    entry.ExtractToFile(path, overwrite: true);
                }
            }

            var settingsPath = Path.Combine(target, "appsettings.json");
            var keepSettings = File.Exists(settingsPath) && options.UsesDefaultServer;
            var keptSettings = keepSettings ? File.ReadAllBytes(settingsPath) : null;
            var files = Directory.GetFiles(staging, "*", SearchOption.AllDirectories);
            foreach (var file in files)
            {
                var relative = file.Substring(staging.Length).TrimStart('\\');
                var destination = Path.Combine(target, relative);
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                File.Copy(file, destination, overwrite: true);
            }

            if (keptSettings is not null)
            {
                File.WriteAllBytes(settingsPath, keptSettings);
                _log("設定: 以前の appsettings.json をそのまま使います。");
            }
            else if (!options.UsesDefaultServer)
            {
                File.WriteAllText(settingsPath, BuildSettings(options.Server), new UTF8Encoding(false));
                _log($"設定: appsettings.json の接続先を {options.Server} にしました。");
            }

            _log($"配置: {target}（{files.Length} ファイル）");
        }
        finally
        {
            Prerequisites.TryDeleteDirectory(staging);
        }
    }

    /// <summary>接続先を書いた appsettings.json（Windows 認証。パスワードは書かない）。</summary>
    public static string BuildSettings(string server)
    {
        var connection = $"Server={server.Trim()};Database=CodeSecAuditDb;Trusted_Connection=True;Encrypt=True;TrustServerCertificate=True;Application Name=CodeSecAudit;";
        var escaped = connection.Replace("\\", "\\\\").Replace("\"", "\\\"");
        return "{\r\n  // 接続文字列（インストーラーが作成）。環境変数 CODESECAUDIT_CONNECTION があればそちらを優先する。\r\n"
               + "  \"ConnectionStrings\": {\r\n    \"CodeSecAudit\": \"" + escaped + "\"\r\n  }\r\n}\r\n";
    }

    private static string SafeMainModule(Process process)
    {
        try
        {
            return process.MainModule?.FileName ?? string.Empty;
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
        {
            return string.Empty;
        }
    }

    private static bool IsUnder(string path, string directory)
    {
        if (path.Length == 0)
        {
            return false;
        }

        var root = Path.GetFullPath(directory).TrimEnd('\\') + "\\";
        return Path.GetFullPath(path).StartsWith(root, StringComparison.OrdinalIgnoreCase);
    }

    // ---------------------------------------------------------------- 3. データベース

    private async Task CreateDatabaseAsync(SetupOptions options, CancellationToken cancellationToken)
    {
        var script = File.ReadAllText(Path.Combine(options.InstallDirectory, "db", "01_schema.sql"), Encoding.UTF8);
        var master = $"Server={options.Server.Trim()};Database=master;Integrated Security=True;Encrypt=True;TrustServerCertificate=True;Connect Timeout=10;Application Name=CodeSecAudit Setup";

        // SQL Server を入れた直後は、サービスが接続を受け付けるまで少しかかる
        SqlException? last = null;
        for (var attempt = 1; attempt <= 12; attempt++)
        {
            try
            {
                using var connection = new SqlConnection(master);
                await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
                var batches = Regex.Split(script, @"^\s*GO\s*$", RegexOptions.Multiline | RegexOptions.IgnoreCase)
                    .Select(b => b.Trim())
                    .Where(b => b.Length > 0)
                    .ToList();
                foreach (var batch in batches)
                {
                    using var command = connection.CreateCommand();

                    // リポジトリに同梱した固定のスクリプトだけを流す（利用者の入力は入らない）
                    command.CommandText = batch;
                    command.CommandTimeout = 120;
                    await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                }

                _log($"データベース: {options.Server} の CodeSecAuditDb を確認・作成しました（{batches.Count} バッチ。既存のデータは消していません）");
                return;
            }
            catch (SqlException ex) when (IsPermission(ex))
            {
                throw new InvalidOperationException($"SQL Server に接続できましたが、データベースを作る権限がありません（{ex.Message}）。"
                                                    + "管理者に dbcreator の権限を付けてもらうか、CodeSecAuditDb を作成してもらってください。");
            }
            catch (SqlException ex)
            {
                last = ex;
                _log($"  SQL Server に接続できません（{attempt}/12）: {ex.Message.Split('\n')[0]}");
                await Task.Delay(TimeSpan.FromSeconds(5), cancellationToken).ConfigureAwait(false);
            }
        }

        throw new InvalidOperationException($"SQL Server（{options.Server}）に接続できませんでした: {last?.Message}");
    }

    private static bool IsPermission(SqlException ex) => ex.Number is 262 or 229 or 1802 or 15247;

    // ---------------------------------------------------------------- 4. 登録

    private void Register(SetupOptions options)
    {
        var exe = Path.Combine(options.InstallDirectory, AppExe);
        var programs = Environment.GetFolderPath(Environment.SpecialFolder.Programs);
        var startMenu = Path.Combine(programs, ProductName + ".lnk");
        CreateShortcut(startMenu, exe, options.InstallDirectory);
        _log("スタートメニュー: " + startMenu);
        string? desktop = null;
        if (options.DesktopShortcut)
        {
            desktop = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), ProductName + ".lnk");
            CreateShortcut(desktop, exe, options.InstallDirectory);
            _log("デスクトップ: " + desktop);
        }

        var uninstall = Path.Combine(options.InstallDirectory, "uninstall.ps1");
        File.WriteAllText(uninstall, BuildUninstallScript(), new UTF8Encoding(true));

        using var key = Registry.CurrentUser.CreateSubKey(UninstallKey);
        key.SetValue("DisplayName", ProductName);
        key.SetValue("DisplayVersion", Version);
        key.SetValue("Publisher", "CodeSecAudit");
        key.SetValue("InstallLocation", options.InstallDirectory);
        key.SetValue("DisplayIcon", exe);
        key.SetValue("UninstallString", $"powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"{uninstall}\"");
        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        key.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd"));
        key.SetValue("EstimatedSize", (int)(DirectorySize(options.InstallDirectory) / 1024), RegistryValueKind.DWord);
        _log("アンインストール: 「設定 → アプリ」に登録しました（データベースは残します）。");
    }

    /// <summary>WScript.Shell でショートカット（.lnk）を作る。</summary>
    private static void CreateShortcut(string linkPath, string target, string workingDirectory)
    {
        var shellType = Type.GetTypeFromProgID("WScript.Shell") ?? throw new InvalidOperationException("WScript.Shell を使えません。");
        var shell = Activator.CreateInstance(shellType);
        var link = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { linkPath })!;
        var linkType = link.GetType();
        linkType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, link, new object[] { target });
        linkType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, link, new object[] { workingDirectory });
        linkType.InvokeMember("IconLocation", BindingFlags.SetProperty, null, link, new object[] { target + ",0" });
        linkType.InvokeMember("Description", BindingFlags.SetProperty, null, link, new object[] { "C# WinForms + SQL Server のプログラムを最新のセキュリティトレンドで検証する" });
        linkType.InvokeMember("Save", BindingFlags.InvokeMethod, null, link, null);
        System.Runtime.InteropServices.Marshal.FinalReleaseComObject(link);
        System.Runtime.InteropServices.Marshal.FinalReleaseComObject(shell!);
    }

    /// <summary>アンインストールのスクリプト（BOM 付き UTF-8 で保存する。Windows PowerShell 5.1 が日本語を読めるように）。</summary>
    public static string BuildUninstallScript() => string.Join("\r\n", new[]
    {
        "# コードセキュリティ検証のアンインストール（セットアップが作成）。データベース CodeSecAuditDb は消しません。",
        "Add-Type -AssemblyName System.Windows.Forms",
        "$answer = [System.Windows.Forms.MessageBox]::Show('コードセキュリティ検証をアンインストールしますか？' + [Environment]::NewLine + '（データベース CodeSecAuditDb と SQL Server・.NET SDK は残します）', 'アンインストール', 'YesNo', 'Question')",
        "if ($answer -ne 'Yes') { exit 1 }",
        "$dir = Split-Path -Parent $MyInvocation.MyCommand.Path",
        "if (Get-Process -Name 'CodeSecAudit.App' -ErrorAction SilentlyContinue | Where-Object { $_.Path -like (Join-Path $dir '*') }) {",
        "    [System.Windows.Forms.MessageBox]::Show('アプリを閉じてから、もう一度実行してください。', 'アンインストール') | Out-Null; exit 1 }",
        "$name = 'コードセキュリティ検証.lnk'",
        "Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath('Programs')) $name) -ErrorAction SilentlyContinue",
        "Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) $name) -ErrorAction SilentlyContinue",
        "Remove-Item -LiteralPath 'HKCU:\\" + UninstallKey + "' -Recurse -ErrorAction SilentlyContinue",
        "Set-Location $env:TEMP",
        "Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue",
        "[System.Windows.Forms.MessageBox]::Show('アンインストールしました。', 'アンインストール') | Out-Null",
        string.Empty,
    });

    private static long DirectorySize(string directory) =>
        Directory.GetFiles(directory, "*", SearchOption.AllDirectories).Sum(f => new FileInfo(f).Length);

    // ---------------------------------------------------------------- 5. 起動確認

    private async Task VerifyLaunchAsync(SetupOptions options, SetupResult result, CancellationToken cancellationToken)
    {
        var exe = Path.Combine(options.InstallDirectory, AppExe);

        // (1) コマンドの起動確認: DB・初期データ・.NET SDK
        var psi = new ProcessStartInfo(exe, "--selftest")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            WorkingDirectory = options.InstallDirectory,
        };
        using (var process = Process.Start(psi)!)
        {
            var stderr = process.StandardError.ReadToEndAsync();
            var stdout = await process.StandardOutput.ReadToEndAsync().ConfigureAwait(false);
            if (!process.WaitForExit(120000))
            {
                process.Kill();
                throw new InvalidOperationException("アプリの起動確認（--selftest）が 2 分で終わりませんでした。");
            }

            result.SelfTestOutput = (stdout + await stderr.ConfigureAwait(false)).Trim();
            foreach (var line in result.SelfTestOutput.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries))
            {
                _log("  " + line);
            }

            if (process.ExitCode != 0)
            {
                throw new InvalidOperationException($"アプリの起動確認（--selftest）が失敗しました（終了コード {process.ExitCode}）。");
            }
        }

        _log("✓ 起動確認（コマンド）: データベースに接続でき、初期データが入っています。");
        if (result.SelfTestOutput.Contains(".NET SDK: 見つかりません"))
        {
            result.Warnings.Add(".NET SDK が無いため、検証の「ビルド解析」の段階は実施できません（それ以外の検証は使えます）。");
        }

        if (!options.LaunchAfterInstall)
        {
            return;
        }

        // (2) 画面の起動確認: メインのウィンドウが出るまで待つ
        cancellationToken.ThrowIfCancellationRequested();
        var app = Process.Start(new ProcessStartInfo(exe) { UseShellExecute = false, WorkingDirectory = options.InstallDirectory })!;
        var deadline = DateTime.Now.AddSeconds(90);
        while (DateTime.Now < deadline)
        {
            await Task.Delay(500, cancellationToken).ConfigureAwait(false);
            app.Refresh();
            if (app.HasExited)
            {
                throw new InvalidOperationException($"アプリが起動直後に終了しました（終了コード {app.ExitCode}）。");
            }

            if (app.MainWindowHandle != IntPtr.Zero && app.MainWindowTitle.StartsWith(MainWindowTitlePrefix, StringComparison.Ordinal))
            {
                result.LaunchConfirmed = true;
                _log($"✓ 起動確認（画面）: 「{app.MainWindowTitle}」のウィンドウが表示されました（プロセス {app.Id}）。");
                break;
            }
        }

        if (!result.LaunchConfirmed)
        {
            var title = app.MainWindowHandle != IntPtr.Zero ? app.MainWindowTitle : "（ウィンドウなし）";
            throw new InvalidOperationException($"90 秒以内にアプリのメイン画面が表示されませんでした（表示中: {title}）。");
        }

        if (options.CloseAfterCheck)
        {
            app.CloseMainWindow();
            if (!app.WaitForExit(10000))
            {
                app.Kill();
            }

            _log("起動を確認したアプリを閉じました。");
        }
    }
}
