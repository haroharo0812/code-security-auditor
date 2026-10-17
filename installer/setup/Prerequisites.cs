using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace CodeSecAudit.Setup;

/// <summary>SQL Server（SQLEXPRESS）のサービスの状態。</summary>
public enum SqlServiceState
{
    NotInstalled,
    Stopped,
    Running,
    Unknown,
}

/// <summary>ダウンロードする .NET SDK（公式のリリース情報から決める）。</summary>
public sealed class SdkDownload
{
    public string Version { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;

    /// <summary>公式のリリース情報に載っている SHA-512（16 進の小文字）。</summary>
    public string Sha512 { get; set; } = string.Empty;
}

/// <summary>
/// 動作に要るものの確認・ダウンロード・導入。
///
/// ・SQL Server Express（SQLEXPRESS）… データベース。無ければ Microsoft 公式の Express のブートストラッパー（SSEI）で入れる
/// ・.NET SDK 10 … 検証の「ビルド解析」の段階で dotnet build を使う。無ければ公式のリリース情報の URL と SHA-512 で取得して入れる
/// ・.NET ランタイム … アプリに同梱しているので不要
///
/// ダウンロードは HTTPS だけ。実行する前に、Microsoft の Authenticode 署名（失効の確認つき）と、SDK は公式の SHA-512 を確かめる。
/// 管理者権限が要る導入は、このセットアップ自身を「--elevated」で昇格して動かし、管理者だけが書ける %SystemRoot%\Temp の下に
/// 写してから署名を確かめ直して実行する（利用者のフォルダーに置いたままだと、昇格中に差し替えられる余地があるため）。
/// </summary>
public static class Prerequisites
{
    public const string SqlServiceName = "MSSQL$SQLEXPRESS";
    public const string DefaultServer = @"localhost\SQLEXPRESS";

    /// <summary>Microsoft の SQL Server Express のダウンロードページが使っている固定リンク（2026-10 時点で SQL Server 2025 Express）。</summary>
    public const string SqlExpressBootstrapperUrl = "https://go.microsoft.com/fwlink/p/?linkid=2216019";

    public const string DotNetReleasesUrl = "https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json";

    public const int RequiredSdkMajor = 10;

    static Prerequisites()
    {
        // .NET Framework 4.8 の既定でも TLS 1.2 以上を使うが、古い設定の PC でも確実にするため明示する
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
    }

    // ---------------------------------------------------------------- 確認

    public static SqlServiceState GetSqlServiceState()
    {
        try
        {
            using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + SqlServiceName))
            {
                if (key is null)
                {
                    return SqlServiceState.NotInstalled;
                }
            }

            var output = Run("sc.exe", "query " + SqlServiceName, out var exitCode);
            return exitCode == 0 ? ParseScState(output) : SqlServiceState.Unknown;
        }
        catch (Exception ex) when (ex is IOException or System.Security.SecurityException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            return SqlServiceState.Unknown;
        }
    }

    /// <summary>sc query の出力から状態を読む。表示言語で訳が変わるので「STATE : 4 RUNNING」の数字だけを見る。</summary>
    public static SqlServiceState ParseScState(string output)
    {
        foreach (var line in (output ?? string.Empty).Split('\n'))
        {
            if (line.IndexOf("STATE", StringComparison.OrdinalIgnoreCase) < 0)
            {
                continue;
            }

            var match = Regex.Match(line, @":\s*(\d+)");
            if (match.Success)
            {
                return match.Groups[1].Value switch
                {
                    "4" => SqlServiceState.Running,
                    "1" => SqlServiceState.Stopped,
                    _ => SqlServiceState.Unknown,
                };
            }
        }

        return SqlServiceState.Unknown;
    }

    public static string Describe(SqlServiceState state) => state switch
    {
        SqlServiceState.Running => "動作しています",
        SqlServiceState.Stopped => "停止しています（インストール時に開始します）",
        SqlServiceState.NotInstalled => "入っていません（自動でダウンロードして入れます）",
        _ => "状態を確認できません",
    };

    /// <summary>dotnet.exe の場所（PATH → %ProgramFiles%\dotnet）。無ければ null。</summary>
    public static string? FindDotnet()
    {
        var onPath = (Environment.GetEnvironmentVariable("PATH") ?? string.Empty)
            .Split(new[] { Path.PathSeparator }, StringSplitOptions.RemoveEmptyEntries)
            .Select(d => SafeCombine(d.Trim(), "dotnet.exe"))
            .FirstOrDefault(p => p is not null && File.Exists(p));
        if (onPath is not null)
        {
            return onPath;
        }

        var standard = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");
        return File.Exists(standard) ? standard : null;
    }

    /// <summary>入っている .NET SDK のうち、必要なメジャー版（10）以上で最も新しいもの。無ければ空。</summary>
    public static string FindSdk()
    {
        var dotnet = FindDotnet();
        if (dotnet is null)
        {
            return string.Empty;
        }

        try
        {
            var output = Run(dotnet, "--list-sdks", out var exitCode);
            if (exitCode != 0)
            {
                return string.Empty;
            }

            return output.Split('\n')
                .Select(l => l.Trim().Split(' ')[0])
                .Select(v => (Text: v, Parsed: Version.TryParse(v.Split('-')[0], out var parsed) ? parsed : null))
                .Where(v => v.Parsed is not null && v.Parsed.Major >= RequiredSdkMajor)
                .OrderByDescending(v => v.Parsed)
                .Select(v => v.Text)
                .FirstOrDefault() ?? string.Empty;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            return string.Empty;
        }
    }

    /// <summary>Windows の名前とビルド番号（ProductName は 11 でも "Windows 10" なのでビルド 22000 以上を 11 とみなす）。</summary>
    public static string DescribeWindows()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            var build = int.TryParse(key?.GetValue("CurrentBuildNumber") as string, out var b) ? b : 0;
            var ubr = key?.GetValue("UBR") is int u ? "." + u : string.Empty;
            var edition = key?.GetValue("EditionID") as string ?? string.Empty;
            var display = key?.GetValue("DisplayVersion") as string ?? string.Empty;
            var name = build >= 22000 ? "Windows 11" : build >= 10240 ? "Windows 10" : "Windows";
            return $"{name} {edition} {display}".Trim() + (build > 0 ? $"（ビルド {build}{ubr}）" : string.Empty);
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or IOException or UnauthorizedAccessException)
        {
            return "Windows";
        }
    }

    public static bool Is64BitWindows => Environment.Is64BitOperatingSystem;

    public static long GetFreeBytes(string directory)
    {
        try
        {
            var root = Path.GetPathRoot(Path.GetFullPath(directory));
            return string.IsNullOrEmpty(root) ? -1 : new DriveInfo(root).AvailableFreeSpace;
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or UnauthorizedAccessException or NotSupportedException)
        {
            return -1;
        }
    }

    public static string FormatBytes(long bytes) =>
        bytes < 0 ? "-" : bytes >= 1024L * 1024 * 1024 ? (bytes / 1024d / 1024 / 1024).ToString("0.0") + " GB" : (bytes / 1024d / 1024).ToString("0") + " MB";

    /// <summary>インターネットに出られるか（ダウンロード元に HEAD で問い合わせる）。</summary>
    public static async Task<bool> CanReachInternetAsync()
    {
        try
        {
            using var client = CreateClient(TimeSpan.FromSeconds(15));
            using var request = new HttpRequestMessage(HttpMethod.Head, DotNetReleasesUrl);
            using var response = await client.SendAsync(request).ConfigureAwait(false);
            return response.IsSuccessStatusCode;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or WebException)
        {
            return false;
        }
    }

    // ---------------------------------------------------------------- ダウンロード

    /// <summary>公式のリリース情報から、最新の .NET 10 SDK（Windows x64 のインストーラー）の URL と SHA-512 を得る。</summary>
    public static async Task<SdkDownload> ResolveSdkAsync(CancellationToken cancellationToken)
    {
        using var client = CreateClient(TimeSpan.FromSeconds(60));
        var json = await client.GetStringAsync(DotNetReleasesUrl).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        return ParseSdk(json);
    }

    /// <summary>releases.json の先頭のリリースの SDK から dotnet-sdk-win-x64.exe を選ぶ（純粋関数）。</summary>
    public static SdkDownload ParseSdk(string json)
    {
        var serializer = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
        var root = serializer.Deserialize<Dictionary<string, object>>(json);
        if (root["releases"] is not System.Collections.ArrayList releases || releases.Count == 0)
        {
            throw new InvalidDataException(".NET のリリース情報に releases がありません。");
        }

        foreach (Dictionary<string, object> release in releases)
        {
            if (!release.TryGetValue("sdk", out var sdkObject) || sdkObject is not Dictionary<string, object> sdk)
            {
                continue;
            }

            if (sdk["files"] is not System.Collections.ArrayList files)
            {
                continue;
            }

            foreach (Dictionary<string, object> file in files)
            {
                if (string.Equals(file["name"] as string, "dotnet-sdk-win-x64.exe", StringComparison.OrdinalIgnoreCase))
                {
                    var url = file["url"] as string ?? string.Empty;
                    var hash = (file["hash"] as string ?? string.Empty).ToLowerInvariant();
                    if (!url.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || hash.Length != 128)
                    {
                        throw new InvalidDataException("SDK の URL か SHA-512 が想定外の形式です。");
                    }

                    return new SdkDownload { Version = sdk["version"] as string ?? string.Empty, Url = url, Sha512 = hash };
                }
            }
        }

        throw new InvalidDataException(".NET のリリース情報に Windows x64 の SDK インストーラーが見つかりません。");
    }

    /// <summary>HTTPS でファイルを取る（リダイレクト後も HTTPS であることを確かめる）。進み具合を 0〜100 で返す。</summary>
    public static async Task DownloadAsync(string url, string path, IProgress<int>? progress, CancellationToken cancellationToken)
    {
        EnsureHttps(url);
        using var client = CreateClient(TimeSpan.FromMinutes(30));
        using var response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        EnsureHttps(response.RequestMessage?.RequestUri?.ToString() ?? url);
        var total = response.Content.Headers.ContentLength ?? -1;
        var temp = path + ".part";
        using (var source = await response.Content.ReadAsStreamAsync().ConfigureAwait(false))
        using (var target = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            var buffer = new byte[81920];
            long read = 0;
            int n;
            var last = -1;
            while ((n = await source.ReadAsync(buffer, 0, buffer.Length, cancellationToken).ConfigureAwait(false)) > 0)
            {
                await target.WriteAsync(buffer, 0, n, cancellationToken).ConfigureAwait(false);
                read += n;
                if (total > 0)
                {
                    var percent = (int)(read * 100 / total);
                    if (percent != last)
                    {
                        last = percent;
                        progress?.Report(percent);
                    }
                }
            }
        }

        if (File.Exists(path))
        {
            File.Delete(path);
        }

        File.Move(temp, path);
    }

    public static void EnsureHttps(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidOperationException("HTTPS 以外からはダウンロードしません: " + url);
        }
    }

    private static HttpClient CreateClient(TimeSpan timeout)
    {
        var handler = new HttpClientHandler { AllowAutoRedirect = true, CheckCertificateRevocationList = true };
        var client = new HttpClient(handler) { Timeout = timeout };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("CodeSecAudit-Setup/1.0");
        return client;
    }

    // ---------------------------------------------------------------- 検証

    /// <summary>ファイルの SHA-512（16 進の小文字）。</summary>
    public static string ComputeSha512(string path)
    {
        using var sha = SHA512.Create();
        using var stream = File.OpenRead(path);
        return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", string.Empty).ToLowerInvariant();
    }

    public static string ComputeSha256(string path)
    {
        using var sha = SHA256.Create();
        using var stream = File.OpenRead(path);
        return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", string.Empty).ToLowerInvariant();
    }

    /// <summary>
    /// Authenticode 署名が有効（WinVerifyTrust・証明書チェーン全体の失効を確認）で、署名者が Microsoft Corporation か。
    /// 問題があれば理由を返し、問題が無ければ null。
    /// </summary>
    public static string? VerifyMicrosoftSignature(string path)
    {
        var status = WinTrust.Verify(path);
        if (status != 0)
        {
            return $"署名を確認できません（WinVerifyTrust 0x{status:X8}）";
        }

        try
        {
            var certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
            return certificate.Subject.Contains("O=Microsoft Corporation")
                ? null
                : $"署名者が Microsoft ではありません（{certificate.Subject}）";
        }
        catch (CryptographicException ex)
        {
            return "署名者の証明書を読めません: " + ex.Message;
        }
    }

    // ---------------------------------------------------------------- 昇格して行う導入（--elevated のときに呼ばれる）

    /// <summary>
    /// 管理者だけが書ける作業フォルダー（%SystemRoot%\Temp\CodeSecAuditSetup-乱数）。
    /// </summary>
    public static string CreateAdminWorkDirectory()
    {
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp");
        var directory = Path.Combine(root, "CodeSecAuditSetup-" + Guid.NewGuid().ToString("N").Substring(0, 12));
        Directory.CreateDirectory(directory);
        return directory;
    }

    /// <summary>ファイルを作業フォルダーへ写し、写した先の署名を確かめる。問題があれば例外。</summary>
    public static string StageVerified(string source, string workDirectory, Action<string> log)
    {
        var target = Path.Combine(workDirectory, Path.GetFileName(source));
        File.Copy(source, target, overwrite: true);
        var problem = VerifyMicrosoftSignature(target);
        if (problem is not null)
        {
            throw new InvalidOperationException($"{Path.GetFileName(source)}: {problem}");
        }

        log($"署名を確認しました: {Path.GetFileName(source)}（Microsoft Corporation）");
        return target;
    }

    /// <summary>
    /// SQL Server Express を入れる（管理者で動いていること）。
    /// SSEI でメディア（Core）をダウンロード → 展開 → 展開した setup.exe の署名を確認 → 無人インストール。
    /// sysadmin には Administrators と、セットアップを起動した利用者を入れる（昇格の確認で別の管理者を使った場合も、使う人が DB を作れるように）。
    /// </summary>
    public static void InstallSqlExpress(string bootstrapper, string sysadminAccount, Action<string> log)
    {
        var work = CreateAdminWorkDirectory();
        try
        {
            var ssei = StageVerified(bootstrapper, work, log);
            var media = Path.Combine(work, "media");
            var extract = Path.Combine(work, "extract");

            log("SQL Server Express のインストールメディアをダウンロードしています（約 300 MB）…");
            var rc = RunAndLog(ssei, $"/ACTION=Download /MEDIAPATH=\"{media}\" /MEDIATYPE=Core /QUIET /HIDEPROGRESSBAR", log, TimeSpan.FromMinutes(60));
            var mediaExe = Directory.Exists(media)
                ? Directory.GetFiles(media, "SQLEXPR*_x64_*.exe", SearchOption.AllDirectories).FirstOrDefault()
                : null;
            if (mediaExe is null)
            {
                throw new InvalidOperationException($"インストールメディアをダウンロードできませんでした（終了コード {rc}）。");
            }

            var mediaProblem = VerifyMicrosoftSignature(mediaExe);
            if (mediaProblem is not null)
            {
                throw new InvalidOperationException($"{Path.GetFileName(mediaExe)}: {mediaProblem}");
            }

            log("メディアを展開しています…");
            RunAndLog(mediaExe, $"/Q /X:\"{extract}\"", log, TimeSpan.FromMinutes(20));
            var setup = Path.Combine(extract, "setup.exe");
            if (!File.Exists(setup))
            {
                throw new InvalidOperationException("展開したメディアに setup.exe がありません。");
            }

            var setupProblem = VerifyMicrosoftSignature(setup);
            if (setupProblem is not null)
            {
                throw new InvalidOperationException("setup.exe: " + setupProblem);
            }

            log("SQL Server Express をインストールしています（数分かかります）…");
            var arguments = "/Q /ACTION=Install /FEATURES=SQLEngine /INSTANCENAME=SQLEXPRESS /INSTANCEID=SQLEXPRESS "
                            + "/SQLSVCACCOUNT=\"NT AUTHORITY\\NETWORK SERVICE\" /SQLSVCSTARTUPTYPE=Automatic "
                            + $"/SQLSYSADMINACCOUNTS=\"BUILTIN\\Administrators\" \"{sysadminAccount}\" "
                            + "/SQLCOLLATION=Japanese_CI_AS /TCPENABLED=0 /NPENABLED=0 /UPDATEENABLED=0 /IACCEPTSQLSERVERLICENSETERMS";
            rc = RunAndLog(setup, arguments, log, TimeSpan.FromMinutes(60));
            if (rc != 0 && rc != 3010)
            {
                throw new InvalidOperationException($"SQL Server のセットアップが失敗しました（終了コード {rc}）。"
                                                    + @"詳しくは %ProgramFiles%\Microsoft SQL Server\<版>\Setup Bootstrap\Log の Summary.txt を見てください。");
            }

            log(rc == 3010 ? "SQL Server Express を入れました（再起動を求められています）。" : "SQL Server Express を入れました。");
            StartSqlService(log);
        }
        finally
        {
            TryDeleteDirectory(work);
        }
    }

    /// <summary>SQL Server のサービスを自動起動にして開始する（管理者で動いていること）。</summary>
    public static void StartSqlService(Action<string> log)
    {
        RunAndLog("sc.exe", $"config {SqlServiceName} start= auto", log, TimeSpan.FromMinutes(1));
        var state = GetSqlServiceState();
        if (state != SqlServiceState.Running)
        {
            RunAndLog("net.exe", $"start {SqlServiceName}", log, TimeSpan.FromMinutes(3));
        }

        log("SQL Server（SQLEXPRESS）: " + Describe(GetSqlServiceState()));
    }

    /// <summary>.NET SDK を入れる（管理者で動いていること）。ダウンロード済みのインストーラーの SHA-512 と署名を確かめてから実行する。</summary>
    public static void InstallSdk(string installer, string expectedSha512, Action<string> log)
    {
        var work = CreateAdminWorkDirectory();
        try
        {
            var staged = StageVerified(installer, work, log);
            var actual = ComputeSha512(staged);
            if (!string.Equals(actual, expectedSha512, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("SDK のインストーラーの SHA-512 が公式の値と一致しません。実行を中止しました。");
            }

            log("SHA-512 が公式のリリース情報と一致しました。");
            log(".NET SDK をインストールしています…");
            var rc = RunAndLog(staged, "/install /quiet /norestart", log, TimeSpan.FromMinutes(30));
            if (rc != 0 && rc != 3010)
            {
                throw new InvalidOperationException($".NET SDK のインストールが失敗しました（終了コード {rc}）。%TEMP% の dotnet_*.log を見てください。");
            }

            log(rc == 3010 ? ".NET SDK を入れました（再起動を求められています）。" : ".NET SDK を入れました。");
        }
        finally
        {
            TryDeleteDirectory(work);
        }
    }

    // ---------------------------------------------------------------- 小道具

    internal static string Run(string file, string arguments, out int exitCode)
    {
        var psi = new ProcessStartInfo(file, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.Default,
            StandardErrorEncoding = Encoding.Default,
        };
        using var process = Process.Start(psi)!;
        var stderr = process.StandardError.ReadToEndAsync();
        var stdout = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        exitCode = process.ExitCode;
        return stdout + stderr.Result;
    }

    private static int RunAndLog(string file, string arguments, Action<string> log, TimeSpan timeout)
    {
        var psi = new ProcessStartInfo(file, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.Default,
            StandardErrorEncoding = Encoding.Default,
        };
        using var process = new Process { StartInfo = psi };
        process.OutputDataReceived += (_, e) => { if (!string.IsNullOrWhiteSpace(e.Data)) log("  " + e.Data!.Trim()); };
        process.ErrorDataReceived += (_, e) => { if (!string.IsNullOrWhiteSpace(e.Data)) log("  " + e.Data!.Trim()); };
        process.Start();
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        if (!process.WaitForExit((int)timeout.TotalMilliseconds))
        {
            try
            {
                process.Kill();
            }
            catch (InvalidOperationException)
            {
            }

            throw new TimeoutException($"{Path.GetFileName(file)} が {timeout.TotalMinutes:0} 分で終わりませんでした。");
        }

        process.WaitForExit();
        return process.ExitCode;
    }

    private static string? SafeCombine(string directory, string file)
    {
        try
        {
            return Path.Combine(directory, file);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    internal static void TryDeleteDirectory(string directory)
    {
        try
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // 片付けに失敗しても導入の結果は変わらない
        }
    }

    /// <summary>WinVerifyTrust（Authenticode の検証。証明書チェーン全体の失効も確認する）。</summary>
    private static class WinTrust
    {
        private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        public static uint Verify(string path)
        {
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)),
                pcwszFilePath = path,
            };
            var filePointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
            try
            {
                Marshal.StructureToPtr(fileInfo, filePointer, false);
                var data = new WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                    dwUIChoice = 2,              // WTD_UI_NONE
                    fdwRevocationChecks = 1,     // WTD_REVOKE_WHOLECHAIN
                    dwUnionChoice = 1,           // WTD_CHOICE_FILE
                    pFile = filePointer,
                    dwStateAction = 0,
                    dwProvFlags = 0x00000080,    // WTD_REVOCATION_CHECK_CHAIN
                };
                var action = GenericVerifyV2;
                return (uint)WinVerifyTrust(new IntPtr(-1), ref action, ref data);
            }
            finally
            {
                Marshal.FreeHGlobal(filePointer);
            }
        }

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = false)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }
    }
}
