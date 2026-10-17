using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;

namespace CodeSecAudit.Core.Build;

/// <summary>ビルドで出た診断 1 件（CA2100 などの警告・エラー）。</summary>
public sealed record BuildDiagnostic(string Id, string Level, string FilePath, int Line, int Column, string Message, string Project);

/// <summary>ビルドの結果。</summary>
public sealed class BuildResult
{
    public bool Attempted { get; set; }
    public bool Succeeded { get; set; }
    public int ExitCode { get; set; }
    public string Target { get; set; } = string.Empty;
    public string CommandLine { get; set; } = string.Empty;
    public TimeSpan Duration { get; set; }
    public List<BuildDiagnostic> Diagnostics { get; } = new();

    /// <summary>ビルドした成果物の置き場所（--artifacts-path の下の bin）。</summary>
    public string ArtifactsBinDirectory { get; set; } = string.Empty;

    public string Log { get; set; } = string.Empty;
    public string FailureReason { get; set; } = string.Empty;

    public int ErrorCount => Diagnostics.Count(d => d.Level == "error");
    public int WarningCount => Diagnostics.Count(d => d.Level == "warning");
}

/// <summary>
/// 対象を「セキュリティ解析をすべて有効にして」ビルドし、診断を集める。
///
/// ・AnalysisModeSecurity=All … Microsoft のセキュリティ系コード分析ルール（CA2100 / CA3001〜 / CA5350〜 など）を全部有効にする
/// ・NuGetAudit=true / NuGetAuditMode=all … 推移的な依存も含めて既知の脆弱性を NU1901〜NU1904 で報告させる
/// ・--artifacts-path … 成果物と obj を一時フォルダーに出し、検証対象のフォルダーを汚さない
///
/// 注意: ビルドは対象プロジェクトの MSBuild 処理（独自のターゲット・パッケージのスクリプト）を実行する。
/// 出どころの分からないソースではビルド段階を切ること（画面とレポートにもそう書く）。
/// </summary>
public sealed partial class BuildVerifier
{
    public int TimeoutSeconds { get; set; } = 900;
    public string Configuration { get; set; } = "Release";
    public string DotnetPath { get; set; } = ResolveDotnet();

    /// <summary>
    /// dotnet の場所。PATH に無いときは既定のインストール先（%ProgramFiles%\dotnet）を使う
    /// （インストーラーが .NET SDK を入れた直後は、起動中のプロセスの PATH にまだ載っていないことがあるため）。
    /// </summary>
    public static string ResolveDotnet()
    {
        var onPath = (Environment.GetEnvironmentVariable("PATH") ?? string.Empty)
            .Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(d => Path.Combine(d, "dotnet.exe"))
            .FirstOrDefault(File.Exists);
        if (onPath is not null)
        {
            return onPath;
        }

        var standard = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");
        return File.Exists(standard) ? standard : "dotnet";
    }

    /// <summary>入っている .NET SDK のうち最も新しい版（例: "10.0.300"）。見つからなければ空。</summary>
    public static string DescribeSdk()
    {
        try
        {
            var psi = new ProcessStartInfo(ResolveDotnet())
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                StandardOutputEncoding = Encoding.UTF8,
            };
            psi.ArgumentList.Add("--list-sdks");
            using var process = Process.Start(psi);
            if (process is null)
            {
                return string.Empty;
            }

            var output = process.StandardOutput.ReadToEnd();
            if (!process.WaitForExit(15000) || process.ExitCode != 0)
            {
                return string.Empty;
            }

            return output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(l => l.Split(' ', 2)[0])
                .Where(v => Version.TryParse(v.Split('-')[0], out _))
                .OrderByDescending(v => Version.Parse(v.Split('-')[0]))
                .FirstOrDefault() ?? string.Empty;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            return string.Empty;
        }
    }

    [GeneratedRegex(@"^\s*(?<file>.+?)\((?<line>\d+),(?<col>\d+)(?:,\d+,\d+)?\)\s*:\s*(?<level>warning|error)\s+(?<id>[A-Za-z]+\d+)\s*:\s*(?<msg>.*?)(?:\s+\[(?<proj>[^\]]+)\])?\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex LocatedDiagnostic();

    [GeneratedRegex(@"^\s*(?<file>[^:(]+?(?:\.csproj|\.sln|\.slnx|\.props|\.targets)|.+?)\s*:\s*(?<level>warning|error)\s+(?<id>[A-Za-z]+\d+)\s*:\s*(?<msg>.*?)(?:\s+\[(?<proj>[^\]]+)\])?\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex UnlocatedDiagnostic();

    /// <summary>ビルドする対象（.sln / .slnx / .csproj）を探す。浅い階層を優先する。</summary>
    public static string? FindBuildTarget(string root)
    {
        foreach (var depth in new[] { 0, 1, 2 })
        {
            var candidates = EnumerateAtDepth(root, depth)
                .Where(p => p.EndsWith(".sln", StringComparison.OrdinalIgnoreCase) || p.EndsWith(".slnx", StringComparison.OrdinalIgnoreCase))
                .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (candidates.Count > 0)
            {
                return candidates[0];
            }

            var projects = EnumerateAtDepth(root, depth)
                .Where(p => p.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase))
                .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (projects.Count == 1)
            {
                return projects[0];
            }
        }

        return null;
    }

    private static IEnumerable<string> EnumerateAtDepth(string root, int depth)
    {
        IEnumerable<string> directories = new[] { root };
        for (var i = 0; i < depth; i++)
        {
            directories = directories.SelectMany(d =>
            {
                try
                {
                    return Directory.EnumerateDirectories(d)
                        .Where(x => !IsIgnored(Path.GetFileName(x)));
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                {
                    return Enumerable.Empty<string>();
                }
            }).ToList();
        }

        return directories.SelectMany(d =>
        {
            try
            {
                return Directory.EnumerateFiles(d);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                return Enumerable.Empty<string>();
            }
        });
    }

    private static bool IsIgnored(string name) =>
        name is "bin" or "obj" or ".git" or ".vs" or "node_modules" or "packages" or "TestResults" or "artifacts";

    /// <summary>ビルドを実行する。artifactsDirectory は空の一時フォルダーを渡す。</summary>
    public async Task<BuildResult> BuildAsync(string target, string artifactsDirectory, IProgress<string>? log = null,
        CancellationToken cancellationToken = default)
    {
        var result = new BuildResult { Attempted = true, Target = target };
        Directory.CreateDirectory(artifactsDirectory);

        var start = new ProcessStartInfo(DotnetPath)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            WorkingDirectory = Path.GetDirectoryName(target) ?? Environment.CurrentDirectory,
        };

        // 引数は ArgumentList で 1 つずつ渡す（シェルを通さないので、パスに空白や記号があっても注入にならない）
        foreach (var argument in BuildArguments(target, artifactsDirectory))
        {
            start.ArgumentList.Add(argument);
        }

        start.Environment["DOTNET_NOLOGO"] = "1";
        start.Environment["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1";
        start.Environment["MSBUILDDISABLENODEREUSE"] = "1";

        result.CommandLine = DotnetPath + " " + string.Join(' ', start.ArgumentList.Select(a => a.Contains(' ') ? $"\"{a}\"" : a));
        result.ArtifactsBinDirectory = Path.Combine(artifactsDirectory, "bin");

        var output = new StringBuilder();
        var stopwatch = Stopwatch.StartNew();
        using var process = new Process { StartInfo = start, EnableRaisingEvents = true };

        void OnLine(string? line)
        {
            if (line is null)
            {
                return;
            }

            lock (output)
            {
                output.AppendLine(line);
            }

            log?.Report(line);
        }

        process.OutputDataReceived += (_, e) => OnLine(e.Data);
        process.ErrorDataReceived += (_, e) => OnLine(e.Data);

        try
        {
            process.Start();
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            result.FailureReason = $"dotnet コマンドを起動できません（.NET SDK が必要です）: {ex.Message}";
            return result;
        }

        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(TimeoutSeconds));
        try
        {
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
                // すでに終わっている
            }

            if (cancellationToken.IsCancellationRequested)
            {
                throw;
            }

            result.FailureReason = $"ビルドが {TimeoutSeconds} 秒で終わらなかったため打ち切りました。";
        }

        stopwatch.Stop();
        result.Duration = stopwatch.Elapsed;
        result.Log = output.ToString();
        if (process.HasExited)
        {
            result.ExitCode = process.ExitCode;
        }

        result.Diagnostics.AddRange(ParseDiagnostics(result.Log));
        result.Succeeded = process.HasExited && process.ExitCode == 0 && result.FailureReason.Length == 0;
        if (!result.Succeeded && result.FailureReason.Length == 0)
        {
            var firstError = result.Diagnostics.FirstOrDefault(d => d.Level == "error");
            result.FailureReason = firstError is null
                ? $"ビルドが失敗しました（終了コード {result.ExitCode}）。"
                : $"ビルドエラー {firstError.Id}: {firstError.Message}";
        }

        return result;
    }

    public IEnumerable<string> BuildArguments(string target, string artifactsDirectory)
    {
        yield return "build";
        yield return target;
        yield return "-c";
        yield return Configuration;
        yield return "--artifacts-path";
        yield return artifactsDirectory;
        yield return "--no-incremental";
        yield return "-nologo";
        yield return "-v:m";
        yield return "-clp:NoSummary";
        yield return "-p:EnableNETAnalyzers=true";
        yield return "-p:AnalysisModeSecurity=All";
        yield return "-p:RunAnalyzersDuringBuild=true";
        yield return "-p:NuGetAudit=true";
        yield return "-p:NuGetAuditMode=all";
        yield return "-p:NuGetAuditLevel=low";

        // 対象側で「警告をエラーに」していても、診断を最後まで集めるためにここでは止めない
        yield return "-p:TreatWarningsAsErrors=false";
        yield return "-p:WarningsAsErrors=";
        yield return "-p:CodeAnalysisTreatWarningsAsErrors=false";
    }

    /// <summary>ビルドの出力から診断を読み取る。同じ診断が複数回出ることがあるので重複は除く。</summary>
    public static List<BuildDiagnostic> ParseDiagnostics(string log)
    {
        var list = new List<BuildDiagnostic>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in log.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            BuildDiagnostic? diagnostic = null;

            var located = LocatedDiagnostic().Match(line);
            if (located.Success)
            {
                diagnostic = new BuildDiagnostic(
                    located.Groups["id"].Value.ToUpperInvariant(),
                    located.Groups["level"].Value,
                    located.Groups["file"].Value.Trim(),
                    int.Parse(located.Groups["line"].Value, System.Globalization.CultureInfo.InvariantCulture),
                    int.Parse(located.Groups["col"].Value, System.Globalization.CultureInfo.InvariantCulture),
                    located.Groups["msg"].Value.Trim(),
                    located.Groups["proj"].Value.Trim());
            }
            else
            {
                var unlocated = UnlocatedDiagnostic().Match(line);
                if (unlocated.Success)
                {
                    diagnostic = new BuildDiagnostic(
                        unlocated.Groups["id"].Value.ToUpperInvariant(),
                        unlocated.Groups["level"].Value,
                        unlocated.Groups["file"].Value.Trim(),
                        0,
                        0,
                        unlocated.Groups["msg"].Value.Trim(),
                        unlocated.Groups["proj"].Value.Trim());
                }
            }

            if (diagnostic is null)
            {
                continue;
            }

            var key = $"{diagnostic.Id}|{diagnostic.FilePath}|{diagnostic.Line}|{diagnostic.Column}|{diagnostic.Message}";
            if (seen.Add(key))
            {
                list.Add(diagnostic);
            }
        }

        return list;
    }
}
