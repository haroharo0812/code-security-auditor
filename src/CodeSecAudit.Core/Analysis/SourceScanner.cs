using System.Text;
using CodeSecAudit.Core.Models;

namespace CodeSecAudit.Core.Analysis;

/// <summary>読み込み条件。既定値はマスタ（m_setting）で上書きできる。</summary>
public sealed class ScanOptions
{
    public static readonly string[] DefaultExtensions =
    {
        ".cs", ".config", ".json", ".xml", ".settings", ".sql", ".csproj", ".props", ".targets", ".pubxml",

        // DB サーバー・OS・コンテナーの設定（pg_hba.conf / postgresql.conf / my.cnf / my.ini / sqlnet.ora / mssql.conf / docker-compose.yml）
        ".conf", ".cnf", ".ini", ".ora", ".yml", ".yaml",

        // Windows のアプリケーションマニフェスト（requestedExecutionLevel）、コンテナー用の環境変数ファイル
        ".manifest", ".env",
    };

    /// <summary>拡張子の無い設定ファイルのうち、読むもの（コンテナーの定義）。</summary>
    public static readonly string[] ExtensionlessFileNames = { "Dockerfile", "Containerfile" };

    public static readonly string[] DefaultExcludeDirectories =
    {
        "bin", "obj", ".git", ".vs", ".idea", "node_modules", "packages", "TestResults", "artifacts", ".claude",
    };

    public List<string> Extensions { get; } = new(DefaultExtensions);
    public List<string> ExcludeDirectories { get; } = new(DefaultExcludeDirectories);

    /// <summary>これより大きいファイルは読まない（生成物や巨大なデータを避ける）。</summary>
    public int MaxFileKilobytes { get; set; } = 2048;

    /// <summary>テストプロジェクトも検査するか。</summary>
    public bool IncludeTests { get; set; } = true;
}

/// <summary>指定フォルダーの下から検査対象のファイルを集める。</summary>
public static class SourceScanner
{
    public static List<SourceFile> Scan(string root, ScanOptions options, CancellationToken cancellationToken = default)
    {
        if (!Directory.Exists(root))
        {
            throw new DirectoryNotFoundException($"フォルダーが見つかりません: {root}");
        }

        var rootFull = Path.GetFullPath(root);
        var excludes = new HashSet<string>(options.ExcludeDirectories, StringComparer.OrdinalIgnoreCase);
        var extensions = new HashSet<string>(options.Extensions, StringComparer.OrdinalIgnoreCase);
        var files = new List<SourceFile>();
        var pending = new Stack<string>();
        pending.Push(rootFull);

        while (pending.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var directory = pending.Pop();

            IEnumerable<string> children;
            try
            {
                children = Directory.EnumerateDirectories(directory);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                continue;
            }

            foreach (var child in children)
            {
                var info = new DirectoryInfo(child);

                // リパースポイント（ジャンクション・シンボリックリンク）はたどらない（無限ループと範囲外の読み込みを防ぐ）
                if (excludes.Contains(info.Name) || info.Attributes.HasFlag(FileAttributes.ReparsePoint))
                {
                    continue;
                }

                pending.Push(child);
            }

            IEnumerable<string> entries;
            try
            {
                entries = Directory.EnumerateFiles(directory);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                continue;
            }

            foreach (var path in entries)
            {
                if (!extensions.Contains(Path.GetExtension(path))
                    && !ScanOptions.ExtensionlessFileNames.Contains(Path.GetFileName(path), StringComparer.OrdinalIgnoreCase))
                {
                    continue;
                }

                var info = new FileInfo(path);
                if (info.Length > options.MaxFileKilobytes * 1024L)
                {
                    continue;
                }

                var relative = Path.GetRelativePath(rootFull, path);
                var isTest = IsTestPath(relative);
                if (isTest && !options.IncludeTests)
                {
                    continue;
                }

                string text;
                try
                {
                    text = ReadText(path);
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                {
                    continue;
                }

                files.Add(new SourceFile
                {
                    RelativePath = relative,
                    FullPath = path,
                    Kind = Classify(path),
                    Text = text,
                    LineCount = CountLines(text),
                    IsTest = isTest,
                    IsGenerated = IsGenerated(path),
                });
            }
        }

        files.Sort((a, b) => string.Compare(a.RelativePath, b.RelativePath, StringComparison.OrdinalIgnoreCase));
        return files;
    }

    public static SourceKind Classify(string path)
    {
        var name = Path.GetFileName(path);
        var extension = Path.GetExtension(path).ToLowerInvariant();
        return extension switch
        {
            ".cs" => SourceKind.CSharp,
            ".sql" => SourceKind.Sql,
            ".csproj" or ".props" or ".targets" => SourceKind.Project,
            ".config" or ".json" or ".xml" or ".settings" or ".pubxml" => SourceKind.Config,
            ".conf" or ".cnf" or ".ini" or ".ora" or ".yml" or ".yaml" or ".manifest" or ".env" => SourceKind.Config,
            _ when ScanOptions.ExtensionlessFileNames.Contains(name, StringComparer.OrdinalIgnoreCase) => SourceKind.Config,
            _ when name.Equals("Directory.Build.props", StringComparison.OrdinalIgnoreCase) => SourceKind.Project,
            _ => SourceKind.Other,
        };
    }

    /// <summary>パスのどこかに Test / Tests で終わるフォルダーがあればテストとみなす。</summary>
    public static bool IsTestPath(string relativePath)
    {
        var segments = relativePath.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        for (var i = 0; i < segments.Length - 1; i++)
        {
            var segment = segments[i];
            if (segment.EndsWith("Test", StringComparison.OrdinalIgnoreCase)
                || segment.EndsWith("Tests", StringComparison.OrdinalIgnoreCase)
                || segment.EndsWith(".Test", StringComparison.OrdinalIgnoreCase)
                || segment.Equals("test", StringComparison.OrdinalIgnoreCase)
                || segment.Equals("tests", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsGenerated(string path)
    {
        var name = Path.GetFileName(path);
        return name.EndsWith(".Designer.cs", StringComparison.OrdinalIgnoreCase)
               || name.EndsWith(".g.cs", StringComparison.OrdinalIgnoreCase)
               || name.EndsWith(".g.i.cs", StringComparison.OrdinalIgnoreCase)
               || name.EndsWith(".AssemblyInfo.cs", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>BOM を見て文字コードを決める。BOM が無ければ UTF-8 として読み、化ければ Shift_JIS で読み直す。</summary>
    public static string ReadText(string path)
    {
        var bytes = File.ReadAllBytes(path);
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
        {
            return Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);
        }

        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        {
            return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        }

        try
        {
            return new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
            return Encoding.GetEncoding(932).GetString(bytes);
        }
    }

    private static int CountLines(string text)
    {
        if (text.Length == 0)
        {
            return 0;
        }

        var count = 1;
        foreach (var c in text)
        {
            if (c == '\n')
            {
                count++;
            }
        }

        return text.EndsWith('\n') ? count - 1 : count;
    }
}
