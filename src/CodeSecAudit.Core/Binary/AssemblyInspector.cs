using System.Diagnostics;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text.Json;
using CodeSecAudit.Core.Models;

namespace CodeSecAudit.Core.Binary;

/// <summary>アセンブリ 1 つの中身（参照している API・埋め込み文字列・ビルド情報）。</summary>
public sealed class AssemblyReport
{
    public string RelativePath { get; set; } = string.Empty;
    public string AssemblyName { get; set; } = string.Empty;
    public string TargetFramework { get; set; } = string.Empty;
    public bool IsDebugBuild { get; set; }
    public bool HasSignature { get; set; }

    /// <summary>参照している型（名前空間.型名）。</summary>
    public SortedSet<string> TypeReferences { get; } = new(StringComparer.Ordinal);

    /// <summary>参照しているメンバー（名前空間.型名::メンバー名）。</summary>
    public SortedSet<string> MemberReferences { get; } = new(StringComparer.Ordinal);

    /// <summary>埋め込まれた文字列リテラル（#US ヒープ）。</summary>
    public List<string> UserStrings { get; } = new();
}

/// <summary>ビルド成果物の一覧と、パッケージ（deps.json に載っている推移的依存も含む）。</summary>
public sealed class ArtifactInventory
{
    public string RootDirectory { get; set; } = string.Empty;
    public List<ArtifactInfo> Files { get; } = new();
    public List<AssemblyReport> Assemblies { get; } = new();

    /// <summary>deps.json に載っていたパッケージ（ID → バージョン）。</summary>
    public Dictionary<string, string> Packages { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>成果物一式の指紋（全ファイルの相対パスと SHA-256 から作る）。担保レポートの照合用。</summary>
    public string ManifestHash { get; set; } = string.Empty;
}

/// <summary>
/// ビルド後のプログラムそのものを調べる。ソースを見ただけでは分からない
/// 「本当に配布物に入っているか」を確かめるための段階。
///
/// ・全ファイルの SHA-256 を取り、レポートに載せる（検証したものと配布するものが同じだと示せる）
/// ・自分のアセンブリが参照している API を、メタデータ（TypeRef / MemberRef）から読む
///   → BinaryFormatter などがソースの生成コードやパッケージ経由で紛れ込んでいないか
/// ・埋め込まれた文字列（#US ヒープ）を読む → パスワード入りの接続文字列が配布物に残っていないか
/// ・Debug ビルドかどうか、Authenticode 署名の有無
///
/// System.Reflection.Metadata は読むだけでアセンブリを実行しないので、検証対象のコードは動かない。
/// </summary>
public static class AssemblyInspector
{
    public const int MaxFiles = 5000;

    public static ArtifactInventory Inspect(string directory, IEnumerable<string> ownAssemblyNames, CancellationToken cancellationToken = default)
    {
        var inventory = new ArtifactInventory { RootDirectory = directory };
        if (!Directory.Exists(directory))
        {
            return inventory;
        }

        var own = new HashSet<string>(ownAssemblyNames, StringComparer.OrdinalIgnoreCase);
        var files = Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories)
            .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
            .Take(MaxFiles)
            .ToList();

        // deps.json から、自分のプロジェクト（type=project）とパッケージ（type=package）を読む
        foreach (var deps in files.Where(f => f.EndsWith(".deps.json", StringComparison.OrdinalIgnoreCase)))
        {
            ReadDepsJson(deps, own, inventory.Packages);
        }

        var manifest = new System.Text.StringBuilder();
        foreach (var path in files)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var relative = Path.GetRelativePath(directory, path);
            var info = new FileInfo(path);
            var artifact = new ArtifactInfo
            {
                RelativePath = relative,
                Size = info.Length,
                Sha256 = ComputeSha256(path),
            };

            try
            {
                var version = FileVersionInfo.GetVersionInfo(path);
                artifact.FileVersion = version.FileVersion ?? string.Empty;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FileNotFoundException)
            {
                // バージョン情報が取れなくても、ハッシュは残す
            }

            var extension = Path.GetExtension(path);
            var isPe = extension.Equals(".dll", StringComparison.OrdinalIgnoreCase) || extension.Equals(".exe", StringComparison.OrdinalIgnoreCase);
            if (isPe)
            {
                var name = Path.GetFileNameWithoutExtension(path);
                var report = ReadAssembly(path, relative, readContents: own.Contains(name));
                if (report is not null)
                {
                    artifact.HasSignature = report.HasSignature;
                    artifact.IsDebugBuild = report.IsDebugBuild;
                    artifact.TargetFramework = report.TargetFramework;
                    if (own.Contains(name))
                    {
                        artifact.IsOwnAssembly = true;
                        inventory.Assemblies.Add(report);
                    }
                }
                else if (own.Contains(name))
                {
                    // 実行ファイルの起動部分（apphost.exe）はネイティブなので中身は読まないが、自分の成果物として扱う
                    artifact.IsOwnAssembly = true;
                    artifact.HasSignature = HasAuthenticodeArea(path);
                }
            }

            inventory.Files.Add(artifact);
            manifest.Append(relative.Replace('\\', '/').ToLowerInvariant()).Append(':').Append(artifact.Sha256).Append('\n');
        }

        inventory.ManifestHash = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(manifest.ToString()))).ToLowerInvariant();
        return inventory;
    }

    public static string ComputeSha256(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }

    private static void ReadDepsJson(string path, HashSet<string> own, Dictionary<string, string> packages)
    {
        try
        {
            using var stream = File.OpenRead(path);
            using var document = JsonDocument.Parse(stream);
            if (!document.RootElement.TryGetProperty("libraries", out var libraries))
            {
                return;
            }

            foreach (var library in libraries.EnumerateObject())
            {
                var slash = library.Name.IndexOf('/');
                if (slash <= 0)
                {
                    continue;
                }

                var id = library.Name[..slash];
                var version = library.Name[(slash + 1)..];
                var type = library.Value.TryGetProperty("type", out var typeValue) ? typeValue.GetString() : string.Empty;
                if (string.Equals(type, "project", StringComparison.OrdinalIgnoreCase))
                {
                    own.Add(id);
                }
                else if (string.Equals(type, "package", StringComparison.OrdinalIgnoreCase))
                {
                    packages[id] = version;
                }
            }

            // deps.json 自体の名前（App.deps.json）＝ 実行するアプリ本体
            var appName = Path.GetFileName(path);
            own.Add(appName[..^".deps.json".Length]);
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            // 壊れた deps.json は読み飛ばす
        }
    }

    /// <summary>マネージド アセンブリを読む。ネイティブ DLL・壊れたファイルなら null。</summary>
    public static AssemblyReport? ReadAssembly(string path, string relativePath, bool readContents)
    {
        try
        {
            using var stream = File.OpenRead(path);
            using var pe = new PEReader(stream);
            if (!pe.HasMetadata)
            {
                return null;
            }

            var reader = pe.GetMetadataReader();
            var report = new AssemblyReport
            {
                RelativePath = relativePath,
                HasSignature = pe.PEHeaders.PEHeader is { } header && header.CertificateTableDirectory.Size > 0,
            };

            if (reader.IsAssembly)
            {
                var definition = reader.GetAssemblyDefinition();
                report.AssemblyName = reader.GetString(definition.Name);
                ReadAssemblyAttributes(reader, definition, report);
            }

            if (!readContents)
            {
                return report;
            }

            foreach (var handle in reader.TypeReferences)
            {
                report.TypeReferences.Add(GetTypeName(reader, handle));
            }

            foreach (var handle in reader.MemberReferences)
            {
                var member = reader.GetMemberReference(handle);
                var parent = member.Parent.Kind switch
                {
                    HandleKind.TypeReference => GetTypeName(reader, (TypeReferenceHandle)member.Parent),
                    HandleKind.TypeDefinition => GetTypeName(reader, (TypeDefinitionHandle)member.Parent),
                    HandleKind.TypeSpecification => GetTypeSpecName(reader, (TypeSpecificationHandle)member.Parent),
                    _ => string.Empty,
                };

                if (parent.Length > 0)
                {
                    report.MemberReferences.Add(parent + "::" + reader.GetString(member.Name));
                }
            }

            var stringHandle = MetadataTokens.UserStringHandle(1);
            var guard = 0;
            while (!stringHandle.IsNil && guard++ < 200_000)
            {
                var value = reader.GetUserString(stringHandle);
                if (value.Length > 0)
                {
                    report.UserStrings.Add(value);
                }

                stringHandle = reader.GetNextHandle(stringHandle);
            }

            return report;
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static void ReadAssemblyAttributes(MetadataReader reader, AssemblyDefinition definition, AssemblyReport report)
    {
        foreach (var handle in definition.GetCustomAttributes())
        {
            var attribute = reader.GetCustomAttribute(handle);
            var typeName = GetAttributeTypeName(reader, attribute);
            var blob = reader.GetBlobReader(attribute.Value);
            if (blob.Length < 2 || blob.ReadUInt16() != 1)
            {
                continue;
            }

            try
            {
                if (typeName == "System.Runtime.Versioning.TargetFrameworkAttribute")
                {
                    report.TargetFramework = blob.ReadSerializedString() ?? string.Empty;
                }
                else if (typeName == "System.Diagnostics.DebuggableAttribute")
                {
                    // コンストラクターは (DebuggingModes) か (bool isJITTrackingEnabled, bool isJITOptimizerDisabled)
                    if (blob.RemainingBytes >= 4 + 2)
                    {
                        var modes = blob.ReadInt32();
                        report.IsDebugBuild = (modes & 0x100) != 0; // DisableOptimizations
                    }
                    else if (blob.RemainingBytes >= 2 + 2)
                    {
                        blob.ReadBoolean();
                        report.IsDebugBuild = blob.ReadBoolean();
                    }
                }
            }
            catch (BadImageFormatException)
            {
                // 属性の値が読めなくても続ける
            }
        }
    }

    private static string GetAttributeTypeName(MetadataReader reader, CustomAttribute attribute)
    {
        switch (attribute.Constructor.Kind)
        {
            case HandleKind.MemberReference:
                var member = reader.GetMemberReference((MemberReferenceHandle)attribute.Constructor);
                return member.Parent.Kind == HandleKind.TypeReference
                    ? GetTypeName(reader, (TypeReferenceHandle)member.Parent)
                    : string.Empty;
            case HandleKind.MethodDefinition:
                var method = reader.GetMethodDefinition((MethodDefinitionHandle)attribute.Constructor);
                return GetTypeName(reader, method.GetDeclaringType());
            default:
                return string.Empty;
        }
    }

    private static string GetTypeName(MetadataReader reader, TypeReferenceHandle handle)
    {
        var type = reader.GetTypeReference(handle);
        var name = reader.GetString(type.Name);
        if (type.ResolutionScope.Kind == HandleKind.TypeReference)
        {
            // 入れ子の型は 外側+内側 で表す
            return GetTypeName(reader, (TypeReferenceHandle)type.ResolutionScope) + "+" + name;
        }

        var ns = reader.GetString(type.Namespace);
        return ns.Length == 0 ? name : ns + "." + name;
    }

    private static string GetTypeName(MetadataReader reader, TypeDefinitionHandle handle)
    {
        var type = reader.GetTypeDefinition(handle);
        var ns = reader.GetString(type.Namespace);
        var name = reader.GetString(type.Name);
        return ns.Length == 0 ? name : ns + "." + name;
    }

    /// <summary>ジェネリック型（List&lt;T&gt; など）の名前。シグネチャの先頭の型だけを読む。</summary>
    private static string GetTypeSpecName(MetadataReader reader, TypeSpecificationHandle handle)
    {
        try
        {
            var spec = reader.GetTypeSpecification(handle);
            var blob = reader.GetBlobReader(spec.Signature);
            var code = blob.ReadSignatureHeader();
            _ = code;
            blob.Reset();
            var typeCode = blob.ReadCompressedInteger();
            if (typeCode == 0x15) // GENERICINST
            {
                blob.ReadCompressedInteger(); // CLASS / VALUETYPE
                var inner = blob.ReadTypeHandle();
                return inner.Kind switch
                {
                    HandleKind.TypeReference => GetTypeName(reader, (TypeReferenceHandle)inner),
                    HandleKind.TypeDefinition => GetTypeName(reader, (TypeDefinitionHandle)inner),
                    _ => string.Empty,
                };
            }
        }
        catch (BadImageFormatException)
        {
            // 読めない型指定は無視する
        }

        return string.Empty;
    }

    /// <summary>PE の証明書テーブル（Authenticode 署名の置き場所）があるか。</summary>
    public static bool HasAuthenticodeArea(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            using var pe = new PEReader(stream);
            return pe.PEHeaders.PEHeader is { } header && header.CertificateTableDirectory.Size > 0;
        }
        catch (Exception ex) when (ex is BadImageFormatException or IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
