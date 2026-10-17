using CodeSecAudit.Core.Analysis;

namespace CodeSecAudit.Tests;

public class CSharpMaskerTests
{
    [Fact]
    public void コメントはCodeとTextの両方で空白になる()
    {
        var masked = CSharpMasker.Mask("var a = 1; // BinaryFormatter\n/* MD5.Create() */ var b = 2;");
        Assert.DoesNotContain("BinaryFormatter", masked.Code);
        Assert.DoesNotContain("BinaryFormatter", masked.Text);
        Assert.DoesNotContain("MD5", masked.Code);
        Assert.Contains("var b = 2;", masked.Code);
    }

    [Fact]
    public void 文字列の中身はCodeでだけ空白になり引用符は残る()
    {
        var masked = CSharpMasker.Mask("var s = \"SELECT * FROM t\";");
        Assert.Contains("\"               \"", masked.Code);
        Assert.Contains("SELECT * FROM t", masked.Text);
        Assert.Single(masked.Literals);
        Assert.Equal("SELECT * FROM t", masked.Literals[0].Content);
    }

    [Fact]
    public void 文字数と改行位置は変わらない()
    {
        const string source = "a // x\r\n\"b\" /* c\n d */ e";
        var masked = CSharpMasker.Mask(source);
        Assert.Equal(source.Length, masked.Code.Length);
        Assert.Equal(source.Length, masked.Text.Length);
        Assert.Equal(source.Count(c => c == '\n'), masked.Code.Count(c => c == '\n'));
    }

    [Fact]
    public void 補間文字列の穴はコードとして残る()
    {
        var masked = CSharpMasker.Mask("var q = $\"SELECT * FROM t WHERE n = '{name}'\";");
        Assert.Contains("{name}", masked.Code);
        Assert.DoesNotContain("SELECT", masked.Code);
        var literal = Assert.Single(masked.Literals);
        Assert.True(literal.IsInterpolated);
        Assert.Equal(1, literal.HoleCount);
    }

    [Fact]
    public void 波かっこの二重はエスケープとして穴に数えない()
    {
        var masked = CSharpMasker.Mask("var s = $\"{{literal}} {value}\";");
        Assert.Equal(1, masked.Literals[0].HoleCount);
    }

    [Fact]
    public void 穴の中の文字列も正しく読む()
    {
        var masked = CSharpMasker.Mask("var s = $\"a {(x ? \"}\" : \"b\")} c\"; var after = 1;");
        Assert.Contains("var after = 1;", masked.Code);
    }

    [Fact]
    public void 逐語的文字列の二重引用符を読み違えない()
    {
        var masked = CSharpMasker.Mask("var p = @\"C:\\a\"\"b\"; var next = 1;");
        Assert.Equal("C:\\a\"b", masked.Literals[0].Content);
        Assert.True(masked.Literals[0].IsVerbatim);
        Assert.Contains("var next = 1;", masked.Code);
    }

    [Fact]
    public void 生文字列リテラルと補間付き生文字列を読む()
    {
        var source = "var a = \"\"\"\n  SELECT \"x\" FROM t\n  \"\"\";\nvar b = $$\"\"\"\n {{id}} {not}\n \"\"\";\nvar c = 1;";
        var masked = CSharpMasker.Mask(source);
        Assert.Equal(2, masked.Literals.Count);
        Assert.True(masked.Literals[0].IsRaw);
        Assert.Contains("SELECT \"x\" FROM t", masked.Literals[0].Content);
        Assert.Equal(1, masked.Literals[1].HoleCount);
        Assert.Contains("var c = 1;", masked.Code);
    }

    [Fact]
    public void 文字リテラルの中の引用符で文字列が始まったと誤認しない()
    {
        var masked = CSharpMasker.Mask("var q = '\"'; var s = \"text\";");
        Assert.Single(masked.Literals);
        Assert.Equal("text", masked.Literals[0].Content);
    }

    [Fact]
    public void プリプロセッサ行のアポストロフィで崩れない()
    {
        var masked = CSharpMasker.Mask("#region Tom's area\nvar s = \"x\";\n#endregion");
        Assert.Single(masked.Literals);
        Assert.Contains("#region Tom's area", masked.Code);
    }

    [Fact]
    public void 位置を行と列に戻せる()
    {
        var masked = CSharpMasker.Mask("line1\nline2 target\nline3");
        var index = masked.Original.IndexOf("target", StringComparison.Ordinal);
        Assert.Equal((2, 7), masked.GetLineColumn(index));
        Assert.Equal("line2 target", masked.GetLine(2));
        Assert.Equal(3, masked.LineCount);
    }
}

public class ScriptMaskerTests
{
    [Fact]
    public void SQLの行コメントとブロックコメントを空白にする()
    {
        var masked = ScriptMasker.MaskSql("SELECT 1 -- xp_cmdshell\n/* GRANT ALL TO public /* 入れ子 */ */ SELECT 2");
        Assert.DoesNotContain("xp_cmdshell", masked);
        Assert.DoesNotContain("GRANT", masked);
        Assert.Contains("SELECT 2", masked);
    }

    [Fact]
    public void SQLの文字列の中のハイフンはコメント扱いしない()
    {
        var masked = ScriptMasker.MaskSql("SELECT 'a--b''c' AS x");
        Assert.Contains("'a--b''c'", masked);
    }

    [Fact]
    public void XMLのコメントを空白にする()
    {
        var masked = ScriptMasker.MaskConfig("<configuration>\n<!-- <add key=\"Password\" value=\"x\" /> -->\n<a/></configuration>");
        Assert.DoesNotContain("Password", masked);
        Assert.Contains("<a/>", masked);
    }

    [Fact]
    public void JSONのコメントは消し文字列の中のスラッシュは残す()
    {
        var masked = ScriptMasker.MaskConfig("{\n  // \"Password\": \"x\"\n  \"Url\": \"https://example.com/a\"\n}");
        Assert.DoesNotContain("Password", masked);
        Assert.Contains("https://example.com/a", masked);
    }
}

public class SourceScannerTests
{
    [Theory]
    [InlineData("src/App/Form1.cs", false)]
    [InlineData("tests/App.Tests/Form1Tests.cs", true)]
    [InlineData("App.UnitTest/A.cs", true)]
    [InlineData("Testing/A.cs", false)]
    public void テストのフォルダーを見分ける(string path, bool expected) =>
        Assert.Equal(expected, SourceScanner.IsTestPath(path.Replace('/', Path.DirectorySeparatorChar)));

    [Theory]
    [InlineData("a.cs", Core.Models.SourceKind.CSharp)]
    [InlineData("App.config", Core.Models.SourceKind.Config)]
    [InlineData("appsettings.json", Core.Models.SourceKind.Config)]
    [InlineData("schema.sql", Core.Models.SourceKind.Sql)]
    [InlineData("App.csproj", Core.Models.SourceKind.Project)]
    [InlineData("Directory.Build.props", Core.Models.SourceKind.Project)]
    public void 種類を見分ける(string path, Core.Models.SourceKind kind) => Assert.Equal(kind, SourceScanner.Classify(path));

    [Fact]
    public void binとobjを読まずに対象の拡張子だけ集める()
    {
        var root = Path.Combine(Path.GetTempPath(), "csa-scan-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "bin"));
            Directory.CreateDirectory(Path.Combine(root, "src"));
            System.IO.File.WriteAllText(Path.Combine(root, "bin", "x.cs"), "class X {}");
            System.IO.File.WriteAllText(Path.Combine(root, "src", "a.cs"), "class A {}\n");
            System.IO.File.WriteAllText(Path.Combine(root, "src", "b.txt"), "skip");
            var files = SourceScanner.Scan(root, new ScanOptions());
            var file = Assert.Single(files);
            Assert.Equal(Path.Combine("src", "a.cs"), file.RelativePath);
            Assert.Equal(1, file.LineCount);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void ShiftJISのファイルも読める()
    {
        var path = Path.Combine(Path.GetTempPath(), "csa-sjis-" + Guid.NewGuid().ToString("N") + ".cs");
        System.Text.Encoding.RegisterProvider(System.Text.CodePagesEncodingProvider.Instance);
        System.IO.File.WriteAllBytes(path, System.Text.Encoding.GetEncoding(932).GetBytes("// 日本語のコメント\nclass A {}"));
        try
        {
            Assert.Contains("日本語", SourceScanner.ReadText(path));
        }
        finally
        {
            System.IO.File.Delete(path);
        }
    }
}
