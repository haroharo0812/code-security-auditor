namespace CodeSecAudit.Tests;

/// <summary>
/// トレンドの取得元のテスト用データ。2026-10-17 に取得した実物と同じ書式・同じ項目名で、件数だけ小さくしたもの。
/// </summary>
internal static class TrendFixtures
{
    public const string KevUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    public const string CweUrl = "https://cwe-api.mitre.org/api/v1/cwe/view/1435";
    public const string OwaspUrl = "https://raw.githubusercontent.com/OWASP/Top10/master/2025/docs/en/index.md";
    public const string OwaspBase = "https://raw.githubusercontent.com/OWASP/Top10/master/2025/docs/en/";
    public const string CaUrl = "https://raw.githubusercontent.com/dotnet/docs/main/docs/fundamentals/code-analysis/quality-rules/security-warnings.md";
    public const string ReleasesUrl = "https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json";
    public const string NuGetUrl = "https://api.nuget.org/v3/vulnerabilities/index.json";
    public const string NuGetBase = "https://api.nuget.org/v3-vulnerabilities/2026.10.17.05.00.00/vulnerability.base.json";
    public const string NuGetUpdate = "https://api.nuget.org/v3-vulnerabilities/2026.10.17.05.00.00/2026.10.17.11.00.00/vulnerability.update.json";
    public const string OpenSsfUrl = "https://raw.githubusercontent.com/ossf/wg-best-practices-os-developers/main/docs/Security-Focused-Guide-for-AI-Code-Assistant-Instructions.md";
    public const string CSharpUrl = "https://raw.githubusercontent.com/dotnet/csharplang/main/Language-Version-History.md";
    public const string ObsoletionsUrl = "https://raw.githubusercontent.com/dotnet/docs/main/docs/fundamentals/syslib-diagnostics/obsoletions-overview.md";
    public const string LifecycleBase = "https://endoflife.date/api/v1/products/";

    /// <summary>PostgreSQL の CVE を全件取り込むときの URL（PostgreSQL は期間を区切らない）。</summary>
    public const string NvdPostgresUrl = "https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe%3A2.3%3Aa%3Apostgresql%3Apostgresql&resultsPerPage=2000&startIndex=0&noRejected";

    public static string Kev => """
        {
          "title": "CISA Catalog of Known Exploited Vulnerabilities",
          "catalogVersion": "2026.10.16",
          "dateReleased": "2026-10-16T17:01:45.7618Z",
          "count": 7,
          "vulnerabilities": [
            { "cveID": "CVE-2026-0001", "vendorProject": "A", "product": "a", "dateAdded": "2026-10-01", "knownRansomwareCampaignUse": "Known", "notes": "", "cwes": ["CWE-89"] },
            { "cveID": "CVE-2026-0002", "vendorProject": "B", "product": "b", "dateAdded": "2026-09-01", "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": ["CWE-89", "CWE-78"] },
            { "cveID": "CVE-2026-0003", "vendorProject": "C", "product": "c", "dateAdded": "2026-08-01", "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": ["CWE-502"] },
            { "cveID": "CVE-2026-0004", "vendorProject": "D", "product": "d", "dateAdded": "2026-07-01", "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": [] },
            { "cveID": "CVE-2026-0005", "vendorProject": "E", "product": "e", "dateAdded": "2026-06-01", "knownRansomwareCampaignUse": "Unknown", "notes": "" },
            { "cveID": "CVE-2026-0006", "vendorProject": "F", "product": "f", "dateAdded": "2026-05-01", "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": ["CWE-89"] },
            { "cveID": "CVE-2020-0007", "vendorProject": "G", "product": "g", "dateAdded": "2021-11-03", "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": ["CWE-20"] }
          ]
        }
        """;

    public static string CweTop25 => """
        {"Views":[{"ID":"1435","Name":"Weaknesses in the 2025 CWE Top 25 Most Dangerous Software Weaknesses","Type":"Graph","Status":"Draft","Members":[
        {"CweID":"79","ViewID":"1435"},{"CweID":"89","ViewID":"1435"},{"CweID":"352","ViewID":"1435"},{"CweID":"862","ViewID":"1435"},{"CweID":"787","ViewID":"1435"},
        {"CweID":"22","ViewID":"1435"},{"CweID":"416","ViewID":"1435"},{"CweID":"125","ViewID":"1435"},{"CweID":"78","ViewID":"1435"},{"CweID":"94","ViewID":"1435"},
        {"CweID":"120","ViewID":"1435"},{"CweID":"434","ViewID":"1435"},{"CweID":"476","ViewID":"1435"},{"CweID":"121","ViewID":"1435"},{"CweID":"502","ViewID":"1435"},
        {"CweID":"122","ViewID":"1435"},{"CweID":"863","ViewID":"1435"},{"CweID":"20","ViewID":"1435"},{"CweID":"284","ViewID":"1435"},{"CweID":"200","ViewID":"1435"},
        {"CweID":"306","ViewID":"1435"},{"CweID":"918","ViewID":"1435"},{"CweID":"77","ViewID":"1435"},{"CweID":"639","ViewID":"1435"},{"CweID":"770","ViewID":"1435"}]}]}
        """;

    public static string OwaspIndex => """
        # OWASP Top 10:2025

        1. [A01:2025 - Broken Access Control](A01_2025-Broken_Access_Control.md)
        2. [A04:2025 - Cryptographic Failures](A04_2025-Cryptographic_Failures.md)
        3. [A05:2025 - Injection](A05_2025-Injection.md)
        """;

    public static string OwaspA01 => """
        # A01:2025 Broken Access Control

        ## List of Mapped CWEs

        * [CWE-22 Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')](https://cwe.mitre.org/data/definitions/22.html)

        * [CWE-732 Incorrect Permission Assignment for Critical Resource](https://cwe.mitre.org/data/definitions/732.html)
        """;

    public static string OwaspA04 => """
        # A04:2025 Cryptographic Failures

        ## List of Mapped CWEs

        * [CWE-327 Use of a Broken or Risky Cryptographic Algorithm](https://cwe.mitre.org/data/definitions/327.html)
        * [CWE-328 Use of Weak Hash](https://cwe.mitre.org/data/definitions/328.html)
        """;

    public static string OwaspA05 => """
        # A05:2025 Injection

        ## List of Mapped CWEs

        * [CWE-78 Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')](https://cwe.mitre.org/data/definitions/78.html)
        * [CWE-89 Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')](https://cwe.mitre.org/data/definitions/89.html)
        """;

    public static string CaRules => """
        ---
        title: Security rules (code analysis)
        ---
        # Security rules

        | Rule ID and warning | Description |
        |---------------------|-------------|
        |[CA2100: Review SQL queries for security vulnerabilities](ca2100.md)|A SQL command string that is built from user input is vulnerable to SQL injection attacks. |
        |[CA5350: Do Not Use Weak Cryptographic Algorithms](ca5350.md)|Weak encryption algorithms and hashing functions are used today for a number of reasons. |
        |[CA5999: Do not use the brand new dangerous API](ca5999.md)|A rule added after this tool was released. |
        """;

    public static string Releases => """
        {
          "releases-index": [
            { "channel-version": "11.0", "latest-release": "11.0.0-rc.2.26509.110", "security": false, "support-phase": "go-live", "release-type": "sts" },
            { "channel-version": "10.0", "latest-release": "10.0.13", "security": true, "support-phase": "active", "eol-date": "2028-11-14", "release-type": "lts" },
            { "channel-version": "9.0", "latest-release": "9.0.21", "security": true, "support-phase": "maintenance", "eol-date": "2026-11-10", "release-type": "sts" },
            { "channel-version": "8.0", "latest-release": "8.0.32", "security": true, "support-phase": "maintenance", "eol-date": "2026-11-10", "release-type": "lts" },
            { "channel-version": "6.0", "latest-release": "6.0.36", "security": false, "support-phase": "eol", "eol-date": "2024-11-12", "release-type": "lts" }
          ]
        }
        """;

    public static string NuGetIndex => $$"""
        [
          { "@name": "base", "@id": "{{NuGetBase}}", "@updated": "2026-10-17T05:00:00Z", "comment": "The base data for vulnerability update periodically" },
          { "@name": "update", "@id": "{{NuGetUpdate}}", "@updated": "2026-10-17T11:00:00Z", "comment": "The patch of base data" }
        ]
        """;

    public static string NuGetBasePage => """
        {
          "newtonsoft.json": [ { "url": "https://github.com/advisories/GHSA-5crp-9r3c-p9vr", "severity": 2, "versions": "(, 13.0.1)" } ],
          "system.data.sqlclient": [ { "url": "https://github.com/advisories/GHSA-98g6-xh36-x2p7", "severity": 2, "versions": "[4.8.0, 4.8.6)" } ],
          "system.text.json": [ { "url": "https://github.com/advisories/GHSA-8g4q-xg66-9fp4", "severity": 2, "versions": "[8.0.0, 8.0.5)" } ]
        }
        """;

    public static string NuGetUpdatePage => "{}";

    public static string OpenSsf => """
        # Security-Focused Guide for AI Code Assistant Instructions

        ## Secure Coding Principles in Application Code
        ### Input Validation & Output Encoding
        ## Language-Specific Security Guidance
        """;

    public static string CSharpHistory => """
        Features Added in C# Language Versions
        ====================

        # C# 15.0 - .NET 11 and Visual Studio 2026 version 18.8
        - [Collection expression arguments](https://github.com/dotnet/csharplang/blob/main/proposals/csharp-15.0/collection-expression-arguments.md): allow collection expressions to pass arguments.
        - [Unions](https://github.com/dotnet/csharplang/blob/main/proposals/csharp-15.0/unions.md): add union types.
        - [Labeled `break` and `continue`](https://github.com/dotnet/csharplang/blob/main/proposals/csharp-15.0/labeled-break-continue.md): allow labeled break.

        # C# 14.0 - .NET 10 and Visual Studio 2026 version 18.0
        - [Extension methods and properties](https://github.com/dotnet/csharplang/blob/main/proposals/csharp-14.0/extensions.md): allows extending an existing type.
        - [`field` keyword in properties](https://github.com/dotnet/csharplang/blob/main/proposals/csharp-14.0/field-keyword.md): backing field access.

        # C# 13.0 - .NET 9 and Visual Studio 2022 version 17.12
        - Implicit indexer access in object initializers: allows indexers in object initializers.

        # C# 7.3 - Visual Studio 2017 version 15.7
        - `System.Enum`, `System.Delegate` and `unmanaged` constraints.
        """;

    public static string Obsoletions => """
        | Diagnostic ID | Warning or error | Description |
        |---------------|------------------|-------------|
        | [SYSLIB0001](syslib0001.md) | Warning | The UTF-7 encoding is insecure and should not be used. Consider using UTF-8 instead. |
        | [SYSLIB0002](syslib0002.md) | Error | <xref:System.Security.Permissions.PrincipalPermissionAttribute> is not honored by the runtime and must not be used. |
        | [SYSLIB0060](syslib0060.md) | Warning | Constructors on <xref:System.Security.Cryptography.Rfc2898DeriveBytes?displayProperty=nameWithType> are obsolete. Use <xref:System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2*?displayProperty=nameWithType> instead. |
        | [SYSLIB0066](syslib0066.md) | Warning | <xref:Microsoft.Extensions.Options.IStartupValidator> is obsolete. Implement <xref:Microsoft.Extensions.Options.IAsyncStartupValidator> for new custom startup validators. |
        """;

    /// <summary>endoflife.date v1 の応答（2026-10-17 に取得した実物から 2〜3 サイクルだけ残したもの）。</summary>
    public static string LifecyclePostgres => """
        { "schema_version": "1.2.0", "result": { "name": "postgresql", "releases": [
          { "name": "18", "label": "18", "releaseDate": "2025-09-25", "isLts": false, "isEol": false, "eolFrom": "2030-11-14", "isMaintained": true, "latest": { "name": "18.6", "date": "2026-08-11" } },
          { "name": "17", "label": "17", "releaseDate": "2024-09-26", "isLts": false, "isEol": false, "eolFrom": "2029-11-08", "isMaintained": true, "latest": { "name": "17.11", "date": "2026-08-10" } },
          { "name": "13", "label": "13", "releaseDate": "2020-09-24", "isLts": false, "isEol": true, "eolFrom": "2025-11-13", "isMaintained": false, "latest": { "name": "13.23", "date": "2025-11-13" } }
        ] } }
        """;

    public static string LifecycleSqlServer => """
        { "schema_version": "1.2.0", "result": { "name": "mssqlserver", "releases": [
          { "name": "17.0", "codename": "SQL25", "label": "2025", "releaseDate": "2025-11-18", "isLts": false, "isEol": false, "eolFrom": "2036-01-06", "isEoes": null, "eoesFrom": null, "isMaintained": true, "latest": { "name": "17.0.5015.4 CU9+GDR", "date": "2026-10-13" } },
          { "name": "16.0", "codename": "Dallas", "label": "2022 'Dallas'", "releaseDate": "2022-11-16", "isLts": false, "isEol": false, "eolFrom": "2033-01-11", "isEoes": null, "eoesFrom": null, "isMaintained": true, "latest": { "name": "16.0.4305.5 CU27+GDR", "date": "2026-10-13" }, "custom": { "latestGdr": "16.0.1210.3", "latestGdrLink": "https://support.microsoft.com/help/5128493" } },
          { "name": "12.0-sp3", "label": "2014 SP3", "releaseDate": "2018-10-30", "isLts": false, "isEol": true, "eolFrom": "2024-07-09", "isEoes": false, "eoesFrom": "2027-07-13", "isMaintained": false, "latest": { "name": "12.0.6449.1", "date": "2023-10-10" } }
        ] } }
        """;

    public static string LifecycleWindowsServer => """
        { "schema_version": "1.2.0", "result": { "name": "windows-server", "releases": [
          { "name": "2025", "label": "2025", "releaseDate": "2024-11-01", "isLts": true, "isEol": false, "eolFrom": "2034-10-10", "isMaintained": true, "latest": { "name": "10.0.26100" } },
          { "name": "2022", "label": "2022", "releaseDate": "2021-08-18", "isLts": true, "isEol": false, "eolFrom": "2031-10-14", "isMaintained": true, "latest": { "name": "10.0.20348" } }
        ] } }
        """;

    /// <summary>
    /// NVD CVE API 2.0 の応答（実物の項目名・入れ子のまま 3 件に絞ったもの）。
    /// CVE-2026-14662 は実物、CVE-2026-0002 は KEV のテスト用データと同じ ID にして「実際に悪用」の印を確かめる。
    /// </summary>
    public static string NvdPostgres => """
        {"resultsPerPage":3,"startIndex":0,"totalResults":3,"format":"NVD_CVE","version":"2.0","timestamp":"2026-10-17T05:17:21.298","vulnerabilities":[
         {"cve":{"id":"CVE-2026-14662","published":"2026-08-13T13:17:43.553","lastModified":"2026-08-29T23:17:11.010","vulnStatus":"Modified",
          "descriptions":[{"lang":"en","value":"Integer wraparound in PostgreSQL tsvector and tsquery data type functions allows an unprivileged database user to write out-of-bounds."}],
          "metrics":{"cvssMetricV31":[{"source":"f86ef6dc","type":"Secondary","cvssData":{"version":"3.1","baseScore":8.8,"baseSeverity":"HIGH"}}]},
          "weaknesses":[{"source":"f86ef6dc","type":"Secondary","description":[{"lang":"en","value":"CWE-190"}]}],
          "configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
            {"vulnerable":true,"criteria":"cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*","versionStartIncluding":"16.0","versionEndExcluding":"16.15"},
            {"vulnerable":true,"criteria":"cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*","versionStartIncluding":"17.0","versionEndExcluding":"17.11"}]}]}]}},
         {"cve":{"id":"CVE-2026-0002","published":"2026-05-01T00:00:00.000","lastModified":"2026-09-01T00:00:00.000","vulnStatus":"Analyzed",
          "descriptions":[{"lang":"en","value":"Test: exploited vulnerability."}],
          "metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1","baseScore":7.5,"baseSeverity":"HIGH"}}]},
          "configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
            {"vulnerable":true,"criteria":"cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*","versionStartIncluding":"17.0","versionEndExcluding":"17.6"},
            {"vulnerable":false,"criteria":"cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"}]}]}]}},
         {"cve":{"id":"CVE-2025-9999","published":"2025-02-01T00:00:00.000","lastModified":"2025-03-01T00:00:00.000","vulnStatus":"Analyzed",
          "descriptions":[{"lang":"en","value":"Test: fixed long ago."}],
          "metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1","baseScore":5.3,"baseSeverity":"MEDIUM"}}]},
          "configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
            {"vulnerable":true,"criteria":"cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*","versionEndExcluding":"16.2"}]}]}]}}
        ]}
        """;

    public static IEnumerable<(string Url, string Body)> All => new[]
    {
        (CSharpUrl, CSharpHistory),
        (ObsoletionsUrl, Obsoletions),
        (LifecycleBase + "postgresql", LifecyclePostgres),
        (LifecycleBase + "mssqlserver", LifecycleSqlServer),
        (LifecycleBase + "windows-server", LifecycleWindowsServer),
        (NvdPostgresUrl, NvdPostgres),
        (KevUrl, Kev),
        (CweUrl, CweTop25),
        (OwaspUrl, OwaspIndex),
        (OwaspBase + "A01_2025-Broken_Access_Control.md", OwaspA01),
        (OwaspBase + "A04_2025-Cryptographic_Failures.md", OwaspA04),
        (OwaspBase + "A05_2025-Injection.md", OwaspA05),
        (CaUrl, CaRules),
        (ReleasesUrl, Releases),
        (NuGetUrl, NuGetIndex),
        (NuGetBase, NuGetBasePage),
        (NuGetUpdate, NuGetUpdatePage),
        (OpenSsfUrl, OpenSsf),
    };
}
