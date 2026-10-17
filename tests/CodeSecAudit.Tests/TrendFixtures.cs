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

    public static IEnumerable<(string Url, string Body)> All => new[]
    {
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
