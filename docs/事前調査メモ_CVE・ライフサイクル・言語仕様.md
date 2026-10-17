# 事前調査メモ: CVE 更新・製品ライフサイクル・C# 言語仕様の鮮度

- 調査日: 2026-10-17(JST、NVD のタイムスタンプは 2026-10-17T04:34Z 前後)
- 目的: CodeSecAudit に (1) CVE 更新、(2) OS / RDBMS / .NET のサポート終了検査、(3) C#/.NET の言語仕様・廃止 API の鮮度検査を追加するため、機械可読な取得元を実測で確定する。
- 方針: 実際に取得した URL・実測値だけを書く。確かめられなかったことは **未確認** と書く。
- 取得方法: Git Bash の curl(`-w "%{http_code} %{content_type}"`)と Python 3.14 の urllib(API キーなし、要求間隔 6.5 秒)。NVD 公式説明文は nvd.nist.gov の SPA 本体(`main-qn4plkkz.js`)に埋め込まれた文面から抜き出した(nvd.nist.gov の HTML は curl 既定 UA だと Cloudflare が 403、ブラウザ UA で 200)。

---

## 0. エンドポイント一覧(実測)

| # | 用途 | URL | HTTP | Content-Type | 認証 | 備考 |
|---|---|---|---|---|---|---|
| N1 | NVD CVE API 2.0 | https://services.nvd.nist.gov/rest/json/cves/2.0 | 200 | application/json | 任意(`apiKey` ヘッダー) | `format":"NVD_CVE","version":"2.0"` |
| N2 | NVD CPE API 2.0(製品名の探索) | https://services.nvd.nist.gov/rest/json/cpes/2.0?keywordSearch=... | 200 | application/json | 任意 | resultsPerPage 上限 10,000 |
| N3 | NVD お知らせ(滞留・方針) | https://www.nist.gov/itl/nvd(nvd.nist.gov/general/news からリダイレクト) | 200 | text/html | 不要 | 2026-04-15 方針変更の記事あり |
| E1 | endoflife.date v1 製品 | https://endoflife.date/api/v1/products/{product} | 200 | application/json | 不要 | **推奨**。schema_version 1.2.1 |
| E1' | endoflife.date v0(旧) | https://endoflife.date/api/{product}.json | 200 | application/json | 不要 | 現時点では動作。廃止予定(後述) |
| E2 | endoflife.date 製品一覧 | https://endoflife.date/api/v1/products | 200 | application/json | 不要 | total 485 |
| E3 | endoflife.date CPE→製品対応 | https://endoflife.date/api/v1/identifiers/cpe | 200 | application/json | 不要 | total 501 |
| E4 | endoflife.date OpenAPI | https://endoflife.date/docs/api/v1/openapi.yml | 200 | application/x-yaml | 不要 | license: MIT |
| C1 | C# 言語版の機能一覧 | https://raw.githubusercontent.com/dotnet/csharplang/main/Language-Version-History.md | 200 | text/plain; charset=utf-8 | 不要 | 33,640 B |
| C2 | SYSLIB 廃止 API 一覧 | https://raw.githubusercontent.com/dotnet/docs/main/docs/fundamentals/syslib-diagnostics/obsoletions-overview.md | 200 | text/plain; charset=utf-8 | 不要 | 20,419 B、ms.date 04/03/2026 |
| C3 | What's new in C# 14 | https://raw.githubusercontent.com/dotnet/docs/main/docs/csharp/whats-new/csharp-14.md | 200 | text/plain; charset=utf-8 | 不要 | 10,447 B、ms.date 11/18/2025 |
| C3' | What's new in C# 15 | https://raw.githubusercontent.com/dotnet/docs/main/docs/csharp/whats-new/csharp-15.md | 200 | text/plain; charset=utf-8 | 不要 | 11,959 B、ms.date 09/11/2026、**preview** |
| K1 | CISA KEV(JSON) | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | 200 | application/json | 不要 | 1,792,713 B、catalogVersion 2026.10.16、count 1748 |
| K1' | CISA KEV(CSV) | https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv | 200 | text/csv | 不要 | 列は JSON と同じ 12 項目 |

---

## A. NVD CVE API 2.0

### A-1. パラメーター(公式説明文と実測)

| パラメーター | 内容 | 実測 / 公式記述 |
|---|---|---|
| `virtualMatchString` | CPE マッチ文字列。`cpeName` より広く、CVE の適用条件(CPE Match Criteria)と比較 | `cpe:2.3:a:microsoft:sql_server_2022` のようにバージョン部を省略して使える |
| `versionStart`/`versionStartType`、`versionEnd`/`versionEndType` | `virtualMatchString` と併用してバージョン範囲で絞る(`including`/`excluding`) | 公式: 併用時は `virtualMatchString` にバージョン部を含めてはいけない |
| `cpeName` | 完全な CPE 名(バージョン付き)。`isVulnerable` は `cpeName` 必須 | 公式: `isVulnerable` と `virtualMatchString` は同時指定不可 |
| `lastModStartDate`/`lastModEndDate` | 最終更新日での範囲 | 片方だけ → **404** `message: Both lastModStartDate and lastModEndDate are required when either is present.` |
| `pubStartDate`/`pubEndDate` | 公開日での範囲 | 公式: 範囲は最大 **120 日連続**。121 日 → **404** `message: Date range cannot exceed 120 days.` |
| `kevStartDate`/`kevEndDate`、`hasKev` | KEV 追加日で絞る / KEV 収載のみ | `hasKev` + 直近 120 日公開 → totalResults 87 |
| `noRejected` | Rejected を除外 | 公式ページに記載(パラメーター ID `cves-noRejected`) |
| `resultsPerPage` | 1 応答の件数 | 公式: 既定値=最大 **2,000**。2001 → **404** `message: resultsPerPage parameter cannot exceed 2000.` |
| `startIndex` | 0 起点のオフセット | 公式: `startIndex` を `resultsPerPage` ずつ増やし `totalResults` を超えるまで繰り返す |

- エラーは HTTP 404 で返り、本文は空、理由は **レスポンスヘッダー `message`** に入る(実測)。C# 側は `response.Headers.TryGetValues("message", ...)` で読む。
- 日付形式(公式): 拡張 ISO-8601 `[YYYY]-[MM]-[DD]T[HH]:[MM]:[SS][Z]`。実測では次がすべて 200:
  - `2026-06-19T00:00:00.000Z`(ミリ秒+Z)
  - `2026-06-19T00:00:00Z`(ミリ秒なし)
  - `2026-10-01T00:00:00.000`(Z なし)
  - `2026-10-01T00:00:00.000+09:00`(オフセット付き。URL では `+` を `%2B` にエスケープすること)
  - 日付のみ `2026-10-01` → **404** `Invalid ISO 8601 date/time format, see documentation.`
  - 推奨: UTC で `yyyy-MM-ddTHH:mm:ss.fffZ` に統一。
- 他の API の上限(公式): CPE API 10,000/頁、Match Criteria API(/cpematch/)500/頁、CVE Change History API 5,000/頁。

### A-2. レート制限(公式文面)

- API キーなし: **ローリング 30 秒間に 5 リクエスト**。API キーあり: **30 秒間に 50 リクエスト**。
- キーは HTTP ヘッダー `apiKey: {key value}`(値は大文字小文字を区別)。CORS 許可ヘッダーにも `apiKey` が入っていることを実測(`access-control-allow-headers: accept, apiKey, content-type, origin, x-requested-with`)。
- 公式推奨: 要求間で **6 秒スリープ**、`resultsPerPage` は既定値のまま、差分更新は **2 時間に 1 回以下**で `lastModStartDate`=前回取得時刻、`lastModEndDate`=現在。
- 実測: キーなし 6.5 秒間隔で約 90 回連続要求して 403/429 は出なかったが、Windows 系の巨大応答(2,000 件)は 1 回数十秒〜数分かかり、1 回だけ空本文(JSON 解析失敗)を受けた。→ 再試行(30 秒待ち)必須。応答ヘッダーに X-RateLimit 系は無い(未確認ではなく、実測で見当たらない)。

### A-3. JSON 形(実測: CVE-2024-38095、CVE-2021-44228 ほか)

最上位: `resultsPerPage, startIndex, totalResults, format, version, timestamp, vulnerabilities[]`

`vulnerabilities[].cve` のキー(実測順):
`id, sourceIdentifier, published, lastModified, vulnStatus, cveTags, descriptions, affected, metrics, [cisaExploitAdd, cisaActionDue, cisaRequiredAction, cisaVulnerabilityName], weaknesses, configurations, references`

- `published` / `lastModified`: `"2024-07-09T17:15:46.313"`(**タイムゾーン表記なし、UTC**)。`DateTime.ParseExact(..., "yyyy-MM-ddTHH:mm:ss.fff", ..., AssumeUniversal)`。
- `descriptions[]`: `{lang:"en", value:"..."}`、`{lang:"es", ...}` が並ぶ → `lang=="en"` を選ぶ。
- `metrics`: 実測キーは `cvssMetricV40`, `cvssMetricV31`, `cvssMetricV30`, `cvssMetricV2`, `ssvcV203`。各 CVSS 要素は
  `{source, type:"Primary"|"Secondary", cvssData:{version, vectorString, baseScore, baseSeverity, ...}, exploitabilityScore, impactScore}`
  - 例(Log4Shell): `{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H","baseScore":10.0,"baseSeverity":"CRITICAL",...}}`
  - V4.0 例(CVE-2026-104433): `type:"Secondary"`, `source:"disclosure@vulncheck.com"`, `baseScore 8.7`, `baseSeverity "HIGH"`, `attackRequirements`, `vulnConfidentialityImpact` などの追加項目あり。
  - **V2 は `baseSeverity` が cvssData の外(要素直下)**にある点に注意(V2 要素の実物は今回未展開 = 構造の詳細は **未確認**。パーサーは両方を探すこと)。
  - 2026-04-15 以降 NIST は「CNA がスコア済みの CVE には原則として独自スコアを付けない」方針(N3)。直近 14 日の 8,274 件中、Primary の V3.1 を持つのは 632 件のみ、何らかの CVSS を持つのは 7,906 件。→ **Primary 優先、無ければ Secondary(CNA)を採用**。
- `ssvcV203`: `{source, ssvcData:{timestamp, id, options:[{exploitation:"none"},{automatable:"yes"},{technicalImpact:"partial"}], role:"CISA Coordinator", version:"2.0.3"}}`(2026-06-17 追加、N3)。
- `weaknesses[]`: `{source, type, description:[{lang:"en", value:"CWE-20"}]}`。`NVD-CWE-noinfo` / `NVD-CWE-Other` も値として出る → `CWE-\d+` だけ採用。
- `configurations[].nodes[]`: `{operator:"OR"|"AND", negate:false, cpeMatch:[...]}`。`cpeMatch` 要素:
  `{vulnerable, criteria, versionStartIncluding?, versionStartExcluding?, versionEndIncluding?, versionEndExcluding?, matchCriteriaId}`
- `affected[]`(2026-06-17 追加、CVE レコード形式の CNA 提供データ): `{source, affectedData:[{vendor:"Microsoft", product:".NET 8.0", platforms:[...], versions:[{version:"8.0", lessThan:"8.0.7", versionType:"custom", status:"affected"}]}]}`。直近 14 日 8,274 件中 8,213 件が保持 → **configurations が無い CVE の代替判定材料**になる(ただし製品名は自由記述)。
- `cisaExploitAdd` `"2021-12-10"`, `cisaActionDue` `"2021-12-24"`, `cisaRequiredAction`, `cisaVulnerabilityName`: KEV 収載 CVE にだけ存在。
- `vulnStatus`(**API の実測値**): `Analyzed`, `Modified`, `Undergoing Analysis`, `Awaiting Analysis`, `Received`, `Deferred`, `Rejected`。
  - NVD サイトの表示ラベルは 2026-04-15 以降 `Received / New / Enriched / Modified After Enrichment / Not Scheduled / Awaiting Enrichment / Undergoing Enrichment`(SPA 内の定義)に変わっているが、**API は旧ラベルのまま**(実測)。パーサーは両方を受け付けること。

### A-4. 製品ごとの CPE と totalResults(実測、キーなし)

CPE 名は CPE API の keywordSearch で実在を確かめた。「120 日」は `pubStartDate=2026-06-19T00:00:00.000Z`〜`pubEndDate=2026-10-17T00:00:00.000Z`。

| 製品 | virtualMatchString | 全期間 | 直近 120 日 |
|---|---|---|---|
| SQL Server(版なし、旧来) | cpe:2.3:a:microsoft:sql_server | 109 | 0 |
| SQL Server 2016 | cpe:2.3:a:microsoft:sql_server_2016 | 100 | 5 |
| SQL Server 2017 | cpe:2.3:a:microsoft:sql_server_2017 | 147 | 50 |
| SQL Server 2019 | cpe:2.3:a:microsoft:sql_server_2019 | 194 | 57 |
| SQL Server 2022 | cpe:2.3:a:microsoft:sql_server_2022 | 166 | 57 |
| SQL Server 2025 | cpe:2.3:a:microsoft:sql_server_2025 | 71 | 63 |
| Oracle Database | cpe:2.3:a:oracle:database_server | 536 | 15 |
| (参考)oracle:database | cpe:2.3:a:oracle:database | 66 | 0 |
| PostgreSQL | cpe:2.3:a:postgresql:postgresql | 209 | 28 |
| MySQL(旧来の主名) | cpe:2.3:a:oracle:mysql | 1,328 | **0** |
| MySQL(最近の主名) | cpe:2.3:a:oracle:mysql_server | 319 | 41 |
| MySQL(MySQL AB 時代) | cpe:2.3:a:mysql:mysql | 94 | 0 |
| MariaDB | cpe:2.3:a:mariadb:mariadb | 424 | 8 |
| SQLite | cpe:2.3:a:sqlite:sqlite | 66 | 0 |
| IBM Db2 | cpe:2.3:a:ibm:db2 | 353 | 18 |
| (存在しない)| cpe:2.3:a:ibm:db2_for_linux_unix_and_windows | 0 | 0 |
| .NET(5 以降) | cpe:2.3:a:microsoft:.net | 130 | 38 |
| .NET Core(〜3.1) | cpe:2.3:a:microsoft:.net_core | 33 | 0 |
| .NET Framework | cpe:2.3:a:microsoft:.net_framework | 208 | 23 |
| Windows 10(版なし) | cpe:2.3:o:microsoft:windows_10 | 4,057 | 0 |
| Windows 10 22H2 | cpe:2.3:o:microsoft:windows_10_22h2 | 3,376 | 1,309 |
| Windows 11(版なし) | cpe:2.3:o:microsoft:windows_11 | 598 | 0 |
| Windows 11 23H2 | cpe:2.3:o:microsoft:windows_11_23h2 | 2,746 | 1,071 |
| Windows 11 24H2 | cpe:2.3:o:microsoft:windows_11_24h2 | 2,860 | 1,501 |
| Windows 11 25H2 | cpe:2.3:o:microsoft:windows_11_25h2 | 2,122 | 1,500 |
| Windows 11 26H1 | cpe:2.3:o:microsoft:windows_11_26h1 | 1,835 | 1,503 |
| Windows Server 2016 | cpe:2.3:o:microsoft:windows_server_2016 | 6,468 | 1,195 |
| Windows Server 2019 | cpe:2.3:o:microsoft:windows_server_2019 | 6,159 | 1,380 |
| Windows Server 2022 | cpe:2.3:o:microsoft:windows_server_2022 | 4,317 | 1,457 |
| Windows Server 2022 23H2 | cpe:2.3:o:microsoft:windows_server_2022_23h2 | 1,687 | 0 |
| Windows Server 2025 | cpe:2.3:o:microsoft:windows_server_2025 | 2,902 | 1,582 |
| RHEL | cpe:2.3:o:redhat:enterprise_linux | 2,295 | 128 |
| Ubuntu | cpe:2.3:o:canonical:ubuntu_linux | 4,193 | 2 |
| Debian | cpe:2.3:o:debian:debian_linux | 10,079 | 3 |
| Linux カーネル | cpe:2.3:o:linux:linux_kernel | 19,437 | 1,373 |

補足(CPE API の実測で見つかった他の製品名):
- Windows 11 の版別 CPE: `windows_11_21h2 / 22h2 / 23h2 / 24h2 / 25h2 / 26h1 / 26h2`(26h2 は CPE 辞書に 3 件、CVE 件数は未確認)。
- Windows 10 の版別: `windows_10_1507`〜`windows_10_22h2`。Windows Server: `windows_server_2008/2012/2016/2019/2022/2022_23h2/2025/20h2/2004`。
- RHEL は `enterprise_linux_eus`、`enterprise_linux_server_aus` など派生 CPE が多数(Ubuntu・Debian は事実上 1 種)。
- Windows 11 24H2 の直近 120 日 1,501 件は全件 `secure@microsoft.com` 由来、公開日は 2026-09-08 に 631 件、07-14 に 391 件、10-13 に 281 件、08-11 に 196 件(Patch Tuesday 単位の大量公開)。

### A-5. バージョン範囲の実例(cpeMatch 実物)

| 製品 | CVE(公開日) | cpeMatch |
|---|---|---|
| SQL Server 2022 | CVE-2026-78456(2026-09-08) | `{"criteria":"cpe:2.3:a:microsoft:sql_server_2022:*:*:*:*:*:*:x64:*","versionEndExcluding":"16.0.1200.5"}` と `{"criteria":"...sql_server_2022:*:*:*:*:*:*:x64:*","versionStartIncluding":"16.0.4003.1","versionEndExcluding":"16.0.4275.2"}` |
| PostgreSQL | CVE-2026-6471(2026-08-13) | `{"criteria":"cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*","versionStartIncluding":"14.0","versionEndExcluding":"14.24"}`(15.0〜15.19 も別要素) |
| MySQL | CVE-2026-61109(2026-07-21) | `{"criteria":"cpe:2.3:a:oracle:mysql_server:*:*:*:*:*:*:*:*","versionStartIncluding":"8.4.0","versionEndIncluding":"8.4.10"}` |
| MySQL(旧名) | CVE-2026-34319(2026-04-21) | `{"criteria":"cpe:2.3:a:oracle:mysql:*:*:*:*:*:*:*:*","versionStartIncluding":"8.0.0","versionEndIncluding":"8.0.45"}` |
| Oracle Database | CVE-2026-71102(2026-08-18) | `{"criteria":"cpe:2.3:a:oracle:database_server:*:*:*:*:*:*:*:*","versionStartIncluding":"19.3","versionEndIncluding":"19.32"}`(21.3〜21.23 も) |
| SQLite | CVE-2026-11824(2026-06-09) | `{"criteria":"cpe:2.3:a:sqlite:sqlite:*:*:*:*:*:*:*:*","versionEndExcluding":"3.53.2"}` |
| MariaDB | CVE-2026-107823(2026-10-09) | `{"criteria":"cpe:2.3:a:mariadb:mariadb:*:*:*:*:*:*:*:*","versionStartIncluding":"10.6.1","versionEndExcluding":"10.6.28"}` |
| IBM Db2 | CVE-2026-87958(2026-09-10) | `{"criteria":"cpe:2.3:a:ibm:db2:*:*:*:*:*:*:*:*","versionStartIncluding":"11.5","versionEndIncluding":"11.5.9"}` |
| .NET | CVE-2026-96960(2026-10-13) | `{"criteria":"cpe:2.3:a:microsoft:.net:*:*:*:*:*:*:*:*","versionStartIncluding":"9.0.0","versionEndExcluding":"9.0.21"}` |
| Windows 11 24H2 | CVE-2026-68886(2026-09-08) | `{"criteria":"cpe:2.3:o:microsoft:windows_11_24h2:*:*:*:*:*:*:x64:*","versionEndExcluding":"10.0.26100.9445"}`(arm64 版も別要素) |
| Windows Server 2022 | CVE-2025-29840(2025-05-13) | `{"criteria":"cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*","versionEndExcluding":"10.0.20348.3692"}` |

パース上の注意:
- **SQL Server はビルド番号(16.0.xxxx.y)で比較**。GDR 系(16.0.1xxx)と CU 系(16.0.4xxx)が別の範囲で並ぶ。`SELECT SERVERPROPERTY('ProductVersion')` の値とそのまま比較できる。CPE の 11 番目(target_hw)に `x64` が入ることがある。
- **Windows は「10.0.ビルド.UBR」**。照合にはレジストリ `CurrentBuild` と `UBR` を連結した 4 桁版が必要。
- MySQL / Oracle は `versionEndIncluding`(含む)、PostgreSQL / SQLite / MariaDB / .NET / Windows は `versionEndExcluding`(含まない)が多い。4 種すべてを実装すること。
- バージョン比較は `System.Version` で足りる(4 要素まで)。英字混じり(例 `10.6.1-MariaDB`)の正規化は別途必要(実例は未確認)。

### A-6. NVD の分析滞留(configurations 無しの CVE)

- 実測: 公開日 2026-10-03〜10-17 の全 8,274 件のうち **6,831 件(82.6%)に `configurations` が無い**。vulnStatus 内訳: Deferred 3,543 / Awaiting Analysis 2,271 / Analyzed 1,418 / Undergoing Analysis 652 / Received 304 / Rejected 61 / Modified 25。
- 一方、上表の製品別クエリで取得した CVE(SQL Server 2022 166 件、PostgreSQL 209 件など)は `virtualMatchString` が configurations に一致したものだけなので、configurations 欠落は 0 件(当然の結果)。→ **CPE 照合だけでは未分析の新しい CVE を取りこぼす。**
- 出典(N3、2026-04-15「NIST Updates NVD Operations to Address Record CVE Growth」): 2026-04-15 から KEV 収載・連邦政府利用ソフト・EO 14028 の重要ソフトを優先して enrich し、それ以外は「Lowest Priority - not scheduled for immediate enrichment」。2026-03-01 より前に公開された滞留分は「Not Scheduled」へ移動。CNA がスコア済みなら NIST 独自スコアは原則付けない。
- 同出典 2026-06-17: SSVC と `affected` を API に追加。**既存 CVE の約 95% の `lastModified` が更新された**(差分取得が一時的に巨大化)。2026-04-28: CVSS v4.0 の数値スコア誤り約 4,500 件を修正(`lastModified` も更新)。

---

## B. endoflife.date

### B-1. API 版

- **v1**(`/api/v1/products/{product}`)と **v0**(`/api/{product}.json`)の両方が 2026-10-17 時点で 200。
- 公式 CHANGELOG_API.md(https://raw.githubusercontent.com/endoflife-date/endoflife.date/master/CHANGELOG_API.md): v0 は移行期間のため生成継続、「v1 リリースから少なくとも 1 年後に廃止」。→ **v1 を使う**。
- OpenAPI(E4): `info.version "1.2.1"`、`license: MIT License`(https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE、実物を取得し MIT 条文を確認)。後方互換の条件として「301 に追従」「新フィールド・新列挙値を許容」。返り値 200/301/304/404/429(429 は `Retry-After` が付く場合あり)。404 の本文は JSON でなく HTML。明示的な回数上限の記載は無い。
- 実測エンドポイント: `/`、`/products`、`/products/full`、`/products/{product}`、`/products/{product}/releases/{release}`、`/products/{product}/releases/latest`、`/categories`、`/tags`、`/identifiers/{type}`(OpenAPI の paths)。

### B-2. フィールド対応

| v0 | v1(`result.releases[]`) | 型の違い |
|---|---|---|
| `cycle` | `name` | |
| `releaseLabel` | `label` | v0 は `'__CODENAME__'` が置換されずに残る例あり(mssqlserver 16.0: `"2022 '__CODENAME__'"`、v1 は `"2022 'Dallas'"`) |
| `codename` | `codename` | |
| `releaseDate` | `releaseDate` | |
| `eol`(日付 or bool) | `isEol`(bool)+`eolFrom`(日付 or null) | |
| `support`(日付 or bool) | `isEoas` + `eoasFrom` | 製品によって項目自体が無い |
| `extendedSupport`(日付 or bool) | `isEoes` + `eoesFrom` | ibm-db2 の v0 は `eoes` という別名 |
| `lts`(bool or 日付) | `isLts` + `ltsFrom` | rhel の v0 は `lts` に日付 |
| `latest` / `latestReleaseDate` / `link` | `latest:{name, date, link}`(無ければ null) | |
| ― | `isMaintained`(計算済み) | |
| 製品固有(例 `latestGdr`) | `custom:{...}` | |

v1 の最上位: `schema_version, generated_at, last_modified, result{name, aliases, label, category, tags, versionCommand, identifiers[{type,id}], labels{eoas,discontinued,eol,eoes}, links{icon,html,releasePolicy}, releases[]}`

v1 実例(dotnet): `{"name":"10","label":"10 (LTS)","releaseDate":"2025-11-11","isLts":true,"ltsFrom":null,"isEol":false,"eolFrom":"2028-11-14","isMaintained":true,"latest":{"name":"10.0.13","date":"2026-10-13","link":"https://github.com/dotnet/core/blob/main/release-notes/10.0/10.0.13/10.0.13.md"},"custom":null}`

注意: `releases[]` は**版番号順ではなく公開日の新しい順**(mssqlserver では 13.0-sp3(2021)が 15.0(2019)より前に来る)。

### B-3. スラッグ確認結果と最新サイクル(2026-10-17 取得)

存在しないスラッグ(v0/v1 とも 404): `db2`、`red-hat-enterprise-linux`。

| スラッグ | 件数 | 最新サイクル(v0 値: releaseDate / support / eol / extended) |
|---|---|---|
| windows | 49 | `11-26h2-e` 2026-09-29 / eol 2029-10-09、`11-26h2-w` eol 2028-10-10、`11-26h1-e` eol 2029-03-13、`11-25h2-w` eol 2027-10-12、`11-24h2-w` eol **2026-10-13(終了済み)**、`11-24h2-e-lts` eol 2029-10-09、`10-22h2` eol 2025-10-14 / ext 2028-10-10、`10-21h2-e-lts` eol 2027-01-12 |
| windows-server | 20 | `2025` 2024-11-01 / sup 2029-11-13 / eol 2034-11-14、`23h2-ac` eol 2026-05-12、`2022` sup **2026-10-13** / eol 2031-10-14、`2019` eol 2029-01-09、`2016` eol 2027-01-12 / ext 2030-01-12、`2012-r2` ext 2026-10-13 |
| mssqlserver | 36 | `17.0`(2025)2025-11-18 / sup 2031-01-06 / eol 2036-01-06 / latest `17.0.5015.4 CU9+GDR`、`16.0`(2022)sup 2028-01-11 / eol 2033-01-11、`15.0`(2019)eol 2030-01-08、`14.0`(2017)eol 2027-10-12、`13.0-sp3`(2016)eol 2026-07-14 / ext 2029-07-17 |
| oracle-database | 12 | `23`(label 26ai)eol 2031-12-31、`21` eol 2027-07-31、`19` eol 2029-12-31 / ext 2032-12-31(latest 無し) |
| postgresql | 29 | `18` eol 2030-11-14 / latest 18.6、`17` eol 2029-11-08 / 17.11、`16` eol 2028-11-09 / 16.15 |
| mysql | 16 | `9.7`(LTS)sup 2031-04-30 / eol 2034-04-30 / 9.7.2、`9.6` eol 2026-04-21、`9.5` eol 2026-01-20 |
| mariadb | 30 | `13.0` eol 2026-12-31 / 13.0.2、`12.3`(LTS)eol 2029-06-12 / 12.3.3、`12.2` eol 2026-05-28 |
| sqlite | 3 | **存在する**。`3` eol=false / latest 3.54.1(2026-10-16)、`2` eol 2004-09-18 |
| ibm-db2 | 8 | `12.1` eol=false、`11.5` eol 2027-04-30 / eoes 2031-04-30、`11.1` eol 2022-04-30 / eoes 2026-04-30 |
| dotnet | 13 | `10`(LTS)eol 2028-11-14 / 10.0.13、`9` eol 2026-11-10 / 9.0.21、`8`(LTS)eol 2026-11-10 / 8.0.32(.NET 11 は未掲載) |
| rhel | 7 | `10` sup 2030-05-31 / eol 2035-05-31 / ext 2039-05-31 / 10.2、`9` eol 2032-05-31 / 9.8、`8` eol 2029-05-31 / 8.10 |
| ubuntu | 44 | `26.04`(LTS)eol 2031-05-29 / ext 2036-04-23、`25.10` eol 2026-07-01、`25.04` eol 2026-01-17 |
| debian | 18 | `13` Trixie eol 2030-06-30 / 13.7、`12` Bookworm eol 2028-06-30 / 12.15、`11` eol 2026-08-31 |
| sles | 25 | `16.0` eol 2027-11-30 / ext 2030-11-30、`15.7` eol 2031-07-31、`15.6` eol 2025-12-31 |
| almalinux | 3 | `10` eol 2035-05-31 / 10.2、`9` eol 2032-05-31、`8` eol 2029-05-31 |
| rocky-linux | 3 | `10` eol 2035-05-31 / 10.2、`9` eol 2032-05-31、`8` eol 2029-05-31 |
| amazon-linux | 17 | `2023` eol 2029-06-30、`2` eol 2026-06-30(終了済み) |

Windows のサイクル名規則: `{10|11}-{版}-{w|e}[-lts|-iot-lts]`(w = Home/Pro、e = Enterprise/Education)。端末の `DisplayVersion` とエディションから組み立てる。SQL Server は `{メジャー}.{マイナー}[-spN]`(例 `13.0-sp3`)で、`SERVERPROPERTY('ProductVersion')` の先頭 2 要素+`ProductLevel` から引く。

### B-4. CPE → endoflife.date の対応表(E3 実測)

`/api/v1/identifiers/cpe` は `{identifier, product{name, uri}}` の配列(total 501)。今回の対象に関する対応:
`cpe:2.3:a:microsoft:sql_server`→mssqlserver、`cpe:2.3:a:microsoft:.net`→dotnet、`cpe:2.3:a:postgresql:postgresql`→postgresql、`cpe:2.3:a:oracle:mysql`→mysql、`cpe:2.3:a:ibm:db2`→ibm-db2、`cpe:2.3:o:redhat:enterprise_linux`→rhel、`cpe:2.3:o:debian:debian_linux`→debian、`cpe:2.3:o:linux:linux_kernel`→linux、`cpe:2.3:o:amazon:amazon_linux`→amazon-linux、`cpe:2.3:o:almalinux:almalinux`→almalinux。windows 製品の identifiers は `cpe:2.3:o:microsoft:windows`(NVD の版別 CPE `windows_11_24h2` とは一致しない)。→ 対応表はツール側で持つ方が確実。

---

## C. C# 言語仕様の鮮度

### C-1. Language-Version-History.md(C1)

- 見出し行の形式(2 種):
  - 新しい版: `# C# 15.0 - .NET 11 and Visual Studio 2026 version 18.8`
  - 古い版: `# [C# 7.2](https://blogs.msdn.microsoft.com/...) - Visual Studio 2017 version 15.5`
  - 正規表現例: `^# \[?C# (\d+(?:\.\d+)?)\]?(?:\([^)]*\))? - (.+)$`
- 機能行: `- [Unions](https://github.com/dotnet/csharplang/blob/main/proposals/csharp-15.0/unions.md): add union types ...` / リンク無しもある(`- Implicit indexer access in object initializers: ...`、C# 6 以前は `- Await in catch/finally blocks` のように名前だけ)。正規表現例: `^- (?:\[([^\]]+)\]\([^)]+\)|([^:]+))(?::\s*(.*))?$`
- 先頭(最新)は **C# 15.0(.NET 11 / VS 2026 18.8)**: Collection expression arguments、Unions、Closed hierarchies、Extension indexers、Labeled `break` and `continue`。
- ただし C3' は「C# 15 is the latest C# preview release. .NET 11 preview versions support C# 15.」と明記。endoflife.date の dotnet にも 11 は未掲載。→ **正式版の最新は C# 14(.NET 10)、C# 15 はプレビュー**として扱う。
- C# 14.0(.NET 10 / VS 2026 18.0)の機能 11 件: Extension methods and properties / Extension operators / `field` keyword in properties / Partial events and constructors / User-defined compound assignment operators / First-class `Span` types / Null-conditional assignment / Unbound generic types in `nameof` / Simple lambda parameters with modifiers / Ignored directives / Optional and named arguments in `Expression` trees。

### C-2. What's new(C3 / C3')

- csharp-14.md の `##` 見出し: Extension members / The `field` keyword / Implicit span conversions / Unbound generic types and `nameof` / Simple lambda parameters with modifiers / More partial members / User defined compound assignment / Null-conditional assignment / See also。front matter に `ms.date: 11/18/2025`。
- csharp-15.md の `##` 見出し: Collection expression arguments / Union types / Closed hierarchies / Extension indexers / Labeled `break` and `continue` / **Memory safety** / See also。`ms.date: 09/11/2026`。
  - Memory safety はセキュリティ監査に関係: `unsafe` をポインター型の存在でなく非管理メモリへのアクセス操作に結び付け直す複数リリースの取り組み。`MemorySafetyRulesAttribute`、`safe` 文脈キーワード、preview ではポインター型宣言・`&`・`fixed`・`stackalloc` のポインター変換・`sizeof` が `unsafe` 不要になる。
- 機械的に使うなら「front matter の `ms.date`」と「`##` 見出し」で鮮度判定できる。

### C-3. SYSLIB 廃止 API 一覧(C2)

- 表の行形式: `| [SYSLIB0011](syslib0011.md) | Warning | <xref:System.Runtime.Serialization.Formatters.Binary.BinaryFormatter> serialization is obsolete and should not be used. |`
  - 正規表現例: `^\| \[(SYSLIB\d{4}|EXTOBS\d{4})\]\(([^)]+)\) \| (Warning|Error) \| (.*) \|\s*$`
  - 説明文の `<xref:型名?displayProperty=nameWithType>` は `<xref:([^>?]+)` で型名を取り出す。
- 収載: SYSLIB0001〜**SYSLIB0066**(Error は SYSLIB0002 のみ)、EXTOBS0001〜0002。
- 全 ID(要約):
  0001 UTF-7 / 0002 PrincipalPermissionAttribute / 0003 CAS / 0004 CER / 0005 GAC / 0006 Thread.Abort / 0007 暗号アルゴリズム既定実装 / 0008 CreatePdbGenerator / 0009 AuthenticationManager / 0010 Remoting / 0011 BinaryFormatter / 0012 Assembly.CodeBase / 0013 Uri.EscapeUriString / 0014 WebRequest・HttpWebRequest・ServicePoint・WebClient / 0015 DisablePrivateReflectionAttribute / 0016 GetContextInfo / 0017 厳密名署名 / 0018 Reflection-only 読込 / 0019 RuntimeEnvironment 一部 / 0020 JsonSerializerOptions.IgnoreNullValues / 0021 派生暗号型 / 0022 Rijndael・RijndaelManaged / 0023 RNGCryptoServiceProvider / 0024 AppDomain 作成・アンロード / 0025 SuppressIldasmAttribute / 0026 X509Certificate の可変 API / 0027 PublicKey.Key / 0028 X509Certificate2.PrivateKey / 0029 ProduceLegacyHmacValues / 0030 HMACSHA1 useManagedSha1 / 0031 CryptoConfig.EncodeOID / 0032 HandleProcessCorruptedStateExceptions / 0033 Rfc2898DeriveBytes.CryptDeriveKey / 0034 CmsSigner(CspParameters) / 0035 SignerInfo.ComputeCounterSignature / 0036 Regex.CompileToAssembly / 0037 AssemblyName の一部 / 0038 SerializationFormat.Binary / 0039 TLS 1.0・1.1 / 0040 NoEncryption・AllowNoEncryption / 0041 Rfc2898DeriveBytes 既定ハッシュ・反復回数 / 0042 ECC の ToXmlString・FromXmlString / 0043 ECDiffieHellmanPublicKey.ToByteArray / 0044 AssemblyName.CodeBase / 0045 名前指定の暗号ファクトリ / 0046 ControlledExecution.Run / 0047 XmlSecureResolver / 0048 RSA.EncryptValue・DecryptValue / 0049 JsonSerializerOptions.AddContext / 0050 Formatter ベース直列化 / 0051 同・補助 API / 0052 Regex 拡張機構 / 0053 AesGcm タグ長未指定 / 0054 Thread.VolatileRead・Write / 0055 AdvSimd 符号付き版 / 0056 Assembly.LoadFrom(AssemblyHashAlgorithm) / 0057 X509Certificate2 のバイナリ・ファイル コンストラクター / 0058 SslStream の KeyExchangeAlgorithm 等 / 0059 EventsThreadShutdown / 0060 Rfc2898DeriveBytes コンストラクター / 0061 Queryable.MaxBy・MinBy(IComparer<TSource>) / 0062 XsltSettings.EnableScript / 0063 NamedPipeClientStream(isConnected) / 0064 RSACryptoServiceProvider.Encrypt・Decrypt(bool) / 0065 AsnEncodedData.RawData の set / 0066 IStartupValidator
- **セキュリティ関連として検査対象にする ID(判断は本メモ作成者による分類)**:
  - 暗号アルゴリズム・乱数: SYSLIB0001(UTF-7)、0007、0021、0022、0023、0029、0030、0045、0053
  - 鍵導出・パスワード: 0033、0041、0060
  - 証明書・署名・PKI: 0026、0027、0028、0031、0034、0035、0042、0043、0057、0065
  - RSA パディング: 0048、0064
  - 直列化(デシリアライズ脆弱性): 0011、0038、0050、0051、0020(JSON の挙動)
  - 通信・TLS: 0014(WebRequest/WebClient)、0039(TLS 1.0/1.1)、0040(暗号化なし)、0058(SslStream)
  - XML / XSLT: 0047(XmlSecureResolver)、0062(XsltSettings.EnableScript)
  - 権限・サンドボックス(効かない前提での誤用): 0002、0003、0009、0015、0017、0024、0032、0046
  - 入力のエスケープ: 0013(Uri.EscapeUriString)
- SecureString は SYSLIB 一覧に**無い**(SecureString の非推奨は別記事。今回未取得 = **未確認**)。

---

## D. CISA KEV(K1)

- 最上位: `title, catalogVersion, dateReleased, count, vulnerabilities[]`。要素キー: `cveID, vendorProject, product, vulnerabilityName, dateAdded, shortDescription, requiredAction, dueDate, knownRansomwareCampaignUse("Known"/"Unknown"), notes, cwes[], forensicTriage("Yes"/"No")`。`forensicTriage` は新しい項目(Yes 87 / No 1,661)。
- 対象製品の `vendorProject / product` と件数(全 1,748 件中):

| 製品 | vendorProject / product | 件数 |
|---|---|---|
| Windows | `Microsoft` / `Windows` | 173 |
| Windows(末尾空白付き) | `Microsoft` / `Windows ` | 2 |
| Windows の部品名 | `Microsoft` / `Win32k`(25)、`DirectX Graphics Kernel (DXGKRNL)`(2)、`Windows CNG Key Isolation Service`(1)、`Windows COM+ Event System Service`(1)、`Windows Ancillary Function Driver for WinSock `(1)… | — |
| SQL Server | `Microsoft` / `SQL Server` | 2(CVE-2020-0618、CVE-2019-1068) |
| .NET | `Microsoft` / `.NET Framework`(3)、`.NET Core and Visual Studio`(1)、`.NET Framework, SharePoint, Visual Studio`(1) | 5 |
| Oracle Database | (該当なし。Oracle は WebLogic 12、Java SE 7 など) | 0 |
| PostgreSQL | (該当なし) | 0 |
| MySQL | (該当なし) | 0 |
| Linux カーネル | `Linux` / `Kernel` | 31 |
| (参考)Android カーネル | `Android` / `Kernel`(3)、`Android Kernel`(2) | — |

- Microsoft は 390 件・product 72 種類で、Windows でも部品名で登録されるものが多い。末尾空白・表記ゆれもある。
- **結論: KEV は vendor/product では照合せず、CVE ID で NVD 結果と結合する。** NVD 側にも `cisaExploitAdd` 等が載るので、NVD だけで KEV 判定も可能(KEV 本体は日次で全件取得しても 1.8 MB)。

---

## E. 実装への提言(レート制限内での差分更新)

1. **初回投入**: 製品ごとに `virtualMatchString` で全件取得(`resultsPerPage=2000`、`startIndex` で頁送り)。Windows Server 2016 は 6,468 件 = 4 要求、Linux カーネルは 19,437 件 = 10 要求、Debian 10,079 件 = 6 要求。対象 35 CPE 合計でキーなしでも 1〜2 時間程度(1 要求 6 秒+巨大応答の待ち時間)。**監査対象に実在する製品・版だけに絞る**(例: SQL Server は検出した版の `sql_server_20xx` のみ)。
2. **差分更新**: 製品別ではなく **全 CVE を `lastModStartDate`=前回成功時刻、`lastModEndDate`=現在**で取得し、ローカルで CPE 照合する方が要求数が少ない場合がある。ただし実測で直近 7 日の更新は 18,029 件(= 10 要求)、2026-06-17 のような一括更新時は 95% が更新される。→ 製品が少ないうちは「製品別 `virtualMatchString` + `lastModStartDate/EndDate`」、多くなったら全件差分に切り替え。いずれも範囲は 120 日以下に分割し、2 時間に 1 回以下。
3. **要求間隔**: キーなし 6 秒以上(公式推奨)。キーありでも 0.6 秒以上。404 は `message` ヘッダーを記録、空本文・タイムアウトは 30 秒待って再試行(最大 3〜4 回)。
4. **API キー**: 設定画面で任意入力にし、`apiKey` ヘッダーで送る(URL に載せない)。キーは DPAPI(`ProtectedData`)で保存。
5. **未分析 CVE の扱い**: configurations が無い CVE が直近では 8 割を超えるため、`affected[].affectedData[]`(vendor/product/versions)を補助照合に使い、結果は「NVD 未分析(CNA 情報で一致)」として別表示にする。
6. **スコア**: `cvssMetricV40` → `V31` → `V30` → `V2` の順、各版で Primary 優先・無ければ Secondary。
7. **KEV**: K1 を日次取得し CVE ID で結合。`dueDate`・`knownRansomwareCampaignUse` を重大度の上乗せに使う。
8. **ライフサイクル**: endoflife.date v1 を日次〜週次でキャッシュ(`last_modified` を保存、304 対応は未確認)。判定は `isEol`/`eolFrom` を主、`isEoas`/`eoasFrom` を「メインストリーム終了」、`isEoes`/`eoesFrom` を「延長(有償)サポート」として表示。
9. **言語仕様**: C1 の先頭見出しと C3' の「preview」文言で「最新正式版=14、プレビュー=15」を自動判定。プロジェクトの `LangVersion` / `TargetFramework` と比較。C2 は SYSLIB ID 表を取り込み、上記セキュリティ関連 ID を検査ルールの重大度付きで保持。

---

## F. 未確認事項

- NVD レート制限超過時の実際のステータス(403 か 429 か)と応答ヘッダー: 今回は超過させていないため **未確認**。
- `cvssMetricV2` 要素の正確な構造(`baseSeverity` の位置)は今回の実物で展開していない: **未確認**。
- endoflife.date の 304(条件付き GET)の実動作と回数上限: **未確認**。
- `cpe:2.3:o:microsoft:windows_11_26h2` の CVE 件数: **未確認**。
- SecureString の非推奨根拠(Learn の別記事): **未確認**。
