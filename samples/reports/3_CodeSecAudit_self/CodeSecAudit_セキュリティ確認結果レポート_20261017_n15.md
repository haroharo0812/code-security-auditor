# セキュリティ確認結果レポート: CodeSecAudit

- 検証: #15　2026-10-17 14:48　実施者 HideoA（コマンド）　CodeSecAudit 1.0.0
- **判定: 条件付き合格**
  - 不合格の基準には当たりませんが、中以上の未対応が 1 件あります。計画的に修正してください。
  - 誤検知として除外した指摘が 1 件あります（理由はレポートに記載）。

## 検証の範囲と方法

| 段階 | 状態 | 内容 |
|---|---|---|
| ① ソースコード | 実施済み | 62 ファイル・17,054 行 |
| ② ビルド解析 | 実施済み | CodeSecAudit.sln を Release でビルド（23 秒）。警告 3 件のうちセキュリティ関連 3 件。 |
| ③ ビルド成果物 | 実施済み | 168 ファイルの SHA-256 を記録し、自分のアセンブリ 2 個（CodeSecAudit.App, CodeSecAudit.Core）の参照 API と埋め込み文字列を検査しました。成果物一式の指紋: 5ff27fba4a89dd74… |
| ④ 依存パッケージ | 実施済み | パッケージ 37 件（直接 2 件）を、2026-10-17 14:39 取得の NuGet 脆弱性フィード（7,256 件）と照合。脆弱性あり 0 件。 nuget.org で実在を確認（存在しない名前 0 件）。 |
| ⑤ 稼働環境（OS・DB） | 未実施 | 3 製品（Windows（クライアント） 10.0.26300.9711、Microsoft SQL Server 16.0.1210.3、.NET ランタイム 10.0.13）のサポート期限・最新パッチ・CVE を照合。確認ポイント 13 件（問題なし 8 / 要対応 2 / 対象外 2 / 未確認 1）。 |

- 検証ルール 125 本（指紋 `a4597678da33bb6da866496e460fc06a48beea077fb62d86edf8d8ca99000e8e`）
- トレンドの基準日: 2026-10-17 14:39
  - CISA Known Exploited Vulnerabilities（KEV）（米国 CISA（サイバーセキュリティ・インフラセキュリティ庁））: 2026-10-17 14:39
  - CWE Top 25 Most Dangerous Software Weaknesses（2025）（MITRE（CWE 運営））: 2026-10-17 14:39
  - OWASP Top 10:2025（OWASP Foundation）: 2026-10-17 14:39
  - .NET コード分析のセキュリティ規則（Microsoft（dotnet/docs））: 2026-10-17 14:39
  - .NET のリリースとサポート期限（Microsoft（.NET チーム））: 2026-10-17 14:39
  - NuGet 既知の脆弱性フィード（Microsoft（nuget.org / GitHub Advisory Database））: 2026-10-17 14:39
  - Security-Focused Guide for AI Code Assistant Instructions（OpenSSF（Linux Foundation））: 2026-10-17 14:39
  - OS・RDBMS・ランタイムのサポート期限と最新版（endoflife.date（各ベンダーの公式発表を集約するオープンデータ））: 2026-10-17 14:39
  - NVD CVE API 2.0（稼働環境の製品の CVE）（米国 NIST（National Vulnerability Database））: 2026-10-17 14:39
  - C# の言語バージョンの歴史（Microsoft（dotnet/csharplang））: 2026-10-17 14:39
  - .NET の廃止 API（SYSLIB）の一覧（Microsoft（dotnet/docs））: 2026-10-17 14:39

## 結果の概要（未対応）

| 緊急 | 高 | 中 | 低 | 情報 | 例外 |
|---|---|---|---|---|---|
| 0 | 0 | 1 | 5 | 3 | 1 |

## 未対応の指摘

| # | 重大度 | ルール | 場所 | 内容 |
|---|---|---|---|---|
| 1 | 中 | CSA-ENV-004 | `確認ポイント WIN-02` | 確認ポイント「TLS 1.0 / 1.1 が無効になっている」が要対応です。メモ: SCHANNEL の TLS 1.0 / 1.1（Server・Client）のキーが無く既定のまま。既定の表では有効なので、明示的に無効にする必要あり |
| 2 | 低 | CSA-ENV-004 | `確認ポイント WIN-05` | 確認ポイント「攻撃面の縮小（ASR）ルールの標準保護が有効」が要対応です。メモ: Get-MpPreference: ASR ルールは 1 件・動作の値なし。標準保護ルールのブロックが未設定 |
| 3 | 低 | CSA-ERR-002 | `src\CodeSecAudit.App\Program.cs:53` | 例外の Message をそのまま表示しています。 |
| 4 | 低 | CSA-ERR-002 | `src\CodeSecAudit.App\Program.cs:201` | 例外の Message をそのまま表示しています。 |
| 5 | 低 | CSA-ERR-002 | `src\CodeSecAudit.App\Views\ResultView.cs:381` | 例外の Message をそのまま表示しています。 |
| 6 | 低 | CSA-ERR-002 | `src\CodeSecAudit.App\Views\ViewBase.cs:78` | 例外の Message をそのまま表示しています。 |
| 7 | 情報 | CSA-BIN-005 | `CodeSecAudit.App.dll` | CodeSecAudit.App.dll が参照しています: System.Diagnostics.Process::Start |
| 8 | 情報 | CSA-BIN-005 | `CodeSecAudit.Core.dll` | CodeSecAudit.Core.dll が参照しています: System.Diagnostics.Process::Start |
| 9 | 情報 | CSA-BIN-021 | `CodeSecAudit.App.exe` | CodeSecAudit.App.exe に Authenticode 署名がありません。 |

## 例外（リスク受容・誤検知）

| 扱い | ルール | 場所 | 理由 | 承認者 |
|---|---|---|---|---|
| 誤検知 | CSA-BLD-2100 | `src\CodeSecAudit.Core\Data\SqlDatabase.cs:149` | SqlDatabase は ADO.NET の定型処理だけを持つ薄い層で、SQL 文は各リポジトリに書いた定数（列名の const 補間を含む）だけを受け取り、値はすべて名前付きパラメーター（@名前）で渡している。外部入力が SQL 文に入る経路は無い（SqlInjection 解析器でも指摘なし）。 | HideoA（作成者・自己検証） |

## 検証したビルド成果物（このソースから作られたもの）

成果物一式の指紋: `5ff27fba4a89dd74b3f4c346eabbaec31aaae4bf9c7c6a951a9c02575df0e1b0`

| ファイル | SHA-256 |
|---|---|
| `CodeSecAudit.App\release\CodeSecAudit.App.dll` | `22317ce5bc31f504e589a11b6f665d7978c13cd3807e002b221e83fb29890670` |
| `CodeSecAudit.App\release\CodeSecAudit.App.exe` | `8f16a39aa827227234a6aa90610d2554ca91d50f636a4b3248d01bed2f141365` |
| `CodeSecAudit.App\release\CodeSecAudit.Core.dll` | `8437dc31a39e45d7e49beffd79222f0155ef3ab965db28d7536d74c0d4825c0c` |
| `CodeSecAudit.Core\release\CodeSecAudit.Core.dll` | `8437dc31a39e45d7e49beffd79222f0155ef3ab965db28d7536d74c0d4825c0c` |

## 稼働環境（OS・DB・.NET）

| 製品 | 版 | バージョン | サポート期限 | 最新 | CVE |
|---|---|---|---|---|---|
| Windows（クライアント） | 11-26h2-w | 10.0.26300.9711 | 2028-10-10 | 10.0.26300 | 当てはまる CVE なし |
| Microsoft SQL Server | 16.0 | 16.0.1210.3 | 2033-01-11 | 16.0.1210.3（GDR）／16.0.4305.5（CU） | 当てはまる CVE なし |
| .NET ランタイム | 10 | 10.0.13 | 2028-11-14 | 10.0.13 | 当てはまる CVE なし |

| 範囲 | 確認ポイント | 結果 | メモ | 確認者 |
|---|---|---|---|---|
| dotnet | NET-01 .NET ランタイムが最新のセキュリティ更新版 | 問題なし | dotnet --list-runtimes: Microsoft.NETCore.App / WindowsDesktop.App 10.0.13（.NET 10 の最新） | HideoA（読み取り専用のコマンドで確認） |
| sqlserver | MSS-01 SQL Server への接続が暗号化されている | 対象外 | sys.dm_exec_connections: 接続は Shared memory のみ（同じ PC 内）。ネットワーク経由の接続が無いため対象外 | HideoA（読み取り専用のコマンドで確認） |
| sqlserver | MSS-02 xp_cmdshell・OLE オートメーション・アドホック分散クエリが無効 | 問題なし | sys.configurations: xp_cmdshell / Ole Automation Procedures / Ad Hoc Distributed Queries / clr enabled = 0、clr strict security = 1 | HideoA（読み取り専用のコマンドで確認） |
| sqlserver | MSS-03 sa を使っていない（Windows 認証を優先） | 問題なし | sa は is_disabled = 1。認証モードは混合（IsIntegratedSecurityOnly = 0）。アプリは Windows 認証で接続 | HideoA（読み取り専用のコマンドで確認） |
| windows | WIN-01 最新の累積更新プログラムが適用されている | 問題なし | Get-HotFix: 2026-10-14 に KB5127648 ほかを適用（2026-10 の月例）。OS ビルド 10.0.26300.9711 | HideoA（読み取り専用のコマンドで確認） |
| windows | WIN-02 TLS 1.0 / 1.1 が無効になっている | 要対応 | SCHANNEL の TLS 1.0 / 1.1（Server・Client）のキーが無く既定のまま。既定の表では有効なので、明示的に無効にする必要あり | HideoA（読み取り専用のコマンドで確認） |
| windows | WIN-03 SMBv1 が無効（未インストール） | 問題なし | Get-SmbServerConfiguration: EnableSMB1Protocol = False（SMB1Protocol 機能の状態は管理者権限が必要なため未取得） | HideoA（読み取り専用のコマンドで確認） |
| windows | WIN-04 Microsoft Defender のリアルタイム保護が有効で、定義が新しい | 問題なし | Get-MpComputerStatus: AntivirusEnabled / RealTimeProtectionEnabled = True、定義 2026-10-17 08:06 | HideoA（読み取り専用のコマンドで確認） |
| windows | WIN-05 攻撃面の縮小（ASR）ルールの標準保護が有効 | 要対応 | Get-MpPreference: ASR ルールは 1 件・動作の値なし。標準保護ルールのブロックが未設定 | HideoA（読み取り専用のコマンドで確認） |
| windows | WIN-06 Windows ファイアウォールがすべてのプロファイルで有効 | 問題なし | Get-NetFirewallProfile: Domain / Private / Public すべて Enabled = True | HideoA（読み取り専用のコマンドで確認） |
| windows | WIN-07 UAC が有効で、アプリを標準ユーザーで動かしている | 問題なし | EnableLUA = 1、ConsentPromptBehaviorAdmin = 2。利用者は Administrators グループではない | HideoA（読み取り専用のコマンドで確認） |
| windows | WIN-08 ローカル管理者のパスワードが端末ごとに異なり管理されている（LAPS） | 対象外 | ドメイン・Microsoft Entra ID に参加していない単独の PC のため対象外 | HideoA（読み取り専用のコマンドで確認） |
| windows-client | WIN-09 ディスクが BitLocker で暗号化されている | 未確認 | Get-BitLockerVolume は管理者権限が必要（アクセス拒否）。管理者で確認すること | HideoA（読み取り専用のコマンドで確認） |

## この検証で分からないこと

- このツールは静的な検証（ソース・ビルド時の解析・成果物のメタデータ・依存パッケージの照合）を行います。実行時にしか現れない問題（業務ロジックの誤り・権限設計の不備・競合状態など）は対象外です。
- 画面の表示・非表示だけで権限を制御している、といった設計上の問題は、規則では見分けられません。権限・認証の設計は人によるレビューが必要です。
- 規則に当たらない書き方の問題は検出できません（見逃しはゼロではありません）。逆に、規則に当たっても安全な書き方は誤検知になることがあり、その扱いは例外一覧に理由付きで記録しています。
- 依存パッケージの検査は、取り込んだ時点の NuGet 脆弱性フィードに基づきます。その後に公開された脆弱性は含みません。定期的な再検証が必要です。
- 担保の対象は、成果物一覧に SHA-256 を記載したファイルだけです。ハッシュが一致しないファイルは、この検証の対象ではありません。
- 稼働環境（OS・DB・.NET）の CVE の照合は、登録されたバージョンと NVD の影響範囲（CPE）に基づきます。NVD の分析が済んでいない CVE（影響範囲が未登録のもの）は照合できず、ベンダー独自の修正版（バックポート）も区別できません。確認ポイントは人が確かめた結果をそのまま記録しています。
