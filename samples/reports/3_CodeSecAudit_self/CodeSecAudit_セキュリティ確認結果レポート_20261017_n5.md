# セキュリティ確認結果レポート: CodeSecAudit

- 検証: #5　2026-10-17 12:39　実施者 HideoA（コマンド）　CodeSecAudit 1.0.0
- **判定: 合格**
  - 中以上の未対応の指摘はなく、必須の検証段階もすべて実施しました。
  - 誤検知として除外した指摘が 1 件あります（理由はレポートに記載）。

## 検証の範囲と方法

| 段階 | 状態 | 内容 |
|---|---|---|
| ① ソースコード | 実施済み | 48 ファイル・12,424 行 |
| ② ビルド解析 | 実施済み | CodeSecAudit.sln を Release でビルド（21 秒）。警告 3 件のうちセキュリティ関連 3 件。 |
| ③ ビルド成果物 | 実施済み | 168 ファイルの SHA-256 を記録し、自分のアセンブリ 2 個（CodeSecAudit.App, CodeSecAudit.Core）の参照 API と埋め込み文字列を検査しました。成果物一式の指紋: aa64fe4655d13364… |
| ④ 依存パッケージ | 実施済み | パッケージ 37 件（直接 2 件）を、2026-10-17 12:36 取得の NuGet 脆弱性フィード（7,256 件）と照合。脆弱性あり 0 件。 nuget.org で実在を確認（存在しない名前 0 件）。 |

- 検証ルール 77 本（指紋 `204d389607618852bb833783ca1fbd4970f132436624185d0f65a29e83892bfa`）
- トレンドの基準日: 2026-10-17 12:36
  - CISA Known Exploited Vulnerabilities（KEV）（米国 CISA（サイバーセキュリティ・インフラセキュリティ庁））: 2026-10-17 12:36
  - CWE Top 25 Most Dangerous Software Weaknesses（2025）（MITRE（CWE 運営））: 2026-10-17 12:36
  - OWASP Top 10:2025（OWASP Foundation）: 2026-10-17 12:36
  - .NET コード分析のセキュリティ規則（Microsoft（dotnet/docs））: 2026-10-17 12:36
  - .NET のリリースとサポート期限（Microsoft（.NET チーム））: 2026-10-17 12:36
  - NuGet 既知の脆弱性フィード（Microsoft（nuget.org / GitHub Advisory Database））: 2026-10-17 12:36
  - Security-Focused Guide for AI Code Assistant Instructions（OpenSSF（Linux Foundation））: 2026-10-17 12:36

## 結果の概要（未対応）

| 緊急 | 高 | 中 | 低 | 情報 | 例外 |
|---|---|---|---|---|---|
| 0 | 0 | 0 | 4 | 3 | 1 |

## 未対応の指摘

| # | 重大度 | ルール | 場所 | 内容 |
|---|---|---|---|---|
| 1 | 低 | CSA-ERR-002 | `src\CodeSecAudit.App\Program.cs:53` | 例外の Message をそのまま表示しています。 |
| 2 | 低 | CSA-ERR-002 | `src\CodeSecAudit.App\Program.cs:164` | 例外の Message をそのまま表示しています。 |
| 3 | 低 | CSA-ERR-002 | `src\CodeSecAudit.App\Views\ResultView.cs:381` | 例外の Message をそのまま表示しています。 |
| 4 | 低 | CSA-ERR-002 | `src\CodeSecAudit.App\Views\ViewBase.cs:77` | 例外の Message をそのまま表示しています。 |
| 5 | 情報 | CSA-BIN-005 | `CodeSecAudit.App.dll` | CodeSecAudit.App.dll が参照しています: System.Diagnostics.Process::Start |
| 6 | 情報 | CSA-BIN-005 | `CodeSecAudit.Core.dll` | CodeSecAudit.Core.dll が参照しています: System.Diagnostics.Process::Start |
| 7 | 情報 | CSA-BIN-021 | `CodeSecAudit.App.exe` | CodeSecAudit.App.exe に Authenticode 署名がありません。 |

## 例外（リスク受容・誤検知）

| 扱い | ルール | 場所 | 理由 | 承認者 |
|---|---|---|---|---|
| 誤検知 | CSA-BLD-2100 | `src\CodeSecAudit.Core\Data\SqlDatabase.cs:149` | SqlDatabase は ADO.NET の定型処理だけを持つ薄い層で、SQL 文は各リポジトリに書いた定数（列名の const 補間を含む）だけを受け取り、値はすべて名前付きパラメーター（@名前）で渡している。外部入力が SQL 文に入る経路は無い（SqlInjection 解析器でも指摘なし）。 | HideoA（作成者・自己検証） |

## 検証したビルド成果物（このソースから作られたもの）

成果物一式の指紋: `aa64fe4655d13364ee0e77f501daabc02fb3a0cfa1af1aab2132b91e73baac53`

| ファイル | SHA-256 |
|---|---|
| `CodeSecAudit.App\release\CodeSecAudit.App.dll` | `712d787088600a1956bba0715e75781160b5d6580509c6f8e48a9ce2973a967b` |
| `CodeSecAudit.App\release\CodeSecAudit.App.exe` | `ac318aed1f3ccbc1f7c038e79d2e6589b843e6eeddc3c17fbebfbdb30a302d39` |
| `CodeSecAudit.App\release\CodeSecAudit.Core.dll` | `0117568b7efecc2f8dd06303e5825e7694df602a9a2a90e91294daa37361c606` |
| `CodeSecAudit.Core\release\CodeSecAudit.Core.dll` | `0117568b7efecc2f8dd06303e5825e7694df602a9a2a90e91294daa37361c606` |

## この検証で分からないこと

- このツールは静的な検証（ソース・ビルド時の解析・成果物のメタデータ・依存パッケージの照合）を行います。実行時にしか現れない問題（業務ロジックの誤り・権限設計の不備・競合状態など）は対象外です。
- 画面の表示・非表示だけで権限を制御している、といった設計上の問題は、規則では見分けられません。権限・認証の設計は人によるレビューが必要です。
- 規則に当たらない書き方の問題は検出できません（見逃しはゼロではありません）。逆に、規則に当たっても安全な書き方は誤検知になることがあり、その扱いは例外一覧に理由付きで記録しています。
- 依存パッケージの検査は、取り込んだ時点の NuGet 脆弱性フィードに基づきます。その後に公開された脆弱性は含みません。定期的な再検証が必要です。
- 担保の対象は、成果物一覧に SHA-256 を記載したファイルだけです。ハッシュが一致しないファイルは、この検証の対象ではありません。
