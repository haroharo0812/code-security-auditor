# セキュリティ修正指示（AI 向け）: CodeSecAudit

- 検証: #15（2026-10-17 14:48、CodeSecAudit 1.0.0）
- 判定: **条件付き合格**（未対応 緊急 0 / 高 0 / 中 1 / 低 5）
- 対象フォルダー: `C:\Users\HideoA\Desktop\Calude\.claude\worktrees\csharp-winform-security-audit-d3e40c\code-security-auditor`
- この指示書に載せた指摘: 6 件（低以上の未対応。例外として登録済みのものは除外）

## あなた（AI）への依頼

このリポジトリに対してセキュリティ検証を行い、以下の問題が見つかりました。
**優先度の高い順に**、各項目の「修正方法」に従ってソースコードを修正してください。

### 必ず守ること

1. 指摘された箇所の**セキュリティ上の問題だけ**を直し、画面の動作・入出力・データの形式は変えないこと。
2. 警告や指摘を**隠して消さない**こと（`#pragma warning disable`・`[SuppressMessage]`・`<NoWarn>`・空の catch・ルールの無効化はすべて禁止）。誤検知だと判断した項目は、修正せずに理由を報告すること（例外の登録は人が判断します）。
3. 秘密情報（パスワード・キー・トークン）はソースと設定ファイルから削除し、**その値を回答・コミットメッセージ・コメントに書かない**こと。
4. パッケージを追加・更新する場合は、**nuget.org に実在する公式のパッケージとバージョンだけ**を使うこと（存在しない名前を作らない）。
5. 暗号・認証は自作せず、.NET 標準の API（`RandomNumberGenerator`・`Rfc2898DeriveBytes.Pbkdf2`・`AesGcm`・`ProtectedData` など）を使うこと。
6. SQL は必ずパラメーター化（`SqlParameter`）し、文字列の連結・補間で SQL を作らないこと。
7. 修正後に `dotnet build` が通り、既存のテストが成功することを確認すること。
8. 最後に、項目ごとに「何を・どのファイルで・どう変えたか」と、直せなかった項目とその理由を一覧で報告すること。

## 修正一覧（優先順）

| # | 重大度 | ルール | 件数 | 内容 |
|---|---|---|---|---|
| 1 | 中 | CSA-ENV-004 | 2 | [稼働環境] OS・DB の確認ポイントが要対応 |
| 2 | 低 | CSA-ERR-002 | 4 | 例外メッセージをそのまま画面に表示している |

### 1. [中] CSA-ENV-004 [稼働環境] OS・DB の確認ポイントが要対応（2 箇所）

**問題:** OS・DB の確認ポイントで「要対応」と記録されたものがあります（重さは確認ポイントごと）。 OS・DB の設定の不備は、アプリのコードが正しくても攻撃の入口になります。

**修正方法:** 要対応の確認ポイントについて、設定を修正する手順（コマンド・設定ファイルの変更）を作成してください。

**参考:** CWE-1188 / OWASP A02:2025 / https://learn.microsoft.com/windows/security/

**対象箇所:**

- `確認ポイント WIN-02`（中・稼働環境）— 確認ポイント「TLS 1.0 / 1.1 が無効になっている」が要対応です。メモ: SCHANNEL の TLS 1.0 / 1.1（Server・Client）のキーが無く既定のまま。既定の表では有効なので、明示的に無効にする必要あり
  - 該当: `TLS 1.0 / 1.1 が無効になっている`
- `確認ポイント WIN-05`（低・稼働環境）— 確認ポイント「攻撃面の縮小（ASR）ルールの標準保護が有効」が要対応です。メモ: Get-MpPreference: ASR ルールは 1 件・動作の値なし。標準保護ルールのブロックが未設定
  - 該当: `攻撃面の縮小（ASR）ルールの標準保護が有効`

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

### 2. [低] CSA-ERR-002 例外メッセージをそのまま画面に表示している（4 箇所）

**問題:** 例外の Message をそのまま表示しています。 SqlException などのメッセージには、テーブル名・制約名・サーバー名が含まれることがあります。

**修正方法:** 例外の Message をそのまま表示せず、想定内のエラーは利用者向けの文に、想定外は一般的な文に置き換えてログへ記録するよう書き換えてください。

**参考:** CWE-209 / OWASP A10:2025 / https://cwe.mitre.org/data/definitions/209.html

**対象箇所:**

- `src\CodeSecAudit.App\Program.cs:53`（低・ソースコード）— 例外の Message をそのまま表示しています。

  ```csharp
      50 |         }
      51 |         catch (Exception ex) when (ex is Microsoft.Data.SqlClient.SqlException or InvalidOperationException)
      52 |         {
  >   53 |             MessageBox.Show("初期データを入れられませんでした: " + ex.Message + Environment.NewLine
      54 |                             + "build\\setup-database.ps1 を実行してテーブルを作成してください。", Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
      55 |             return 1;
      56 |         }
  ```
- `src\CodeSecAudit.App\Program.cs:201`（低・ソースコード）— 例外の Message をそのまま表示しています。

  ```csharp
     198 |             return;
     199 |         }
     200 | 
  >  201 |         MessageBox.Show("予期しないエラーが発生しました。" + Environment.NewLine + Environment.NewLine + ex.Message,
     202 |             Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
     203 |     }
     204 | }
  ```
- `src\CodeSecAudit.App\Views\ResultView.cs:381`（低・ソースコード）— 例外の Message をそのまま表示しています。

  ```csharp
     378 |         }
     379 |         catch (ArgumentException ex)
     380 |         {
  >  381 |             MessageBox.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
     382 |         }
     383 |     }
     384 | 
  ```
- `src\CodeSecAudit.App\Views\ViewBase.cs:78`（低・ソースコード）— 例外の Message をそのまま表示しています。

  ```csharp
      75 |     protected void ShowError(string title, Exception ex)
      76 |     {
      77 |         SetStatus($"エラー: {ex.Message}");
  >   78 |         MessageBox.Show(this, ex.Message, title, MessageBoxButtons.OK, MessageBoxIcon.Error);
      79 |     }
      80 | 
      81 |     /// <summary>検証を選ぶコンボボックス。</summary>
  ```

**完了条件:** 上記の箇所がすべて修正方法どおりに直り、同じ書き方が他の場所にも残っていないこと（同じパターンを検索して確認）。

## 修正後の確認（人が行う）

1. AI の修正内容（差分）をレビューし、動作が変わっていないことを確認する。
2. CodeSecAudit で同じフォルダーを再検証し、上記のルール ID が消えていることを確認する。
3. 判定が合格（または条件付き合格）になったら、「セキュリティ担保報告書」を作成して承認を受ける。

> このファイルは CodeSecAudit が自動生成しました。秘密情報の値は伏せ字にしています。
