# -*- coding: utf-8 -*-
"""
コードセキュリティ検証 機能仕様書（PDF）を作る。

  python docs/仕様書/build_spec.py

1. img/ のスクリーンショットと data/ の実データ（マスタ・ログ）から spec.html を作る
2. Microsoft Edge（headless）で PDF に印刷する
3. PyMuPDF でページ番号としおり（目次）を付けて
   docs/コードセキュリティ検証_機能仕様書.pdf に保存する

スクリーンショットはアプリの --shots（src/CodeSecAudit.App/Forms/ScreenTour.cs）と
installer のセットアップ画面を実際に操作して撮ったもの。
"""
import html
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pymupdf

HERE = Path(__file__).resolve().parent
DOCS = HERE.parent
IMG = HERE / "img"
DATA = HERE / "data"
OUT_HTML = HERE / "spec.html"
OUT_PDF_RAW = HERE / "spec_raw.pdf"
OUT_PDF = DOCS / "コードセキュリティ検証_機能仕様書.pdf"
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
ISSUED = "2026-10-17"
VERSION = "1.0"

master = json.loads((DATA / "master.json").read_text(encoding="utf-8"))
SEV = {"0": "情報", "1": "低", "2": "中", "3": "高", "4": "緊急"}
SEV_CLASS = {"0": "s0", "1": "s1", "2": "s2", "3": "s3", "4": "s4"}
DETECTOR = {
    "CodePattern": "コード（文字列除く）", "TextPattern": "コード（文字列含む）", "ConfigPattern": "設定ファイル",
    "SqlScriptPattern": "SQL スクリプト", "ProjectPattern": "プロジェクトファイル", "Analyzer": "組み込み解析器",
    "BuildDiagnostic": "ビルド診断（CA 等）", "BinaryApi": "成果物の参照 API", "BinaryString": "成果物の埋め込み文字列",
    "Dependency": "依存パッケージ", "Environment": "稼働環境（OS・DB）",
}
CATEGORY = {"0": "クライアント OS", "1": "サーバー OS", "2": "データベース", "3": "ランタイム", "ClientOs": "クライアント OS", "ServerOs": "サーバー OS", "Database": "データベース", "Runtime": "ランタイム"}

e = html.escape
parts: list[str] = []
figure_no = 0
table_no = 0


def add(s: str) -> None:
    parts.append(s)


def h1(title: str, anchor: str) -> None:
    add(f'<h1 id="{anchor}" class="chapter">{e(title)}</h1>')


def h2(title: str) -> None:
    add(f"<h2>{e(title)}</h2>")


def h3(title: str) -> None:
    add(f"<h3>{e(title)}</h3>")


def p(text: str) -> None:
    add(f"<p>{text}</p>")


def ul(items: list[str]) -> None:
    add("<ul>" + "".join(f"<li>{i}</li>" for i in items) + "</ul>")


def fig(file: str, caption: str, width: int = 100, keep: bool = True) -> None:
    global figure_no
    figure_no += 1
    path = (IMG / file).as_uri()
    add(f'<figure class="{"keep" if keep else ""}"><img src="{path}" style="width:{width}%">'
        f"<figcaption>図 {figure_no}　{e(caption)}</figcaption></figure>")


def table(headers: list[str], rows: list[list[str]], caption: str = "", widths: list[int] | None = None, small: bool = False, raw: bool = False) -> None:
    global table_no
    if caption:
        table_no += 1
        add(f'<div class="tcap">表 {table_no}　{e(caption)}</div>')
    cols = "".join(f'<col style="width:{w}%">' for w in widths) if widths else ""
    head = "".join(f"<th>{e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c if raw else e(c)}</td>" for c in r) + "</tr>" for r in rows)
    add(f'<table class="{"small" if small else ""}"><colgroup>{cols}</colgroup><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>')


def items_table(rows: list[tuple[str, str]], caption: str = "") -> None:
    table(["項目", "仕様"], [[a, b] for a, b in rows], caption, [24, 76], raw=True)


def code(text: str) -> None:
    add(f"<pre>{e(text)}</pre>")


def img_name(prefix: str) -> str:
    for f in sorted(os.listdir(IMG)):
        if f.split("_", 1)[-1].startswith(prefix):
            return f
    raise FileNotFoundError(prefix)


# ====================================================================== 表紙
add(f"""
<section class="cover">
  <div class="cover-band"></div>
  <div class="cover-title">コードセキュリティ検証<br><span>（CodeSecAudit）</span></div>
  <div class="cover-sub">機能仕様書</div>
  <div class="cover-desc">AI が作ったものを含む C# WinForms + SQL Server のプログラムを、最新のセキュリティトレンドに基づくルールで検証し、<br>
  確認結果レポート・セキュリティ担保報告書・AI 修正指示を作る Windows フォームアプリケーションと、そのインストーラー</div>
  <table class="cover-meta">
    <tr><th>版</th><td>{VERSION}</td></tr>
    <tr><th>発行日</th><td>{ISSUED}</td></tr>
    <tr><th>対象</th><td>コードセキュリティ検証 1.0.0／セットアップ CodeSecAudit_Setup_v1.0.0.exe</td></tr>
    <tr><th>動作環境</th><td>Windows 10 / 11（64 ビット）・.NET 10（同梱）・SQL Server Express（2022 以降）</td></tr>
  </table>
</section>
""")

# ====================================================================== 目次（しおりと同じ見出し）
TOC = [
    ("c1", "1. 概要"), ("c2", "2. 業務の流れと画面構成"), ("c3", "3. 共通の画面要素"),
    ("c4", "4. ① トレンドの取り込み"), ("c5", "5. ② 検証ルールの定義"), ("c6", "6. ③ 検証の実行"),
    ("c7", "7. ④ 検証結果と例外"), ("c8", "8. ⑤ レポート・AI 修正指示"), ("c9", "9. ⑥ 履歴と例外"),
    ("c10", "10. ⑦ 稼働環境（OS・DB）"), ("c11", "11. 判定の仕様"), ("c12", "12. コマンドライン"),
    ("c13", "13. インストーラー"), ("c14", "14. データベース"), ("c15", "15. セキュリティ上の配慮"),
    ("c16", "16. 制約・この検証で分からないこと"), ("a1", "付録 A. 同梱の検証ルール一覧（125 本）"),
    ("a2", "付録 B. OS・DB の確認ポイント一覧（31 件）"), ("a3", "付録 C. 稼働環境の製品（18 件）"),
    ("a4", "付録 D. トレンドの取得元（11 件）"), ("a5", "付録 E. 設定値（m_setting）"),
]
add('<section class="toc"><h1 class="toc-title">目次</h1><ol>' +
    "".join(f'<li><a href="#{a}">{e(t)}</a></li>' for a, t in TOC) + "</ol></section>")

# ====================================================================== 1. 概要
h1("1. 概要", "c1")
h2("1.1 目的")
p("AI で作ったプログラムは「セキュリティ上問題無いか」を問われる。しかもセキュリティの傾向は変わり続けるため、作った時点のチェックリストでは足りない。"
  "本システムは、信頼できる発行者の最新データ（実際に悪用された脆弱性・危険な弱点の順位・リスク分類・Microsoft 公式の解析ルール・サポート期限・脆弱性データベース・言語仕様）を取り込んで"
  "<b>検証方式（ルール）を見直し</b>、そのルールで<b>ソース・ビルド・ビルド成果物・依存パッケージ・稼働環境</b>を検証し、"
  "「どの基準で・何を・どこまで確かめたか」を<b>セキュリティ担保報告書</b>として残す。直すべき箇所は <b>AI にそのまま渡せる修正指示（Markdown）</b>にする。")
h2("1.2 対象範囲")
table(["区分", "内容"], [
    ["検証の対象", "C#（WinForms を主対象）・SQL スクリプト（SQL Server / Oracle / PostgreSQL / MySQL / MariaDB / SQLite / IBM Db2）・設定ファイル（App.config / appsettings.json / pg_hba.conf / postgresql.conf / my.cnf / sqlnet.ora / mssql.conf / Docker 定義）・プロジェクトファイル・ビルド成果物（EXE / DLL）・NuGet 依存パッケージ"],
    ["稼働環境の照合", "Windows / Windows Server / RHEL 系 / Ubuntu / Debian / SLES / Amazon Linux、上記 RDBMS、.NET / .NET Framework のサポート期限・最新パッチ・既知の CVE（NVD・CISA KEV）・OS / DB の確認ポイント"],
    ["出力", "確認結果レポート（HTML / Markdown）・セキュリティ担保報告書（HTML、成果物の SHA-256 と承認欄つき）・AI 修正指示（Markdown）"],
    ["範囲外", "実行時にしか現れない問題・業務ロジックや権限設計の誤り（全レポートの「この検証で分からないこと」に明記）"],
], "対象範囲", [18, 82])
h2("1.3 システム構成")
table(["構成要素", "技術", "役割"], [
    ["CodeSecAudit.App", "C# / .NET 10 / Windows フォーム", "画面（7 タブ）とコマンド実行（--scan / --update-trends / --env / --selftest）"],
    ["CodeSecAudit.Core", "C# / .NET 10", "解析・ルール・トレンド・依存・ビルド・成果物・稼働環境・判定・レポート・DB アクセス"],
    ["CodeSecAuditDb", "SQL Server Express", "23 表（マスタ 5・トランザクション 18）"],
    ["セットアップ", ".NET Framework 4.8 / Windows フォーム", "前提（SQL Server Express・.NET SDK）の自動導入・配置・DB 作成・登録・起動確認"],
    ["テスト", "xUnit", "546 件（本物の SQL Server と本物の dotnet build を使う通しのテストを含む）"],
], "システム構成", [20, 26, 54])
add("""<div class="diagram">
<div class="row"><div class="box src">信頼できる発行者<br><small>CISA KEV / MITRE CWE / OWASP / Microsoft / NuGet / OpenSSF / endoflife.date / NIST NVD / dotnet</small></div>
<div class="arrow">HTTPS<br>→</div><div class="box app">① トレンドの取り込み<br><small>見直し案 → 人が選んで反映</small></div>
<div class="arrow">→</div><div class="box app">② 検証ルール<br><small>125 本＋トレンド由来</small></div></div>
<div class="row"><div class="box tgt">検証対象のフォルダー<br><small>.sln / .csproj / SQL / 設定</small></div>
<div class="arrow">→</div><div class="box app">③ 検証（5 段階）<br><small>ソース → ビルド解析 → 成果物 → 依存 → 稼働環境</small></div>
<div class="arrow">→</div><div class="box app">④ 結果・例外<br>⑤ レポート・AI 修正指示<br>⑥ 履歴</div></div>
<div class="row"><div class="box tgt">稼働環境<br><small>OS・RDBMS・.NET の版</small></div><div class="arrow">→</div><div class="box app">⑦ 稼働環境<br><small>サポート期限・パッチ・CVE・確認ポイント</small></div>
<div class="arrow">⇄</div><div class="box db">SQL Server<br>CodeSecAuditDb</div></div>
</div>""")
h2("1.4 動作環境")
table(["項目", "要件"], [
    ["OS", "Windows 10 / 11（64 ビット）"],
    ["ランタイム", ".NET 10 デスクトップランタイム（アプリに同梱。別途の導入は不要）"],
    ["データベース", "SQL Server Express 2022 以降（既定はこの PC の SQLEXPRESS、Windows 認証）。インストーラーは無ければ SQL Server 2025 Express を導入"],
    ["任意", ".NET SDK 10（検証の「ビルド解析」の段階で使用。無くても他の段階は動く。インストーラーは無ければ導入）"],
    ["ネットワーク", "トレンドの取り込み・CVE の取り込み・パッケージの実在確認のときだけ HTTPS で外部に接続。検証そのものは取り込み済みのデータで通信せずに行う"],
    ["空き容量", "アプリ約 400 MB、SQL Server を導入する場合は追加で約 2.5 GB"],
], "動作環境", [20, 80])

# ====================================================================== 2. 流れ
h1("2. 業務の流れと画面構成", "c2")
p("画面は左から順に進めると作業が完了するタブ構成。各タブの下端に「次にやること」の帯を置き、押せないボタンには押せない理由を文字で出す。")
table(["タブ", "目的", "主な操作"], [
    ["① トレンドの取り込み", "最新の情報からルールの見直し案を作る", "STEP 1 取得 → STEP 2 選んだ案を反映／見送る、取得した傾向・対応言語と仕様の版・取得の記録の確認"],
    ["② 検証ルールの定義", "検証方式（ルール）と判定基準を決める", "ルールの確認・編集・新規・複製・削除・フォルダーに当てて試す、判定基準、変更履歴"],
    ["③ 検証の実行", "対象フォルダーを 5 段階で検証する", "フォルダー・名前・読まないフォルダー・段階の選択、開始・中止"],
    ["④ 検証結果", "指摘を確かめ、例外を判断する", "絞り込み、詳細（なぜ危ないか・直し方・前後のコード）、誤検知／リスク受容の登録・取り消し、依存・成果物・ビルドログ"],
    ["⑤ レポート・AI 修正指示", "報告書と AI への修正指示を書き出す", "種類・重さ・前後の行数・書き出し先、開く・改ざんの確認"],
    ["⑥ 履歴と例外", "過去の検証と比べ、例外を管理する", "前回との比較、検証の削除、例外の取り消し"],
    ["⑦ 稼働環境（OS・DB）", "動かす環境の安全性を照合する", "製品・版・バージョンの登録、DB の自動検出、CVE の取り込み、確認ポイントの結果の記録"],
], "画面構成", [20, 28, 52])
p("<b>AI で直す流れ</b>: ③ 検証 → ⑤ AI 修正指示を書き出す → AI に渡して直させる → 差分を人が確認 → ③ 同じ名前で再検証 → ⑥ で新規・解消を確認 → 合格（または条件付き合格）したら ⑤ 担保報告書 → 承認。")

# ====================================================================== 3. 共通
h1("3. 共通の画面要素", "c3")
fig(img_name("trend_kev"), "メイン画面（① トレンドの取り込みを開いた状態）")
items_table([
    ("タイトル", "コードセキュリティ検証（C# WinForms + SQL Server）。最小サイズ 1150×720、既定 1500×950"),
    ("メニュー", "ファイル（終了）／ツール（最新のトレンドを取り込む・稼働環境と確認ポイント・同梱のルールを初期状態に戻す・接続の確認）／ヘルプ（使い方・コマンドでの使い方・バージョン情報）"),
    ("検証基準の帯", "有効なルールの本数（うちトレンドで追加・調整した本数）・トレンドの最終取得日時・未決定の見直し案の件数。最終取得が 7 日より前なら赤字で「取り込み直してください」と出す。右端の［① 最新のトレンドを取り込む］で ① へ移動"),
    ("タブ", "① 〜 ⑦。タブを開くたびに最新の状態を読み直す"),
    ("次にやること", "各タブの下端。次に進むボタン（例:［② 検証ルールを確かめる］［③ すぐ検証する］）"),
    ("ステータスバー", "左に直前の操作の結果、右に接続先（サーバー / データベース）"),
])
h2("3.1 メニュー")
fig(img_name("menu_file"), "ファイル メニュー", 70)
fig(img_name("menu_tools"), "ツール メニュー", 70)
fig(img_name("menu_help"), "ヘルプ メニュー", 70)
table(["メニュー", "項目", "動作"], [
    ["ファイル", "終了", "アプリを終了する"],
    ["ツール", "最新のトレンドを取り込む　①", "① タブへ移動"],
    ["ツール", "稼働環境（OS・DB）と確認ポイント　⑦", "⑦ タブへ移動"],
    ["ツール", "同梱のルールを初期状態に戻す…", "確認のうえ同梱ルールを工場出荷時の内容に戻す（変更履歴に残る。利用者が追加したルールは残す）"],
    ["ツール", "接続の確認", "データベースに接続し、接続先と設定の読み込み元を表示"],
    ["ヘルプ", "使い方", "① 〜 ⑦ の概要を表示"],
    ["ヘルプ", "コマンドでの使い方（CI 向け）", "コマンドの書式と終了コードを表示"],
    ["ヘルプ", "バージョン情報", "版と概要を表示"],
], "メニュー", [14, 34, 52])
h2("3.2 メッセージ")
add('<div class="grid2">')
fig(img_name("msg_connection"), "接続の確認", 100)
fig(img_name("msg_version"), "バージョン情報", 100)
add("</div>")
add('<div class="grid2">')
fig(img_name("msg_usage"), "使い方", 100)
fig(img_name("msg_command"), "コマンドでの使い方", 100)
add("</div>")

# ====================================================================== 4. ① トレンド
h1("4. ① トレンドの取り込み", "c4")
p("信頼できる発行者の機械可読データ（HTTPS のみ）を取得し（STEP 1）、いまのルールと突き合わせて<b>見直し案</b>を作る。ルールを変えるのは STEP 2 で<b>人が選んだ案だけ</b>で、変更はすべて変更履歴に残る。")
fig(img_name("trend_kev"), "① 取得元の一覧（STEP 1）・見直し案（STEP 2）・取得した傾向（CISA KEV の CWE 別件数）")
h2("4.1 画面項目")
items_table([
    ("STEP 1 取得元の一覧", "有効・取得元・発行者・最終取得・結果。行のダブルクリックで発行者のページを開く。［有効/無効を切り替え］で取得対象から外せる"),
    ("［STEP 1 最新の情報を取得して見直し案を作る］", "有効な取得元を順に取得 → 本文の SHA-256 を前回と比較（変化の有無を記録）→ 取得元ごとに解析して傾向を保存 → 見直し案を作り直す（未決定の案だけ入れ替え）"),
    ("STEP 2 見直し案", "選ぶ・種類・見直し案・根拠・情報源。チェックを入れた案だけが反映の対象"),
    ("［STEP 2 選んだ案をルールに反映］", "確認のうえ反映し、変更履歴に「トレンドの反映（取得元）: 案の題名」を記録"),
    ("［選んだ案を見送る］", "案を見送り済みにする（同じ案は次の取得まで出ない）"),
    ("［すべて選ぶ］［選択を外す］", "見直し案のチェックの一括操作"),
    ("下段: 取得した傾向", "取得元を選ぶと、その取得元から読み取った傾向（順位・キー・名前・値・詳細）を表示。ダブルクリックで出典を開く"),
    ("下段: 対応言語と仕様の版", "言語・SQL 方言ごとの「確認済みの版」と「取得した最新の版」と状態"),
    ("下段: 取得の記録", "日時・取得元・成否・変化・内容"),
    ("下段: 実行ログ", "STEP 1 の進み具合"),
])
h2("4.2 見直し案の種類")
table(["種類", "作る条件", "反映したときの変更"], [
    ["重大度を見直す", "ルールの CWE が KEV の直近 1 年の追加で上位（既定 15 位以内）か CWE Top 25 の上位（既定 10 位以内）。外れたら定義時の重さへ戻す案", "ルールの重大度を 1 段上げる／戻す（定義時の重さは別に保持）"],
    ["根拠を更新", "KEV・CWE Top 25 にルールの CWE が載っている", "「KEV 直近の追加で CWE-89 が n 件／CWE Top 25 で k 位」をトレンドの根拠に書く"],
    ["公式ルールを追加", "Microsoft のセキュリティ規則（CA）のうち、どのルールにも対応が無いもの", "ビルド診断のルールを追加（番号帯で重さの目安）"],
    ["分類名を更新", "OWASP Top 10 の対応 CWE から見て、ルールの OWASP 分類が違う", "OWASP 分類を書き換える"],
    ["サポート期限を更新", ".NET のサポート終了日・フェーズが変わった", "サポート期限表（設定）を更新"],
    ["言語仕様の確認", "C# の版の一覧の先頭、または RDBMS の最新サイクルが確認済みの版より新しい", "確認済みの版を上げる（同じ案は出なくなる）"],
    ["検出パターンを更新", ".NET の廃止 API のうちセキュリティ関連（暗号・証明書・シリアライズ等）で、どのビルド診断ルールにも当たらない SYSLIB がある", "CSA-BLD-OBS の検出パターンに足す"],
    ["（OpenSSF）", "AI コードの指針の本文が変わった", "確認を促す（ルールは変えない）"],
], "見直し案の種類", [16, 46, 38])
fig(img_name("trend_proposal_language"), "見直し案「言語仕様の確認」を選んだ状態（C# 15.0・MySQL 9.7・MariaDB 13.0）")
fig(img_name("trend_proposal_obsolete"), "見直し案「検出パターンを更新」（セキュリティ関連の廃止 API 21 件）")
h2("4.3 取得した傾向")
fig(img_name("trend_lifecycle"), "取得した傾向: OS・RDBMS・ランタイムのサポート期限と最新版（endoflife.date）")
fig(img_name("trend_nvd"), "取得した傾向: NVD の CVE の取り込み状況（製品ごとの件数）")
fig(img_name("trend_obsoletions"), "取得した傾向: .NET の廃止 API（SYSLIB。値 1 = セキュリティ関連）")
h2("4.4 対応言語と仕様の版")
p("同梱の解析器・ルールを確認した版と、STEP 1 で取得した最新の版を並べる。新しい版が出ると「言語仕様の確認」の見直し案が出て、確認して反映すると確認済みの版が上がる。"
  "C# は dotnet/csharplang の版の歴史（プレビュー中の版も載る）、SQL 方言は各 RDBMS のサポート期限の一覧の最新サイクル（SQLite のように確認済みの版の桁数が多いものは最新バージョンをその桁数にそろえて比べる）を使う。")
fig(img_name("trend_languages"), "対応言語と仕様の版")
table(["言語・方言", "確認済みの版（同梱）", "最新の版の取得元"], [
    ["C#", "14.0", "dotnet/csharplang Language-Version-History.md"], [".NET の API（廃止 API）", "－", "dotnet/docs obsoletions-overview.md"],
    ["T-SQL（SQL Server）", "17.0", "endoflife.date mssqlserver"], ["PL/SQL（Oracle Database）", "23", "endoflife.date oracle-database"],
    ["SQL / PL/pgSQL（PostgreSQL）", "18", "endoflife.date postgresql"], ["SQL（MySQL）", "8.4", "endoflife.date mysql"],
    ["SQL（MariaDB）", "11.4", "endoflife.date mariadb"], ["SQL（SQLite）", "3.54", "endoflife.date sqlite"],
    ["SQL / SQL PL（IBM Db2）", "12.1", "endoflife.date ibm-db2"], ["設定ファイル", "－", "（版の区別なし）"],
], "対応言語と確認済みの版", [32, 20, 48])
h2("4.5 取得の記録")
fig(img_name("trend_log"), "取得の記録（成否・本文の変化）")
p("取得元の一覧と各取得元の解析内容は付録 D を参照。")

# ====================================================================== 5. ② ルール
h1("5. ② 検証ルールの定義", "c5")
p("ルール 1 本は「どこを・何で探し・どう重く・なぜ危ないか・どう直すか・AI にどう指示するか」を持つ。同梱のルールは初回起動で DB に入り、以後は DB が正（画面とトレンドの反映で更新）。")
fig(img_name("rule_sql001"), "② ルールの一覧と定義（CSA-SQL-001 SQL を文字列の連結・補間で組み立てている）")
h2("5.1 ルールの一覧")
items_table([
    ("絞り込み", "ID・名前・CWE の文字、調べ方（種類）"),
    ("列", "有効・ID・重大度（↑ はトレンドで定義時より重くした印）・名前・種類・CWE・OWASP・由来（同梱 / トレンド / 利用者）"),
])
h2("5.2 ルールの定義（項目）")
items_table([
    ("ルール ID / 名前 / 分類", "ID（例: CSA-SQL-001）は一意。分類はインジェクション・認証情報・暗号 など"),
    ("CWE / OWASP / 公式ルール", "CWE 番号・OWASP Top 10:2025 の分類・対応する Microsoft の CA 番号"),
    ("調べ方", "11 種類（下表）。種類ごとにパターン欄の説明が変わる"),
    ("パターン", "正規表現（2 秒の時間制限つき）または組み込み解析器の名前・診断 ID・API 名など"),
    ("対象ファイル", "glob（; 区切り）。空なら調べ方ごとの既定"),
    ("重大度", "緊急・高・中・低・情報。「定義時」の重さも保持し、トレンドで上げた分を戻せる"),
    ("指摘の文・なぜ危ないか・直し方・AI への指示・参考 URL", "レポートと AI 修正指示にそのまま使う"),
    ("見つけた値を伏せる", "秘密情報を扱うルール。抜粋の値を伏せ字にする（どのルールでも秘密らしい値は常に伏せる）"),
    ("テストコードは対象外", "tests / *.Tests などのフォルダーを見ない"),
    ("トレンドの根拠", "見直し案の反映で書かれる「なぜ今重要か」"),
    ("ボタン", "［保存］［新しいルール］［複製して新規］［削除］［フォルダーに当てて試す…］（保存前のパターンを実際のソースに当てた結果を確認）"),
])
table(["調べ方", "見るもの", "本数（同梱）"], [[DETECTOR[k], {
    "CodePattern": "C# のコード（コメントと文字列の中身を除く）", "TextPattern": "C# の文字列を含むコードと設定ファイル（接続文字列など）",
    "ConfigPattern": "設定ファイル（コメントを除く。# / ; のコメントも書式ごとに除外）", "SqlScriptPattern": "SQL スクリプト（コメント・文字列を区別）",
    "ProjectPattern": ".csproj / Directory.Build.props など", "Analyzer": "正規表現 1 本では判断できない検査（変数をさかのぼる・複数ファイルを見比べる）",
    "BuildDiagnostic": "ビルド時の診断（CA / SYSLIB / NU190x など）", "BinaryApi": "成果物が参照している API（メタデータ）",
    "BinaryString": "成果物に埋め込まれた文字列", "Dependency": "依存パッケージ（脆弱性・非推奨・存在しない名前・存在しない版）",
    "Environment": "稼働環境（サポート期限・最新パッチ・CVE・確認ポイント）"}[k],
    str(sum(1 for r in master["rules"] if r["detector"] == k))] for k in DETECTOR], "調べ方（DetectorKind）", [24, 62, 14])
h2("5.3 組み込み解析器")
table(["解析器", "検査"], [
    ["SqlInjection", "SqlCommand / SqlDataAdapter / CommandText / ExecuteSqlRaw / FromSqlRaw / Dapper に渡す式の連結・補間・string.Format。変数は同じファイル内の代入と StringBuilder の Append をさかのぼる。const や固定文字列だけのローカル変数の穴は安全とみなす"],
    ["HardcodedSecret", "文字列リテラルと設定ファイル（JSON / XML / Settings / .env / INI / my.cnf / YAML）の接続文字列のパスワード・秘密らしい名前への固定値・形の決まったトークン（秘密鍵 / AWS / GitHub / Entra シークレット ほか）"],
    ["PasswordTextBox", "パスワードらしい名前の TextBox が伏せ字（UseSystemPasswordChar / PasswordChar）になっているか"],
    ["Pbkdf2Iterations", "Rfc2898DeriveBytes の反復回数とハッシュ関数を OWASP の推奨値と比べる"],
    ["FrameworkSupport", "TargetFramework をサポート終了日と比べる（終了済み = ルールの重さ、180 日以内 = 中）"],
    ["SecurityTodo", "セキュリティに関わる TODO / FIXME"],
    ["EmptyCatch", "中身もコメントも無い catch"],
    ["PgSecurityDefiner", "PostgreSQL の関数ごとに SECURITY DEFINER なのに SET search_path が無いもの"],
], "組み込み解析器", [20, 80])
fig(img_name("rule_analyzer"), "組み込み解析器のルール（CSA-PG-006 SECURITY DEFINER と search_path）")
fig(img_name("rule_config"), "設定ファイルのルール（CSA-PGCF-001 pg_hba.conf の trust / password 認証）")
fig(img_name("rule_env"), "稼働環境のルール（CSA-ENV-003 既知の CVE が当てはまる版）")
h2("5.4 判定基準")
fig(img_name("rule_policy"), "判定基準と設定の一覧")
items_table([
    ("不合格にする重さ", "この重さ以上の未対応が 1 件でもあれば不合格（既定: 高）"),
    ("条件付きにする重さ", "この重さ以上の未対応があれば条件付き合格（既定: 中）。不合格の重さ以下であること"),
    ("必須の段階", "ビルド解析・ビルド成果物の検査・依存パッケージの検査（既定: 必須）、稼働環境の検査（既定: 必須にしない）。必須を外すと確認のうえ保存し、担保報告書の「検証の基準」に外したことが載る"),
    ("脆弱性データの有効期間", "これより古い NuGet 脆弱性フィードでは依存の検査を「実施済み」とみなさない（既定 7 日）"),
    ("PBKDF2(SHA-256) の最小反復", "既定 600,000 回（OWASP Password Storage Cheat Sheet）"),
    ("設定の一覧", "m_setting のキー・値・説明（付録 E）"),
])
h2("5.5 変更履歴")
fig(img_name("rule_history"), "ルールの変更履歴（誰が・いつ・なぜ）")
p("ルールの追加・変更・削除・トレンドの反映・初期状態への復元を、変更前後の内容（JSON）・理由・変更者とともに記録する（担保報告書の説明責任のため）。")

# ====================================================================== 6. ③ 実行
h1("6. ③ 検証の実行", "c6")
fig(img_name("run_ready"), "③ 検証の実行（開始前）")
items_table([
    ("検証するフォルダー", ".sln / .csproj のあるフォルダー（［参照…］）"),
    ("名前", "検証対象の名前。例外・履歴の比較・稼働環境はこの名前に紐づく（空ならフォルダー名）"),
    ("読まないフォルダー", "配布物に入らないもの（例: samples;docs）。bin / obj / .git などとリパースポイントは常に辿らない"),
    ("① ソースコード", "常に実施"),
    ("② ビルド解析", "Microsoft のセキュリティ規則をすべて有効にして Release ビルド。注意書き: 対象の MSBuild 処理を実行するため、出どころの分からないソースでは切る"),
    ("③ ビルド成果物", "このツールがビルドした成果物、または配布する成果物のフォルダーを指定して検査"),
    ("④ 依存パッケージ", "既知の脆弱性と照合。nuget.org でパッケージが存在するか（AI が作り出した架空の名前・綴り違いの対策）も確認できる"),
    ("テスト", "テストコード・テストのプロジェクトも対象に含めるか"),
    ("前提", "トレンドの最終取得・稼働環境の登録状況を表示（古ければ［① トレンドを取り込む］）"),
    ("［検証を開始］［中止］", "進み具合（%・段階）とログを表示。終わると判定の帯と件数を表示し［④ 検証結果を見る］"),
])
fig(img_name("run_progress"), "③ 検証の実行（ビルド解析の段階）")
fig(img_name("run_done"), "③ 検証の実行（完了。不合格: 緊急 14 / 高 16 / 中 17 / 低 9）")
h2("6.1 検証の 5 段階")
table(["段階", "処理"], [
    ["① ソースコード", "SourceScanner（.cs / .sql / 設定 / プロジェクト / Dockerfile 等）→ C# はコメントと文字列を見分けてマスクし（文字数を変えないので行・列がずれない）、ルール × ファイルで実行"],
    ["② ビルド解析", "ビルド対象（.sln / .slnx / .csproj）を浅い階層から探し、dotnet build -c Release --artifacts-path <乱数名の一時フォルダー> --no-incremental -p:AnalysisModeSecurity=All -p:NuGetAuditMode=all で実行。診断を BuildDiagnostic ルールに当てはめる。成果物と obj は一時フォルダーに出し、対象を汚さない"],
    ["③ ビルド成果物", "全ファイルの SHA-256 と成果物一式の指紋。自分のアセンブリが参照している API（BinaryFormatter・MD5 など）と埋め込み文字列を System.Reflection.Metadata で読む（読み込み・実行はしない）。Debug ビルド・Authenticode 署名の有無"],
    ["④ 依存パッケージ", "csproj / Directory.Packages.props / packages.config / project.assets.json / deps.json から直接・推移的な依存を集め、取り込み済みの NuGet 脆弱性フィードと照合。nuget.org で実在と版を確認"],
    ["⑤ 稼働環境", "⑦ で登録した（またはコマンドの --env）製品を、取り込み済みのサポート期限・CVE・確認ポイントと照合（通信しない）"],
    ["判定", "指紋を付ける → 例外を当てはめる → 前回と比べて新規を印 → 判定 → 保存 → 一時フォルダーを消す"],
], "検証の段階", [16, 84])
p("指紋 = SHA-256（ルール ID｜ファイル｜空白を詰めた行｜同じ行の何番目か）の先頭 24 桁。行番号を含めないので、上に行が増えても同じ指摘として扱え、例外が引き継がれる。行の中身はハッシュにしてから保存する。")

# ====================================================================== 7. ④ 結果
h1("7. ④ 検証結果と例外", "c7")
fig(img_name("result_sql"), "④ 検証結果（SQL インジェクションの指摘と、なぜ危ないか・直し方・トレンド・前後のコード）")
items_table([
    ("検証", "表示する検証（#番号・対象・日時・判定・件数）"),
    ("判定の帯", "合格 / 条件付き合格 / 判定保留 / 不合格 と、理由・段階ごとの状態"),
    ("絞り込み", "重さ・状態（未対応 / 誤検知 / リスク受容）・段階（ソース / 設定 / プロジェクト / ビルド解析 / 成果物 / 依存 / 稼働環境）・文字"),
    ("指摘の一覧", "重大度・ルール・名前・場所・段階・状態・新規（前回の検証に無かった指摘）"),
    ("詳細", "指摘の文・なぜ危ないか・直し方・トレンドの根拠・CWE / OWASP、前後のコード（秘密の値は伏せ字）"),
    ("［リスク受容として登録…］［誤検知として登録…］", "例外の登録画面を開く"),
    ("［例外を取り消す］", "選んだ指摘の例外を取り消し、判定をやり直す"),
    ("［ファイルを開く］", "対象フォルダーの中のファイルだけを開く（.cs などはメモ帳。関連付けで実行しない）"),
    ("下段のタブ", "指摘・依存パッケージ・ビルド成果物・ビルドログ"),
])
fig(img_name("result_secret"), "秘密情報の直書きの指摘（パスワードは伏せ字で表示）")
fig(img_name("result_build"), "ビルド解析の診断（CA2100 など）")
h2("7.1 例外の登録")
fig(img_name("result_exception_dialog"), "例外（誤検知）の登録画面", 70)
items_table([
    ("種類", "誤検知（規則に当たるが実際は安全）／リスク受容（問題はあるが受け入れる）"),
    ("理由", "10 文字以上（必須）。担保報告書にそのまま載る"),
    ("承認者", "必須"),
    ("期限", "任意。今日以降。期限を過ぎると未対応に戻る"),
    ("登録後", "判定をその場でやり直し、次回以降の検証にも指紋で引き継ぐ（対象名＋指紋で一意）"),
])
h2("7.2 依存パッケージ・ビルド成果物・ビルドログ")
fig(img_name("result_dependencies"), "依存パッケージ（直接・推移的、既知の脆弱性と修正版）")
fig(img_name("result_artifacts"), "ビルド成果物（自作か・バージョン・サイズ・SHA-256・署名・Debug）")
fig(img_name("result_buildlog"), "ビルドログ")
h2("7.3 稼働環境の指摘")
fig(img_name("result_env"), "稼働環境の指摘（説明用の旧版の環境: 既知の CVE・サポート終了間近・最新パッチ未適用）")

# ====================================================================== 8. ⑤ レポート
h1("8. ⑤ レポート・AI 修正指示", "c8")
fig(img_name("report_ready"), "⑤ 書き出す前（種類・AI 修正指示の重さと前後の行数・書き出し先）")
items_table([
    ("検証", "書き出す検証。不合格・判定保留なら「担保できない理由」を書く旨を表示"),
    ("書き出すもの", "確認結果レポート（HTML）・担保報告書（HTML）・AI 修正指示（Markdown）・確認結果レポート（Markdown）"),
    ("AI 修正指示", "載せる重さの下限・前後のコードの行数"),
    ("書き出し先", "フォルダー。ファイル名は「対象_種類_日付_n検証番号」"),
    ("書き出したファイル", "日時・種類・ファイル・SHA-256（書き出し時）。［開く］［フォルダーを開く］［改ざんの確認］（今のファイルの SHA-256 と DB の記録を照合）"),
    ("中身", "Markdown はその場で表示。HTML は［開く］でブラウザー表示"),
])
fig(img_name("report_ai"), "書き出したファイルと AI 修正指示（Markdown）のプレビュー")
fig(img_name("report_assurance"), "担保報告書を選んだ状態")
h2("8.1 レポートの種類と内容")
table(["種類", "内容"], [
    ["確認結果レポート（HTML / Markdown）", "1. 検証の範囲と方法（段階・ルール・情報源の取得日）2. 結果の概要（重さ別・分類別）3. 未対応の指摘（場所・直し方・前後のコード）4. 例外 5. 依存パッケージ 6. ビルド成果物 7. 稼働環境（製品ごとのサポート期限・最新・CVE、確認ポイント）8. この検証で分からないこと"],
    ["担保報告書（HTML）", "1. 結論（合格・条件付き合格のときだけ担保を宣言。それ以外は担保できない理由）2. 検証の基準（段階・判定基準・ルール一式の指紋・情報源の取得日）3. 担保の対象（成果物一式の指紋と各ファイルの SHA-256）4. 稼働環境と確認ポイント 5. 残るリスクと例外 6. 限界 7. 確認・承認欄"],
    ["AI 修正指示（Markdown）", "守ること（動作を変えない・警告を隠さない・秘密を書かない・実在するパッケージだけ使う 等）、優先順の修正一覧、ルールごとの修正方法と対象箇所（前後のコード）、完了条件"],
], "レポートの種類", [24, 76])
p("HTML はすべて HTML エンコードし、CSP でスクリプトを禁止、外部リンクは新しいタブ（rel=\"noopener noreferrer\"）。")
fig("report_r1_p1.png", "確認結果レポート（1 ページ目: 検証の範囲と方法・情報源）", 92)
fig("report_r1_p2.png", "確認結果レポート（2 ページ目: 結果の概要・未対応の指摘）", 92)
fig("report_r1_p3.png", "確認結果レポート（3 ページ目: 指摘の詳細と前後のコード）", 92)
fig("report_r2_p1.png", "セキュリティ担保報告書（1 ページ目: 結論・検証の基準・担保の対象）", 92)
fig("report_r2_p2.png", "セキュリティ担保報告書（2 ページ目: 稼働環境と確認ポイント）", 92)
fig("report_r2_p3.png", "セキュリティ担保報告書（3 ページ目: 残るリスク・限界・確認・承認）", 92)
h2("8.2 AI 修正指示（冒頭の実例）")
ai = (DATA / "ai-instructions-sample.md").read_text(encoding="utf-8").splitlines()
code("\n".join(ai[:45]) + "\n…（以下、ルールごとの修正方法と対象箇所が続く）")

# ====================================================================== 9. ⑥ 履歴
h1("9. ⑥ 履歴と例外", "c9")
fig(img_name("history"), "⑥ 検証の履歴（前回との比較）と登録済みの例外")
items_table([
    ("検証の履歴", "#・対象・日時・判定・緊急 / 高 / 中 / 低・例外・段階（ビルド / 成果物 / 依存 / 環境）・ルール一式の指紋・実施者"),
    ("前回との比較", "選んだ検証と、同じ対象の前回の検証との差（新しい指摘・解消した指摘）"),
    ("［④ で開く］", "選んだ検証を ④ で表示"),
    ("［この検証を削除］", "確認のうえ検証 1 回分（指摘・成果物・依存・レポートの記録）を削除"),
    ("登録済みの例外", "対象・扱い・ルール・場所・理由・承認者・登録日・期限（期限切れは赤）。［例外を取り消す］"),
])

# ====================================================================== 10. ⑦ 稼働環境
h1("10. ⑦ 稼働環境（OS・DB）", "c10")
p("プログラムを動かす OS・データベース・.NET ランタイムの版とバージョンを検証対象ごとに登録すると、検証の 5 段階目で<b>サポート期限・最新パッチ・既知の CVE・OS / DB の確認ポイント</b>を照合する。"
  "下の図 2 枚は、照合の動きを示すために古い版を登録した説明用の環境（説明用サンプル）。")
fig(img_name("env_sample_pg"), "⑦ 説明用の環境: PostgreSQL 16.2 に当てはまる CVE（46 件）と pg_hba.conf の確認ポイント")
items_table([
    ("検証対象の名前", "③ の名前と同じにする。［読み込む］［稼働環境を保存］"),
    ("［フォルダーから DB を見つける…］", "参照パッケージ（Npgsql・MySqlConnector・Oracle.ManagedDataAccess など）・コンテナーのイメージとタグ・接続文字列・互換性レベルから使っている RDBMS と版の候補を出す"),
    ("製品の登録", "分類・製品・版（サイクル。サポート期限の一覧から選ぶ）・バージョン（パッチ・ビルドまで。CVE の照合に使う）・メモ。［追加］［選んだ行を更新］［削除］"),
    ("製品の情報", "サポート期限・このサイクルの最新"),
    ("［この製品の CVE を今すぐ取り込む］", "NVD からその製品の CVE を差分で取り込む"),
    ("CVE の一覧", "登録バージョンに当てはまる CVE（CVE・KEV・CVSS・重大度・公開日・概要）。ダブルクリックで NVD を開く"),
    ("確認ポイント", "登録した製品の範囲に当たるもの（範囲・確認ポイント・重さ・結果・確認者・日時）。詳細に説明・確かめ方（コマンド）・問題なしと言える状態・参考 URL"),
    ("結果の記録", "［問題なし］［要対応］［対象外］（理由のメモが必須）［未確認］とメモ。［参考ページ］"),
])
fig(img_name("env_sample_dotnet"), "⑦ 説明用の環境: .NET 8.0.10（サポート終了 2026-11-10 まで 24 日・CVE 48 件）")
fig(img_name("env_pc"), "⑦ この PC の実構成（Windows 11 26H2・SQL Server 2022 Express GDR・.NET 10.0.13）と確認ポイントの結果")
h2("10.1 照合の仕様")
table(["観点", "ルール", "判定"], [
    ["サポート期限", "CSA-ENV-001", "サイクルがサポート終了 → ルールの重さ（高）。終了まで 180 日以内 → 中。延長サポートがあれば日付を併記"],
    ["最新パッチ", "CSA-ENV-002", "入っているバージョンがそのサイクルの最新より古い。SQL Server の GDR 系列（16.0.1xxx など）は GDR の最新と比べる"],
    ["CVE", "CSA-ENV-003", "入っているバージョンが NVD の影響範囲（versionStart/End Including/Excluding、範囲が無ければ CPE の版）に入る CVE。KEV に載るものがあれば緊急、無ければ CVSS の最大。サイクルと CPE は CPE の製品名の数字で結び付ける（windows_11_26h2 ↔ 11-26h2-w、sql_server_2022 ↔ 16.0）。SQL Server の GDR 系列では、GDR と CU の系列をまたぐ NVD の範囲を使わない"],
    ["確認ポイント", "CSA-ENV-004", "製品の範囲に当たる確認ポイントのうち「要対応」を指摘にする（重さは確認ポイントの重さ）"],
], "稼働環境の照合", [14, 14, 72])
p("段階の状態: サポート期限や CVE を取り込んでいない製品があれば「失敗」、未確認の確認ポイントが残れば「未実施」、どちらも無ければ「実施済み」。")
h2("10.2 CVE の取り込み")
items_table([
    ("取得元", "NVD CVE API 2.0（https://services.nvd.nist.gov/rest/json/cves/2.0）"),
    ("対象", "⑦ に登録した製品だけ。版ごとに CPE が分かれる製品（Windows・SQL Server）は登録したサイクルの CPE だけを問い合わせる"),
    ("全件と差分", "初回と 30 日ごとは全件（OS は直近 365 日に公開されたものを 120 日ずつ）。それ以外は前回の 1 日前からの lastModStartDate / lastModEndDate"),
    ("ページ・間隔", "resultsPerPage=2000 と startIndex でページ送り。API キーなしは 6.5 秒、キーあり（環境変数 NVD_API_KEY・要求ヘッダー apiKey）は 0.7 秒の間隔"),
    ("失敗時", "空の応答・タイムアウト・5xx は 30 秒待って 1 回だけやり直す。404 は応答ヘッダー message の理由を記録"),
    ("重大度", "CVSS v4.0 → v3.1 → v3.0 → v2 の順に、NIST（Primary）を優先"),
    ("KEV", "CISA KEV の CVE ID を保存し、ID で結び付けて「実際に悪用された」印を付ける"),
])

# ====================================================================== 11. 判定
h1("11. 判定の仕様", "c11")
table(["判定", "条件", "担保報告書"], [
    ["不合格", "不合格の閾値（既定: 高）以上の未対応が 1 件でもある", "担保できない理由を記載"],
    ["判定保留", "必須の段階（既定: ビルド解析・成果物・依存）を実施できていない（脆弱性フィードが 7 日より古い場合を含む）", "担保できない理由を記載"],
    ["条件付き合格", "注意の閾値（既定: 中）以上の未対応、またはリスク受容がある", "担保を宣言（残るリスクを記載）"],
    ["合格", "上のどれにも当たらない（低・情報の未対応は残ってよい）", "担保を宣言"],
], "判定", [14, 58, 28])
p("判定は 1 → 4 の順に評価する（不合格のときに必須の段階が欠けていれば理由に併記）。")

# ====================================================================== 12. コマンド
h1("12. コマンドライン", "c12")
p("画面を開かずに、ビルドの後工程や CI から使う（WinExe のため PowerShell では <code>| Out-Default</code> で終わるまで待つ）。")
table(["コマンド", "動作"], [
    ["--scan <フォルダー> [--name 名前] [--out 出力先] [--no-build] [--bin 成果物] [--offline] [--exclude-tests] [--exclude a;b] [--env 製品:サイクル:バージョン;…]", "検証し、--out があれば 4 種のレポートを書き出す。--env の製品は CVE の取り込み対象にし、名前があれば稼働環境として保存"],
    ["--update-trends [--apply-all]", "トレンドを取り込む（登録製品の CVE を含む）。--apply-all は見直し案をすべて反映"],
    ["--selftest", "起動確認。DB 接続・初期データ・.NET SDK を確かめる（インストーラーが使用）"],
    ["--shots <フォルダー>", "仕様書用の画面撮影（本書の画面はこれで撮影）"],
], "コマンド", [52, 48])
table(["終了コード", "意味"], [["0", "合格（--selftest は使える）"], ["1", "条件付き合格"], ["2", "判定保留"], ["3", "不合格"], ["4", "--selftest: 初期データが入っていない"], ["9", "実行できなかった（DB に接続できない など）"]], "終了コード", [20, 80])
h3("--selftest の出力（実例）")
code((DATA / "selftest.txt").read_text(encoding="utf-8"))

# ====================================================================== 13. インストーラー
h1("13. インストーラー", "c13")
p("<b>CodeSecAudit_Setup_v1.0.0.exe</b>（1 ファイル・約 47 MB）。Windows 10 / 11 に最初から入っている .NET Framework 4.8 で動き、アプリ一式（.NET ランタイム同梱）を内部に埋め込んでいる。"
  "動作に要るもの（SQL Server Express・.NET SDK）が無ければ Microsoft 公式からダウンロードし、署名とハッシュを確かめてから導入し、最後に起動を確認する。管理者で実行する必要はない（導入が必要なときだけ確認が 1 回出る）。")
fig("setup_s1_check.png", "セットアップ: 環境の確認と設定", 80)
h2("13.1 画面項目")
items_table([
    ("環境の確認", "Windows（名前・エディション・ビルド）・空き容量・SQL Server（SQLEXPRESS）・.NET SDK 10・.NET ランタイム・インストール先（以前の版の有無）・インターネット接続と、それぞれインストール時に何をするか（緑 = そのまま使える、橙 = 自動で入れる・注意）"),
    ("インストール先", "既定 %LOCALAPPDATA%\\Programs\\CodeSecAudit（管理者権限不要）。［参照…］"),
    ("SQL Server", "既定 localhost\\SQLEXPRESS。別のサーバーを入れると SQL Server の自動導入は行わず、appsettings.json にその接続先を書く（Windows 認証）"),
    ("SQL Server Express が無ければダウンロードして入れる", "既定 オン（管理者権限の確認が出る）"),
    (".NET SDK 10 が無ければダウンロードして入れる", "既定 オン（検証の「ビルド解析」に使う。オフでも他の機能は使える）"),
    ("デスクトップにショートカットを作る", "既定 オン（スタートメニューには常に作る）"),
    ("インストール後にアプリを起動して確認する", "既定 オン"),
    ("進み具合と記録", "進捗バー・段階・記録。［記録のフォルダーを開く］（%LOCALAPPDATA%\\CodeSecAudit\\SetupCache）"),
    ("［インストール］［閉じる］", "実行中に閉じると中止の確認"),
])
add('<div class="grid2">')
fig("setup_s2_progress.png", "インストール中（DB 作成・登録）", 100)
fig("setup_s5_done.png", "完了（起動確認の結果つき）", 100)
add("</div>")
add('<div class="grid2">')
fig("setup_s3_message.png", "完了のメッセージ", 100)
fig("setup_s6_launched_app.png", "起動確認で開いたアプリのメイン画面", 100)
add("</div>")
h2("13.2 処理の流れ")
table(["段階", "処理"], [
    ["1. 環境の確認", "64 ビット版 Windows の確認、SQL Server（MSSQL$SQLEXPRESS のサービスの有無と状態）・.NET SDK（dotnet --list-sdks で 10 以上）・インターネット接続"],
    ["2. 前提のダウンロード（利用者の権限）", "SQL Server が無ければ公式のブートストラッパー（go.microsoft.com/fwlink/p/?linkid=2216019 → SQL Server 2025 Express）、SDK が無ければ公式のリリース情報（builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json）から最新の dotnet-sdk-win-x64.exe を取得。HTTPS のみ（リダイレクト後も確認・証明書の失効確認）。Authenticode 署名（WinVerifyTrust・チェーン全体の失効確認・署名者 O=Microsoft Corporation）と、SDK は公式の SHA-512 を確認"],
    ["3. 前提の導入（昇格・1 回）", "セットアップ自身を --elevated で昇格して起動。管理者だけが書ける %SystemRoot%\\Temp\\CodeSecAuditSetup-乱数 に写して署名を確かめ直してから実行（利用者のフォルダーのままだと昇格中に差し替えられる余地があるため）。SQL Server: ブートストラッパーでメディア（Core）をダウンロード → 展開 → setup.exe の署名確認 → 無人インストール → サービスを自動起動にして開始。停止中なら開始だけ。SDK: SHA-512 と署名を再確認して /install /quiet /norestart"],
    ["4. 配置", "起動中の同じアプリがあれば中止。埋め込みの配布物を展開（不正なパスは拒否）してインストール先へコピー。以前の appsettings.json は残す"],
    ["5. データベース", "db\\01_schema.sql を GO で分けて実行（「無ければ作る」書き方。既存のデータは消さない）。導入直後は接続できるまで 5 秒おきに最大 12 回待つ。権限が無ければ dbcreator の付与を案内"],
    ["6. 登録", "スタートメニュー・デスクトップのショートカット、HKCU のアンインストール情報（表示名・版・場所・アイコン・サイズ）、uninstall.ps1"],
    ["7. 起動確認", "(1) アプリの --selftest（DB 接続・初期データ・.NET SDK）、(2) 画面を起動し「コードセキュリティ検証（」で始まるメインのウィンドウが 90 秒以内に表示されることを確認"],
], "インストールの流れ", [22, 78])
table(["項目", "値"], [
    ["SQL Server の無人インストール", "/Q /ACTION=Install /FEATURES=SQLEngine /INSTANCENAME=SQLEXPRESS /SQLSVCACCOUNT=\"NT AUTHORITY\\NETWORK SERVICE\" /SQLSYSADMINACCOUNTS=\"BUILTIN\\Administrators\" \"<実行した人>\" /SQLCOLLATION=Japanese_CI_AS /TCPENABLED=0 /NPENABLED=0 /UPDATEENABLED=0 /IACCEPTSQLSERVERLICENSETERMS"],
    ["接続方式", "同じ PC から共有メモリで接続（TCP/IP・名前付きパイプは無効にしてネットワークに公開しない）"],
    ["sysadmin", "Administrators と、セットアップを実行した人（昇格の確認で別の管理者を使っても、使う人が DB を作れるように）"],
], "SQL Server Express の導入の設定", [26, 74], small=True)
h2("13.3 無人インストールとダウンロードだけ")
table(["引数", "動作"], [
    ["--quiet", "画面を出さずに入れる（終了コード 0 = 成功 / 1 = 失敗）"],
    ["--dir フォルダー / --server 接続先", "インストール先・SQL Server の接続先"],
    ["--no-sql / --no-sdk", "SQL Server / .NET SDK を自動で入れない"],
    ["--no-desktop / --no-launch", "デスクトップのショートカットを作らない／画面の起動確認をしない（--selftest は行う）"],
    ["--close-after-check", "起動確認のあと、起動したアプリを閉じる"],
    ["--log ファイル", "記録の出力先（既定は SetupCache\\setup-日時.log）"],
    ["--download-only", "必要なものをダウンロードして署名・ハッシュを確かめるだけ（何も入れない）"],
], "セットアップの引数", [34, 66])
h3("無人インストールの記録（実例）")
code((DATA / "setup-quiet.log").read_text(encoding="utf-8").strip())
h3("ダウンロードだけの記録（実例）")
# ダウンロードの進み具合（「… 37%」で終わる行）は省く
log = [l for l in (DATA / "setup-download.log").read_text(encoding="utf-8").splitlines() if not re.search(r" \d+%$", l)]
code("\n".join(log).strip())
h2("13.4 アンインストールとインストーラーの作成")
items_table([
    ("アンインストール", "「設定 → アプリ → コードセキュリティ検証」。確認のうえショートカット・登録情報・インストール先を削除する。データベース CodeSecAuditDb と SQL Server・.NET SDK は残す（起動中なら中止）"),
    ("上書きインストール", "同じセットアップを再実行。プログラムを入れ替え、appsettings.json と DB のデータは残す"),
    ("作成", "installer\\build-setup.ps1: (1) アプリを .NET ランタイム同梱（self-contained・win-x64）で発行 (2) db\\01_schema.sql・README・利用手順書と payload.zip に詰める (3) 秘密情報らしい文字列（接続文字列のパスワード・トークン・秘密鍵・Entra のシークレット）や鍵ファイルが無いこと、接続文字列が Windows 認証であることを確かめ、見つかれば止める (4) セットアップ本体に埋め込んでビルドし package\\ に出力（SHA-256 ファイルも出力）"),
])
h2("13.5 確認した結果（2026-10-17、この PC）")
table(["確認", "結果"], [
    ["無人インストール（DB 作成・ショートカット・2 段の起動確認）", "成功（12 秒）"],
    ["上書きインストール", "成功（appsettings.json を保持）"],
    ["ダウンロードだけ（SQL Server のブートストラッパーと .NET SDK 216 MB の取得・検証）", "成功（34 秒）"],
    ["改ざんしたファイル・埋め込み署名の無いファイル", "どちらも拒否（WinVerifyTrust 0x80096010 / 0x800B0100）"],
    ["SQL Server が無い PC での昇格インストール", "未実施（この PC には既に SQL Server と .NET SDK があるため）"],
], "インストーラーの確認", [62, 38])

# ====================================================================== 14. DB
h1("14. データベース", "c14")
DESC = {
    "m_setting": "判定基準・閾値・サポート期限表・確認済みの言語の版などの設定", "m_rule": "検証ルール（重大度は「いま」と「定義時」の 2 つ）",
    "m_trend_source": "トレンドの取得元（CHECK 制約で https:// のみ）", "m_platform_product": "稼働環境の製品（endoflife.date の製品名・NVD の CPE・確認ポイントの範囲）",
    "m_checkpoint": "OS・DB の確認ポイント", "t_rule_history": "ルールの変更履歴（変更前後の JSON・理由・変更者）",
    "t_trend_signal": "取得元から読み取った傾向", "t_trend_fetch_log": "取得の記録（成否・本文の SHA-256・変化）",
    "t_rule_proposal": "見直し案（未決定 / 反映済み / 見送り）", "t_vuln_feed": "NuGet 脆弱性フィード（検証時は通信せずに照合）",
    "t_scan": "検証 1 回分（段階ごとの状態・判定・件数・ルール一式の指紋とスナップショット・成果物の指紋・ビルドログ・稼働環境）",
    "t_finding": "指摘（指紋・状態・例外の理由）", "t_suppression": "例外（対象名＋指紋で一意、理由と承認者は CHECK 制約で必須、期限つき）",
    "t_artifact": "ビルド成果物（SHA-256・サイズ・バージョン・署名・Debug）", "t_dependency": "依存パッケージと勧告",
    "t_report": "書き出したレポート（ファイルの SHA-256）", "t_lifecycle": "サポート期限（製品 × サイクル。最新・GDR の最新を含む）",
    "t_cve": "CVE（製品 × CVE ID。CVSS・重大度・CWE・影響範囲）", "t_cve_fetch_state": "製品ごとの CVE の取り込み状況（差分の起点）",
    "t_kev": "KEV の CVE ID", "t_env_profile": "検証対象ごとの稼働環境", "t_checkpoint_result": "確認ポイントの結果（対象 × 確認ポイント）",
    "t_scan_checkpoint": "検証時点の確認ポイントの結果の写し",
}
table(["表", "列数", "内容"], [[t["name"], t["cols"], DESC.get(t["name"], "")] for t in master["tables"]], "表の一覧（CodeSecAuditDb）", [20, 8, 72])
p("SQL はすべて名前付きパラメーター。大量の行は SqlBulkCopy（CVE は一時表＋MERGE）。db\\01_schema.sql は何度流しても安全で、既存のデータベースには足りない表・列だけを追加する。")

# ====================================================================== 15. セキュリティ
h1("15. セキュリティ上の配慮", "c15")
table(["観点", "対応"], [
    ["SQL インジェクション", "SQL は定数、値はすべて名前付きパラメーター（自分のルールで自己検証）"],
    ["取得元の改ざん・平文", "HTTPS 以外は取得しない（取得時・リダイレクト後・登録時・DB の CHECK 制約）。証明書の失効も確認"],
    ["利用者が書く正規表現", "2 秒の時間制限（ReDoS で固まらない）"],
    ["ビルドで対象のコードが動く", "画面とレポートで明示し、段階を切れる。引数は ArgumentList（シェルを通さない）。成果物は乱数名の一時フォルダー（CWE-377 対策）に出して後で消す"],
    ["成果物の検査", "System.Reflection.Metadata で読むだけ（読み込み・実行しない）"],
    ["レポートへの秘密の写り込み", "どのルールの指摘でも抜粋・前後のコードの秘密らしい値（接続文字列のパスワード・トークン・名前: 値の形）を伏せる。指紋も行をハッシュにして保存"],
    ["レポートの XSS", "すべて HTML エンコード、CSP でスクリプト禁止"],
    ["ファイルを開く", "対象フォルダーの外は開かない。関連付けで実行しない"],
    ["API キー", "NVD の API キーは環境変数 NVD_API_KEY からだけ読み、要求ヘッダーで送る（DB・設定・URL・ログに書かない）"],
    ["インストーラー", "前提はダウンロード後と昇格後の 2 回、Microsoft の署名（失効確認）と SHA-512 を確認。昇格は導入が必要なときだけ 1 回。配布物の作成時に秘密情報の混入を検査"],
    ["推移的な依存", "自己検証で System.Security.Cryptography.Pkcs 9.0.18 の脆弱性を見つけ、10.0.13 を直接指定"],
], "セキュリティ上の配慮", [22, 78])

# ====================================================================== 16. 制約
h1("16. 制約・この検証で分からないこと", "c16")
ul([
    "静的な検証（ソース・ビルド時の解析・成果物のメタデータ・依存パッケージ・稼働環境の照合）であり、実行時にしか現れない問題（業務ロジックの誤り・権限設計の不備・競合状態など）は対象外。",
    "画面の表示・非表示だけで権限を制御している、といった設計上の問題は規則では見分けられない。",
    "規則に当たらない書き方の問題は検出できない（見逃しはゼロではない）。規則に当たっても安全な書き方は誤検知になり得るため、例外として理由付きで記録する。",
    "依存パッケージの検査は取り込んだ時点の NuGet 脆弱性フィードに基づく。定期的な再検証が必要。",
    "担保の対象は、成果物一覧に SHA-256 を記載したファイルだけ。",
    "稼働環境の CVE は登録バージョンと NVD の影響範囲（CPE）で照合する。NVD の分析が済んでいない新しい CVE（影響範囲が未登録）は照合できず、ディストリビューションのバックポート修正も区別できない。確認ポイントは人が確かめた結果をそのまま記録する。",
    "C# 以外の言語（Java・Python・JavaScript など）のソースは対象外。SQL 方言と設定ファイルは上記の範囲。",
    "インストーラーの SQL Server の自動導入は、2026-10 時点で公式リンクが配る SQL Server 2025 Express を入れる（リンク先が変わると版も変わる）。",
])

# ====================================================================== 付録
h1("付録 A. 同梱の検証ルール一覧（125 本）", "a1")
p(f"同梱（origin = builtin）のルール。ほかにトレンドの反映で追加・調整したルールがこの環境に {master['trendRules'][0]['n']} 本ある。重大度はいまの値（トレンドで上げたものは定義時を括弧書き）。")
rows = []
for r in master["rules"]:
    sev = SEV[r["severity"]] + ("" if r["severity"] == r["base_severity"] else f"（{SEV[r['base_severity']]}）")
    rows.append([e(r["rule_id"]), e(r["title"]), e(r["category"]), e(r["cwe"]), e(r["owasp"]), e(DETECTOR.get(r["detector"], r["detector"])),
                 f'<span class="sev {SEV_CLASS[r["severity"]]}">{e(sev)}</span>'])
table(["ID", "名前", "分類", "CWE", "OWASP", "調べ方", "重大度"], rows, "同梱の検証ルール", [11, 41, 10, 9, 9, 12, 8], small=True, raw=True)

h1("付録 B. OS・DB の確認ポイント一覧（31 件）", "a2")
table(["コード", "範囲", "確認ポイント", "確かめ方", "問題なしと言える状態", "重さ"],
      [[c["code"], c["scope"], c["title"], c["how_to_check"], c["expected"], SEV[c["severity"]]] for c in master["checkpoints"]],
      "確認ポイント", [7, 9, 18, 34, 26, 6], small=True)

h1("付録 C. 稼働環境の製品（18 件）", "a3")
table(["コード", "製品", "分類", "サポート期限（endoflife.date）", "NVD の CPE", "OS の CVE 期間", "確認ポイントの範囲"],
      [[x["code"], x["name"], CATEGORY.get(x["category"], x["category"]), x["lifecycle_slug"], x["cpe_match"].replace(";", "; "),
        (x["cve_window_days"] + " 日") if x["cve_window_days"] != "0" else "全件", x["checkpoint_scope"]] for x in master["products"]],
      "稼働環境の製品", [10, 15, 9, 11, 33, 8, 14], small=True)

h1("付録 D. トレンドの取得元（11 件）", "a4")
table(["取得元", "発行者", "URL", "使い方"],
      [[x["name"], x["publisher"], x["url"], x["trust_note"]] for x in master["sources"]],
      "トレンドの取得元", [18, 16, 26, 40], small=True)

h1("付録 E. 設定値（m_setting）", "a5")
table(["キー", "値", "説明"], [[x["setting_key"], x["setting_value"], x["description"]] for x in master["settings"]],
      "設定値", [26, 22, 52], small=True)

# ====================================================================== HTML
CSS = """
@page { size: A4; margin: 16mm 14mm 18mm 14mm; }
* { box-sizing: border-box; }
body { font-family: "Yu Gothic UI", "Meiryo", sans-serif; font-size: 9.6pt; line-height: 1.6; color: #1d2733; }
h1.chapter { page-break-before: always; font-size: 17pt; color: #fff; background: #1F4E8C; padding: 8px 12px; margin: 0 0 12px; border-radius: 3px; }
h2 { font-size: 12.5pt; color: #1F4E8C; border-left: 5px solid #1F4E8C; padding-left: 8px; margin: 16px 0 6px; page-break-after: avoid; }
h3 { font-size: 10.5pt; color: #1F4E8C; margin: 10px 0 4px; page-break-after: avoid; }
p { margin: 4px 0 8px; }
figure { margin: 8px 0 12px; text-align: center; }
figure.keep { page-break-inside: avoid; }
figure img { border: 1px solid #b8c3d1; box-shadow: 0 1px 3px rgba(0,0,0,.12); }
figcaption { font-size: 8.6pt; color: #3d4b5c; margin-top: 3px; }
.grid2 { display: flex; gap: 10px; align-items: flex-start; page-break-inside: avoid; }
.grid2 figure { flex: 1; }
table { width: 100%; border-collapse: collapse; margin: 4px 0 12px; table-layout: fixed; }
th, td { border: 1px solid #c4ceda; padding: 3px 6px; vertical-align: top; word-break: break-word; overflow-wrap: anywhere; }
th { background: #e6edf6; color: #1F4E8C; font-weight: 600; text-align: left; }
tr { page-break-inside: avoid; }
table.small { font-size: 7.6pt; line-height: 1.4; }
.tcap { font-size: 8.8pt; font-weight: 600; color: #3d4b5c; margin-top: 8px; page-break-after: avoid; }
pre { font-family: Consolas, "BIZ UDGothic", monospace; font-size: 7.6pt; line-height: 1.4; background: #f4f6f9; border: 1px solid #d3dbe5; padding: 6px 8px; white-space: pre-wrap; word-break: break-all; }
code { font-family: Consolas, monospace; background: #f0f3f7; padding: 0 3px; }
.sev { display: inline-block; padding: 0 5px; border-radius: 3px; color: #fff; font-weight: 600; }
.s4 { background: #8e1b1b; } .s3 { background: #c0392b; } .s2 { background: #d68910; } .s1 { background: #2e86c1; } .s0 { background: #7f8c8d; }
.cover { height: 255mm; position: relative; }
.cover-band { height: 18mm; background: #1F4E8C; margin: -2mm -2mm 40mm; }
.cover-title { font-size: 34pt; font-weight: 700; color: #1F4E8C; line-height: 1.3; }
.cover-title span { font-size: 18pt; color: #4a6a94; }
.cover-sub { font-size: 24pt; margin: 12mm 0 8mm; border-bottom: 3px solid #1F4E8C; display: inline-block; padding-bottom: 4px; }
.cover-desc { font-size: 11pt; color: #3d4b5c; margin-bottom: 30mm; }
.cover-meta { width: 70%; font-size: 10pt; } .cover-meta th { width: 22%; }
.toc { page-break-before: always; } .toc-title { font-size: 17pt; color: #1F4E8C; }
.toc ol { list-style: none; padding: 0; font-size: 11pt; line-height: 2.0; } .toc a { color: #1d2733; text-decoration: none; }
.diagram { border: 1px solid #c4ceda; border-radius: 4px; padding: 8px; margin: 8px 0 12px; page-break-inside: avoid; background: #fafbfd; }
.diagram .row { display: flex; align-items: center; justify-content: center; margin: 6px 0; }
.diagram .box { border: 1.5px solid #1F4E8C; border-radius: 6px; padding: 6px 8px; width: 31%; text-align: center; font-size: 9pt; font-weight: 600; }
.diagram .box small { font-weight: 400; color: #3d4b5c; font-size: 7.6pt; }
.diagram .src { background: #eef5e9; border-color: #3c7a32; } .diagram .tgt { background: #fdf3e6; border-color: #b25e00; }
.diagram .app { background: #e6edf6; } .diagram .db { background: #f1eaf7; border-color: #6a3d9a; }
.diagram .arrow { width: 5%; text-align: center; color: #1F4E8C; font-weight: 700; font-size: 9pt; }
"""
OUT_HTML.write_text(f'<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>コードセキュリティ検証 機能仕様書</title><style>{CSS}</style></head><body>' + "".join(parts) + "</body></html>", encoding="utf-8")
print("HTML:", OUT_HTML, "figures:", figure_no, "tables:", table_no)

# ====================================================================== PDF
subprocess.run([EDGE, "--headless=new", "--disable-gpu", "--no-pdf-header-footer", f"--print-to-pdf={OUT_PDF_RAW}", OUT_HTML.as_uri()],
               check=True, timeout=300, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

doc = pymupdf.open(OUT_PDF_RAW)
toc = []
found = set()
for page_index, page in enumerate(doc):
    text = page.get_text()
    for anchor, title in TOC:
        if anchor in found or page_index < 2:
            continue
        head = title.split("（")[0]
        if any(line.strip().startswith(head) for line in text.splitlines()[:6]):
            toc.append([1, title, page_index + 1])
            found.add(anchor)
total = doc.page_count
for i, page in enumerate(doc):
    if i == 0:
        continue
    rect = page.rect
    page.insert_text((rect.width / 2 - 20, rect.height - 22), f"{i + 1} / {total}", fontsize=8, fontname="helv", color=(0.35, 0.4, 0.47))
    page.insert_text((40, rect.height - 22), "CodeSecAudit Functional Specification v" + VERSION, fontsize=7, fontname="helv", color=(0.55, 0.6, 0.67))
doc.set_toc(toc)
doc.set_metadata({"title": "コードセキュリティ検証 機能仕様書", "subject": "CodeSecAudit 1.0.0 / Setup 1.0.0", "creator": "build_spec.py", "producer": "Microsoft Edge + PyMuPDF"})
doc.save(OUT_PDF, garbage=3, deflate=True)
doc.close()
OUT_PDF_RAW.unlink()
missing = [t for a, t in TOC if a not in found]
print("PDF:", OUT_PDF, "pages:", total, "bookmarks:", len(toc), "missing:", missing)
