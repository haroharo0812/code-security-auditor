import json, sys, os, collections
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from gloss import G, OVR, TN

tables = json.load(open(os.path.join(here, 'ddl.json'), encoding='utf-8'))
rules = json.load(open(os.path.join(here, 'rules.json'), encoding='utf-8'))
OVR[("m_rule", "origin")] = "由来 (builtin 同梱 / user 利用者が追加 / trend トレンドから追加、既定 builtin)"
OVR[("t_rule_history", "change_kind")] = "変更の種類 (seed・add・edit・delete・restore・pattern・見直し案の種類名)"
SEV = {"Critical": "緊急", "High": "高", "Medium": "中", "Low": "低", "Info": "情報"}

GROUPS = [
    ("マスタ (設定・ルール・取得元)", ["m_setting", "m_rule", "t_rule_history", "m_trend_source"]),
    ("トレンド", ["t_trend_signal", "t_trend_fetch_log", "t_rule_proposal", "t_vuln_feed"]),
    ("検証の実行と結果", ["t_scan", "t_finding", "t_suppression", "t_artifact", "t_dependency", "t_report"]),
    ("稼働環境と CVE", ["m_platform_product", "t_lifecycle", "t_cve", "t_cve_fetch_state", "t_kev", "t_env_profile", "m_checkpoint", "t_checkpoint_result", "t_scan_checkpoint"]),
]
byname = {t['name']: t for t in tables}
assert sorted(n for _, ns in GROUPS for n in ns) == sorted(byname)
W5 = ["36mm", "30mm", "12mm", "40mm", "62mm"]
data_secs = []
for title, names in GROUPS:
    blocks = []
    for n in names:
        t = byname[n]
        blocks.append({"h3": f"{n} ({TN[n]})"})
        if t['doc']: blocks.append({"p": t['doc']})
        rows = []
        for c in t['cols']:
            keys = list(c['keys'])
            if c['default'] is not None: keys.append("既定 " + c['default'])
            rows.append([c['col'], c['type'], c['null'], " / ".join(keys), OVR.get((n, c['col']), G.get(c['col'], ""))])
        blocks.append({"table": {"head": ["列名", "型", "NULL", "キー・既定", "説明"], "widths": W5, "rows": rows}})
        if t['checks']: blocks.append({"p": "CHECK 制約: " + " ／ ".join(t['checks'])})
    data_secs.append({"title": "テーブル定義: " + title, "break": True, "blocks": blocks})

tlist = [[n, TN[n], title, str(len(byname[n]['cols']))] for title, names in GROUPS for n in names]

# ルール一覧 (グループごとに節)
groups = collections.OrderedDict()
for r in rules: groups.setdefault(r['group'], []).append(r)
rule_secs = []
for g, rs in groups.items():
    rows = [[r['id'], r['title'], r['cwe'], r['owasp'], r['ca'], r['detector'], SEV[r['severity']]] for r in rs]
    rule_secs.append({"title": f"ルール: {g} ({len(rs)} 本)", "blocks": [
        {"table": {"head": ["ID", "名前", "CWE", "OWASP", "CA ルール", "検出の種類", "重大度"],
                   "widths": ["24mm", "56mm", "20mm", "20mm", "20mm", "22mm", "14mm"], "rows": rows}}]})
sev_count = collections.Counter(SEV[r['severity']] for r in rules)
det_count = collections.Counter(r['detector'] for r in rules)

spec = json.load(open(os.path.join(here, 'body.json'), encoding='utf-8'))
for ch in spec['chapters']:
    new = []
    for s in ch['sections']:
        t = s.get('title')
        if t == '__TABLES__': new += data_secs; continue
        if t == '__RULES__': new += rule_secs; continue
        if t == 'テーブル一覧':
            s['blocks'].append({"table": {"head": ["テーブル", "論理名", "区分", "列数"], "widths": ["50mm", "56mm", "56mm", "18mm"], "rows": tlist}})
            s['blocks'].append({"p": f"合計 {len(tables)} テーブル・{sum(len(t['cols']) for t in tables)} 列 (db/01_schema.sql の CREATE TABLE と ALTER TABLE ADD から抽出)。"})
        if t == 'ルールカタログの概要':
            s['blocks'].append({"table": {"head": ["区分", "件数"], "widths": ["90mm", "30mm"], "rows": [[g, str(len(rs))] for g, rs in groups.items()] + [["合計", str(len(rules))]]}})
            s['blocks'].append({"p": "重大度の内訳: " + " / ".join(f"{k} {sev_count[k]}" for k in ["緊急", "高", "中", "低", "情報"]) + "。検出の種類の内訳: " + " / ".join(f"{k} {v}" for k, v in det_count.most_common()) + "。"})
        new.append(s)
    ch['sections'] = new
json.dump(spec, open(sys.argv[1], 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
print("tables", len(tables), "rules", len(rules), "groups", len(groups))
