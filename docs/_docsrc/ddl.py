import re, json, sys
s = open(r"C:/Users/HideoA/Desktop/Calude/code-security-auditor/db/01_schema.sql", encoding="utf-8").read()
tables = []
for m in re.finditer(r'(?:/\*\s*(.*?)\s*\*/\s*)?IF OBJECT_ID\(N\'dbo\.(\w+)\'\) IS NULL\s*CREATE TABLE dbo\.\w+\s*\((.*?)\n\);', s, re.S):
    doc, name, body = m.group(1) or "", m.group(2), m.group(3)
    if '----------' in doc: doc = ''
    cols = []; tcons = []
    for line in body.split('\n'):
        line = line.strip().rstrip(',')
        if not line: continue
        if line.startswith('CONSTRAINT'):
            tcons.append(line); continue
        mm = re.match(r'(\w+)\s+([A-Z0-9]+(?:\([^)]*\))?)(.*)', line)
        if not mm: continue
        col, typ, rest = mm.groups()
        if 'IDENTITY' in rest: typ += ' IDENTITY'
        keys = []
        if 'PRIMARY KEY' in rest: keys.append('PK')
        if ' UNIQUE' in rest: keys.append('UQ')
        r = re.search(r'REFERENCES dbo\.(\w+) \((\w+)\)( ON DELETE CASCADE)?', rest)
        if r: keys.append(f"FK→{r.group(1)}.{r.group(2)}" + (" (CASCADE)" if r.group(3) else ""))
        d = re.search(r'DEFAULT \((.*?)\)$', rest)
        null = '可' if re.search(r'(?<!NOT )NULL', rest) and 'NOT NULL' not in rest else '不可'
        cols.append(dict(col=col, type=typ, null=null, keys=keys, default=d.group(1) if d else None))
    for c in tcons:
        pk = re.search(r'PRIMARY KEY \(([^)]*)\)', c); uq = re.search(r'UNIQUE \(([^)]*)\)', c); ck = re.search(r'CONSTRAINT (\w+) CHECK \((.*)\)$', c)
        for col in cols:
            if pk and col['col'] in [x.strip() for x in pk.group(1).split(',')]: col['keys'].append('PK(複合)')
            if uq and col['col'] in [x.strip() for x in uq.group(1).split(',')]: col['keys'].append('UQ(' + uq.group(1).replace(' ', '') + ')')
    checks = [re.search(r'CHECK \((.*)\)$', c).group(1) for c in tcons if 'CHECK' in c]
    tables.append(dict(name=name, doc=doc.replace('\n', ' '), cols=cols, checks=checks))
# ALTER ADD
for m in re.finditer(r"ALTER TABLE dbo\.(\w+) ADD (\w+) ([A-Z0-9]+(?:\([^)]*\))?) NOT NULL CONSTRAINT \w+ DEFAULT \((.*?)\);", s):
    t = next(t for t in tables if t['name'] == m.group(1))
    t['cols'].append(dict(col=m.group(2), type=m.group(3), null='不可', keys=['(後から追加)'], default=m.group(4)))
for m in re.finditer(r"CREATE INDEX (\w+) ON dbo\.(\w+) \(([^)]*)\)", s):
    t = next(t for t in tables if t['name'] == m.group(2))
    for c in t['cols']:
        if c['col'] in [x.strip() for x in m.group(3).split(',')]: c['keys'].append('IX(' + m.group(3).replace(' ', '') + ')')
json.dump(tables, open(sys.argv[1], 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
print(len(tables), sum(len(t['cols']) for t in tables))
print(sorted({c['col'] for t in tables for c in t['cols']}))
