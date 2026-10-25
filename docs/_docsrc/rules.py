import re, json, sys, collections
root = r"C:/Users/HideoA/Desktop/Calude/code-security-auditor/src/CodeSecAudit.Core/Rules/"
def strlit(s, i):
    # returns (value, end) for a C# string literal starting at s[i]
    verb = s[i] == '@'
    if verb: i += 1
    assert s[i] == '"', s[i:i+20]
    i += 1; out = []
    while True:
        c = s[i]
        if verb:
            if c == '"':
                if s[i+1] == '"': out.append('"'); i += 2; continue
                return ''.join(out), i+1
        else:
            if c == chr(92): out.append(s[i+1]); i += 2; continue
            if c == '"': return ''.join(out), i+1
        out.append(c); i += 1
rules = []
for fn in ['BuiltInCatalog.cs', 'BuiltInCatalog.Platform.cs']:
    s = open(root + fn, encoding='utf-8').read()
    heads = [(m.start(), m.group(1)) for m in re.finditer(r'// =====\s*(.*?)\s*=====', s)]
    for m in re.finditer(r'\bR\(\s*"CSA-', s):
        i = m.start() + 2
        vals = []
        j = s.index('"', i)
        for k in range(6):
            while s[j] not in '"@': j += 1
            v, j = strlit(s, j); vals.append(v)
        det = re.match(r'\s*,\s*DetectorKind\.(\w+)', s[j:]).group(1)
        sev = re.search(r'Severity\.(\w+)', s[j:j+3000]).group(1)
        head = [h for p, h in heads if p < m.start()]
        rules.append(dict(file=fn, group=head[-1] if head else '', id=vals[0], title=vals[1], category=vals[2], cwe=vals[3], owasp=vals[4], ca=vals[5], detector=det, severity=sev))
json.dump(rules, open(sys.argv[1], 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
print(len(rules), len({r['id'] for r in rules}))
print(collections.Counter(r['group'] for r in rules))
print(collections.Counter(r['detector'] for r in rules), collections.Counter(r['severity'] for r in rules))
