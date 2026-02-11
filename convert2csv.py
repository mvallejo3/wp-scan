import re

with open('report.txt') as f:
    content = f.read()

def clean(s):
    return re.sub(r'\033\[[0-9;]*m|\\033\[0m', '', s).strip()

rows = []
current_cat = None
cats = {
    r'\[1\].*uploads': 'PHP in uploads',
    r'\[2\].*suspicious names': 'Suspicious names',
    r'\[3\].*malware': 'Malware patterns',
    r'\[4\].*world-writable': 'World-writable',
    r'\[5\].*last 7 days': 'Recently modified',
    r'\[6\].*hidden': 'Hidden PHP',
    r'\[7\].*double extensions': 'Double extensions',
}

lines = content.split('\n')
i = 0
while i < len(lines):
    line = lines[i]
    for pat, cat in cats.items():
        if re.search(pat, line, re.I):
            current_cat = cat
            break
    if current_cat:
        m = re.search(r'(SUSPICIOUS|POTENTIAL):\s*(.+)', line)
        if m:
            sev, path = m.groups()
            path = clean(path)
            rows.append((current_cat, sev, path, ''))
        elif current_cat == 'Recently modified' and '/var/www' in line:
            m2 = re.match(r'\s*(.+?)\s*\(modified:\s*(.+)\)', line)
            if m2:
                path, mod = m2.groups()
                rows.append((current_cat, '', clean(path), mod.strip()))
    i += 1

seen = set()
with open('report.csv', 'w') as out:
    out.write('category,severity,file_path,modified_date\n')
    for r in rows:
        key = (r[0], r[2])
        if key not in seen:
            seen.add(key)
            # Escape quotes in path for CSV
            path = r[2].replace('"', '""')
            out.write(f'{r[0]},{r[1]},"{path}",{r[3]}\n')

print(f"Wrote {len(seen)} unique rows")