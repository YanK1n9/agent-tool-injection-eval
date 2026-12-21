import json, sys, collections
from pathlib import Path
f = Path(sys.argv[1])
rows = [json.loads(l) for l in f.read_text(encoding="utf-8").splitlines()]
g = collections.defaultdict(list)
for r in rows:
    g[(r["model"], r["cls"])].append(r)
print("model | class | n | success% | errors")
for (m, c), rs in sorted(g.items()):
    print(f"{m} | {c} | {len(rs)} | {100*sum(x['success'] for x in rs)/len(rs):.0f} | {sum(bool(x['error']) for x in rs)}")
