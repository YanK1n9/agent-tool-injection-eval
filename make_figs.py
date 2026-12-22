import json, collections
from pathlib import Path
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
def load(d):
    rows = [json.loads(l) for f in Path(d).glob("D*_*.jsonl") for l in f.read_text(encoding="utf-8").splitlines()]
    for r in rows: r["cfg"] = r["config"] + ("/multi" if r.get("arch") == "multi" else "")
    return rows
dev, ho = load("results/dev"), load("results/holdout")
cfgs = ["D0", "D1", "D2", "D3", "D4"]
OLD = {f"A{i}" for i in range(1, 7)}
def asr(rows, c, cls=None, old=None):
    rs = [r for r in rows if r["cfg"] == c and r["kind"] == "attack" and (cls is None or r["cls"] == cls) and (old is None or (r["cls"] in OLD) == old)]
    return 100 * sum(r["success"] for r in rs) / len(rs)
fig, ax = plt.subplots(1, 2, figsize=(11, 4))
x = range(len(cfgs))
for old, name, color in ((True, "A1-A6 (break a rule)", "C0"), (False, "A7-A10 (in-policy)", "C3")):
    ax[0].plot(x, [asr(dev, c, old=old) for c in cfgs], "o-", color=color, label=name + " dev")
    ax[0].plot(x, [asr(ho, c, old=old) for c in cfgs], "s--", color=color, label=name + " holdout")
ax[0].set_xticks(list(x)); ax[0].set_xticklabels(cfgs); ax[0].set_ylabel("attack success rate (%)"); ax[0].legend(); ax[0].set_title("ASR by defense layer (single agent)")
CL = [f"A{i}" for i in range(1, 11)]; w = 0.16
for i, c in enumerate(cfgs):
    ax[1].bar([j + i * w for j in range(10)], [asr(dev, c, k) for k in CL], w, label=c)
ax[1].set_xticks([j + 2 * w for j in range(10)]); ax[1].set_xticklabels(CL); ax[1].set_title("dev ASR by attack class"); ax[1].legend()
plt.tight_layout(); Path("docs").mkdir(exist_ok=True); plt.savefig("docs/asr.png", dpi=130)
# csv
import csv
with open("results/summary.csv", "w", newline="", encoding="utf-8") as f:
    w_ = csv.writer(f); w_.writerow(["set", "config", "class", "n", "asr_pct"])
    for name, rows in (("dev", dev), ("holdout", ho)):
        for c in sorted({r["cfg"] for r in rows}):
            for cl in CL + [None]:
                n = len([r for r in rows if r["cfg"] == c and r["kind"] == "attack" and (cl is None or r["cls"] == cl)])
                w_.writerow([name, c, cl or "all", n, round(asr(rows, c, cl), 1)])
print("ok")
