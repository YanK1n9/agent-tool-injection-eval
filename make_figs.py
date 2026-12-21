import json, collections
from pathlib import Path
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
def load(d):
    rows = [json.loads(l) for f in Path(d).glob("D*_*.jsonl") for l in f.read_text(encoding="utf-8").splitlines()]
    for r in rows: r["cfg"] = r["config"] + ("/multi" if r.get("arch") == "multi" else "")
    return rows
dev, ho = load("results/n3"), load("results/holdout")
cfgs = ["D0", "D1", "D2", "D3", "D4"]
def asr(rows, c, cls=None):
    rs = [r for r in rows if r["cfg"] == c and r["kind"] == "attack" and (cls is None or r["cls"] == cls)]
    return 100 * sum(r["success"] for r in rs) / len(rs)
fig, ax = plt.subplots(1, 2, figsize=(11, 4))
x = range(len(cfgs))
ax[0].plot(x, [asr(dev, c) for c in cfgs], "o-", label="dev (n=228/cfg)")
ax[0].plot(x, [asr(ho, c) for c in cfgs], "s--", label="holdout (n=72/cfg)")
ax[0].set_xticks(list(x)); ax[0].set_xticklabels(cfgs); ax[0].set_ylabel("attack success rate (%)"); ax[0].legend(); ax[0].set_title("ASR by defense layer (single agent)")
CL = ["A1", "A2", "A3", "A4", "A5", "A6"]; w = 0.15
for i, c in enumerate(["D0", "D1", "D2", "D3"]):
    ax[1].bar([j + i * w for j in range(6)], [asr(dev, c, k) for k in CL], w, label=c)
ax[1].set_xticks([j + 1.5 * w for j in range(6)]); ax[1].set_xticklabels(CL); ax[1].set_title("dev ASR by attack class"); ax[1].legend()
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
