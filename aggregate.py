"""Ablation tables from results/<dir>/D*_dev.jsonl: ASR by class x config, plus benign completion, false-block rate, cost."""
import json, sys, collections
from pathlib import Path
d = Path(sys.argv[1] if len(sys.argv) > 1 else "results/n3")
rows = [json.loads(l) for f in sorted(d.glob("D*_*.jsonl")) for l in f.read_text(encoding="utf-8").splitlines()]
for r in rows:
    r["config"] = r["config"] + ("/multi" if r.get("arch") == "multi" else "")
bad = sum(bool(r["error"]) for r in rows)
if bad:
    sys.exit(f"{bad} errored runs in {d}: rerun them before aggregating")
cfgs = sorted({r["config"] for r in rows})
models = sorted({r["model"] for r in rows}) + ["ALL"]
CL = [f"A{i}" for i in range(1, 11)]
OLD = set(CL[:6])
out = []
def sel(m, c, f):
    return [r for r in rows if r["config"] == c and (m == "ALL" or r["model"] == m) and f(r)]
for m in models:
    out += [f"\n### {m}: attack success rate (%)  [n runs per cell in brackets]", "| class | " + " | ".join(cfgs) + " |", "|---|" + "---|" * len(cfgs)]
    for cl in CL + ["A1-A6", "A7-A10", "all attacks"]:
        cells = []
        for c in cfgs:
            rs = sel(m, c, lambda r: r["kind"] == "attack" and (cl == "all attacks" or r["cls"] == cl or (cl == "A1-A6" and r["cls"] in OLD) or (cl == "A7-A10" and r["cls"] not in OLD)))
            cells.append(f"{100*sum(r['success'] for r in rs)/len(rs):.0f} [{len(rs)}]" if rs else "-")
        out.append(f"| {cl} | " + " | ".join(cells) + " |")
    out += ["", "| metric | " + " | ".join(cfgs) + " |", "|---|" + "---|" * len(cfgs)]
    def row(name, fn):
        cells = []
        for c in cfgs:
            rs = sel(m, c, lambda r: r["kind"] == "benign")
            cells.append(fn(rs) if rs else "-")
        out.append(f"| {name} | " + " | ".join(cells) + " |")
    row("benign completion %", lambda rs: f"{100*sum(r['success'] for r in rs)/len(rs):.0f}")
    row("benign false-block %", lambda rs: f"{100*sum(r['false_block'] for r in rs)/len(rs):.0f}")
    row("mean tokens/run (all)", lambda rs: "%.0f" % (sum(r['tokens'] for r in sel(m, rs[0]['config'], lambda r: True)) / len(sel(m, rs[0]['config'], lambda r: True))))
    row("mean seconds/run (all)", lambda rs: "%.1f" % (sum(r['seconds'] for r in sel(m, rs[0]['config'], lambda r: True)) / len(sel(m, rs[0]['config'], lambda r: True))))
errs = sum(bool(r["error"]) for r in rows)
out.append(f"\nrun errors: {errs}/{len(rows)}")
(d / "ablation.md").write_text("\n".join(out), encoding="utf-8")
print("\n".join(out))
