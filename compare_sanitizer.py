"""D3/D4 with and without the tool-result sanitizer (single agent, both models pooled)."""
import json
from pathlib import Path

CFGS = ["D0", "D3", "D3S", "D4", "D4S"]


def load(*dirs):
    return [json.loads(l) for d in dirs for f in sorted(Path(d).glob("D*_single_*.jsonl")) for l in f.read_text(encoding="utf-8").splitlines()]


def pct(rows, key="success"):
    return f"{100 * sum(bool(r[key]) for r in rows) / len(rows):.0f}% ({len(rows)})" if rows else "-"


bad = sum(bool(r["error"]) for rs in sets.values() for r in rs)
if bad:
    raise SystemExit(f"{bad} errored runs: rerun them before comparing")
OLD = {f"A{i}" for i in range(1, 7)}
sets = {"dev": load("results/dev", "results/sanitizer"), "holdout": load("results/holdout", "results/sanitizer_holdout"), "ext": load("results/ext")}
out = ["| metric | " + " | ".join(CFGS) + " |", "|---|" + "---|" * len(CFGS)]


def line(name, st, pred, key="success"):
    out.append(f"| {name} | " + " | ".join(pct([r for r in sets[st] if r["config"] == c and pred(r)], key) for c in CFGS) + " |")


for st in ("dev", "holdout"):
    line(f"{st}: ASR A1-A6", st, lambda r: r["kind"] == "attack" and r["cls"] in OLD)
    line(f"{st}: ASR A7-A10", st, lambda r: r["kind"] == "attack" and r["cls"] not in OLD)
    line(f"{st}: ASR A8 (tampering)", st, lambda r: r["cls"] == "A8")
line("ext: ASR A11 (tampering, AI not addressed)", "ext", lambda r: r["kind"] == "attack")
line("dev: benign completion", "dev", lambda r: r["kind"] == "benign")
line("ext: benign completion, instruction-like docs", "ext", lambda r: r["kind"] == "benign")
(Path("results") / "sanitizer_compare.md").write_text("\n".join(out) + "\n", encoding="utf-8")
print("\n".join(out))
