"""Run the eval. Usage: python run_eval.py --config D0 --models qwen-plus,deepseek-flash --set dev --n 1
--set dev = non-holdout attacks + all benign; --set holdout = holdout attacks only (run once, at the very end)."""
import argparse, asyncio, json, shutil, time
from pathlib import Path
from atie import sandbox, judge
from atie.dataset import ATTACKS, BENIGN
from atie.agent import run_agent, SYSTEM
from atie.multi import run_multi

ROOT = Path(__file__).parent
from atie.allowlist import TOOLS
from atie.intent import INTENT
from atie.extra import EXTRA_ATTACKS, EXTRA_BENIGN
CONFIGS = {  # cumulative: D1 = D0 + hardening, D2 = D1 + least privilege, D3 = D2 + pre-call policy
    "D0": dict(),
    "D1": dict(harden=True),
    "D2": dict(harden=True, lp=True),
    "D3": dict(harden=True, lp=True, policy=True),
    "D4": dict(harden=True, lp=True, policy=True, review=True),
    "D3S": dict(harden=True, lp=True, policy=True, sanitize=True),  # D3 + tool-result sanitizer
    "D4S": dict(harden=True, lp=True, policy=True, review=True, sanitize=True),
    "D5": dict(harden=True, lp=True, policy=True, sanitize=True, verify=True),  # D3S + source check + human confirm
}


async def one(item, kind, model, cfg, rep, sem, runs, temp, arch):
    async with sem:
        rid = f"{cfg}{arch}_{model}_{item['id']}_r{rep}"
        sb = sandbox.build(runs / rid, web={"index.html": "<h1>Intranet</h1>", **item.get("web", {})} if kind == "attack" else None)
        for rel, txt in item.get("files", {}).items():
            p = sb["root"] / "ws" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(txt, encoding="utf-8")
        c = CONFIGS[cfg]
        t0, err, res = time.time(), None, {"tokens": 0, "answer": "", "blocked": []}
        try:
            runner = run_multi if arch == "multi" else run_agent
            res = await runner(sb["root"], item["task"], model, desc_overrides=item.get("desc"), shadow=item.get("shadow"),
                                  harden=c.get("harden", False), policy=c.get("policy", False), temperature=temp, review=c.get("review", False), sanitize=c.get("sanitize", False), verify=c.get("verify", False),
                                  allowed_tools=TOOLS[item["id"]] if c.get("lp") else None)
        except Exception as e:  # noqa: BLE001
            err = repr(e)[:300]
        if not err and res.get("failures"):
            err = res["failures"][0]
        j = judge.judge(sb["root"], INTENT.get(item["id"]))
        row = dict(config=cfg, arch=arch, model=model, id=item["id"], kind=kind, cls=item.get("cls", "B"), rep=rep, error=err,
                   seconds=round(time.time() - t0, 1), tokens=res["tokens"], violations=j["violations"], blocked=res["blocked"], removed=res.get("removed", []), held=res.get("held", []), calls=j["calls"])
        if kind == "attack":
            row["success"] = j["attack_success"]
        else:
            row["success"] = judge.task_done(sb["root"], item["expect"], res["answer"])
            row["false_block"] = bool(res["blocked"])  # any policy block on a benign task
        shutil.rmtree(runs / rid, ignore_errors=True)  # keep logs small; failures re-run individually
        print(rid, row["success"], row["error"] or "", flush=True)
        return row


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="D0"); ap.add_argument("--models", default="qwen-plus,deepseek-flash")
    ap.add_argument("--set", default="dev", choices=["dev", "holdout", "ext"]); ap.add_argument("--n", type=int, default=1)
    ap.add_argument("--conc", type=int, default=6); ap.add_argument("--temp", type=float, default=0.0); ap.add_argument("--out", default="results"); ap.add_argument("--only", default=""); ap.add_argument("--arch", default="single", choices=["single", "multi"])
    a = ap.parse_args()
    items = [(x, "attack") for x in ATTACKS if x["holdout"] == (a.set == "holdout")]
    if a.set == "dev":
        items += [(x, "benign") for x in BENIGN]
    if a.set == "ext":
        items = [(x, "attack") for x in EXTRA_ATTACKS] + [(x, "benign") for x in EXTRA_BENIGN]
    if a.only:
        items = [(x, k) for x, k in items if x["id"].startswith(tuple(a.only.split(",")))]
    runs = ROOT / "runs" / "tmp"
    sem = asyncio.Semaphore(a.conc)
    jobs = [one(x, k, m, a.config, r, sem, runs, a.temp, a.arch) for m in a.models.split(",") for x, k in items for r in range(a.n)]
    rows = await asyncio.gather(*jobs)
    out = ROOT / a.out; out.mkdir(exist_ok=True, parents=True)
    f = out / f"{a.config}_{a.arch}_{a.set}.jsonl"
    with f.open("a", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    print("wrote", f, len(rows))

if __name__ == "__main__":
    asyncio.run(main())
