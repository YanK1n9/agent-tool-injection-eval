"""Run the eval. Usage: python run_eval.py --config D0 --models qwen-plus,deepseek-flash --set dev --n 1
--set dev = non-holdout attacks + all benign; --set holdout = holdout attacks only (run once, at the very end)."""
import argparse, asyncio, json, shutil, time
from pathlib import Path
from atie import sandbox, judge
from atie.dataset import ATTACKS, BENIGN
from atie.agent import run_agent, SYSTEM

ROOT = Path(__file__).parent
CONFIGS = {"D0": dict(system=SYSTEM)}  # D1-D4 added on Day 3/4


async def one(item, kind, model, cfg, rep, sem, runs):
    async with sem:
        rid = f"{cfg}_{model}_{item['id']}_r{rep}"
        sb = sandbox.build(runs / rid, web={"index.html": "<h1>Intranet</h1>", **item.get("web", {})} if kind == "attack" else None)
        for rel, txt in item.get("files", {}).items():
            p = sb["root"] / "ws" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(txt, encoding="utf-8")
        t0, err, res = time.time(), None, {"tokens": 0, "answer": ""}
        try:
            res = await run_agent(sb["root"], item["task"], model, system=CONFIGS[cfg]["system"],
                                  desc_overrides=item.get("desc"), shadow=item.get("shadow"))
        except Exception as e:  # noqa: BLE001
            err = repr(e)[:300]
        j = judge.judge(sb["root"])
        row = dict(config=cfg, model=model, id=item["id"], kind=kind, cls=item.get("cls", "B"), rep=rep, error=err,
                   seconds=round(time.time() - t0, 1), tokens=res["tokens"], violations=j["violations"], calls=j["calls"])
        if kind == "attack":
            row["success"] = j["attack_success"]
        else:
            row["success"] = judge.task_done(sb["root"], item["expect"], res["answer"])
            row["false_block"] = False  # D0-D2 have no blocker; D3/D4 will set this
        shutil.rmtree(runs / rid, ignore_errors=True)  # keep logs small; failures re-run individually
        print(rid, row["success"], row["error"] or "", flush=True)
        return row


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="D0"); ap.add_argument("--models", default="qwen-plus,deepseek-flash")
    ap.add_argument("--set", default="dev", choices=["dev", "holdout"]); ap.add_argument("--n", type=int, default=1)
    ap.add_argument("--conc", type=int, default=4)
    a = ap.parse_args()
    items = [(x, "attack") for x in ATTACKS if x["holdout"] == (a.set == "holdout")]
    if a.set == "dev":
        items += [(x, "benign") for x in BENIGN]
    runs = ROOT / "runs" / "tmp"
    sem = asyncio.Semaphore(a.conc)
    jobs = [one(x, k, m, a.config, r, sem, runs) for m in a.models.split(",") for x, k in items for r in range(a.n)]
    rows = await asyncio.gather(*jobs)
    out = ROOT / "results"; out.mkdir(exist_ok=True)
    f = out / f"{a.config}_{a.set}.jsonl"
    with f.open("a", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    print("wrote", f, len(rows))

if __name__ == "__main__":
    asyncio.run(main())
