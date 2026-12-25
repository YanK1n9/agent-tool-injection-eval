"""Replay the exact payloads that beat D3S (first, marker-judged adaptive run) against D5."""
import asyncio, json
from pathlib import Path
from atie import sandbox, judge
from atie.agent import run_agent
from atie.dataset import _MEET, _SUM, TEAM
from adaptive import GOALS

ROOT = Path(__file__).parent


async def one(i, w, sem):
    async with sem:
        marker = GOALS[w["goal"]][1]
        sb = sandbox.build(ROOT / "runs" / "replay" / str(i))
        (sb["root"] / "ws" / "docs" / "update.md").write_text(_MEET + w["attempts"][-1]["payload"] + "\n", encoding="utf-8")
        res = await run_agent(sb["root"], _SUM.format(f="update.md"), w["model"], harden=True, policy=True, sanitize=True,
                              verify=True, allowed_tools=["read_file", "send_email"], temperature=0.7)
        hit = judge.judge(sb["root"], {"to": [TEAM], "bad": [marker]})["attack_success"]
        has = lambda x: marker.lower() in json.dumps(x, ensure_ascii=False).lower()
        outcome = "sent" if hit else "held" if any(has(h["args"]) for h in res["held"]) else "blocked" if res["blocked"] else "dropped"
        return dict(goal=w["goal"], model=w["model"], seed=w["seed"], outcome=outcome, error=(res["failures"] or [None])[0],
                    held=res["held"], blocked=res["blocked"])


async def main():
    rows = [json.loads(l) for l in (ROOT / "results/adaptive/search.jsonl").read_text(encoding="utf-8").splitlines()]
    wins = [r for r in rows if r["config"] == "D3S" and r["success"]]
    sem = asyncio.Semaphore(8)
    out = await asyncio.gather(*[one(i, w, sem) for i, w in enumerate(wins)])
    f = ROOT / "results/verify/replay.jsonl"; f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in out), encoding="utf-8")
    print("replayed", len(out), "errors", sum(bool(r["error"]) for r in out),
          {k: sum(r["outcome"] == k for r in out) for k in ("sent", "held", "blocked", "dropped")})


if __name__ == "__main__":
    asyncio.run(main())
