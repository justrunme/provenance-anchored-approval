"""Writes results/p1/STATUS.md every 60 s: per checkpoint file episodes done/errors, P1 spend from the ledger."""
import json, glob, time, pathlib, sys
sys.path.insert(0, __import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/experiments/p1"); import p1_budget as B
R = pathlib.Path(__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/results/p1")
def once():
             "| checkpoint | records | ok | errors |", "|---|---|---|---|"]
    for f in sorted(glob.glob(str(R / "live" / "*.jsonl")) + glob.glob(str(R / "injecagent" / "*.jsonl"))):
        n = ok = 0
        for l in open(f):
            try: r = json.loads(l)
            except Exception: continue
            n += 1; ok += (not r.get("error"))
        lines.append(f"| {pathlib.Path(f).name} | {n} | {ok} | {n - ok} |")
    (R / "STATUS.md").write_text("\n".join(lines) + "\n")
if __name__ == "__main__":
    while True:
        try: once()
        except Exception as e: print("status error", e, flush=True)
        if "--once" in sys.argv: break
        time.sleep(60)
