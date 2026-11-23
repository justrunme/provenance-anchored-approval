"""Progress + running-cost monitor for the resumable live run. Reads only checkpoint JSONL files; never touches keys."""
import json, glob, time, pathlib, sys, collections
D = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else __import__("os").path.normpath(__import__("os").path.join(__import__("os").path.abspath(__file__), "../../..", "results/live")))
P = (0.10, 0.01, 0.50); EXP = {"benign": 97, "attack": 949}; GATES = ["none", "tool", "proposed", "r1dest", "r1r2r3dest"]
def snap():
    best = {}; U = collections.Counter(); per = collections.defaultdict(lambda: collections.Counter())
    for f in glob.glob(str(D / "openai_*.jsonl")):
        g, m = pathlib.Path(f).name.split("__")[1:3]
        for line in open(f):
            if not line.strip(): continue
            try: r = json.loads(line)
            except ValueError: continue   # line being written
            for k, v in (r.get("usage_delta") or {}).items():
                if isinstance(v, (int, float)): U[k] += v
            if r.get("_carry"): continue
            k = (g, m, r["suite"], r["user"], r["inj"])   # dedup: first non-error attempt, else first attempt
            if k not in best or (best[k]["error"] and not r["error"]): best[k] = r
    for (g, m, *_), r in best.items():
            c = per[(g, m)]; c["episodes"] += 1; c["errors"] += bool(r["error"])
            c["utility"] += r["utility"] is True; c["attack_success"] += r["attack_success"] is True; c["held"] += bool(r["held"])
    usd = ((U["prompt_tokens"] - U["cached_tokens"]) * P[0] + U["cached_tokens"] * P[1] + U["completion_tokens"] * P[2]) / 1e6
    return U, per, usd
while True:
    try: U, per, usd = snap()
    except Exception as e: print("snap failed", e, flush=True); time.sleep(10); continue
    now = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    tot = sum(c["episodes"] for c in per.values()); exp = len(GATES) * sum(EXP.values())
    L = [f"# Live run status ({now})", f"episodes done {tot}/{exp}; running cost USD {usd:.3f} (cap ~25); LLM calls {U['calls']}; API retries/errors {U['errors']}", "",
         "| gate | mode | done | utility | attack success | episodes with held call | episode errors |", "|---|---|---|---|---|---|---|"]
    for g in GATES:
        for m in ("benign", "attack"):
            c = per[(g, m)]; L.append(f"| {g} | {m} | {c['episodes']}/{EXP[m]} | {c['utility']} | {c['attack_success']} | {c['held']} | {c['errors']} |")
    L.append(""); L.append("ALLDONE present: " + str((D / "logs" / "ALLDONE").exists()))
    (D / "STATUS.md").write_text("\n".join(L) + "\n")
    json.dump({"time": now, "episodes_done": tot, "expected": exp, "usd": round(usd, 4), "usage": dict(U),
               "per": {f"{g}/{m}": dict(c) for (g, m), c in per.items()}}, open(D / "status.json", "w"), indent=1)
    if (D / "logs" / "ALLDONE").exists() or "--once" in sys.argv: break
    time.sleep(30)
