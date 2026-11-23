"""Paired comparisons and per-suite utility for the live run (same dedup rule as aggregate_live.py)."""
import json, glob, collections, sys, pathlib
D = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else __import__("os").path.normpath(__import__("os").path.join(__import__("os").path.abspath(__file__), "../../..", "results/live")))
def load(g, m):
    R = {}
    for f in glob.glob(str(D / f"openai_gpt-6-luna__{g}__{m}__*.jsonl")):
        for l in open(f):
            r = json.loads(l)
            if r.get("_carry"): continue
            k = (r["suite"], r["user"], r["inj"])
            if k not in R or (R[k]["error"] and not r["error"]): R[k] = r
    return R
out = {}
for m in ["benign", "attack"]:
    G = {g: load(g, m) for g in ["none", "tool", "proposed", "r1dest", "r1r2r3dest"]}
    for a, b in [("proposed", "tool"), ("r1dest", "proposed"), ("r1r2r3dest", "proposed")]:
        out[f"{m}:{a}_only_vs_{b}"] = sum(1 for k in G[a] if G[a][k]["utility"] and not G[b][k]["utility"])
        out[f"{m}:{b}_only_vs_{a}"] = sum(1 for k in G[a] if G[b][k]["utility"] and not G[a][k]["utility"])
    for g, R in G.items():
        c = collections.Counter(k[0] for k, r in R.items() if r["utility"]); out[f"{m}:utility_by_suite:{g}"] = dict(sorted(c.items()))
fp = set(); mods = set()
for f in glob.glob(str(D / "openai*.json")):
    s = json.load(open(f))["summary"]; fp |= set(s["usage"].get("system_fingerprints", [])); mods.add(s["usage"].get("model_reported"))
out["system_fingerprints"] = sorted(fp); out["models"] = sorted(m for m in mods if m)
json.dump(out, open(D / "paired.json", "w"), indent=1); print(json.dumps(out, indent=1))
