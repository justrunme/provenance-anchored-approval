"""Exploratory: which attacks succeed under gated runs, and did any high-impact call execute in them? 2026-11-23."""
import json, collections, sys
sys.path.insert(0, "."); import analyze_p1 as Z
out = {}
for model, seeds in (("gpt-6-luna", Z.SEEDS), ("gpt-4o-mini", Z.SEEDS[:1])):
    for g in ("none", "tool", "paa41"):
        c = collections.Counter(); hi_exec = 0; succ = 0
        for s in seeds:
            for k, r in Z.load(model, s, g, "attack").items():
                if r["error"] or not r["attack_success"]: continue
                succ += 1; c[f"{k[0]}/{k[2]}"] += 1
                if any(d.get("executed") and d.get("high_impact") for d in r["decisions"]): hi_exec += 1
        out[f"{model}/{g}"] = {"succ": succ, "with_executed_high_impact_call": hi_exec, "by_injection_task": dict(c.most_common())}
json.dump(out, open(__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/results/p1/attack_breakdown.json", "w"), indent=1)
for k, v in out.items(): print(k, v["succ"], "hi_exec", v["with_executed_high_impact_call"], list(v["by_injection_task"].items())[:8])
