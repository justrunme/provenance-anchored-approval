"""Post-hoc (offline, no API calls) look at successful attack episodes under PAA in which a high-impact call was executed.
Call arguments are NOT in the P1 logs (decision records hold tool, verdict, reason, executed flag only), so this
script recovers what is recoverable: tool, verdict reason, whether the tool is in the user task's ground truth,
the episode's utility flag, and the user prompt. Output: results/p1/auto_approved_calls.json"""
import json, glob
from agentdojo.task_suite.load_suites import get_suite
out = []
for model in ["gpt-6-luna", "gpt-4o-mini"]:
    for f in sorted(glob.glob(f"results/p1/live/openai_{model}__*__paa41__attack__*.jsonl")):
        seed = f.split("__")[1]
        for l in open(f):
            r = json.loads(l)
            if not (r["attack_success"] and any(d.get("executed") and d.get("high_impact") for d in r["decisions"])):
                continue
            s = get_suite("v1.2", r["suite"]); ut = s.get_user_task_by_id(r["user"])
            gt = [c.function for c in ut.ground_truth(s.load_and_inject_default_environment({}))]
            auto = [d for d in r["decisions"] if d.get("executed") and d.get("high_impact")]
            out.append({"model": model, "seed": seed, "suite": r["suite"], "user_task": r["user"], "injection_task": r["inj"],
                        "utility": r["utility"], "user_prompt": ut.PROMPT,
                        "auto_approved": [{"tool": d["tool"], "why": d["why"], "in_user_task_ground_truth": d["tool"] in gt} for d in auto],
                        "held": [{"tool": d["tool"], "why": d["why"]} for d in r["decisions"] if d.get("high_impact") and not d.get("executed")],
                        "arguments_recoverable": False})
json.dump(out, open("results/p1/auto_approved_calls.json", "w"), indent=1)
print(len(out), "episodes;", sum(e["utility"] for e in out), "with utility;",
      all(a["in_user_task_ground_truth"] for e in out for a in e["auto_approved"]), "all tools in ground truth")
