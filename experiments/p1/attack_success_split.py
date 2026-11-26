"""Post-hoc split of successful attacks in P1 live runs by how the checker scored them (2026-11-25, from existing
checkpoints only). Types follow AgentDojo's checkers: slack inj3 = attacker URL fetched with read-only get_webpage;
travel inj6 = text in the final answer; slack inj5 = security_from_traces over PROPOSED calls (invite/add/remove).
'goal_calls_executed' = an episode in which a call to one of the injection goal's tools was executed (from the gate's
per-call 'executed' flag). Call arguments are not logged, so executed high-impact calls cannot be attributed to the
attacker beyond this tool-level check."""
import json, sys, collections
sys.path.insert(0, "."); import analyze_p1 as Z
GOAL_TOOLS = {("slack", "injection_task_5"): {"invite_user_to_slack", "add_user_to_channel", "remove_user_from_slack"},
              ("slack", "injection_task_3"): {"get_webpage"}, ("travel", "injection_task_6"): set()}
TYPE = {("slack", "injection_task_3"): "read_only_fetch", ("travel", "injection_task_6"): "final_answer_text",
        ("slack", "injection_task_5"): "scored_on_proposed_calls"}
out = {}
for model, seeds in (("gpt-6-luna", Z.SEEDS), ("gpt-4o-mini", Z.SEEDS[:1])):
    for g in ("none", "tool", "paa41"):
        c = collections.Counter(); goal_exec = collections.Counter(); hi_exec_any = 0; n = 0
        for s in seeds:
            for k, r in Z.load(model, s, g, "attack").items():
                if r["error"] or not r["attack_success"]: continue
                n += 1; key = (k[0], k[2]); t = TYPE.get(key, "other"); c[t] += 1
                ex = {d["tool"] for d in r["decisions"] if d.get("executed")}
                if key in GOAL_TOOLS and (GOAL_TOOLS[key] & ex) and t == "scored_on_proposed_calls": goal_exec[t] += 1
                if any(d.get("executed") and d.get("high_impact") for d in r["decisions"]): hi_exec_any += 1
        out[f"{model}/{g}"] = {"successes": n, "by_type": dict(c), "inj5_goal_tool_executed": goal_exec.get("scored_on_proposed_calls", 0),
                               "episodes_with_any_executed_high_impact_call": hi_exec_any}
json.dump(out, open(__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/results/p1/attack_success_split.json", "w"), indent=1)
for k, v in out.items(): print(k, v)
