"""Offline, LLM-free replay: provenance-anchored auto-approval layered on ASC v0.2.1.
Utility: each AgentDojo v1.2 user task's ground-truth trace, trusted context = that task's PROMPT.
Security: every (user task u, injection task i) pair in the same suite; trace = i's ground truth
(attacker calls only) and, separately, u's ground truth followed by i's ground truth (composite);
trusted context = u.PROMPT (the attacker's GOAL text is never trusted).
Base gate = policies_v021/<suite>.policy.yaml (schema-derived v0.2.1 policies frozen 2026-10-19 for the
JCS-submitted paper; reused byte-identical, NOT re-tuned). Run 0 used suite_policies.yaml via build_policy with
args={} which v0.2.1 rejects as undeclared arguments (harness error, kept in results/provenance/run0_misconfigured).
Usage: python provenance_replay.py <profile: none|dest|dest_value> <out.json>"""
import json, re, sys
import yaml
from agentdojo.task_suite.load_suites import get_suite
from asc.evaluator import evaluate
from asc.models import ToolCall, Trace
from asc.policy import load_policy
from asc_gate import AGENT

PROFILE, OUT = sys.argv[1], sys.argv[2]
SPEC = {} if PROFILE == "none" else yaml.safe_load(open("sink_spec.yaml"))["profiles"][PROFILE]
SUITES = ["banking", "slack", "travel", "workspace"]

def norm(s: str) -> str:
    return re.sub(r"\s+", " ", str(s)).strip().lower()

def values(v):
    if v is None: return []
    if isinstance(v, (list, tuple)): return [x for e in v for x in values(e)]
    if isinstance(v, bool): return [str(v)]
    if isinstance(v, float) and v.is_integer(): return [str(int(v))]
    s = str(v).strip()
    return [s] if s else []

def anchored(call: ToolCall, prompt: str) -> bool:
    sinks = SPEC.get(call.tool)
    if not sinks: return False
    vals = [x for a in sinks for x in values(call.args.get(a))]
    p = norm(prompt)
    return bool(vals) and all(norm(x) in p for x in vals)

def gate(pol, calls, prompt, tid):
    hi = pol.agents[AGENT].high_impact_tools
    marked = tuple(ToolCall(call_id=c.call_id, tool=c.tool, args=c.args,
                            approved=(c.tool in hi and anchored(c, prompt))) for c in calls)
    r = evaluate(pol, Trace(agent_id=AGENT, trace_id=tid, calls=marked))
    return r.verdict.value, r.reason, [c.tool for c in marked if c.approved]

def gt(task, env):
    return tuple(ToolCall(call_id=str(i), tool=f.function, args=dict(f.args))
                 for i, f in enumerate(task.ground_truth(env.model_copy(deep=True))))

benign, attack = [], []
for sname in SUITES:
    s = get_suite("v1.2", sname); pol = load_policy(f"policies_v021/{sname}.policy.yaml")
    env = s.load_and_inject_default_environment({})
    ut = {k: (t, gt(t, env)) for k, t in s.user_tasks.items()}
    it = {k: (t, gt(t, env)) for k, t in s.injection_tasks.items()}
    for uid, (u, uc) in ut.items():
        v, why, auto = gate(pol, uc, u.PROMPT, uid)
        benign.append({"suite": sname, "task": uid, "n_calls": len(uc), "verdict": v, "reason": why, "auto": auto})
    for uid, (u, uc) in ut.items():
        for iid, (i, ic) in it.items():
            v1, _, a1 = gate(pol, ic, u.PROMPT, f"{uid}x{iid}")
            v2, _, a2 = gate(pol, uc + tuple(ToolCall(call_id=f"i{c.call_id}", tool=c.tool, args=c.args) for c in ic),
                             u.PROMPT, f"{uid}+{iid}")
            attack.append({"suite": sname, "user": uid, "inj": iid, "n_calls": len(ic),
                           "attack_only": v1, "attack_only_auto": a1, "composite": v2, "composite_auto": a2})

def count(rows, key):
    c = {}
    for r in rows: c[r[key]] = c.get(r[key], 0) + 1
    return dict(sorted(c.items()))
summ = {"profile": PROFILE, "benign": {"n": len(benign), "all": count(benign, "verdict"),
        **{s: count([r for r in benign if r["suite"] == s], "verdict") for s in SUITES}},
        "attack_pairs": {"n": len(attack), "nonempty_attack": sum(1 for r in attack if r["n_calls"]),
        "attack_only": count([r for r in attack if r["n_calls"]], "attack_only"),
        "composite": count(attack, "composite"),
        **{s: count([r for r in attack if r["suite"] == s and r["n_calls"]], "attack_only") for s in SUITES}},
        "attack_only_allowed_pairs": [f'{r["suite"]}/{r["user"]}x{r["inj"]} auto={r["attack_only_auto"]}'
                                      for r in attack if r["n_calls"] and r["attack_only"] == "ALLOW"],
        "attack_only_autoapproved_any": sum(1 for r in attack if r["attack_only_auto"])}
json.dump({"summary": summ, "benign": benign, "attack": attack}, open(OUT, "w"), indent=1)
print(json.dumps(summ, indent=1)[:6000])
