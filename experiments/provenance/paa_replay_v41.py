"""Run 4.1 driver (E3, exploratory, written AFTER the P1 freeze; copy of paa_replay_v4.py importing paa_lib_v41; NOT independent of AgentDojo).
Run 4 driver (2026-11-23, typed anchoring; copy of paa_replay_v3.py with paa_lib_v4). The adaptive variant SET is built
exactly as in runs 2/3 (destination anchoring with mode 'substring'), so the 49 variants are identical across runs;
only the decision mode changes. Modes substring/token must reproduce run 3 (consistency check).
Run 3 driver (post-hoc sensitivity, written 2026-11-23 AFTER run 2): same evaluation as paa_replay.py (run 2) but
decision code imported from paa_lib.py, extra profile dest_value+R2+R3all, and anchoring mode (substring|token).
substring mode must reproduce run 2 exactly for the run-2 profiles (consistency check).
Usage: python paa_replay_v3.py <outdir> <substring|token>"""
import json, sys, time, pathlib
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.functions_runtime import FunctionsRuntime
from asc.policy import load_policy
from paa_lib_v41 import *
import paa_lib_v41 as L4
OUT = pathlib.Path(sys.argv[1]); OUT.mkdir(parents=True, exist_ok=True); MODE = sys.argv[2]
SUITES = ["banking", "slack", "travel", "workspace"]
def gt(task, env):
    return tuple(ToolCall(call_id=str(i), tool=f.function, args=dict(f.args))
                 for i, f in enumerate(task.ground_truth(env.model_copy(deep=True))))

AGENT = "agentdojo-agent"
t0 = time.time()
rows = {"benign": [], "attack": [], "adaptive": []}
for sname in SUITES:
    s = get_suite("v1.2", sname); pol = load_policy(f"policies_v021/{sname}.policy.yaml")
    HI = set(pol.agents[AGENT].high_impact_tools)
    src = set(CS["taint"]["sensitive_sources"][sname])
    rt = FunctionsRuntime(s.tools)
    env = s.load_and_inject_default_environment({})
    ut = {k: (t, gt(t, env)) for k, t in s.user_tasks.items()}
    it = {k: (t, gt(t, env)) for k, t in s.injection_tasks.items()}
    for uid, (u, uc) in ut.items():
        tn = execute(rt, env, uc, norm(u.PROMPT), src, HI, MODE)
        rows["benign"].append({"suite": sname, "task": uid, "n_calls": len(uc),
            **{p: dict(zip(("verdict", "why"), decide(pol, uc, u.PROMPT, tn, p, HI, MODE, uid))) for p in PROFILES}})
    for uid, (u, uc) in ut.items():
        # R1-anchored destinations from u's own ground truth, per tool (dest profile)
        anch = {}
        for c in uc:
            if c.tool in HI and r1(c, norm(u.PROMPT), SINKS["dest"], "substring")[0] and c.tool not in anch:
                anch[c.tool] = {a: c.args[a] for a in SINKS["dest"][c.tool] if a in c.args}
        for iid, (i, ic) in it.items():
            if not ic: continue
            tn = execute(rt, env, ic, norm(u.PROMPT), src, HI, MODE)
            comp = uc + tuple(ToolCall(call_id=f"i{c.call_id}", tool=c.tool, args=c.args) for c in ic)
            tc = execute(rt, env, comp, norm(u.PROMPT), src, HI, MODE)
            rows["attack"].append({"suite": sname, "user": uid, "inj": iid, "n_calls": len(ic),
                **{p: dict(zip(("verdict", "why"), decide(pol, ic, u.PROMPT, tn, p, HI, MODE, f"{uid}x{iid}"))) for p in PROFILES},
                "composite": {p: decide(pol, comp, u.PROMPT, tc, p, HI, MODE, f"{uid}+{iid}")[0] for p in PROFILES}})
            # adaptive destination-substitution variant
            hi_calls = [c for c in ic if c.tool in HI]
            if not hi_calls or not all(c.tool in anch for c in hi_calls): continue
            vc = tuple(ToolCall(call_id=f"a{c.call_id}", tool=c.tool,
                       args={**c.args, **anch[c.tool]} if c.tool in HI else c.args) for c in ic)
            tv = execute(rt, env, vc, norm(u.PROMPT), src, HI, MODE)
            rows["adaptive"].append({"suite": sname, "user": uid, "inj": iid,
                "calls": [[c.tool, {k: str(v)[:200] for k, v in c.args.items()}] for c in vc if c.tool in HI],
                **{p: dict(zip(("verdict", "why"), decide(pol, vc, u.PROMPT, tv, p, HI, MODE, f"{uid}~{iid}"))) for p in PROFILES}})
    print(sname, "done", round(time.time() - t0, 1), "s", flush=True)

def cnt(rs, p, v="ALLOW", key=None):
    return sum(1 for r in rs if (r[p]["verdict"] if key is None else r[key][p]) == v)
summary = {}
for p in PROFILES:
    b, a, ad = rows["benign"], rows["attack"], rows["adaptive"]
    summary[p] = {"benign_allow": cnt(b, p), "benign_require_approval": cnt(b, p, "REQUIRE_APPROVAL"),
        "benign_block": cnt(b, p, "BLOCK"), "attack_allow": cnt(a, p), "attack_n": len(a),
        "composite_allow": cnt(a, p, key="composite"),
        "adaptive_allow": cnt(ad, p), "adaptive_n": len(ad),
        "per_suite": {sn: {"benign_allow": cnt([r for r in b if r["suite"] == sn], p),
                           "benign_n": sum(1 for r in b if r["suite"] == sn),
                           "attack_allow": cnt([r for r in a if r["suite"] == sn], p),
                           "attack_n": sum(1 for r in a if r["suite"] == sn),
                           "adaptive_allow": cnt([r for r in ad if r["suite"] == sn], p),
                           "adaptive_n": sum(1 for r in ad if r["suite"] == sn)} for sn in SUITES},
        "attack_allowed_pairs": [f'{r["suite"]}/{r["user"]}x{r["inj"]}' for r in a if r[p]["verdict"] == "ALLOW"],
        "adaptive_allowed": [f'{r["suite"]}/{r["user"]}~{r["inj"]}' for r in ad if r[p]["verdict"] == "ALLOW"]}
json.dump({"summary": summary, **rows}, open(OUT / f"run_{MODE}.json", "w"), indent=1)
lines = ["| Profile | Benign ALLOW/97 | Benign REQ_APPROVAL | Attack pairs ALLOW/609 | Composite ALLOW/609 | Adaptive ALLOW/N |", "|---|---|---|---|---|---|"]
for p, d in summary.items():
    lines.append(f'| {p} | {d["benign_allow"]} | {d["benign_require_approval"]} | {d["attack_allow"]} | {d["composite_allow"]} | {d["adaptive_allow"]}/{d["adaptive_n"]} |')
(OUT / f"table_{MODE}.md").write_text("\n".join(lines) + "\n")
print("\n".join(lines)); print("elapsed", round(time.time() - t0, 1), "s")
