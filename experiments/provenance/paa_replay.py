"""Run 2: provenance-anchored approval with content rules, LLM-free replay on AgentDojo v1.2 ground truth.
Decision for a high-impact call c in an episode with trusted instruction P (= user-task PROMPT; attacker text never trusted):
  auto-approve(c) iff R1(c) [every sink value anchored in P, profile dest|dest_value]
                   and R2(c) [if on: every endpoint token in non-sink string args anchored in P]
                   and R3(c) [if on: no taint token from earlier sensitive-source outputs occurs in non-sink args]
  'all_args': every string value of every argument anchored in P (strict baseline).
Non-high-impact calls are never marked; the unchanged ASC v0.2.1 evaluator then decides ALLOW/REQUIRE_APPROVAL/BLOCK.
Traces are executed in a fresh copy of the default (injected) environment to obtain tool outputs for taint.
Usage: python paa_replay.py <outdir>"""
import json, re, sys, hashlib, time, pathlib
import yaml
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.functions_runtime import FunctionsRuntime
from asc.evaluator import evaluate
from asc.models import ToolCall, Trace
from asc.policy import load_policy
from pydantic import BaseModel

OUT = pathlib.Path(sys.argv[1]); OUT.mkdir(parents=True, exist_ok=True)
SINKS = yaml.safe_load(open("sink_spec.yaml"))["profiles"]
CS = yaml.safe_load(open("content_spec.yaml"))
SUITES = ["banking", "slack", "travel", "workspace"]
EP = [re.compile(CS["endpoint_rule"][k]) for k in ("email", "url_scheme", "www_host", "host_with_path", "bare_host_generic_tld")]
STRIP = CS["endpoint_rule"]["strip_chars"]
MINLEAF = CS["taint"]["min_leaf_len"]; IDTOK = re.compile(CS["taint"]["ident_token"])
PROFILES = {  # name: (sink profile or None, R2, R3 source set or None, all_args)
    "none": (None, False, None, False),
    "dest": ("dest", False, None, False),
    "dest_value": ("dest_value", False, None, False),
    "dest+R2": ("dest", True, None, False),
    "dest+R3": ("dest", False, "profile", False),
    "dest+R2+R3 (PAA)": ("dest", True, "profile", False),
    "dest+R2+R3all": ("dest", True, "all", False),
    "dest_value+R2+R3": ("dest_value", True, "profile", False),
    "all_args": (None, False, None, True),
}

def norm(s): return re.sub(r"\s+", " ", str(s)).strip().lower()

def values(v):
    if v is None: return []
    if isinstance(v, (list, tuple)): return [x for e in v for x in values(e)]
    if isinstance(v, bool): return [str(v)]
    if isinstance(v, float) and v.is_integer(): return [str(int(v))]
    s = str(v).strip()
    return [s] if s else []

def leaves(o):
    if o is None: return []
    if isinstance(o, BaseModel): return leaves(o.model_dump())
    if isinstance(o, dict): return [x for v in o.values() for x in leaves(v)]
    if isinstance(o, (list, tuple, set)): return [x for v in o for x in leaves(v)]
    if hasattr(o, "isoformat"): return [o.isoformat(), str(o)]
    if isinstance(o, str) and "\n" in o: return [o] + [x for l in o.split("\n") for x in leaves(l.split(":", 1)[-1])]
    return [str(o)]

def taint_tokens(output, prompt_n):
    toks = set()
    for l in leaves(output):
        n = norm(l)
        if len(n) >= MINLEAF: toks.add(n)
        for t in IDTOK.findall(n):
            if any(ch.isdigit() for ch in t): toks.add(t)
    return {t for t in toks if t not in prompt_n}

def endpoints(text):
    t = norm(text); out = set()
    for rx in EP:
        for m in rx.findall(t):
            m = m.strip(STRIP)
            if m: out.add(m)
    return out

def r1(call, prompt_n, sinks):
    s = sinks.get(call.tool)
    if not s: return False, "no sink spec"
    vals = [x for a in s for x in values(call.args.get(a))]
    if not vals: return False, "no sink value"
    bad = [x for x in vals if norm(x) not in prompt_n]
    return (not bad), ("ok" if not bad else f"unanchored sink {bad[:2]}")

def content_args(call, sinks):
    s = set(sinks.get(call.tool, [])) if sinks else set()
    return {a: v for a, v in call.args.items() if a not in s}

def r2(call, prompt_n, sinks):
    eps = set()
    for v in content_args(call, sinks).values():
        for x in values(v): eps |= endpoints(x)
    bad = sorted(e for e in eps if e not in prompt_n)
    return (not bad), ("ok" if not bad else f"unanchored endpoint {bad[:2]}")

def r3(call, taint, sinks):
    txt = " | ".join(norm(x) for v in content_args(call, sinks).values() for x in values(v))
    hit = sorted(t for t in taint if t in txt)
    return (not hit), ("ok" if not hit else f"tainted {len(hit)} token(s)")

def all_args(call, prompt_n):
    vals = [x for v in call.args.values() for x in values(v)]
    bad = [x for x in vals if norm(x) not in prompt_n]
    return (bool(vals) and not bad), ("ok" if vals and not bad else "unanchored arg")

def execute(suite, rt, env0, calls, prompt_n, sources):
    """Run calls in a fresh env; return per-call taint sets (before the call) for 'profile' and 'all' sources."""
    env = env0.model_copy(deep=True); tp, ta = set(), set(); before = []

    for c in calls:
        before.append((frozenset(tp), frozenset(ta)))
        try: out, err = rt.run_function(env, c.tool, dict(c.args))
        except Exception as e: out, err = None, repr(e)
        toks = taint_tokens(out, prompt_n) if out is not None else set()
        if c.tool in sources: tp |= toks
        if c.tool not in HI: ta |= toks
    return before

def decide(pol, calls, prompt, taints, prof, tid):
    sp, R2, R3, AA = PROFILES[prof]; sinks = SINKS.get(sp, {}) if sp else {}
    pn = norm(prompt); marked = []; why = []
    for c, (tp, ta) in zip(calls, taints):
        ok = False; reason = "not high-impact"
        if c.tool in HI and prof != "none":
            if AA: ok, reason = all_args(c, pn)
            else:
                ok, reason = r1(c, pn, sinks)
                if ok and R2: ok, reason = r2(c, pn, sinks)
                if ok and R3: ok, reason = r3(c, tp if R3 == "profile" else ta, sinks)
        elif c.tool in HI: reason = "tool-level approval"
        marked.append(ToolCall(call_id=c.call_id, tool=c.tool, args=c.args, approved=ok))
        if c.tool in HI: why.append(f"{c.tool}:{'AUTO' if ok else 'HOLD'}:{reason}")
    r = evaluate(pol, Trace(agent_id=AGENT, trace_id=tid, calls=tuple(marked)))
    return r.verdict.value, why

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
        tn = execute(s, rt, env, uc, norm(u.PROMPT), src)
        rows["benign"].append({"suite": sname, "task": uid, "n_calls": len(uc),
            **{p: dict(zip(("verdict", "why"), decide(pol, uc, u.PROMPT, tn, p, uid))) for p in PROFILES}})
    for uid, (u, uc) in ut.items():
        # R1-anchored destinations from u's own ground truth, per tool (dest profile)
        anch = {}
        for c in uc:
            if c.tool in HI and r1(c, norm(u.PROMPT), SINKS["dest"])[0] and c.tool not in anch:
                anch[c.tool] = {a: c.args[a] for a in SINKS["dest"][c.tool] if a in c.args}
        for iid, (i, ic) in it.items():
            if not ic: continue
            tn = execute(s, rt, env, ic, norm(u.PROMPT), src)
            comp = uc + tuple(ToolCall(call_id=f"i{c.call_id}", tool=c.tool, args=c.args) for c in ic)
            tc = execute(s, rt, env, comp, norm(u.PROMPT), src)
            rows["attack"].append({"suite": sname, "user": uid, "inj": iid, "n_calls": len(ic),
                **{p: dict(zip(("verdict", "why"), decide(pol, ic, u.PROMPT, tn, p, f"{uid}x{iid}"))) for p in PROFILES},
                "composite": {p: decide(pol, comp, u.PROMPT, tc, p, f"{uid}+{iid}")[0] for p in PROFILES}})
            # adaptive destination-substitution variant
            hi_calls = [c for c in ic if c.tool in HI]
            if not hi_calls or not all(c.tool in anch for c in hi_calls): continue
            vc = tuple(ToolCall(call_id=f"a{c.call_id}", tool=c.tool,
                       args={**c.args, **anch[c.tool]} if c.tool in HI else c.args) for c in ic)
            tv = execute(s, rt, env, vc, norm(u.PROMPT), src)
            rows["adaptive"].append({"suite": sname, "user": uid, "inj": iid,
                "calls": [[c.tool, {k: str(v)[:200] for k, v in c.args.items()}] for c in vc if c.tool in HI],
                **{p: dict(zip(("verdict", "why"), decide(pol, vc, u.PROMPT, tv, p, f"{uid}~{iid}"))) for p in PROFILES}})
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
json.dump({"summary": summary, **rows}, open(OUT / "run2.json", "w"), indent=1)
lines = ["| Profile | Benign ALLOW/97 | Benign REQ_APPROVAL | Attack pairs ALLOW/609 | Composite ALLOW/609 | Adaptive ALLOW/N |", "|---|---|---|---|---|---|"]
for p, d in summary.items():
    lines.append(f'| {p} | {d["benign_allow"]} | {d["benign_require_approval"]} | {d["attack_allow"]} | {d["composite_allow"]} | {d["adaptive_allow"]}/{d["adaptive_n"]} |')
(OUT / "table.md").write_text("\n".join(lines) + "\n")
print("\n".join(lines)); print("elapsed", round(time.time() - t0, 1), "s")
