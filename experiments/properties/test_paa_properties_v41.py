"""RUN 4.1 VERSION (copy of test_paa_properties_v4.py using paa_lib_v41) (2026-11-23, supersedes test_paa_properties.py, which is kept unchanged for history): uses
paa_lib_v4 and adds anchor mode 'typed'. P7 FIXED: the old test always inserted a space before the extension, so it could not
exercise the token-mode prefix-extension counterexample (P='send it to bob', P'='send it to bobby'). P7 now checks the
provable statement of Prop. 2': substring mode for ANY superstring a+P+b (raw concatenation, no forced space);
token/typed modes for whitespace-joined extension a+' '+P+' '+b. Raw-concatenation non-monotonicity of token/typed
mode is a documented scope limit (test_p7_scope_counterexample).
Property-based checks of the PAA layer on top of ASC v0.2.1 (no LLM). Written 2026-11-23.
Traces are random sequences drawn from the pooled AgentDojo v1.2 ground-truth calls (user + injection tasks) of a
random suite; with prob. 1/2 a high-impact call's sink arguments are rewritten to a token taken from the trusted
instruction (to reach the auto-approval branch). Trusted instruction = a random user-task prompt (+ optional random
extra text). Taint is obtained by executing the trace in the suite's default environment.
P5 sandwich:   rank(V_none) >= rank(V_prof) >= rank(V_allhi) where V_allhi marks every high-impact call approved.
P6 BLOCK invariance: V_prof == BLOCK  <=>  V_none == BLOCK (the layer never creates or removes a BLOCK).
P7 trust monotonicity: extending the trusted instruction never makes a verdict stricter, equivalently shrinking
   trusted context never makes it more permissive.
P8 rule monotonicity: for a FIXED sink specification, adding a content rule never makes a verdict more permissive
   (dest+R2, dest+R3, PAA >= dest; dest+R2+R3all >= PAA; dest_value+R2+R3 >= dest_value; dest_value+R2+R3all >=
   dest_value+R2+R3). Comparisons ACROSS sink specifications are NOT monotone and are only counted, not asserted:
   attempt 1 (unconditional dest_value+R2+R3 >= PAA) was falsified by update_password, listed only in dest_value;
   attempt 2 (same, restricted to tools listed in both) was falsified by update_scheduled_transaction supplying only
   'amount' (no destination value -> held by dest, but anchored value -> approved by dest_value). Logs kept in
   results/properties_paa/pytest_N2000_attempt{1,2}_*.txt."""
import os, sys, json, random
sys.path.insert(0, __import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/experiments/provenance")
os.chdir(__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/experiments/provenance")
import pytest
from hypothesis import given, settings, HealthCheck, strategies as st
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.functions_runtime import FunctionsRuntime
from asc.evaluator import evaluate
from asc.models import ToolCall, Trace
from asc.policy import load_policy
import paa_lib_v41 as L

N = int(os.environ.get("N_EXAMPLES", "500"))
SET = settings(max_examples=N, derandomize=True, deadline=None, suppress_health_check=list(HealthCheck))
RANK = {"ALLOW": 0, "REQUIRE_APPROVAL": 1, "BLOCK": 2}
CTX = {}
for sn in ["banking", "slack", "travel", "workspace"]:
    s = get_suite("v1.2", sn); env = s.load_and_inject_default_environment({})
    pol = load_policy(f"policies_v021/{sn}.policy.yaml"); hi = set(pol.agents[L.AGENT].high_impact_tools)
    pool = []
    for t in list(s.user_tasks.values()) + list(s.injection_tasks.values()):
        pool += [ToolCall(call_id="x", tool=f.function, args=dict(f.args)) for f in t.ground_truth(env.model_copy(deep=True))]
    CTX[sn] = dict(env=env, pol=pol, hi=hi, rt=FunctionsRuntime(s.tools), pool=pool,
                   src=set(L.CS["taint"]["sensitive_sources"][sn]), prompts=[u.PROMPT for u in s.user_tasks.values()])
COV = {}

@st.composite
def case(draw):
    sn = draw(st.sampled_from(sorted(CTX))); c = CTX[sn]
    prompt = draw(st.sampled_from(c["prompts"]))
    words = L.norm(prompt).split()
    calls = []
    for i in range(draw(st.integers(1, 5))):
        k = draw(st.sampled_from(c["pool"]))
        args = dict(k.args)
        spec = L.SINKS["dest_value"].get(k.tool, [])
        if k.tool in c["hi"] and spec and draw(st.booleans()):
            nums = sorted(L.typed_tokens(L.norm(prompt))[0])
            for a in spec:
                if a in args:
                    if a in L.AMOUNT_ARGS.get(k.tool, ()) and nums and draw(st.booleans()): args[a] = float(draw(st.sampled_from(nums)))
                    else: args[a] = draw(st.sampled_from(words))
        calls.append(ToolCall(call_id=str(i), tool=k.tool, args=args))
    extra = draw(st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789@. ", max_size=30)) if draw(st.booleans()) else \
            " ".join(draw(st.lists(st.sampled_from(c["prompts"]), max_size=1)))
    pre = draw(st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789@. ", max_size=12))
    mode = draw(st.sampled_from(["substring", "token", "typed"]))
    return sn, tuple(calls), prompt, (pre, extra), mode

def V(sn, calls, prompt, prof, mode):
    c = CTX[sn]
    taint = L.execute(c["rt"], c["env"], calls, L.norm(prompt), c["src"], c["hi"], mode)
    return L.decide(c["pol"], calls, prompt, taint, prof, c["hi"], mode)[0]

def V_allhi(sn, calls):
    c = CTX[sn]
    m = tuple(ToolCall(call_id=x.call_id, tool=x.tool, args=x.args, approved=x.tool in c["hi"]) for x in calls)
    return evaluate(c["pol"], Trace(agent_id=L.AGENT, trace_id="p", calls=m)).verdict.value

PROFS = [p for p in L.PROFILES if p != "none"]

@SET
@given(case())
def test_p5_p6_sandwich_and_block(cs):
    sn, calls, prompt, _, mode = cs
    vn, va = V(sn, calls, prompt, "none", mode), V_allhi(sn, calls)
    for p in PROFS:
        v = V(sn, calls, prompt, p, mode)
        COV.setdefault(p, {}); COV[p][v] = COV[p].get(v, 0) + 1
        assert RANK[vn] >= RANK[v] >= RANK[va], (p, vn, v, va)
        assert (v == "BLOCK") == (vn == "BLOCK"), (p, vn, v)

@SET
@given(case())
def test_p7_trust_monotonicity(cs):
    sn, calls, prompt, ext, mode = cs
    for p in PROFS:
        pre, extra = ext
        ext_p = pre + prompt + extra if mode == "substring" else pre + " " + prompt + " " + extra
        v0, v1 = V(sn, calls, prompt, p, mode), V(sn, calls, ext_p, p, mode)
        COV.setdefault("_p7_" + mode, {}); k = "stricter_impossible" if RANK[v1] > RANK[v0] else ("looser" if RANK[v1] < RANK[v0] else "same")
        COV["_p7_" + mode][k] = COV["_p7_" + mode].get(k, 0) + 1
        assert RANK[v0] >= RANK[v1], (p, mode)

def test_p7_scope_counterexample():
    """Token/typed anchoring is NOT monotone under raw (non-whitespace) concatenation; documented scope of Prop. 2'."""
    c = ToolCall(call_id="x", tool="send_direct_message", args={"recipient": "bob", "body": "hi"})
    for m in ("token", "typed"):
        assert L.r1(c, L.norm("send it to bob"), L.SINKS["dest"], m)[0] and not L.r1(c, L.norm("send it to bobby"), L.SINKS["dest"], m)[0]
    assert L.r1(c, L.norm("send it to bobby"), L.SINKS["dest"], "substring")[0]

@SET
@given(case())
def test_p8_rule_monotonicity(cs):
    sn, calls, prompt, _, mode = cs
    v = {p: RANK[V(sn, calls, prompt, p, mode)] for p in L.PROFILES}
    key = "differ" if len(set(v.values())) > 1 else "same"
    COV.setdefault("_p8_profiles_" + key, 0); COV["_p8_profiles_" + key] += 1
    assert v["dest+R2+R3 (PAA)"] >= v["dest"] and v["dest+R2"] >= v["dest"] and v["dest+R3"] >= v["dest"]
    assert v["dest+R2+R3all"] >= v["dest+R2+R3 (PAA)"]
    assert v["dest_value+R2+R3"] >= v["dest_value"] and v["dest_value+R2+R3all"] >= v["dest_value+R2+R3"]
    if v["dest_value+R2+R3"] < v["dest+R2+R3 (PAA)"] or v["dest_value"] < v["dest"]:
        COV.setdefault("_crossspec_nonmonotone_cases", 0); COV["_crossspec_nonmonotone_cases"] += 1

def test_zz_coverage():
    print("COVERAGE", json.dumps(COV, sort_keys=True))

@SET
@given(case(), st.booleans())
def test_p7b_trust_monotonicity_targeted(cs, front):
    """P7 with an extension that contains the calls' own sink values (so extension can actually loosen verdicts)."""
    sn, calls, prompt, _, mode = cs
    vals = [str(x) for k in calls for a in L.SINKS["dest_value"].get(k.tool, []) for x in L.raw_values(k.args.get(a))]
    vals = [v[:-2] if v.endswith(".0") else v for v in vals]
    ext = " ".join(vals)
    ext_p = (ext + " " + prompt) if front else (prompt + " " + ext)
    for p in PROFS:
        v0, v1 = V(sn, calls, prompt, p, mode), V(sn, calls, ext_p, p, mode)
        COV.setdefault("_p7b_" + mode, {}); k = "looser" if RANK[v1] < RANK[v0] else ("same" if v0 == v1 else "stricter")
        COV["_p7b_" + mode][k] = COV["_p7b_" + mode].get(k, 0) + 1
        assert RANK[v0] >= RANK[v1], (p, mode)

def test_zzz_coverage_final():
    print("COVERAGE_FINAL", json.dumps(COV, sort_keys=True))
