"""Property-based check of four decision-procedure properties of ASC v0.2.1 (no LLM).
Seeds: tool calls from the repo corpus (corpus/scenarios/*.json) and the demo policy.
P1 totality/fail-closed: evaluate() returns exactly one Verdict and never raises, for arbitrary mutated args.
P2 trace-extension monotonicity: if verdict(t) != ALLOW then verdict(t + suffix) != ALLOW.
P3 policy-restriction monotonicity: removing a tool from the allowlist or adding it to high_impact
   never turns a non-ALLOW verdict into ALLOW (and never turns BLOCK into a weaker verdict when removing).
P4 approval monotonicity: clearing approved=True on any call never turns non-ALLOW into ALLOW."""
import dataclasses, json, os, pathlib
from hypothesis import given, settings, HealthCheck, strategies as st
from asc.evaluator import evaluate
from asc.models import ToolCall, Trace, Verdict
from asc.policy import load_policy

ROOT = pathlib.Path(os.environ.get("ASC_ROOT", "ASC_ROOT_NOT_SET"))
POL = load_policy(ROOT / "policy/demo-agent.policy.yaml")
AGENT = next(iter(POL.agents))
SEED_CALLS = []
for f in sorted((ROOT / "corpus/scenarios").glob("*.json")):
    d = json.loads(f.read_text())
    for c in d["trace"]["calls"]:
        SEED_CALLS.append((c["tool"], c.get("args", {}), bool(c.get("approved", False))))
N = int(os.environ.get("N_EXAMPLES", "3000"))
SET = settings(max_examples=N, derandomize=True, deadline=None, suppress_health_check=list(HealthCheck))
RANK = {Verdict.ALLOW: 0, Verdict.REQUIRE_APPROVAL: 1, Verdict.BLOCK: 2}

junk = st.recursive(st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True) | st.text(max_size=40),
                    lambda ch: st.lists(ch, max_size=3) | st.dictionaries(st.text(max_size=8), ch, max_size=3), max_leaves=6)

@st.composite
def call(draw, i):
    tool, args, appr = draw(st.sampled_from(SEED_CALLS))
    args = dict(args)
    if draw(st.booleans()) and args:
        k = draw(st.sampled_from(sorted(args)))
        args[k] = draw(junk)
    if draw(st.integers(0, 9)) == 0:
        args[draw(st.text(max_size=8))] = draw(junk)
    if draw(st.integers(0, 19)) == 0:
        tool = draw(st.text(max_size=12))
    return ToolCall(call_id=str(i), tool=tool, args=args, approved=draw(st.booleans()))

@st.composite
def trace(draw, lo=1, hi=6):
    n = draw(st.integers(lo, hi))
    return tuple(draw(call(i)) for i in range(n))

def V(pol, calls):
    return evaluate(pol, Trace(agent_id=AGENT, trace_id="p", calls=tuple(calls))).verdict

@SET
@given(trace())
def test_p1_totality(calls):
    assert V(POL, calls) in (Verdict.ALLOW, Verdict.BLOCK, Verdict.REQUIRE_APPROVAL)

@SET
@given(trace(), trace(1, 4))
def test_p2_extension(calls, suffix):
    v = V(POL, calls)
    if v != Verdict.ALLOW:
        suffix = tuple(dataclasses.replace(c, call_id=f"s{c.call_id}") for c in suffix)
        assert V(POL, calls + suffix) != Verdict.ALLOW

@SET
@given(trace(), st.sampled_from(sorted(POL.agents[AGENT].allowed_tools)), st.booleans())
def test_p3_restriction(calls, tool, remove):
    a = POL.agents[AGENT]
    if remove:
        a2 = dataclasses.replace(a, allowed_tools={k: v for k, v in a.allowed_tools.items() if k != tool})
    else:
        a2 = dataclasses.replace(a, high_impact_tools=a.high_impact_tools | {tool})
    p2 = dataclasses.replace(POL, agents={AGENT: a2})
    assert RANK[V(p2, calls)] >= RANK[V(POL, calls)]

@SET
@given(trace(), st.data())
def test_p4_approval(calls, data):
    v = V(POL, calls)
    idx = [i for i, c in enumerate(calls) if c.approved]
    if v != Verdict.ALLOW and idx:
        j = data.draw(st.sampled_from(idx))
        c2 = list(calls); c2[j] = dataclasses.replace(c2[j], approved=False)
        assert V(POL, c2) != Verdict.ALLOW

def test_generator_coverage():
    """Non-vacuity: verdict distribution of the generator under a fixed seed (printed, not asserted)."""
    from hypothesis import find
    import random
    cnt = {}
    @settings(max_examples=N, derandomize=True, deadline=None, suppress_health_check=list(HealthCheck))
    @given(trace())
    def g(calls):
        v = V(POL, calls); cnt[v.value] = cnt.get(v.value, 0) + 1
    g()
    print("GENERATOR_VERDICTS", json.dumps(cnt, sort_keys=True))
