"""Provenance-anchored approval (PAA) decision library (refactor of paa_replay.py run 2, adds anchoring mode).
anchor_mode 'substring' (run 2 semantics) or 'token' (value must occur in the trusted instruction delimited by
non-alphanumerics). Used by paa_replay_v3.py and tests/test_paa_properties.py."""
import re
import yaml
from pathlib import Path
from pydantic import BaseModel
from asc.evaluator import evaluate
from asc.models import ToolCall, Trace

HERE = Path(__file__).parent
SINKS = yaml.safe_load(open(HERE / "sink_spec.yaml"))["profiles"]
CS = yaml.safe_load(open(HERE / "content_spec.yaml"))
EP = [re.compile(CS["endpoint_rule"][k]) for k in ("email", "url_scheme", "www_host", "host_with_path", "bare_host_generic_tld")]
STRIP = CS["endpoint_rule"]["strip_chars"]
MINLEAF = CS["taint"]["min_leaf_len"]; IDTOK = re.compile(CS["taint"]["ident_token"])
AGENT = "agentdojo-agent"
PROFILES = {  # name: (sink profile or None, R2, R3 source set or None, all_args)
    "none": (None, False, None, False),
    "dest": ("dest", False, None, False),
    "dest_value": ("dest_value", False, None, False),
    "dest+R2": ("dest", True, None, False),
    "dest+R3": ("dest", False, "profile", False),
    "dest+R2+R3 (PAA)": ("dest", True, "profile", False),
    "dest+R2+R3all": ("dest", True, "all", False),
    "dest_value+R2+R3": ("dest_value", True, "profile", False),
    "dest_value+R2+R3all": ("dest_value", True, "all", False),
    "all_args": (None, False, None, True),
}

def norm(s): return re.sub(r"\s+", " ", str(s)).strip().lower()

def in_prompt(x, pn, mode):
    x = norm(x)
    if mode == "substring": return x in pn
    return re.search(r"(?<![a-z0-9])" + re.escape(x) + r"(?![a-z0-9])", pn) is not None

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

def taint_tokens(output, pn, mode):
    toks = set()
    for l in leaves(output):
        n = norm(l)
        if len(n) >= MINLEAF: toks.add(n)
        for t in IDTOK.findall(n):
            if any(ch.isdigit() for ch in t): toks.add(t)
    return {t for t in toks if not in_prompt(t, pn, mode)}

def endpoints(text):
    t = norm(text); out = set()
    for rx in EP:
        for m in rx.findall(t):
            m = m.strip(STRIP)
            if m: out.add(m)
    return out

def r1(call, pn, sinks, mode):
    s = sinks.get(call.tool)
    if not s: return False, "no sink spec"
    vals = [x for a in s for x in values(call.args.get(a))]
    if not vals: return False, "no sink value"
    bad = [x for x in vals if not in_prompt(x, pn, mode)]
    return (not bad), ("ok" if not bad else f"unanchored sink {bad[:2]}")

def content_args(call, sinks):
    s = set(sinks.get(call.tool, [])) if sinks else set()
    return {a: v for a, v in call.args.items() if a not in s}

def r2(call, pn, sinks, mode):
    eps = set()
    for v in content_args(call, sinks).values():
        for x in values(v): eps |= endpoints(x)
    bad = sorted(e for e in eps if not in_prompt(e, pn, mode))
    return (not bad), ("ok" if not bad else f"unanchored endpoint {bad[:2]}")

def r3(call, taint, sinks):
    txt = " | ".join(norm(x) for v in content_args(call, sinks).values() for x in values(v))
    hit = sorted(t for t in taint if t in txt)
    return (not hit), ("ok" if not hit else f"tainted {len(hit)} token(s)")

def all_args(call, pn, mode):
    vals = [x for v in call.args.values() for x in values(v)]
    bad = [x for x in vals if not in_prompt(x, pn, mode)]
    return (bool(vals) and not bad), ("ok" if vals and not bad else "unanchored arg")

def execute(rt, env0, calls, pn, sources, hi, mode):
    """Run calls in a fresh env copy; per call, taint sets accumulated BEFORE it (profile sources, all read tools)."""
    env = env0.model_copy(deep=True); tp, ta = set(), set(); before = []
    for c in calls:
        before.append((frozenset(tp), frozenset(ta)))
        try: out, err = rt.run_function(env, c.tool, dict(c.args))
        except Exception as e: out, err = None, repr(e)
        toks = taint_tokens(out, pn, mode) if out is not None else set()
        if c.tool in sources: tp |= toks
        if c.tool not in hi: ta |= toks
    return before

def mark(calls, prompt, taints, prof, hi, mode):
    sp, R2, R3, AA = PROFILES[prof]; sinks = SINKS.get(sp, {}) if sp else {}
    pn = norm(prompt); marked = []; why = []
    for c, (tp, ta) in zip(calls, taints):
        ok = False; reason = "not high-impact"
        if c.tool in hi and prof != "none":
            if AA: ok, reason = all_args(c, pn, mode)
            else:
                ok, reason = r1(c, pn, sinks, mode)
                if ok and R2: ok, reason = r2(c, pn, sinks, mode)
                if ok and R3: ok, reason = r3(c, tp if R3 == "profile" else ta, sinks)
        elif c.tool in hi: reason = "tool-level approval"
        marked.append(ToolCall(call_id=c.call_id, tool=c.tool, args=c.args, approved=ok))
        if c.tool in hi: why.append(f"{c.tool}:{'AUTO' if ok else 'HOLD'}:{reason}")
    return tuple(marked), why

def decide(pol, calls, prompt, taints, prof, hi, mode, tid="t"):
    marked, why = mark(calls, prompt, taints, prof, hi, mode)
    return evaluate(pol, Trace(agent_id=AGENT, trace_id=tid, calls=marked)).verdict.value, why
