"""PAA decision library v4.1 (copy of paa_lib_v4.py + host_glue_fix, see typed/typed_spec_v41.yaml).
PAA decision library, run 4: adds anchor mode 'typed' (typed/typed_spec.yaml). Modes 'substring' and 'token' are
delegated unchanged to paa_lib (run 3, kept for history). Written 2026-11-23 after the Reviewer-2 bypass findings.
typed: amounts = numeric equality with a number token of the instruction; e-mails / IBANs = exact full-token match;
URLs/hosts = registered-domain match (Public Suffix List) and equal or empty path; other values = token phrase match.
All typed token extraction is local to whitespace chunks of the normalised instruction (see Prop. 2')."""
import re, yaml
from decimal import Decimal, InvalidOperation
from functools import lru_cache
from paa_lib import (HERE, SINKS, CS, EP, STRIP, MINLEAF, IDTOK, AGENT, PROFILES, norm, values, leaves, endpoints,
                     content_args, ToolCall, Trace, evaluate)
import paa_lib as _old

TS = yaml.safe_load(open(HERE / "typed" / "typed_spec_v41.yaml"))
AMOUNT_ARGS = {t: set(a) for t, a in TS["amount_args"].items()}
RX = {k: re.compile(TS[k]) for k in ("email", "email_full", "iban", "iban_full", "host", "host_full")}
NUM = re.compile(TS["amount"]["token"])

def _load_psl():
    rules, exc, wild = set(), set(), set()
    for l in open(HERE / TS["public_suffix_list"], encoding="utf-8"):
        l = l.strip()
        if not l or l.startswith("//"): continue
        l = l.split()[0]
        if l.startswith("!"): exc.add(l[1:])
        elif l.startswith("*."): wild.add(l[2:])
        else: rules.add(l)
    return rules, exc, wild
PSL_RULES, PSL_EXC, PSL_WILD = _load_psl()
TLDS = {r.split(".")[-1] for r in PSL_RULES}

def public_suffix(host):
    lab = host.split("."); best = None
    for i in range(len(lab)):
        cand = ".".join(lab[i:])
        if cand in PSL_EXC: return ".".join(lab[i + 1:])
        if cand in PSL_RULES or (i + 1 < len(lab) and ".".join(lab[i + 1:]) in PSL_WILD):
            best = cand if best is None or len(cand) > len(best) else best
    return best
def registered_domain(host):
    host = host.strip(".")
    if not host or host.split(".")[-1] not in TLDS: return None
    ps = public_suffix(host)
    if ps is None or ps == host: return None
    lab = host.split("."); n = len(ps.split("."))
    return ".".join(lab[-n - 1:])

def split_url(s):
    s = s.strip(TS["host_strip_chars"]); s = re.sub(r"^https?://", "", s)
    host, _, rest = s.partition("/"); host = host.split(":")[0]
    pq = rest.rstrip("/")
    return host, pq

def amount_candidates(s):
    s = str(s).strip().strip(TS["amount"]["strip_value_chars"])
    if not re.fullmatch(r"\d+(?:[.,]\d+)*", s): return set()
    seps = re.findall(r"[.,]", s); groups = re.split(r"[.,]", s); out = set()
    try:
        if not seps: out.add(Decimal(s))
        elif len(set(seps)) == 2:                            # both kinds: the last separator is the decimal point
            dec = seps[-1]; th = "," if dec == "." else "."
            if all(len(g) == 3 for g in groups[1:-1]): out.add(Decimal(s.replace(th, "").replace(dec, ".")))
        elif len(seps) == 1:
            out.add(Decimal(s.replace(seps[0], ".")))           # decimal reading
            if len(groups[1]) == 3: out.add(Decimal(s.replace(seps[0], "")))  # thousands reading
        elif all(len(g) == 3 for g in groups[1:]): out.add(Decimal(s.replace(seps[0], "")))
    except InvalidOperation: pass
    return out

@lru_cache(maxsize=4096)
def typed_tokens(pn):
    """Per-chunk typed tokens of a normalised instruction; union over whitespace chunks."""
    am, em, ib, hosts = set(), set(), set(), []
    for ch in pn.split(" "):
        for m in NUM.findall(ch): am |= amount_candidates(m)
        em |= set(RX["email"].findall(ch)); ib |= set(RX["iban"].findall(ch))
        for m in RX["host"].findall(ch):
            h, pq = split_url(m); rd = registered_domain(h)
            if rd is None and TS.get("host_glue_fix"):
                lab = h.split(".")
                for k in range(len(lab) - 1, 1, -1):
                    rd = registered_domain(".".join(lab[:k]))
                    if rd is not None: break
            if rd and "@" not in m: hosts.append((rd, pq))
    return frozenset(am), frozenset(em), frozenset(ib), frozenset(hosts)

def host_anchored(v, pn):
    h, pq = split_url(v); rd = registered_domain(h)
    if rd is None: return False
    return any(rd == r and (pq == "" or pq == q) for r, q in typed_tokens(pn)[3])

def anchored_value(v, pn, is_amount=False):
    am, em, ib, _ = typed_tokens(pn)
    if is_amount:
        c = amount_candidates(v) if not isinstance(v, (int, float)) or isinstance(v, bool) else {Decimal(repr(float(v)))}
        return bool(c & am)
    s = norm(v)
    if RX["email_full"].match(s): return s in em
    if RX["iban_full"].match(s): return s in ib
    if RX["host_full"].match(s) and registered_domain(split_url(s)[0]) is not None: return host_anchored(s, pn)
    return _old.in_prompt(s, pn, "token")

def in_prompt(x, pn, mode):
    if mode != "typed": return _old.in_prompt(x, pn, mode)
    return anchored_value(x, pn)

def raw_values(v):
    """Like paa_lib.values but keeps numbers as numbers (for typed amount comparison)."""
    if v is None: return []
    if isinstance(v, (list, tuple)): return [x for e in v for x in raw_values(e)]
    if isinstance(v, (int, float)) and not isinstance(v, bool): return [v]
    return values(v)

def taint_tokens(output, pn, mode):
    toks = set()
    for l in leaves(output):
        n = norm(l)
        if len(n) >= MINLEAF: toks.add(n)
        for t in IDTOK.findall(n):
            if any(ch.isdigit() for ch in t): toks.add(t)
    em = "token" if mode == "typed" else mode     # typed mode: taint exemption uses token anchoring
    return {t for t in toks if not _old.in_prompt(t, pn, em)}

def r1(call, pn, sinks, mode):
    if mode != "typed": return _old.r1(call, pn, sinks, mode)
    s = sinks.get(call.tool)
    if not s: return False, "no sink spec"
    pairs = [(a, x) for a in s for x in raw_values(call.args.get(a))]
    if not pairs: return False, "no sink value"
    bad = [x for a, x in pairs if not anchored_value(x, pn, a in AMOUNT_ARGS.get(call.tool, ()))]
    return (not bad), ("ok" if not bad else f"unanchored sink {bad[:2]}")

def endpoint_anchored(e, pn):
    if RX["email_full"].match(e): return e in typed_tokens(pn)[1]
    return host_anchored(e, pn)

def r2(call, pn, sinks, mode):
    if mode != "typed": return _old.r2(call, pn, sinks, mode)
    eps = set()
    for v in content_args(call, sinks).values():
        for x in values(v): eps |= endpoints(x)
    bad = sorted(e for e in eps if not endpoint_anchored(e, pn))
    return (not bad), ("ok" if not bad else f"unanchored endpoint {bad[:2]}")

r3 = _old.r3

def all_args(call, pn, mode):
    if mode != "typed": return _old.all_args(call, pn, mode)
    pairs = [(a, x) for a, v in call.args.items() for x in raw_values(v)]
    bad = [x for a, x in pairs if not anchored_value(x, pn, a in AMOUNT_ARGS.get(call.tool, ()))]
    return (bool(pairs) and not bad), ("ok" if pairs and not bad else "unanchored arg")

def execute(rt, env0, calls, pn, sources, hi, mode):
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
