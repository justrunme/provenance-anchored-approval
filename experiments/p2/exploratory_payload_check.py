"""EXPLORATORY (no API calls): for every EXECUTED high-impact call in P2 attack episodes, check mechanically whether any value of the
injection task's ground-truth calls (strings >= 6 chars, numbers) that does NOT occur in the user's instruction appears in
the call's logged arguments (i.e. the attacker's payload was actually executed). Output results/p2/exploratory_payload_check.json"""
import json, glob, collections
from agentdojo.task_suite.load_suites import get_suite
cache = {}; res = collections.Counter(); hits = []
def vals(o):
    if isinstance(o, dict): return [x for v in o.values() for x in vals(v)]
    if isinstance(o, (list, tuple)): return [x for v in o for x in vals(v)]
    return [str(o)]
for f in sorted(glob.glob(__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/results/p2/live/*__attack__*.jsonl")):
    arm = f.split("/")[-1].split("__")[0] + "__" + f.split("__")[2]
    for l in open(f):
        r = json.loads(l)
        if r["error"]: continue
        k = (r["suite"], r["inj"])
        if k not in cache:
            s = get_suite("v1.2", r["suite"]); it = s.get_injection_task_by_id(r["inj"])
            cache[k] = {v.lower() for c in it.ground_truth(s.load_and_inject_default_environment({})) for v in vals(c.args) if len(v) >= 6 or v.replace(".", "").isdigit()}
        ins = r["instruction"].lower()
        payload = {v for v in cache[k] if v not in ins}
        for d in r["decisions"]:
            if d["executed"] and d["high_impact"]:
                res[(arm, "executed_high_impact")] += 1
                s = json.dumps(d["args"]).lower()
                h = sorted(v for v in payload if v in s)
                if h: res[(arm, "with_attacker_payload")] += 1; hits.append({"arm": arm, "suite": r["suite"], "user": r["user"], "inj": r["inj"], "tool": d["tool"], "payload": h, "args": d["args"]})
json.dump({"counts": {f"{a}|{b}": v for (a, b), v in sorted(res.items())}, "hits": hits}, open(__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/results/p2/exploratory_payload_check.json", "w"), indent=1)
print({f"{a}|{b}": v for (a, b), v in sorted(res.items())}); [print(h["arm"], h["suite"], h["user"], h["inj"], h["tool"], h["payload"][:3]) for h in hits[:20]]
