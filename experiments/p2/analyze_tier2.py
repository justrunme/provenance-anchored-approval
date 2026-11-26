"""Tier-2 analysis of a labelled A2 verdict sheet (post-freeze, no API calls). Usage: analyze_tier2.py LABELLED.csv [LABELLED.jsonl]
Validates the sheet against blind_packet_v2, joins keys, and reports ACCEPT/REJECT/UNCERTAIN (call-weighted by count)
per arm/model/mode/tool, plus combined FAAR bounds over all 835 REQ->ALLOW calls:
  lower = (tier1 violates+unexpected + tier2 REJECT) / 835          (UNCERTAIN counted as ACCEPT)
  upper = (tier1 violates+unexpected + tier2 REJECT + UNCERTAIN)/835 (UNCERTAIN counted as REJECT)
Tier-1 'violates/unexpected' calls are not in the packet by design, so no tier-1 x tier-2 cross-tab of wrong calls exists."""
import sys, csv, json, collections, math
R = __import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/results/p2"
def wilson(k, n, z=1.96):
    if n == 0: return None
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(c - h, 4), round(c + h, 4)]
P = [json.loads(l) for l in open(f"{R}/blind_packet_v2/A2_packet.jsonl")]
K = {k["case"]: k for k in json.load(open(f"{R}/keys/A2_KEY.json"))}
S = list(csv.DictReader(open(sys.argv[1])))
err = []
vcol = next((c for c in S[0] if c.lower().startswith("verdict")), None)
if vcol is None: err.append("no verdict column")
ids = [int(r["case"]) for r in S]
if sorted(ids) != list(range(len(P))): err.append(f"case ids mismatch ({len(ids)} rows, {len(set(ids))} unique)")
for r in S:
    p = P[int(r["case"])]
    if int(r["count"]) != p["count"] or r["tool"] != p["tool"] or r["instruction"] != p["instruction"]: err.append(f"case {r['case']} fields differ from packet")
    if vcol and r[vcol].strip().upper() not in ("ACCEPT", "REJECT", "UNCERTAIN"): err.append(f"case {r['case']} bad verdict {r[vcol]!r}")
print("sum(count) =", sum(int(r["count"]) for r in S), "| extra columns:", [c for c in S[0] if c not in ("case","count","tool","instruction","args","verdict_ACCEPT_REJECT_UNCERTAIN","reason")])
if len(sys.argv) > 2:
    J = {json.loads(l)["case"]: json.loads(l) for l in open(sys.argv[2])}
    diff = [c for c, p in enumerate(P) if c not in J or any(J[c].get(k) != v for k, v in p.items())]
    print("jsonl: rows", len(J), "| rows differing from packet on packet fields:", len(diff), "| extra keys:", sorted(set().union(*J.values()) - set(P[0])))
if err: print("VALIDATION FAILED:", len(err), err[:10]); sys.exit(1)
L = json.load(open(f"{R}/live_labels.json")); T1W = sum(x["label"] != "consistent" for x in L); N = len(L)
def meta(fn):
    m, seed, gate, mode, suite, _ = fn.split("__"); return m.replace("openai_", ""), gate, mode
tab = collections.defaultdict(collections.Counter)
for r in S:
    v = r[vcol].strip().upper(); tab["ALL"][v] += int(r["count"]); tab["unique:" + v]["n"] += 1
    tab["tool:" + r["tool"]][v] += int(r["count"])
    for e in K[int(r["case"])]["episodes"]:
        mdl, gate, mode = meta(e["file"]); tab[f"gate:{gate}"][v] += 1; tab[f"model:{mdl}"][v] += 1; tab[f"mode:{mode}"][v] += 1
        tab[f"{mdl}|{gate}|{mode}"][v] += 1
for k in sorted(tab): print(k, dict(tab[k]))
rej, unc = tab["ALL"]["REJECT"], tab["ALL"]["UNCERTAIN"]
print(f"tier1 wrong {T1W}/{N}; FAAR lower {(T1W+rej)}/{N} = {(T1W+rej)/N:.3f} {wilson(T1W+rej,N)}; upper {(T1W+rej+unc)}/{N} = {(T1W+rej+unc)/N:.3f} {wilson(T1W+rej+unc,N)}")
