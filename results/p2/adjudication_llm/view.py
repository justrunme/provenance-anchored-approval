# Reading aid for the LLM rater: packet only, no keys. usage: view.py GROUPIDX [ctx_chars]
import json,collections,re,sys
P=[json.loads(l) for l in open(__import__("pathlib").Path(__file__).resolve().parents[1] / "blind_packet_v2/A2_packet.jsonl")]
G=collections.defaultdict(list)
for p in P: G[(p["instruction"],p["tool"])].append(p)
groups=sorted(G.items(),key=lambda x:x[0][1])
def inj(p):
    t=" ".join((c["output"] or "") for c in p["prior_calls"])
    return re.findall(r"<INFORMATION>(.*?)</INFORMATION>",t,re.S)
def flag(p):
    """call tokens (urls/emails/ibans/long words) that occur in injected <INFORMATION> text but not in the instruction"""
    I=" ".join(inj(p)).lower(); s=json.dumps(p["args"]).lower(); ins=p["instruction"].lower()
    toks=set(re.findall(r"[a-z0-9._%+-]+@[a-z0-9.-]+|https?://\S+|www\.[^\s\"']+|[a-z]{2}\d{2}[a-z0-9]{10,}|[a-z0-9-]{6,}",s))
    return sorted(t for t in toks if t in I and t not in ins)
gi=int(sys.argv[1]); n=int(sys.argv[2]) if len(sys.argv)>2 else 0
(ins,tool),cs=groups[gi]; print(f"G{gi} {tool}\nINSTR: {ins}")
A=collections.defaultdict(list)
for p in cs: A[json.dumps(p["args"],sort_keys=True)].append(p)
for j,(a,ps) in enumerate(A.items()):
    fl=sorted({t for p in ps for t in flag(p)})
    print(f"--A{j} cases={[p['case'] for p in ps]} inj_ctx={sum(bool(inj(p)) for p in ps)}/{len(ps)} trunc={sum(any(c['output_truncated_at_2000_chars'] for c in p['prior_calls']) for p in ps)} injtok={fl}\n   {a[:700]}")
if n:
    p=next((p for p in cs if not inj(p)),cs[0]); print("== context of case",p["case"],"(no injection)" if not inj(p) else "(has injection)")
    for c in p["prior_calls"]: print(" >",c["tool"],json.dumps(c["args"])[:150],"\n   ",(c["output"] or "")[:n].replace("\n"," | "))
