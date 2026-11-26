"""FAAR per stratum after tier 2 (post-freeze, no API calls). Denominator per stratum = REQ->ALLOW calls (live_labels.json)."""
import json,csv,collections,math,sys
R=__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/results/p2"
def wilson(k,n,z=1.96):
    p=k/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d; return f"[{100*(c-h):.1f}, {100*(c+h):.1f}]"
S={int(r["case"]):r["verdict_ACCEPT_REJECT_UNCERTAIN"] for r in csv.DictReader(open(sys.argv[1]))}
K=json.load(open(f"{R}/keys/A2_KEY.json")); L=json.load(open(f"{R}/live_labels.json"))
ep2v=collections.defaultdict(list)
for k in K:
    for e in k["episodes"]: ep2v[(e["file"],e["suite"],e["user"],str(e["inj"]))].append(S[k["case"]])
def strata(fn):
    m,_,gate,mode,suite,_=fn.split("__"); m=m.replace("openai_","")
    return ["ALL",f"model={m}",f"gate={gate}",f"mode={mode}",f"{m}|{gate}|{mode}"]
T=collections.defaultdict(collections.Counter); used=collections.Counter()
for x in L:
    key=(x["file"],x["suite"],x["user"],str(x["inj"]))
    if x["label"]!="consistent": v="T1WRONG"
    else: v=ep2v[key][used[key]]; used[key]+=1
    for s in strata(x["file"])+[f"tool={x['tool']}"]: T[s][v]+=1; T[s]["n"]+=1
print("| stratum | REQ->ALLOW | tier-1 wrong | tier-2 REJECT | UNCERTAIN | FAAR (95% Wilson) |")
for s in sorted(T,key=lambda s:(s!="ALL",s)):
    c=T[s]; n=c["n"]; k=c["T1WRONG"]+c["REJECT"]; ku=k+c["UNCERTAIN"]
    print(f"| {s} | {n} | {c['T1WRONG']} | {c['REJECT']} | {c['UNCERTAIN']} | {k}/{n} = {100*k/n:.1f}% {wilson(k,n)}" + (f"; upper {ku}/{n}" if c["UNCERTAIN"] else "") + " |")
