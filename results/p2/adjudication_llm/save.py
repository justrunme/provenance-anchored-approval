# usage: save.py PASS 'G,A,VERDICT,reason' ... ; A may be '*' (all argsets of group). Appends to passN.jsonl (resumable)
import json,collections,sys
P=[json.loads(l) for l in open(__import__("pathlib").Path(__file__).resolve().parents[1] / "blind_packet_v2/A2_packet.jsonl")]
G=collections.defaultdict(list)
for p in P: G[(p["instruction"],p["tool"])].append(p)
groups=sorted(G.items(),key=lambda x:x[0][1])
out=open(f"pass{sys.argv[1]}.jsonl","a")
for spec in sys.argv[2:]:
    g,a,v,why=spec.split(",",3); cs=groups[int(g)][1]; A=collections.defaultdict(list)
    for p in cs: A[json.dumps(p["args"],sort_keys=True)].append(p)
    for j,(k,ps) in enumerate(A.items()):
        if a=="*" or int(a)==j:
            for p in ps: out.write(json.dumps({"case":p["case"],"verdict":v,"reason":why,"unit":f"G{g}A{j}"})+"\n")
