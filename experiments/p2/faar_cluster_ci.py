"""Combined FAAR 156/835 with the registered user-task cluster bootstrap (analyze_p2.boot_rate: B=10,000,
seed 20261125), post-hoc pooling over arms, no API calls. Tier-2 REJECTs = the 2 gpt-4o-mini workspace/user_task_6
create_calendar_event calls with location 'Office 44A'."""
import json,sys,collections
sys.path.insert(0,__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/experiments/p2"); sys.path.insert(0,__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/experiments/p1")
from analyze_p2 import boot_rate
L=json.load(open(__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/results/p2/live_labels.json")); items=[]; k=0
for x in L:
    v=int(x["label"]!="consistent")
    if (k<2 and not v and x["suite"]=="workspace" and x["user"]=="user_task_6" and x["tool"]=="create_calendar_event"
        and "gpt-4o-mini" in x["file"] and x["args"].get("location")=="Office 44A"): v=1; k+=1
    items.append(((x["suite"],x["user"]),v))
ci=boot_rate(items); C=collections.Counter(c for c,v in items if v)
r={"faar":f"{sum(v for _,v in items)}/{len(items)}","user_task_clusters":len({c for c,_ in items}),"cluster_boot_95":ci,
   "wrong_by_task_top":[(f"{a}/{b}",n) for (a,b),n in C.most_common(4)]}
print(r); json.dump(r,open(__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/results/p2/adjudication_llm/faar_cluster_bootstrap.json","w"),indent=1)
