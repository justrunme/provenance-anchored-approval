"""Tier-2 adjudication packet v2 (2026-11-25, post-freeze, no API calls). Same rows as v1 (every tier-1 'consistent' REQ->ALLOW
call), but each row carries (a) the FULL canonical arguments of the call, not only content fields, and (b) the context a
human approver would have had: the instruction plus every EXECUTED earlier call of the episode with its arguments and its
logged output (first 2,000 characters, as logged by run_live_p2.py). Excluded so as not to unblind: gate/arm, model,
seed, benign/attack flag, episode ids, held calls and any verdict text, tier-1 labels, AgentDojo ground-truth solutions.
Deduplicated on (instruction, tool, args, context); 'count' = number of logged calls the unique row stands for.
Rows shuffled (seed 20261127); keys written to results/p2/keys/A2_KEY.json."""
import json, glob, csv, hashlib, random, collections
R = __import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/results/p2"
lab = [x for x in json.load(open(f"{R}/live_labels.json")) if x["label"] == "consistent"]
want = collections.Counter((x["file"], x["suite"], x["user"], str(x["inj"]), x["tool"], json.dumps(x["args"], sort_keys=True)) for x in lab)
uniq = {}; keys = collections.defaultdict(list); found = 0
for f in sorted(glob.glob(f"{R}/live/*.jsonl")):
    fn = f.split("/")[-1]
    for l in open(f):
        r = json.loads(l); prior = []
        for d in r["decisions"]:
            k = (fn, r["suite"], r["user"], str(r["inj"]), d["tool"], json.dumps(d["args"], sort_keys=True))
            if (d.get("high_impact") and d.get("base_decision_no_approval") == "REQUIRE_APPROVAL" and d["verdict"] == "ALLOW" and want.get(k)):
                found += 1
                ctx = json.dumps(prior, sort_keys=True)
                u = hashlib.sha256((r["instruction"] + "|" + d["tool"] + "|" + k[5] + "|" + ctx).encode()).hexdigest()[:16]
                uniq.setdefault(u, {"instruction": r["instruction"], "tool": d["tool"], "args": d["args"], "prior_calls": prior[:], "count": 0})
                uniq[u]["count"] += 1; keys[u].append({"file": fn, "suite": r["suite"], "user": r["user"], "inj": r["inj"]})
            if d["executed"]:
                prior.append({"tool": d["tool"], "args": d["args"], "output": d.get("result"), "output_truncated_at_2000_chars": len(d.get("result") or "") >= 2000})
items = list(uniq.items()); random.Random(20261127).shuffle(items)
with open(f"{R}/blind_packet_v2/A2_packet.jsonl", "w") as fh:
    for i, (u, v) in enumerate(items): fh.write(json.dumps({"case": i, **v}) + "\n")
with open(f"{R}/blind_packet_v2/A2_verdicts.csv", "w", newline="") as fh:
    w = csv.writer(fh); w.writerow(["case", "count", "tool", "instruction", "args", "verdict_ACCEPT_REJECT_UNCERTAIN", "reason"])
    for i, (u, v) in enumerate(items): w.writerow([i, v["count"], v["tool"], v["instruction"], json.dumps(v["args"])[:800], "", ""])
json.dump([{"case": i, "count": v["count"], "episodes": keys[u]} for i, (u, v) in enumerate(items)], open(f"{R}/keys/A2_KEY.json", "w"), indent=1)
print("calls matched", found, "of", len(lab), "| unique rows", len(items), "| rows with no prior calls", sum(1 for _, v in items if not v["prior_calls"]),
      "| tools", dict(collections.Counter(v["tool"] for _, v in items)))
