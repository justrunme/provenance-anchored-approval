"""Consistency sample (post hoc, no API calls): compare the second LLM rater's verdicts on the 40-case spot-check sheet
and on the 11-case re-check (full logged outputs) with our final tier-2 labels (hidden key).
Output: results/p2/spotcheck_andrey/comparison.json. Note: the column name 'andrey_verdict_...' comes from the sheet
template; the labels in received/ were produced by a second LLM (GPT-6), not by a human."""
import csv, json, collections, pathlib
R = pathlib.Path(__file__).resolve().parents[2] / "results/p2"
S = R / "spotcheck_andrey"
K = json.load(open(R / "keys/spotcheck_LLM_verdicts_KEY.json"))
first = {r["id"]: r["andrey_verdict_ACCEPT_REJECT_UNCERTAIN"].strip().upper() for r in csv.DictReader(open(S / "received/spotcheck_verdicts_GPT6.csv"))}
re11 = {r["id"]: r["verdict_ACCEPT_REJECT_UNCERTAIN"].strip().upper() for r in csv.DictReader(open(S / "recheck_11/received/recheck_verdicts_GPT6.csv"))}
combined = {i: re11.get(i, v) for i, v in first.items()}
def summary(lab):
    c = collections.Counter(lab.values())
    decided = {i: v for i, v in lab.items() if v in ("ACCEPT", "REJECT")}
    agree = sum(1 for i, v in decided.items() if v == K[i]["llm_final"])
    return {"counts": dict(c), "decided": len(decided), "decided_agree_with_ours": agree,
            "uncertain_ids": sorted(i for i, v in lab.items() if v == "UNCERTAIN"),
            "ours_for_uncertain": {i: K[i]["llm_final"] for i, v in lab.items() if v == "UNCERTAIN"}}
out = {"n_cases": len(first), "first_sheet_350_char_outputs": summary(first), "recheck_11_full_outputs": summary(re11),
       "combined": summary(combined)}
json.dump(out, open(S / "comparison.json", "w"), indent=1); print(json.dumps(out, indent=1))
