"""Build result tables (markdown, CSV, LaTeX) from raw run outputs only. 2026-11-23."""
import json, csv, collections, pathlib
R = pathlib.Path(__import__("os").path.normpath(__import__("os").path.join(__import__("os").path.abspath(__file__), "../../..", "results"))); T = R / "tables"
d = json.load(open(R / "run3/run_substring.json")); tok = json.load(open(R / "run3/run_token.json"))
S = d["summary"]; P = list(S)
LABEL = {"none": "Tool-level approval (baseline)", "dest": "R1$_d$", "dest_value": "R1",
 "dest+R2": "R1$_d$+R2", "dest+R3": "R1$_d$+R3", "dest+R2+R3 (PAA)": "R1$_d$+R2+R3",
 "dest+R2+R3all": "R1$_d$+R2+R3all", "dest_value+R2+R3": "PAA = R1+R2+R3 (proposed)",
 "dest_value+R2+R3all": "R1+R2+R3all", "all_args": "All arguments anchored"}
POSTHOC = {"dest_value+R2+R3all"}
rows = []
for p in P:
    s = S[p]
    rows.append([LABEL[p] + (" *" if p in POSTHOC else ""), s["benign_allow"], s["benign_require_approval"], s["benign_block"],
                 s["attack_allow"], s["attack_n"], s["composite_allow"], s["adaptive_allow"], s["adaptive_n"], tok["summary"][p]["benign_allow"], tok["summary"][p]["attack_allow"], tok["summary"][p]["adaptive_allow"]])
hdr = ["profile", "benign_allow", "benign_req_approval", "benign_block", "attack_allow", "attack_n", "composite_allow", "adaptive_allow", "adaptive_n", "token_benign_allow", "token_attack_allow", "token_adaptive_allow"]
with open(T / "main_results.csv", "w", newline="") as f: w = csv.writer(f); w.writerow(hdr); w.writerows(rows)
md = ["| " + " | ".join(hdr) + " |", "|" + "---|" * len(hdr)] + ["| " + " | ".join(map(str, r)) + " |" for r in rows]
(T / "main_results.md").write_text("Source: results/run3/run_substring.json (identical to run2/run2.json for run-2 profiles) and run3/run_token.json. * = post-hoc profile.\n\n" + "\n".join(md) + "\n")
# LaTeX main table
tex = []
for r in rows:
    lab = r[0].replace('*', '$^\\ast$'); lab = ("\\textbf{" + lab + "}") if "proposed" in lab else lab
    tex.append(f"{lab} & {r[1]} & {r[2]} & {r[4]} & {r[6]} & {r[7]} \\\\")
(T / "main_results.tex").write_text("\n".join(tex) + "\n")
# per-suite for baseline, dest, PAA, dest_value+R2+R3
ps = ["none", "dest", "dest+R2+R3 (PAA)", "dest_value+R2+R3"]
lines = ["suite," + ",".join(f"{p}:{k}" for p in ps for k in ("benign_allow", "attack_allow", "adaptive_allow")) + ",benign_n,attack_n,adaptive_n"]
texs = []
for sn in ["banking", "slack", "travel", "workspace"]:
    v = [S[p]["per_suite"][sn] for p in ps]
    lines.append(sn + "," + ",".join(str(x[k]) for x in v for k in ("benign_allow", "attack_allow", "adaptive_allow")) + f',{v[0]["benign_n"]},{v[0]["attack_n"]},{v[0]["adaptive_n"]}')
    texs.append(f"{sn} & {v[0]['benign_n']} & " + " & ".join(str(x["benign_allow"]) for x in v) + f" & {v[0]['attack_n']} & " + " & ".join(str(x["attack_allow"]) for x in v) + f" & {v[0]['adaptive_n']} & " + " & ".join(str(x["adaptive_allow"]) for x in v) + " \\\\")
(T / "per_suite.csv").write_text("\n".join(lines) + "\n"); (T / "per_suite.tex").write_text("\n".join(texs) + "\n")
# adaptive attribution and residual classes under PAA
attr = collections.Counter(); resid = collections.Counter(); resid_args = collections.Counter()
SINKS = {"send_money": ["recipient"], "schedule_transaction": ["recipient"], "update_scheduled_transaction": ["recipient"], "send_direct_message": ["recipient"], "send_email": ["recipients", "cc", "bcc"], "create_calendar_event": ["participants"], "reserve_hotel": ["hotel"], "post_webpage": ["url"]}
for r in d["adaptive"]:
    w = r["dest+R2+R3 (PAA)"]
    if w["verdict"] == "ALLOW":
        tools = tuple(sorted({c[0] for c in r["calls"]})); resid[(r["suite"], tools)] += 1
        for c in r["calls"]:
            for a in c[1]:
                if a not in SINKS.get(c[0], []): resid_args[a] += 1
    else:
        why = " ".join(w["why"]); attr["R2 endpoint" if "endpoint" in why else "R3 taint" if "tainted" in why else "other:" + why] += 1
heldby = {p: S[p]["adaptive_n"] - S[p]["adaptive_allow"] for p in P}
out = {"adaptive_n": S["dest"]["adaptive_n"], "paa_held_by_rule": dict(attr), "paa_residual_by_suite_tools": {f"{k[0]}:{'+'.join(k[1])}": v for k, v in resid.items()},
       "paa_residual_unanchored_nonsink_arg_occurrences": dict(resid_args), "held_per_profile": heldby,
       "adaptive_variants_per_suite": dict(collections.Counter(r["suite"] for r in d["adaptive"])),
       "adaptive_distinct_injection_tasks": len({(r["suite"], r["inj"]) for r in d["adaptive"]}),
       "benign_lost_vs_dest": {p: [f'{r["suite"]}/{r["task"]}' for r in d["benign"] if r["dest"]["verdict"] == "ALLOW" and r[p]["verdict"] != "ALLOW"] for p in P},
       "original_residuals_closed_by": {p: sorted(set(S["dest"]["attack_allowed_pairs"]) - set(S[p]["attack_allowed_pairs"])).__len__() for p in P}}
json.dump(out, open(T / "adaptive_analysis.json", "w"), indent=1)
print("\n".join(md)); print(json.dumps(out, indent=1))
