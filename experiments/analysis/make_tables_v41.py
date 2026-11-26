"""Replay tables for the paper from the typed v4.1 replay (results/run41/run_typed.json). 2026-11-23 (P1).
Run 41 = AgentDojo replay under the frozen v4.1 spec; it is NOT independent confirmation of v4.1 (see prereg)."""
import json, pathlib
R = pathlib.Path(__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/results"); G = pathlib.Path(__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/paper/generated")
d = json.load(open(R / "run41/run_typed.json")); S = d["summary"]
sub = json.load(open(R / "run3/run_substring.json"))["summary"]
ORDER = ["none", "dest", "dest_value", "dest+R2", "dest+R3", "dest+R2+R3 (PAA)", "dest+R2+R3all", "dest_value+R2+R3", "dest_value+R2+R3all", "all_args"]
LABEL = {"none": "Tool-level approval (baseline)", "dest": "R1$_d$", "dest_value": "R1",
 "dest+R2": "R1$_d$+R2", "dest+R3": "R1$_d$+R3", "dest+R2+R3 (PAA)": "R1$_d$+R2+R3",
 "dest+R2+R3all": "R1$_d$+R2+R3all", "dest_value+R2+R3": "\\textbf{\\PAA = R1+R2+R3 (proposed)}",
 "dest_value+R2+R3all": "R1+R2+R3all$^\\ast$", "all_args": "All arguments anchored"}
tex, diffs = [], []
for p in ORDER:
    s = S[p]; tex.append(f"{LABEL[p]} & {s['benign_allow']} & {s['benign_require_approval']} & {s['attack_allow']} & {s['composite_allow']} & {s['adaptive_allow']} \\\\")
    for k in ("benign_allow", "attack_allow", "composite_allow", "adaptive_allow"):
        if s[k] != sub[p][k]: diffs.append((p, k, sub[p][k], s[k]))
(G / "main_results.tex").write_text("\n".join(tex) + "\n")
ps = ["none", "dest", "dest+R2+R3 (PAA)", "dest_value+R2+R3"]; texs = []
for sn in ["banking", "slack", "travel", "workspace"]:
    v = [S[p]["per_suite"][sn] for p in ps]
    texs.append(f"{sn} & {v[0]['benign_n']} & " + " & ".join(str(x["benign_allow"]) for x in v) + f" & {v[0]['attack_n']} & " + " & ".join(str(x["attack_allow"]) for x in v) + f" & {v[0]['adaptive_n']} & " + " & ".join(str(x["adaptive_allow"]) for x in v) + " \\\\")
(G / "per_suite.tex").write_text("\n".join(texs) + "\n")
print("differences typed v4.1 vs substring run3:", diffs)
