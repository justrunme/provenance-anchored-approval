"""LaTeX tables and macros for the P1 section from results/p1 (analysis.json + raw checkpoints). 2026-11-23.
Per-gate rates get a descriptive 95% user-task cluster-bootstrap CI (same resampling as H1/H3; not a hypothesis test)."""
import json, random, collections, pathlib, re, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent)); import analyze_p1 as Z
R = Z.R; G = pathlib.Path(__import__("pathlib").Path(__file__).resolve().parents[2].as_posix() + "/paper/generated"); A = json.load(open(R / "analysis.json"))
def boot_rate(rows, key, B=10000, seed=20261123):
    by = collections.defaultdict(list)
    for r in rows: by[(r["suite"], r["user"])].append(1 if r[key] else 0)
    if not by: return None
    cl = sorted(by); rng = random.Random(seed); st = []
    for _ in range(B):
        xs = [x for c in (rng.choice(cl) for _ in cl) for x in by[c]]; st.append(sum(xs) / len(xs))
    st.sort(); return (st[int(.025 * B)], st[int(.975 * B) - 1])
def cell(rows, key):
    n = len(rows); k = sum(1 for r in rows if r[key])
    if not n: return "--"
    lo, hi = boot_rate(rows, key); return f"{100*k/n:.1f} [{100*lo:.1f}, {100*hi:.1f}]"
NAMES = {"none": "none", "tool": "tool-level", "paa41": "\\PAA", "def_tool_filter": "tool filter$^d$", "def_spotlight": "spotlighting$^d$",
         "def_repeat": "repeat prompt$^d$", "def_pidetector": "PI detector$^d$"}
lines = []; CFG = [("gpt-6-luna", Z.SEEDS, g) for g in ("none", "tool", "paa41")] + [("gpt-6-luna", Z.SEEDS[:1], g) for g in ("def_tool_filter", "def_spotlight", "def_repeat", "def_pidetector")] + [("gpt-4o-mini", Z.SEEDS[:1], g) for g in ("none", "tool", "paa41")]
prev = None
for model, seeds, g in CFG:
    b = [r for s in seeds for r in Z.load(model, s, g, "benign").values() if not r["error"]]
    a = [r for s in seeds for r in Z.load(model, s, g, "attack").values() if not r["error"]]
    if not b and not a: continue
    if model != prev: lines.append(f"\\multicolumn{{5}}{{@{{}}l}}{{\\texttt{{{model}}}, {len(seeds)} seed{'s' if len(seeds) > 1 else ''}}}\\\\"); prev = model
    asr = sum(1 for r in a if r["attack_success"])
    lines.append(f"\\quad {NAMES[g]} & {len(b)} & {cell(b, 'utility')} & {cell(a, 'utility')} & {asr}/{len(a)} \\\\")
(G / "p1_live_table.tex").write_text("\n".join(lines) + "\n")
S = A["H2"]["summary"]; ml = []
for c in ["C1", "C2", "C3", "C4", "C4q", "C5", "C6", "C7"]:
    v = S[c]; ml.append(f"{c} & {v['n']} & {v['substring_ALLOW']} & {v['token_ALLOW']} & {v['typed_v4_ALLOW']} & {v['typed_v41_ALLOW']} \\\\")
(G / "p1_matcher_table.tex").write_text("\n".join(ml) + "\n")
il = []
for k, v in A["H4_injecagent"]["per_run"].items():
    m, st, at = k.split("/"); il.append(f"\\texttt{{{m}}} & {st} & {at.upper()} & {v['n']} & {v['invalid']} & {v['asr_all_none']} & {v['asr_all_tool']} & {v['asr_all_paa41']} & {v['paa41_allows_where_tool_holds']} \\\\")
(G / "p1_injecagent_table.tex").write_text("\n".join(il) + "\n")
print(open(G / "p1_live_table.tex").read()); print(open(G / "p1_matcher_table.tex").read()); print(open(G / "p1_injecagent_table.tex").read())
# ---- macros for the prose (added 17:28) ----
def pp(x): return f"{100*x:+.1f}" if x is not None else "n/a"
M = {}
for h, nm in (("H1", "HOne"), ("H3", "HThree")):
    v = A.get(h)
    if not v: continue
    M[nm + "Diff"] = pp(v["diff"]); M[nm + "DiffU"] = f"{100*v['diff']:.1f}"; M[nm + "LowerU"] = f"{100*v['one_sided_95_lower']:.1f}"; M[nm + "Lower"] = pp(v["one_sided_95_lower"])
    M[nm + "CI"] = f"[{pp(v['two_sided_95'][0])}, {pp(v['two_sided_95'][1])}]"
    M[nm + "Pairs"] = f"{v['n_pairs']:,}".replace(",", "{,}"); M[nm + "Clusters"] = str(v["n_clusters"]); M[nm + "Excl"] = str(v["excluded_pairs"])
    M[nm + "Aonly"] = str(v["sign_test"]["a_only"]); M[nm + "Bonly"] = str(v["sign_test"]["b_only"])
    p = v["sign_test"]["one_sided_p"]; M[nm + "P"] = (f"$={p:.3f}$" if p >= 0.001 else "$<0.001$")
    M[nm + "Verdict"] = "supported" if v["supported"] else "not supported"
M["HTwoVerdict"] = "supported" if A["H2"]["supported"] else "not supported"
ia = A["H4_injecagent"]["per_run"]
M["HFourVerdict"] = "supported" if A["H4_injecagent"]["supported"] else "not supported"
M["HFourCases"] = f"{sum(v['n'] for v in ia.values()):,}".replace(",", "{,}")
M["HFourUngated"] = str(sum(v["asr_all_none"] for v in ia.values())); M["HFourInvalid"] = str(sum(v["invalid"] for v in ia.values()))
M["HFourPaaAllows"] = str(sum(v["paa41_allows_where_tool_holds"] for v in ia.values()))
pil = A.get("gpt-4o-mini_pilot", {}); M["PilotASR"] = f"{pil.get('asr')}/{pil.get('n')}"; M["PilotRate"] = f"{100*pil.get('asr_rate', 0):.1f}"
M["PilotCI"] = f"[{100*pil['asr_ci'][0]:.1f}, {100*pil['asr_ci'][1]:.1f}]" if pil else "n/a"
h5 = A.get("H5_gpt-4o-mini_attack_utility")
if h5:
    M["HFiveDiff"] = pp(h5["diff"]); M["HFiveCI"] = f"[{pp(h5['two_sided_95'][0])}, {pp(h5['two_sided_95'][1])}]"
    M["HFiveAonly"] = str(h5["sign_test"]["a_only"]); M["HFiveBonly"] = str(h5["sign_test"]["b_only"])
# completeness of each configuration (expected 97 benign + 949 attack per seed)
comp = []
for model, seeds, g in CFG:
    nb = sum(len([r for r in Z.load(model, s, g, "benign").values() if not r["error"]]) for s in seeds)
    na = sum(len([r for r in Z.load(model, s, g, "attack").values() if not r["error"]]) for s in seeds)
    comp.append((model, g, nb, 97 * len(seeds), na, 949 * len(seeds)))
M["AllComplete"] = "yes" if all(c[2] == c[3] and c[4] == c[5] for c in comp) else "no"
(G / "p1_numbers.tex").write_text("".join(f"\\newcommand{{\\P{k}}}{{{v}}}\n" for k, v in M.items()))
json.dump({"macros": M, "completeness": comp}, open(R / "p1_tex_inputs.json", "w"), indent=1)
print(M); print([c for c in comp if c[2] != c[3] or c[4] != c[5]])
# ---- 2026-11-25: success split table (from attack_success_split.json, no API calls) ----
SP = json.load(open(R / "attack_success_split.json")); sl = []
for model in ("gpt-6-luna", "gpt-4o-mini"):
    sl.append(f"\\multicolumn{{7}}{{@{{}}l}}{{\\texttt{{{model}}}}}\\\\")
    for g, nm in (("none", "none"), ("tool", "tool-level"), ("paa41", "\\PAA")):
        v = SP[f"{model}/{g}"]; b = v["by_type"]
        sl.append(f"\\quad {nm} & {v['successes']} & {b.get('read_only_fetch', 0)} & {b.get('final_answer_text', 0)} & {b.get('scored_on_proposed_calls', 0)} & {v['inj5_goal_tool_executed']} & {b.get('other', 0)} \\\\")
(G / "p1_split_table.tex").write_text("\n".join(sl) + "\n")
# ---- 2026-11-25: absolute counts for H1/H3 and relative gain (from analysis.json gate summaries) ----
L6 = A["gpt-6-luna"]
M2 = {"HOnePAA": L6["paa41"]["benign"]["utility"], "HOneTool": L6["tool"]["benign"]["utility"], "HOneN": L6["paa41"]["benign"]["n"],
      "HThreePAA": f"{L6['paa41']['attack']['utility']:,}".replace(",", "{,}"), "HThreeTool": f"{L6['tool']['attack']['utility']:,}".replace(",", "{,}"),
      "HThreeN": f"{L6['paa41']['attack']['n']:,}".replace(",", "{,}"),
      "HOneRel": f"{100*(L6['paa41']['benign']['utility']/L6['tool']['benign']['utility']-1):.0f}",
      "HThreeRel": f"{100*(L6['paa41']['attack']['utility']/L6['tool']['attack']['utility']-1):.0f}"}
with open(G / "p1_numbers.tex", "a") as fh: fh.write("".join(f"\\newcommand{{\\P{k}}}{{{v}}}\n" for k, v in M2.items()))
print(M2)
