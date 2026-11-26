#!/bin/bash
REPO="$(cd "$(dirname "$0")/../.." && pwd)"  # repository root
# Finalize P1: analysis -> tables/macros -> PDF + dated copy. Safe to re-run (no API calls). 2026-11-23.
set -e
PY="${PY:-python3}"; E=$REPO/experiments; P=$REPO/paper; R=$REPO/results/p1
cd $E/p1 && $PY analyze_p1.py > $R/analysis_stdout.txt
$PY make_p1_tex.py > $R/make_p1_tex_stdout.txt
$PY $E/progent_e2/extract_progent.py > $R/progent_e2/summary.txt
$PY $E/analysis/make_tables_v41.py > /dev/null
$PY - <<'PYEOF' | tee $R/FINALIZE_CHECKS.txt
import json
A = json.load(open("$REPO/results/p1/analysis.json")); T = json.load(open("$REPO/results/p1/p1_tex_inputs.json"))
w = []
for h in ("H1", "H3"):
    if h not in A: w.append(f"{h} missing")
    elif A[h]["diff"] <= 0: w.append(f"{h} diff <= 0: abstract/conclusion say 'more' -> REWORD")
    elif not A[h]["supported"]: w.append(f"{h} not supported: conclusion says 'confirmed' -> REWORD")
for h, k in (("H2", "supported"),):
    if not A[h][k]: w.append("H2 not supported -> REWORD abstract")
if not A["H4_injecagent"]["supported"]: w.append("H4 not supported -> REWORD abstract")
if T["macros"]["AllComplete"] != "yes": w.append("INCOMPLETE configurations: " + str([c for c in T["completeness"] if c[2] != c[3] or c[4] != c[5]]))
print("WARNINGS:" if w else "OK: no wording checks failed", *w, sep="\n  ")
PYEOF
cd $P && latexmk -pdf -interaction=nonstopmode -halt-on-error main.tex > /tmp/latexmk_p1.log 2>&1 || { echo "LATEX FAILED, see /tmp/latexmk_p1.log"; exit 1; }
echo "pages: $(pdfinfo main.pdf | awk '/^Pages/{print $2}')"
grep -c "Overfull" main.log | xargs echo "overfull:"; grep -E "undefined|Citation .* undefined|Reference .* undefined" main.log | head -5
D=$(date +%Y-%m-%d_%H%M); cp main.pdf "Lesnikov-PAA-TDSC-draft-$D.pdf"; echo "dated copy: $P/Lesnikov-PAA-TDSC-draft-$D.pdf"
