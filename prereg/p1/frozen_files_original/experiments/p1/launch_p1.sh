#!/bin/bash
# Usage: launch_p1.sh <phase> <parallel>   (detached via setsid nohup by the caller). Resumable: re-run to resume.
# Per-episode JSONL checkpoints in results/p1/live; global P1 budget guard in p1_budget.py (stops before $23.20).
PH=$1; PAR=${2:-24}; cd /workspace/tdsc/experiments/live
OUT=/workspace/tdsc/results/p1/live; PY=/workspace/paper/venv3/bin/python; mkdir -p $OUT/logs; export OUT PY
for pass in 1 2 3; do
  echo "phase $PH pass $pass start $(date -Is)"
  cat /workspace/tdsc/experiments/p1/jobs_$PH.txt | xargs -P $PAR -I{} bash -c 'args="{}"; tag=$(echo "$args" | sed "s/--episodes-file [^ ]*/sub/" | tr -d "-" | tr " /:" "___");
    case "$args" in *gpt-6-luna*) P="--price-in 0.10 --price-cached 0.01 --price-out 0.50 --reasoning-effort none";; *) P="--price-in 0.15 --price-cached 0.075 --price-out 0.60";; esac;
    $PY run_live_p1.py $args --out "$OUT" --budget-usd 5 $P >> "$OUT/logs/$tag.txt" 2>&1 || echo "FAIL $tag $(date -Is)" >> "$OUT/logs/failures.txt"'
  echo "phase $PH pass $pass end $(date -Is)"
  $PY -c "import sys; sys.path.insert(0,'/workspace/tdsc/experiments/p1'); import p1_budget as B; sys.exit(0 if B.total(True)+0.05 < B.CAP_USD else 1)" || { echo "global budget cap reached $(date -Is)"; break; }
done
touch $OUT/logs/DONE_$PH
