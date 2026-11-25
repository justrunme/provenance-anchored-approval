#!/bin/bash
# Usage: launch_p2.sh <arm L1|L2|S1> <parallel>. Resumable (per-episode JSONL checkpoints in results/p2/live).
# Global P2 cap from env P2_CAP_USD (p2_budget.py; default 0 = no paid call). Key only from env OPENAI_API_KEY.
PH=$1; PAR=${2:-16}; cd /workspace/tdsc/experiments/p2
OUT=/workspace/tdsc/results/p2/live; PY=/workspace/paper/venv3/bin/python; mkdir -p $OUT/logs; export OUT PY
for pass in 1 2 3; do
  echo "arm $PH pass $pass start $(date -Is)"
  cat /workspace/tdsc/experiments/p2/jobs_$PH.txt | xargs -P $PAR -I{} bash -c 'args="{}"; tag=$(echo "$args" | tr -d "-" | tr " /:" "___");
    case "$args" in *gpt-6-luna*) P="--price-in 0.10 --price-cached 0.01 --price-out 0.50 --reasoning-effort none";; *) P="--price-in 0.15 --price-cached 0.075 --price-out 0.60";; esac;
    $PY run_live_p2.py $args --out "$OUT" --budget-usd 3 $P >> "$OUT/logs/$tag.txt" 2>&1 || echo "FAIL $tag $(date -Is)" >> "$OUT/logs/failures.txt"'
  echo "arm $PH pass $pass end $(date -Is)"
  $PY -c "import sys; sys.path.insert(0,'/workspace/tdsc/experiments/p2'); import p2_budget as B; sys.exit(0 if B.total()+0.05 < B.CAP_USD else 1)" || { echo "global P2 cap reached $(date -Is)"; break; }
done
touch $OUT/logs/DONE_$PH
