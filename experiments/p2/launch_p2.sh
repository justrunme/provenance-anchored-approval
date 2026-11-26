#!/bin/bash
REPO="$(cd "$(dirname "$0")/../.." && pwd)"  # repository root
# Usage: launch_p2.sh <arm L1|L2|S1> <parallel>. Resumable (per-episode JSONL checkpoints in results/p2/live).
# Global P2 cap from env P2_CAP_USD (p2_budget.py; default 0 = no paid call). Key only from env OPENAI_API_KEY.
PH=$1; PAR=${2:-16}; cd $REPO/experiments/p2
OUT=$REPO/results/p2/live; PY="${PY:-python3}"; mkdir -p $OUT/logs; export OUT PY
for pass in 1 2 3; do
  echo "arm $PH pass $pass start $(date -Is)"
  cat $REPO/experiments/p2/jobs_$PH.txt | xargs -P $PAR -I{} bash -c 'args="{}"; tag=$(echo "$args" | tr -d "-" | tr " /:" "___");
    case "$args" in *gpt-6-luna*) P="--reasoning-effort none";; *) P="";; esac;
    $PY run_live_p2.py $args --out "$OUT" $P >> "$OUT/logs/$tag.txt" 2>&1 || echo "FAIL $tag $(date -Is)" >> "$OUT/logs/failures.txt"'
  echo "arm $PH pass $pass end $(date -Is)"
  $PY -c "import sys; sys.path.insert(0,'$REPO/experiments/p2'); import p2_budget as B; sys.exit(0 if B.total()+0.05 < B.CAP_USD else 1)" || { echo "global P2 cap reached $(date -Is)"; break; }
done
touch $OUT/logs/DONE_$PH
