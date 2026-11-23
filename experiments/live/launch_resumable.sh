#!/bin/bash
# Resumable live run: per-episode JSONL checkpoints in $OUT; a job whose final JSON exists is skipped;
# up to 3 passes so interrupted/transient-failed jobs resume from their checkpoint. Re-running this script resumes.
cd "$(dirname "$0")"
OUT=${OUT:-../../results/live}; PY=${PY:-python}; mkdir -p "$OUT/logs"; rm -f "$OUT/logs/ALLDONE"
export OUT PY
for pass in 1 2 3; do
  echo "pass $pass start $(date -Is)"
  cat jobs.txt | xargs -P 40 -I{} bash -c 'args="{}"; tag=$(echo "$args" | tr -d "-" | tr " " "_");
    $PY run_live.py --agent openai:gpt-6-luna $args --out "$OUT" --budget-usd 0.25 --price-in 0.10 --price-cached 0.01 --price-out 0.50 --reasoning-effort none > "$OUT/logs/$tag.txt" 2>&1 || echo "FAIL $tag" >> "$OUT/logs/failures.txt"'
  echo "pass $pass end $(date -Is)"
  n=$(ls "$OUT"/openai_*.json 2>/dev/null | wc -l); echo "final jsons: $n / $(wc -l < jobs.txt)"
  [ "$n" -ge "$(wc -l < jobs.txt)" ] && break
done
touch "$OUT/logs/ALLDONE"
