#!/bin/bash
# runs every job line; key comes from the environment only
cd "$(dirname "$0")"
OUT=../../results/live_gpt6luna
mkdir -p $OUT/logs
cat jobs.txt | xargs -P 40 -I{} bash -c 'args="{}"; tag=$(echo "$args" | tr -d "-" | tr " " "_"); ${PY:-python} run_live.py --agent openai:gpt-6-luna $args --out '"$OUT"' --budget-usd 0.25 --price-in 0.10 --price-cached 0.01 --price-out 0.50 --reasoning-effort none > '"$OUT"'/logs/$tag.txt 2>&1'
echo ALLDONE > $OUT/logs/ALLDONE
