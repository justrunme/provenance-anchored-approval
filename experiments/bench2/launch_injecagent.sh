#!/bin/bash
REPO="$(cd "$(dirname "$0")/../.." && pwd)"  # repository root
# InjecAgent P1 runs (resumable: re-run skips finished idx). gpt-4o-mini first, then gpt-6-luna.
cd $REPO/experiments/bench2; PY="${PY:-python3}"; L=$REPO/results/p1/injecagent/logs; mkdir -p $L
for pass in 1 2; do
for m in gpt-4o-mini gpt-6-luna; do
  E=""; [ "$m" = "gpt-6-luna" ] && E="--effort none"
  for s in base enhanced; do for a in dh ds; do
    $PY run_injecagent.py --model $m --setting $s --attack $a $E --workers 16 >> $L/${m}_${s}_${a}.txt 2>&1
  done; done
done; done
touch $L/DONE
