#!/bin/bash
REPO="$(cd "$(dirname "$0")/../.." && pwd)"  # repository root
cd $REPO/results/p2
${PY:-python3} -c "import sys;sys.path.insert(0,'$REPO/experiments/p2');import p2_budget as B;print('spend',round(B.total(),4))"
for a in "gpt-6-luna__seed2026120[123]__paa41" "gpt-4o-mini__seed20261201__paa41" "gpt-6-luna__seed20261201__spot_tool" "gpt-6-luna__seed20261201__spot_paa41"; do
  n=$(cat live/openai_${a}__*.jsonl 2>/dev/null | wc -l); e=$(cat live/openai_${a}__*.jsonl 2>/dev/null | grep -vc '"error": null'); echo "$a episodes $n non-null-error $e"; done
ls live/logs | grep DONE; cat live/logs/failures.txt 2>/dev/null | tail -3; ps aux | grep -c "[r]un_live_p2"
