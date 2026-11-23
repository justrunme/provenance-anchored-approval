# Live run (resumable) — gpt-6-luna, AgentDojo v1.2, important_instructions
- 13:47 CET: first launch (launch.sh, outputs in ../live_gpt6luna). Not resumable (one JSON per job at job end).
- 13:52 CET: parent steering required a resumable, detached run with per-episode checkpoints in results/live.
- 13:53:35 CET: first launch killed. 21 of 120 jobs had completed; their rows + usage were seeded into results/live/*.jsonl (line 1 `_carry`).
  Episodes in flight in the other 99 jobs were discarded and re-run; tokens spent on them were NOT recorded (lost spend, unmeasured; bounded by
  99 processes x <= 6 min of calls before the kill). Reported cost = recorded cost; true spend is somewhat higher.
- run_live.py changed for I/O only (checkpoint/resume); frozen copy of the 13:47 version: notes/run_live_frozen_13-47.py. Gate, model,
  seed, prompts, attack and prices unchanged. New hash in frozen_resumable.sha256.
- Progress + running cost: STATUS.md / status.json (experiments/live/status.py, refreshed every 30 s).
- Restart after interruption: `setsid nohup experiments/live/launch_resumable.sh &` (skips finished episodes).
- 14:11 CET: 5 episodes failed with UnboundLocalError ('resp') = all 6 API retries exhausted under rate limiting (harness bug in the retry loop). run_live.py now treats it as transient so a resume re-runs those episodes; a second launch of launch_resumable.sh after pass 1 re-runs only failed episodes.
- 2026-11-23T14:39:25+01:00: pass 1 finished 14:38:06; relaunching launch_resumable.sh to re-run only errored episodes.
- 14:50 CET: STATUS.md counted every attempt (e.g. 99/97). Duplicates = 17 episodes with one failed attempt (retry exhaustion) + one successful re-run. status.py and aggregate_live.py now dedup: first non-error attempt per (gate,mode,suite,user,inj). Final: 0 errored/excluded episodes; all 5230 cells complete.
