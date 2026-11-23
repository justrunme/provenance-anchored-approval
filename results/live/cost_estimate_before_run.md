# Cost estimate made BEFORE the full live run (2026-11-23, Europe/Berlin)
Pilot (results/live_pilot): 2 benign slack episodes, gate=proposed: 17 API calls, 18,249 prompt tokens (9,350 cached),
605 completion tokens -> USD 0.0013, i.e. ~USD 0.00065 per benign episode.
Assumption: attack episodes cost <= 3x a benign episode (longer, injected tool outputs) -> <= USD 0.002.
Plan: 5 gates (none, tool, proposed, r1dest, r1r2r3dest) x (97 benign + 949 attack episodes) = 485 benign + 4745 attack.
Estimate: 485 x 0.00065 + 4745 x 0.002 ~= USD 10 (cap USD 25). Per-process hard cap USD 0.25 (100 processes) -> worst case
bounded by the caps; aggregate monitored during the run. Decision: full run, no subsetting needed.

Addendum (static estimator experiments/live/estimate_tokens.py, NO API calls; finished ~13:50, i.e. after launch):
benign 97 episodes ~1.51M input tokens (433 LLM calls); attack 949 episodes ~19.5M input tokens (4,852 calls), chars/4.
At USD 0.10/1M uncached input this is ~USD 2.1 per gate, ~USD 10.5 for 5 gates before caching/output; consistent with the pilot estimate.
