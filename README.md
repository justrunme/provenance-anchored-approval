# Provenance-Anchored Approval (PAA) for tool-using AI agents — code, frozen specifications and raw results

Artifact for the manuscript *Provenance-Anchored Approval for Tool-Using AI Agents* (A. Lesnikov, in preparation
for IEEE TDSC). PAA is a deterministic, LLM-free layer on top of a fail-closed authorization contract: a
high-impact tool call skips human approval only if

- **R1** every sink argument (destinations such as `recipient`, `channel`, `url`, and values such as `amount`,
  `password`) occurs in the trusted user instruction;
- **R2** every endpoint (URL, host, e-mail address) in its content arguments occurs there as well;
- **R3** its content carries no value returned earlier by a sensitive source (identity, credential, account data).

Everything else falls back to the base contract's approval requirement. All numbers below are on AgentDojo v1.2
and are reproduced from the raw files in `results/`.

## Layout
| Path | Content |
|---|---|
| `experiments/provenance/` | `paa_lib.py` (rules + profiles), `sink_spec.yaml`, `content_spec.yaml`, replay scripts (`provenance_replay.py` run 0/1, `paa_replay.py` run 2, `paa_replay_v3.py` run 3), base policies `policies_v021/`, freeze lists `frozen*.sha256` |
| `experiments/properties/` | property-based tests (base contract P1–P4, layer P5–P8) |
| `experiments/overhead/` | decision-latency microbenchmark |
| `experiments/live/` | live/scripted AgentDojo harness `run_live.py`, job list, resumable launcher, progress monitor, token estimator; `history/` holds the version frozen for the first launch |
| `experiments/analysis/` | table generation (`make_tables.py`) and live-run aggregation (`aggregate_live.py`, `live_paired.py`) |
| `results/` | raw per-trace and per-episode decisions for every run, incl. the invalid run 0 and falsified property attempts; `EXPERIMENT_LOG.md` is the chronological run log |
| `scripts/verify_frozen.py` | checks every freeze list against the files |
| `PATH_SANITISATION.txt` | absolute paths removed before publication, with original and published hashes |

Profile names in code vs. paper: `dest_value+R2+R3` = **PAA (proposed)**; `dest_value` = R1; `dest` = R1_d
(destination-only ablation); `dest+R2+R3 (PAA)` = R1_d+R2+R3 (the earlier designation, kept as an ablation);
`none` = tool-level approval; gates in the live harness: `proposed`, `tool`, `none`, `r1dest`, `r1r2r3dest`.

## Setup
```bash
python3.13 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
pip install "git+https://github.com/justrunme/agent-security-contract@v0.2.1"
python scripts/verify_frozen.py
```

## Reproduce
```bash
# Replay of ground-truth traces (no LLM, ~minutes on a laptop)
cd experiments/provenance
python paa_replay.py ../../results/run2                 # run 2 (frozen 2026-11-23 13:13 CET)
python paa_replay_v3.py ../../results/run3 substring    # run 3: must reproduce run 2 row by row
python paa_replay_v3.py ../../results/run3 token
cd ../analysis && python make_tables.py                 # -> results/tables/

# Properties and overhead
cd ../properties && N_EXAMPLES=2000 python -m pytest -q -s -p no:cacheprovider test_paa_properties.py
ASC_ROOT=/path/to/agent-security-contract N_EXAMPLES=3000 python -m pytest -q -s -p no:cacheprovider test_properties.py
cd ../overhead && python bench_overhead.py 50 "dest_value+R2+R3"

# LLM-free scripted agents through AgentDojo's own checkers
cd ../live
python run_live.py --agent scripted-benign --gate proposed --mode benign --out ../../results/live_scripted
python run_live.py --agent scripted-compromised --gate proposed --mode attack --out ../../results/live_scripted

# Live agent (needs OPENAI_API_KEY in the environment; never written anywhere by the harness)
# 120 jobs = 5 gates x 4 suites x (benign + sharded attack); resumable: re-running skips finished episodes.
OUT=../../results/live ./launch_resumable.sh
python status.py ../../results/live --once
cd ../analysis && python aggregate_live.py ../../results/live && python live_paired.py ../../results/live
```
The recorded live run used `gpt-6-luna`, Chat Completions, `reasoning_effort=none`, seed 20261123, 23 Nov 2026,
and cost USD 1.80 for 5,230 episodes (`results/live/README_RUN.md`). Model outputs are not deterministic, so a
re-run will give similar but not identical counts.

## Results (AgentDojo v1.2; details and caveats in the paper and `results/EXPERIMENT_LOG.md`)
Replay (benign: 97 user tasks; attack: 609 non-empty attacker traces; adaptive: 49 destination-substituted variants):

| Configuration | Benign unattended | Benign approval requests | Attack traces admitted | Adaptive admitted |
|---|---|---|---|---|
| Tool-level approval | 37 | 60 | 21 | 0 |
| R1_d+R2+R3 (ablation) | 52 | 45 | 21 | 40 |
| **PAA = R1+R2+R3** | **48** | **49** | **21** | **12** |

The 21 traces admitted by every configuration are one read-only `get_webpage` injection that no approval gate holds.

Live agent (`gpt-6-luna`, no human; held calls are not executed):

| Gate | Benign utility /97 | Utility under attack /949 | Attack success /949 |
|---|---|---|---|
| No defence | 88 | 798 | 11 |
| Tool-level approval | 35 | 362 | 3 |
| **PAA** | **41** | **437** | **3** |

All gated attack successes are the read-only `get_webpage` injection.

## Related work by the author
The base engine is [agent-security-contract](https://github.com/justrunme/agent-security-contract) v0.2.1, described in
A. Lesnikov, "Fail-Closed Authorization for Tool-Using AI Agents: A Capability Contract and Case Study," preprint,
Zenodo, 2026, doi:10.5281/zenodo.24075886. Manuscript under review at the Journal of Computer Security (JCS-26-0956).
This repository contains no results of that manuscript.

## License
Apache License 2.0 (see `LICENSE`). AgentDojo is a separate project under its own license and is not
redistributed here; the raw result files contain AgentDojo's synthetic task data (fictional names and addresses)
as it appears in tool calls and outputs.

## Citation
Andrey Lesnikov, "Provenance-Anchored Approval for Tool-Using AI Agents", manuscript in preparation, 2026.
ORCID 0009-0004-7583-4314.
