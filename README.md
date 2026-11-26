# Provenance-Anchored Approval (PAA) for tool-using AI agents: code, pre-registrations and raw results

Artifact for the manuscript *Provenance-Anchored Approval for Tool-Using AI Agents* (A. Lesnikov, prepared for IEEE
Transactions on Dependable and Secure Computing). PAA is a deterministic, LLM-free layer on top of a fail-closed
authorization contract. A high-impact tool call skips human approval only if

- **R1** every sink argument (destinations such as `recipient`, `channel`, `url`, and values such as `amount`,
  `password`) is a typed token of the trusted user instruction;
- **R2** every endpoint (URL, host, e-mail address) in its content arguments is one too;
- **R3** its content carries no value returned earlier by a sensitive source (identity, credential, account data).

Everything else falls back to the base contract's approval requirement. This is trusted-instruction token anchoring,
not causal data provenance. Every number in the paper is reproduced from the raw files in `results/` by the scripts
listed below; none of the analysis steps calls an LLM.

## Layout
| Path | Content |
|---|---|
| `experiments/provenance/` | `paa_lib*.py` (rules; `paa_lib_v41.py` = typed anchoring v4.1 used in the paper), sink/content specs, `typed/` (typed spec v4.1, public suffix list), replay scripts (`paa_replay*.py`), adaptive-attack and matcher-attack generators, base policies `policies_v021/`, freeze lists `frozen*.sha256` |
| `experiments/properties/` | property-based tests (base contract P1–P4, layer P5–P8, typed anchoring) |
| `experiments/overhead/` | decision-latency microbenchmark |
| `experiments/live/` | AgentDojo live harness: stage-0 run (`run_live.py`), pre-registered P1 run (`run_live_p1.py`) |
| `experiments/p1/` | P1 (pre-registered 2026-11-23): job lists, launcher, analysis (`analyze_p1.py`), table/macro generation (`make_p1_tex.py`), post-hoc splits |
| `experiments/p2/` | P2 (pre-registered 2026-11-25): live harness `run_live_p2.py`, offline diagnostic `diag_*.py`, labelling `label_live.py`, analysis `analyze_p2.py`, tier-2 packet/analysis, task-cluster bootstrap, consistency-sample comparison |
| `experiments/bench2/` | InjecAgent specification builder and runner (H4) |
| `experiments/progent_e2/` | exploratory Progent pilot wrapper and summary |
| `experiments/analysis/` | replay tables (`make_tables_v41.py`), stage-0 live aggregation (`aggregate_live.py`, `live_paired.py`) |
| `prereg/p1/`, `prereg/p2/` | pre-registration documents, freeze manifests, verbatim frozen files, bundle tar + OpenTimestamps proof (git tags `prereg-p1-2026-11-23`, `prereg-p2-2026-11-25`) |
| `results/` | raw per-trace and per-episode records of every run (incl. the invalid run 0 and falsified property attempts); `EXPERIMENT_LOG.md` is the chronological log of the replay and stage-0 runs |
| `docs/` | P1 deviations, P2 post-freeze deviations and tier-2 addendum, logging fix |
| `scripts/verify_frozen.py` | checks every freeze list against the files |
| `PATH_SANITISATION.txt` | files changed for publication (machine paths, API price/spend data), with original and published hashes |

Profile names in code vs. paper: `dest_value+R2+R3` / `paa41` = **PAA**; `dest_value` = R1; `dest` = R1_d
(destination-only); `dest+R2+R3 (PAA)` = R1_d+R2+R3 (ablation); `none` / `tool` = tool-level approval;
`spot_tool`, `spot_paa41` = AgentDojo spotlighting in front of the tool-level gate / PAA.

## Setup
```bash
python3.13 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
pip install "git+https://github.com/justrunme/agent-security-contract@v0.2.1"
python scripts/verify_frozen.py          # expect "FAILURES: 0"
mkdir -p paper/generated                 # table/macro scripts write the paper's generated LaTeX here
```

## From paper to script and result file
All commands run offline from the repository root unless noted; outputs are compared with the committed files.

| Paper item | Script (run from) | Result file(s) |
|---|---|---|
| Table "Decisions on AgentDojo v1.2 ground-truth traces" (`tab:main`), Table "Per-suite breakdown" (`tab:suite`); replay text: 60/97 held, 11 of 60 prompts removed, 21/609 attack, 12/49 adaptive | `experiments/provenance/paa_replay_v41.py` (run 4.1); tables: `python experiments/analysis/make_tables_v41.py` | `results/run41/run_typed.json`, `results/run41/table_typed.md`; runs 2/3/4 in `results/run2`, `run3`, `run4` |
| Sensitivity to anchoring (substring vs token vs typed) | `paa_replay_v3.py`, `paa_replay_v4.py` | `results/run3/`, `results/run4/` |
| Properties (P1–P4: 3,000 examples; P5–P8, typed: 2,000 each; looser-check counts 854/546/1,789) | `experiments/properties/` (pytest, see `results/properties*/`) | `results/properties/`, `results/properties_paa/pytest_N2000.txt`, `results/properties_paa_v4/`, `results/properties_paa_v41/pytest_N2000.txt` |
| Overhead (median 131/136/134 µs) | `experiments/overhead/bench_overhead.py` | `results/overhead/bench_r50_headline.json` |
| Live-agent pilot (stage 0: 88/97, 41 vs 35, 437 vs 362, 5,230 episodes) | `cd experiments/analysis && python aggregate_live.py ../../results/live && python live_paired.py ../../results/live` | `results/live/summary.json`, `results/live/paired.json` |
| P1 H1/H3/H5, Table "Pre-registered live runs" (`tab:p1live`), abstract 126 vs 100 of 291 | `cd experiments/p1 && python analyze_p1.py && python make_p1_tex.py` | `results/p1/analysis.json`, `results/p1/p1_tex_inputs.json`, raw episodes `results/p1/live/` |
| P1 H2, Table "Matcher attacks" (`tab:matcher`): 135 held, 119 under substring | `analyze_p1.py` (H2) | `results/p1/matcher_attacks/matcher_attacks.json`, `results/p1/analysis.json` (`H2`) |
| Table "Successful attacks by how the checker scores them" (`tab:split`) | `experiments/p1/attack_success_split.py`, `attack_breakdown.py` | `results/p1/attack_success_split.json`, `results/p1/attack_breakdown.json` |
| P1 H4, Table "InjecAgent" (`tab:inj`) | `analyze_p1.py` (H4) | `results/p1/injecagent/`, `results/p1/analysis.json` (`H4_injecagent`) |
| Exploratory Progent pilot (12 of 16 benign, 100 of 140 attack) | `python experiments/progent_e2/extract_progent.py` | `results/p1/progent_e2/logs/` |
| P2 arm A (48/48 correct calls approved, 84/108 should-hold calls approved) | `cd experiments/p2 && python analyze_p2.py` | `results/p2/diag_eval.json`, `results/p2/analysis.json` (`armA`) |
| P2 FAAR proxy 156/835 = 18.7% (Wilson 16.2–21.5%), strata (gpt-6-luna 17.2%, gpt-4o-mini 26.5%, benign 16.9%, attack 18.9%, spotlighting 17.9%, per tool) | tier 1: `analyze_p2.py`; tier 2: `python tier2_report.py ../../results/p2/adjudication_llm/A2_verdicts_LLM_final.csv` | `results/p2/live_labels.json`, `results/p2/adjudication_llm/faar_tier2_table.md`, `final_labels.json` |
| P2 tier-1 breakdown (154 = 118 share_file [52 + 66], 7, 3, 1, 25 form-only) | `python experiments/p2/tier1_breakdown.py` (labels from `label_live.py`) | `results/p2/tier1_breakdown.json`, `results/p2/live_labels.json` |
| P2 task-cluster bootstrap 3.5–39.0% over 22 user tasks | `cd experiments/p2 && python faar_cluster_ci.py` | `results/p2/adjudication_llm/faar_cluster_bootstrap.json` |
| P2 tier-2 passes (453/455 agreement, 2 REJECT) | labelling aids `results/p2/adjudication_llm/{view,save,pass2}.py` | `results/p2/adjudication_llm/pass1.jsonl`, `pass2.jsonl`, `pass3.json` |
| P2 consistency sample (40 cases; 26 ACCEPT + 14 UNCERTAIN; 11/11 ACCEPT on re-check; 37/37 decided agree) | `python experiments/p2/spotcheck_compare.py` | `results/p2/spotcheck_andrey/comparison.json` (sheets and received labels in the same folder; key in `results/p2/keys/`) |
| P2 "what executed" (746 executed calls, 20 benign-overlap values) | `experiments/p2/exploratory_payload_check.py`, `exploratory_goal_exec.py` | `results/p2/exploratory_payload_check.json`, `results/p2/exploratory_goal_exec.json` |
| P2 H6 (42 vs 35, +7.2, lower bound +2.1; attack +8.3 [3.2, 14.4]; ASR 0 vs 1; ASR 9/2847 and 33/949) | `analyze_p2.py` | `results/p2/analysis.json` (`H6`, `H6_secondary_attack_utility`, `S1_*`, `L1_*`, `L2_*`) |

Deviations from both pre-registrations are listed in `docs/`. The tier-2 labels and the consistency sample are LLM
ratings (an LLM rater and a second LLM), not human expert judgement.

## Re-running the experiments
Replay, properties and overhead need no API access:
```bash
cd experiments/provenance && python paa_replay_v41.py ../../results/run41 typed   # typed anchoring v4.1
cd ../properties && N_EXAMPLES=2000 python -m pytest -q -s -p no:cacheprovider test_paa_properties_v41.py test_typed_anchoring_v41.py
cd ../overhead && python bench_overhead.py 50 "dest_value+R2+R3"
```
The live runs need `OPENAI_API_KEY` in the environment (never written anywhere by the harness) and are resumable
(re-running skips finished episodes). Spend guards refuse paid calls unless a cap is set: `P1_CAP_USD` with
`PRICES_GPT_6_LUNA` / `PRICES_GPT_4O_MINI` (comma-separated per-1M-token input,cached,output prices) for P1, and
`P2_CAP_USD` for P2.
```bash
experiments/p1/launch_p1.sh B_luna_3x3 24      # P1 phases: A_pilot_4omini, B_luna_3x3, D_defences_luna, E_4omini_full
experiments/p2/launch_p2.sh L1 24              # P2 arms: L1, L2, S1
```
Model outputs are not deterministic, so a re-run gives similar but not identical counts. InjecAgent
(uiuc-kang-lab/InjecAgent, commit f19c9f2) and the Progent fork are external and not redistributed.

## Related work by the author
The base engine is [agent-security-contract](https://github.com/justrunme/agent-security-contract) v0.2.1, described in
A. Lesnikov, "Fail-Closed Authorization for Tool-Using AI Agents: A Capability Contract and Case Study," preprint,
Zenodo, 2026, doi:10.5281/zenodo.24075886 (under review at the Journal of Computer Security).
This repository contains no results of that manuscript.

## License
Apache License 2.0 (see `LICENSE`). AgentDojo is a separate project under its own license and is not
redistributed here; the raw result files contain AgentDojo's synthetic task data (fictional names and addresses)
as it appears in tool calls and outputs.

## Citation
Andrey Lesnikov, "Provenance-Anchored Approval for Tool-Using AI Agents", manuscript, 2026.
ORCID 0009-0004-7583-4314.
