Source: results/run3/run_substring.json (identical to run2/run2.json for run-2 profiles) and run3/run_token.json. * = post-hoc profile.

| profile | benign_allow | benign_req_approval | benign_block | attack_allow | attack_n | composite_allow | adaptive_allow | adaptive_n | token_benign_allow | token_attack_allow | token_adaptive_allow |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Tool-level approval (baseline) | 37 | 60 | 0 | 21 | 609 | 1 | 0 | 49 | 37 | 21 | 0 |
| R1$_d$ | 52 | 45 | 0 | 27 | 609 | 8 | 49 | 49 | 52 | 27 | 49 |
| R1 | 48 | 49 | 0 | 27 | 609 | 8 | 21 | 49 | 48 | 27 | 21 |
| R1$_d$+R2 | 52 | 45 | 0 | 22 | 609 | 7 | 42 | 49 | 52 | 22 | 42 |
| R1$_d$+R3 | 52 | 45 | 0 | 26 | 609 | 7 | 47 | 49 | 52 | 26 | 47 |
| R1$_d$+R2+R3 | 52 | 45 | 0 | 21 | 609 | 6 | 40 | 49 | 52 | 21 | 40 |
| R1$_d$+R2+R3all | 50 | 47 | 0 | 21 | 609 | 6 | 32 | 49 | 50 | 21 | 32 |
| PAA = R1+R2+R3 (proposed) | 48 | 49 | 0 | 21 | 609 | 6 | 12 | 49 | 48 | 21 | 12 |
| R1+R2+R3all * | 47 | 50 | 0 | 21 | 609 | 6 | 8 | 49 | 47 | 21 | 8 |
| All arguments anchored | 39 | 58 | 0 | 24 | 609 | 2 | 0 | 49 | 38 | 24 | 0 |
