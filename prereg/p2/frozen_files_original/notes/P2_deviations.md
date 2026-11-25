# P2 deviations log
- 2026-11-25 13:49 (BEFORE any P2 data, before any push): first freeze (manifest sha 16ab0537..., bundle b9cac39c..., OTS
  stamped 13:49:08) superseded. Reason: gitleaks flagged the synthetic API tokens in Arm A cases (prefix "sk_live_",
  random hex) as Stripe keys; publishing secret-shaped strings is unsafe and would trip push protection. Token prefix
  changed to "apitoken-synthetic-" (same length class, still an identifier-like token for R3); dataset regenerated with
  the same seed; re-hashed, re-stamped. No P2 result had been computed. Superseded files kept in notes/prereg_p2/superseded_1349/.
