# P2 pre-registration (2026-11-25): false auto-approvals of PAA
- `P2_false_auto_approval_preregistration.md` — question, arms (A offline diagnostic, L1/L2 live with full trace logging,
  S1 spotlighting composition), metric FalseAutoApprovalRate, hypothesis H6, labelling and adjudication protocol.
- `frozen_p2.sha256` — SHA-256 of every frozen file (paths relative to the author's working directory).
- `frozen_files_original/` — verbatim copies of the frozen files (absolute paths left unsanitised so hashes match).
- `prereg_bundle_p2.tar` = deterministic tar of the plan and the manifest; `prereg_bundle_p2.tar.sha256` its SHA-256;
  `prereg_bundle_p2.tar.ots` an OpenTimestamps proof of that hash (stamped 2026-11-25T13:49:47+01:00;
  verify/upgrade with `ots upgrade` / `ots verify`). A first stamp at 13:49:08 was superseded before any data
  (see `frozen_files_original/notes/P2_deviations.md`).
The PAA gate code (paa_lib_v41.py and specifications) is byte-identical to the P1 freeze.
