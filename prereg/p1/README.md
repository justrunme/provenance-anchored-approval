# P1 pre-registration (2026-11-23)
- `P1_prereg_2026-11-23.md` — hypotheses H1–H4 (confirmatory), H5/E1–E3 (exploratory), budget, analysis.
- `frozen_p1.sha256` — SHA-256 of every frozen file (paths relative to the author's `experiments/` directory; the
  InjecAgent files refer to uiuc-kang-lab/InjecAgent commit f19c9f2, not redistributed here).
- `frozen_files_original/` — verbatim copies of the author's frozen files (unsanitised absolute paths kept so that the
  hashes match `frozen_p1.sha256`).
- `prereg_bundle_p1.tar` = deterministic tar of the two files above (prereg + manifest);
  `prereg_bundle_p1.tar.sha256` its SHA-256; `prereg_bundle_p1.tar.ots` an OpenTimestamps proof of that hash
  (stamped 2026-11-23T15:53:46+01:00; verify/upgrade with `ots upgrade` / `ots verify`).
