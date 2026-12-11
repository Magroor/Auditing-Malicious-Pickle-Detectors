# Within-fold cross-source AUC (computed post hoc, December 2026)

This folder holds the analysis that the first comment of the journal review of 4 December 2026 asked for: the
cross-source AUC of each fold model of the second development run, computed from the scores that the fold model gives
its own held-out malicious files and the official checkpoints. It is exploratory and was computed post hoc. The
pre-specified external results of section 15 of the analysis plan stay as they are, and no threshold, verdict or
false-alarm count changes. Section 6.5, Table 4 (row 11), Table S11 (rows of 5 to 10 December 2026), Table S20
(continued) and Table S23 of the paper report it, and the protocol row of 2026-12-11 in `protocol/PREREGISTRATION.md`
points to this folder.

## Order of the work

1. `CHECK_RULES.md` fixed rules 1 to 4 before any refit, and `wfauc_check.py` wrote `check_report.json` (5 December
   2026). No AUC was computed.
2. `CHECK_RULES_addendum_2026-12-06.md` added rules 5 to 8, and `wfauc_check2.py` wrote `check2_report.json`
   (6 December 2026). No AUC was computed. Under rule 8, refits on the feature cache of the first development run
   reproduce the verdicts of the repeat scoring of 10 October 2026
   (`../external_official_benign_repeat_2026-10-10.json`) for FUSE, FUSE-C, FUSE-INV and SP-RF on all 166 files and
   those of META on 165.
3. `CHECK_RULES_pinned_2026-12-07.md` added rules 9 to 12 for the pinned libraries of the original runs, listed in
   `ENVIRONMENT_NOTE_pinned_2026-12-08.md` and `venv_pinned_freeze_2026-12-08.txt` (Python 3.10.0, NumPy 2.1.3,
   SciPy 1.15.3, scikit-learn 1.6.1 and CatBoost 1.2.10). `CHECK_RULES_addendum_META_2026-12-09.md` (rule 10a) was
   written before any refit in that environment. `wfauc_check3.py`, with `wfauc_common.py` and `wfauc_spcb.py`, wrote
   `check3_run_2026-12-10/check3_report.json` once, from 18:39:11 to 18:42:10 UTC on 10 December 2026. FUSE, FUSE-C,
   FUSE-INV, SP-RF and SP-CB pass rules 9 and 10 with a largest difference of 2.2e-16. META fails both (largest
   difference 0.0088 from its stored development scores and 0.0019 from its stored checkpoint scores, and no stored
   file matched under rule 10a), so it has no within-fold value.
4. The plan `PLAN_within_fold_auc_2026-12-06.md` fixes the statistic, the detectors (FUSE, FUSE-INV, SP-RF and
   SP-CB) and the wording of every outcome before the run. Its four earlier versions are kept here as
   `PLAN_within_fold_auc_2026-12-06_version1.md` to `_version4.md`, oldest first.
5. `wfauc_run.py` ran once, from 23:12:32 UTC (checks) and 23:15:34 UTC (start marker) to 23:15:45 UTC on
   10 December 2026, and wrote `run_2026-12-11/within_fold_auc.json` with the markers `WFAUC_STARTED.json` and
   `WFAUC_DONE.json`. The folder is named after the local date of the run. Its refits reproduce the stored development
   scores of the four detectors with a largest difference of 2.2e-16. `run_2026-12-11/RESULT.md` gives the values
   and the filled wording.

## What can be checked here

The scripts read cached feature files of the corpus and of the checkpoints, which are not released, so they cannot be
run from this repository. Each script records the SHA-256 of every input it read. `within_fold_auc.json` holds the
scores that every fold model gave its held-out malicious files and the checkpoints, keyed by SHA-256, so every within-fold
value of the paper can be recomputed from it. The pooled values need the checkpoint scores of the models trained
on all 886 unique files, which are not released. The self-tests of `wfauc_run.py` and `wfauc_check3.py` hold two invented Windows
paths as test strings. `wfauc_run.py` refuses to start when a marker file lies in its own folder or in its output
folder, which is why the markers are kept in `run_2026-12-11/` only.

The files are those that the runs read and wrote, byte for byte, with two exceptions. `check_report.json` and
`venv_pinned_freeze_2026-12-08.txt` were written with CRLF line endings and are committed with LF line endings
(SHA-256 as written: `f31beb488b92f1f154fa683289869670e6c3a37670ed1cb311bafdad62c0bee9` and `63a8a19582ae12d83f844b8694af08b529c07a24a875220cafaa6df5c760ca5f`). `run_2026-12-11/RESULT.md` is the record written after the
run with the local folder names and the list of later work removed. Its values are unchanged.

## SHA-256 of the files (LF line endings, as committed)

| File | SHA-256 |
|---|---|
| `CHECK_RULES.md` | `07f32190231f00fcde002fb1929c6d3cef394310cfe60ab401143d5d6f7b4312` |
| `CHECK_RULES_addendum_2026-12-06.md` | `780fefd64a92b8df9507d02ba31656c19d34acc3d66a9bf5f3c179662cb7ec2d` |
| `CHECK_RULES_addendum_META_2026-12-09.md` | `dee6a21c85ea73206f8dc727214ebbd5ee010d4a99b6b8ef3d2d54a26e299f46` |
| `CHECK_RULES_pinned_2026-12-07.md` | `db3c7e066bdcdfa61e7e097609d9412522c40746d09d3d5a0912368af740895d` |
| `ENVIRONMENT_NOTE_pinned_2026-12-08.md` | `e77323b3113707bb9b260de00ecc2cb2c1c9f51879a665f2a74b50db56789776` |
| `PLAN_within_fold_auc_2026-12-06.md` | `de8fd9806eeda5c33ef5cbb4dc5506709f8a549199d79c5c084970c8b3a51159` |
| `PLAN_within_fold_auc_2026-12-06_version1.md` | `1988d9b1c4ff25d82f7238fc7268642df4009458dd0a8d25d20e99265edec413` |
| `PLAN_within_fold_auc_2026-12-06_version2.md` | `25d12f95c8aba533dabcae319ecba5f4e49170f408bda66ed20e4c3f67b00dd8` |
| `PLAN_within_fold_auc_2026-12-06_version3.md` | `ece8e0af6f86ad6b67a2acd721229c755bd6277547f389574c3b16eedef96836` |
| `PLAN_within_fold_auc_2026-12-06_version4.md` | `5e8733bb9295b4d29a4087fdad40ec33ced54302b7d85b99fa9b70719b1d51ce` |
| `check2_report.json` | `6a38e6ddbcf814e4fad10a527c8f90b6d620302477bcd00b4288401e17858c50` |
| `check3_run_2026-12-10/check3_report.json` | `976e9271f96ef635eb98efad3ca466e9653209225fe0048ae28882ed72ea1f0e` |
| `check_report.json` | `528c8389b62b34b4aa5e59179326d59cf6c76b723baad358143a48182ab4bd82` |
| `run_2026-12-11/RESULT.md` | `7d9ed3578cf743342051eb592db5ee1b6ee38cea2f83e9169e7d2e5f8aad7779` |
| `run_2026-12-11/WFAUC_DONE.json` | `d5af950ed1f6a09375ce34aad33d5eee82b5bf240cb161ebb72d6ccbf8f6c2d0` |
| `run_2026-12-11/WFAUC_STARTED.json` | `d84ded7eaf7c6011409f85ae63da54e879c0a156b68e26735944544da8776b19` |
| `run_2026-12-11/within_fold_auc.json` | `100b1ba4f9d6ac8052d534abeec9089de7d3a50805d876a8edd05a9968981415` |
| `venv_pinned_freeze_2026-12-08.txt` | `3a6bfda5394af473d316fe678d8b6b47b0bd182ae401c33dada3d8f565735f31` |
| `wfauc_check.py` | `bd82fa6a2b4f5f5e5d2dce3f5ff154ee2e504e794bfc65e958c4a1c48ada1e05` |
| `wfauc_check2.py` | `12d64c3d0b42514701df7b0cf7082d9a7531cac5ad611f2cac7b9798d83ec30b` |
| `wfauc_check3.py` | `52e09d5e1fe065a3a0e503bfcc2796d1ad5f274b5c61db002dca83e262c4a0c1` |
| `wfauc_common.py` | `ffe9126cfaab521b4d5f82c4e52586ff836bc399bc1121583ac7791e0a4fdf8e` |
| `wfauc_run.py` | `177e5458c8da2077efab9b4cd4a24c07d147aacad70eddd28babee9a22cc7994` |
| `wfauc_spcb.py` | `c8fe61d6c076d3e37821c67e7439264c2c7530cd5909543ee9ee8878cf7f4fb1` |
