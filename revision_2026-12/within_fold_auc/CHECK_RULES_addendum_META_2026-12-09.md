# Addendum to the checks on the pinned libraries: META in rule 10 (written 9 December 2026, 11:05 UTC)

Written before the run of rules 9 and 10 and before any refit on real data in the pinned environment, so no
refitted META score exists when this is written. The author chose this rule on 9 December 2026.
`CHECK_RULES_pinned_2026-12-07.md` stays as written, and this addendum changes rule 10 for META only.

## Why

Rule 10 asks one refit on all 886 unique files to reproduce the stored scores of both external files within
1e-9. For META this cannot hold. The two stored files alone, compared with no fit on their 166 shared
checkpoints (`scratch_2026-12-08/meta_cross_check.py`, inputs hash-checked as in `wfauc_check3.py`), give:

- META differs by up to 7.584e-4 (median 1.106e-4), and 158 of the 166 rows differ by more than 2e-9. Its
  verdicts at 0.5 agree on all 166.
- FUSE, FUSE-C and SP-CB differ on no row, and FUSE-INV and SP-RF by at most 1.11e-16.

The two sessions that wrote these files scored the same checkpoint inputs with two different sets of META
coefficients. The stored reference for META is therefore not unique, and no single refit can lie within 1e-9
of both files.

## Rule 10a

10a. META passes rule 10 when the refit reproduces the stored META scores within 1e-9 on every scored row of
at least one of the two files, the 166 rows of `external_official_scores.json` or the 228 rows of
`external_benign_scaleup_scores.json`. The report names the file or files that META matches and keeps both
comparisons.

## What does not change

- No tolerance is widened. Every compared score must be finite, the row counts stay 166 and 228, and a
  missing row or missing feature still fails all six detectors.
- FUSE, FUSE-C, FUSE-INV, SP-RF and SP-CB must still match both files, as rule 10 is written.
- Rule 9 is unchanged for every detector, META included. Rules 11 and 12 stand.
