# Within-fold cross-source AUC: the single run of 10 December 2026 (UTC)

Exploratory, computed post hoc for the first comment of the journal review of 4 December 2026. The texts below are
the templates of the plan filled with the written values of the result file.

## Record

| Item | Value |
|---|---|
| Result file | `within_fold_auc.json`, SHA-256 100b1ba4f9d6ac8052d534abeec9089de7d3a50805d876a8edd05a9968981415 (equals `result_sha256` in `WFAUC_DONE.json`) |
| Times (UTC) | checks from 23:12:32, start marker 23:15:34, finished 23:15:45 on 10 December 2026, exit code 0, no crash marker |
| Plan | `PLAN_within_fold_auc_2026-12-06.md`, de8fd9806eeda5c3 (LF) |
| Scripts | wfauc_run.py 177e5458c8da2077, wfauc_common.py ffe9126cfaab521b, wfauc_spcb.py c8fe61d6c076d3e3 |
| Environment | Python 3.10.0, NumPy 2.1.3, SciPy 1.15.3, scikit-learn 1.6.1 and CatBoost 1.2.10 in a virtual environment without user or system site-packages |
| Inputs (not released) | feature cache of the second development run c29a0d6b, checkpoint feature folder of 456 files (digest 4dd93a315f7347ab), `t2_distributions.json` with the pooled values of the paper a75259a2 (LF) |
| Inputs (released) | `app/experiments_v2/results/fuse_rerun/v2/file_meta.json` a01ac09a with the five fold-score files `fuse_cv_rep0.json` to `fuse_cv_rep4.json` of that folder, `verdicts/external/external_official_scores.json` c6fd4acd and `verdicts/external/external_benign_scaleup_scores.json` 0ed91608 |
| Checks before the start marker | 225 stored fold F1 values, the pooled check of all four detectors and the refits against the stored development scores, with a largest difference of 2.2e-16 (FUSE 1.1e-16, FUSE-INV 1.1e-16, SP-RF 2.2e-16, SP-CB 3.5e-18) over 747 files per repetition and detector |
| Detectors | FUSE, FUSE-INV, SP-RF and SP-CB. META failed check 3 and has no within-fold value |
| Case word (FUSE) | inside |

## Written values (`table.by_detector_and_set`)

| Detector | Set | W [95% CI] | P0 | D = W minus P0 [CI] | m (range) | V0 |
|---|---|---|---|---|---|---|
| FUSE | 136 torchvision | 0.891 [0.853, 0.927] | 0.884 | 0.007 [-0.002, 0.015] | 0.916 (0.810 to 0.998) | 0.988 |
| FUSE | 62 timm | 0.872 [0.832, 0.910] | 0.862 | 0.010 [0.002, 0.020] | 0.895 (0.772 to 0.986) | 0.988 |
| FUSE-INV | 136 torchvision | 0.830 [0.786, 0.873] | 0.828 | 0.002 [-0.007, 0.011] | 0.839 (0.760 to 0.982) | 0.987 |
| FUSE-INV | 62 timm | 0.800 [0.755, 0.846] | 0.784 | 0.016 [0.002, 0.031] | 0.794 (0.677 to 0.919) | 0.987 |
| SP-RF | 136 torchvision | 0.838 [0.797, 0.880] | 0.832 | 0.006 [-0.007, 0.021] | 0.869 (0.722 to 0.996) | 0.981 |
| SP-RF | 62 timm | 0.779 [0.731, 0.826] | 0.818 | -0.039 [-0.059, -0.020] | 0.826 (0.575 to 0.994) | 0.981 |
| SP-CB | 136 torchvision | 0.854 [0.812, 0.896] | 0.870 | -0.016 [-0.031, -0.003] | 0.871 (0.755 to 0.978) | 0.988 |
| SP-CB | 62 timm | 0.788 [0.742, 0.833] | 0.792 | -0.004 [-0.020, 0.011] | 0.803 (0.704 to 0.919) | 0.988 |

## FUSE paragraph (template of plan Section 5, filled)

\textit{Within each fold model.} When each fold model of the second development run scores both its held-out
malicious files and the 136 readable checkpoints, FUSE reaches a cross-source AUC of 0.891 in repetition 0 (95
percent bootstrap interval [0.853, 0.927]), with each fold weighted by its held-out malicious files. The same
malicious scores reach 0.884 against the checkpoint scores of the models trained on all 886 unique files, so the
two pairings differ by 0.007. Over the 25 fold models of the five repetitions the within-fold AUC runs from 0.810
to 0.998, with a mean of 0.916. The value of repetition 0 lies inside the interval of the pooled comparison.
Supplementary Table S20 gives the corresponding values for FUSE-INV, SP-RF and SP-CB. META failed the
reproduction check on the pinned libraries, and the two v1 detectors were not refitted, so only their pooled
values are given (Supplementary Table S20). This comparison within each fold model was computed post hoc and is
exploratory. The false-alarm rates and the thresholds do not change.

## Secondary sentences (template of the plan, filled, |D| without sign and no ranking)

- Within each fold model, FUSE-INV reaches 0.830 on the 136 readable checkpoints in repetition 0 (95 percent bootstrap interval [0.786, 0.873]), against a pooled value of 0.828, so the two pairings differ by 0.002. Its 25 fold models run from 0.760 to 0.982, with a mean of 0.839.
- Within each fold model, FUSE-INV reaches 0.800 on the 62 timm files in repetition 0 (95 percent bootstrap interval [0.755, 0.846]), against a pooled value of 0.784, so the two pairings differ by 0.016. Its 25 fold models run from 0.677 to 0.919, with a mean of 0.794.
- Within each fold model, SP-RF reaches 0.838 on the 136 readable checkpoints in repetition 0 (95 percent bootstrap interval [0.797, 0.880]), against a pooled value of 0.832, so the two pairings differ by 0.006. Its 25 fold models run from 0.722 to 0.996, with a mean of 0.869.
- Within each fold model, SP-RF reaches 0.779 on the 62 timm files in repetition 0 (95 percent bootstrap interval [0.731, 0.826]), against a pooled value of 0.818, so the two pairings differ by 0.039. Its 25 fold models run from 0.575 to 0.994, with a mean of 0.826.
- Within each fold model, SP-CB reaches 0.854 on the 136 readable checkpoints in repetition 0 (95 percent bootstrap interval [0.812, 0.896]), against a pooled value of 0.870, so the two pairings differ by 0.016. Its 25 fold models run from 0.755 to 0.978, with a mean of 0.871.
- Within each fold model, SP-CB reaches 0.788 on the 62 timm files in repetition 0 (95 percent bootstrap interval [0.742, 0.833]), against a pooled value of 0.792, so the two pairings differ by 0.004. Its 25 fold models run from 0.704 to 0.919, with a mean of 0.803.
