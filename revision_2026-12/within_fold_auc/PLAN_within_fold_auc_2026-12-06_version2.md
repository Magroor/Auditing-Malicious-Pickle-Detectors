# Within-fold cross-source AUC: analysis plan (amendment of 6 December 2026)

Written on 6 December 2026, before any fold model scored an external checkpoint. The analysis is
exploratory and computed post hoc in answer to reviewer comment C1. On 6 December 2026 the author committed
to report its result whatever it shows.

## 1. Question

When one fitted fold model scores both the held-out malicious development files and the readable official
checkpoints, how well does it rank the checkpoints below the malicious files? The pooled cross-source
ROC-AUC in the paper (0.884 for FUSE, 95 percent bootstrap interval [0.847, 0.920]) pairs scores from
different fitted models: fold models for the malicious files and models trained on all 886 unique files for
the checkpoints.

## 2. Data

- **Development side.** The cached features of the second development run, in the file order that run
  read them: `features_cache.npz` (SHA-256
  c29a0d6b0b9fe19e30a1ff580300051d3c5d3942e1c3c0a14937c750774db97c) and `file_meta.json`
  (a01ac09a8d619d102f3c0063fc27b1ed2e4d9ce8b65f2e7f288ff64fab87d2f2), from the author's second copy of the
  Colab checkpoint folder (zip SHA-256 prefix 129861ce965b27a5). The set holds 747 development files, 254
  of them malicious, and the locked manifest is 1aaa27a4.
- **Folds.** The five repetitions of the development runs, a grouped stratified five-fold split, shuffled,
  with the seed equal to the repetition. They are rebuilt and checked against the stored fold sizes and
  the stored fold F1 values.
- **Negatives, primary.** The 136 readable official torchvision checkpoints of list 62811c60, those
  without a cap reason. Their static features were saved by the re-scoring of 23 October 2026 (first copy
  of the folder, zip SHA-256 prefix d444380321dd66c6), and their rows come from the released
  `external_official_scores.json` (c6fd4acd3814d75a).
- **Negatives, secondary.** The 62 timm checkpoints of the benign scale-up of 24 October 2026, with
  features from the same folder and rows from the released `external_benign_scaleup_scores.json`
  (0ed916081dbe793d).
- **Positives.** In each fold, the malicious development files held out in that fold.
- **Why only the second development run.**
  - The pooled comparison that this analysis checks uses the second run on both sides. Its malicious
    scores are the out-of-fold scores of the second run at repetition 0, and its checkpoint scores come from
    models trained on the second cache.
  - The checkpoint features match the second cache, which was built with a different global allowlist of
    the semantic machine. None of the 198 checkpoints within the read caps has a non-allowlisted import,
    whereas every one of the 483 benign zip files of the first cache has at least one (216 have none in the
    second cache). Fold models of the first run would therefore score checkpoints encoded differently from
    their own training files. This applies to FUSE and FUSE-INV. SP-RF reads no semantic count, so for it
    the first reason holds.
  - When this choice was made, the counts of a further scoring of the 166 official checkpoints on 10
    October 2026 had been seen. Its models trained on the first cache, and FUSE-INV flags 133 of the 166
    there against 125 in the stored run. No within-fold value of either run had been computed.
- **Other copies.** The first copy of the folder holds a repeat of the second run, saved on 9 October 2026
  by `fuse_eval.py` f7b7aa961190, with the same features in another file order. It is not used, except
  that the checkpoint-side check of `CHECK_RULES.md` was made on it.

## 3. Detectors

- **Primary:** FUSE. **Secondary:** FUSE-INV and SP-RF.
- Each fold model is refitted on the four training folds with the seed of its repetition, as the stored
  runs fitted it.
- **Reproduction checks.** Each rule file was written before its check ran.
  - `CHECK_RULES.md` (SHA-256 prefix 07f32190231f00fc, report f31beb488b92f1f1), on the repeat of 9
    October: FUSE, FUSE-C, FUSE-INV and SP-RF equal that copy's fold scores, and the stored checkpoint
    scores of the models trained on all 886 unique files, within 2.3e-16.
  - `CHECK_RULES_addendum_2026-12-06.md` (780fefd64a92b8df, report 6a38e6ddbcf814e4), on the second run
    in its own order: the same four detectors equal the stored fold scores of the second run within
    2.3e-16, and the two copies hold equal features and metadata on all 1,008 rows, in another row order.
- **Yardstick.** The stored fold scores of the second development run (`fuse_cv_rep0.json` to
  `fuse_cv_rep4.json`), byte-identical to the files behind its reported development results. The run
  checks them again before it computes any AUC.
- **Left out.**
  - META: its refitted logistic regression differs from the stored fold scores of the second run by up to
    0.0088 with the libraries available here, and no tolerance was widened.
  - SP-CB: CatBoost is not installed here.
  - The v1 CNN and the v1 ensemble: they train with PyTorch and XGBoost versions that differ from the
    original runs, and on the synthetic set as well, so their refits could not pass the same check.

## 4. Statistic

- For repetition r and fold k, AUC(r, k) is the share of pairs (held-out malicious file, checkpoint) in
  which the malicious file scores higher, with ties counted as one half. Both scores come from the fold
  model of (r, k). The rank formula is the one of the pooled analysis, without its rounding.
- Every fold with at least one held-out malicious file counts. A fold with none is skipped and reported.
- **Summary per detector and negative set:**
  - the mean of the 25 fold values, with their median, minimum and maximum
  - the mean over the five folds of repetition 0, the repetition of Figure 7
  - the number of held-out malicious files in each fold.
- No interval is computed and no test is run. The fold values share the checkpoints and overlapping
  training sets, so they are descriptive.
- No comparison between detectors is tested, and no detector is called better.

## 5. Wording fixed before the run (FUSE, primary negatives)

Let m be the mean within-fold AUC of FUSE over the 25 fold models of the second development run, written
to three decimals, with its range from a to b.

- **m inside [0.847, 0.920]:** "When each fold model of the second development run scores both the
  held-out malicious files and the 136 readable checkpoints, FUSE reaches a mean within-fold AUC of m (a to
  b over 25 fold models). This lies inside the bootstrap interval of the pooled comparison, so the pooled
  value of 0.884 is consistent with what each fold model does on its own."
- **m below 0.847:** "When each fold model of the second development run scores both the held-out
  malicious files and the 136 readable checkpoints, FUSE reaches a mean within-fold AUC of m (a to b over
  25 fold models). This lies below the bootstrap interval of the pooled comparison, so part of the pooled
  value of 0.884 came from differences in score scale between the fitted models, and the fold models rank
  the checkpoints below the malicious files less well than the pooled comparison suggests."
- **m above 0.920:** "When each fold model of the second development run scores both the held-out
  malicious files and the 136 readable checkpoints, FUSE reaches a mean within-fold AUC of m (a to b over
  25 fold models). This lies above the bootstrap interval of the pooled comparison, so pairing scores from
  different fitted models understated how well each fold model ranks the checkpoints below the malicious
  files."
- **Every case adds:** "This within-fold comparison was computed post hoc and is exploratory. It does not
  change the false-alarm rates or the thresholds."
- FUSE-INV, SP-RF and the timm checkpoints are reported in the supplement with the same summary and no
  ranking language.
- **The supplement adds:** "Only the second development run is used, because the pooled comparison uses it
  and because the checkpoint features match its cache. None of the 198 checkpoints within the read caps has
  a non-allowlisted import, whereas every benign zip file of the first cache has at least one."

## 6. Where the result goes

- **Section 6, ranking against calibration.** The sentence "A cross-source AUC in which each fold model
  also scores the checkpoints was not computed." is replaced by the wording of Section 5. The timm
  paragraph adds the within-fold value of FUSE on the 62 timm checkpoints.
- **Section 7.** The future-work item "a cross-source AUC in which each fold model scores the external
  checkpoints" is removed, and the paragraph on external validation adds one sentence with m.
- **Claims table and Section 1.** The RQ4 row adds the within-fold value of FUSE, and the contribution
  list adds it in one clause.
- **Supplement.** A paragraph and a block inside Table S-extscores give every detector of Section 3 for
  both negative sets, so that no supplement table is renumbered.
- **Unchanged.** The abstract does not change. The pooled comparison stays, labelled as an exploratory
  comparison of score distributions.
- **Response.** The answer to C1 reports the result and points to these places.
- **Release.** This plan, both rule files with their reports, the scripts and a numbers-only result file
  (no features and no models) go into `revision_2026-12/`, with a protocol row dated 6 December 2026 that
  points to this plan.

## 7. One run

- `wfauc_run.py` checks the SHA-256 of this plan before it fits anything. It checks the split and the
  stored fold scores of the second run again, writes `within_fold_auc.json` and the marker
  `WFAUC_DONE.json`, and refuses to run when the marker exists.
- **Inputs:** the cache folder of the second run, the checkpoint feature folder and the folder that holds
  the two released score lists.
- **Runtime:** Python 3.10.0, scikit-learn 1.7.2 and numpy 2.2.6 on the author's laptop.
