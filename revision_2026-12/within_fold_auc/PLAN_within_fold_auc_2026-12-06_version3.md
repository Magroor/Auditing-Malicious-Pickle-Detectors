# Within-fold cross-source AUC: analysis plan (amendment of 6 December 2026, revised 7 December 2026)

Written on 6 December 2026 and revised on 7 December 2026 after an internal audit of the plan, before any
fold model scored an external checkpoint. The analysis is exploratory and computed post hoc in answer to
reviewer comment C1, which asks for the AUC within each fold. On 6 December 2026 the author committed to
report its result whatever it shows.

The revision of 7 December 2026 changed the governing value from the mean of the 25 fold values to the
value of repetition 0 with each fold weighted by its held-out malicious files, added the recomputed pooled
values, their difference and the bootstrap interval, replaced the three outcome sentences with one
template, added the checks of Section 6 and stated the departure from check rule 4. No within-fold value
had been computed when it was made. The plan before this revision is kept in the release beside this one.

Hashes of text files are taken with LF line endings, as git stores them.

## 1. Question

When one fitted fold model scores both its held-out malicious development files and the readable official
checkpoints, how well does it rank the checkpoints below the malicious files? The pooled cross-source
ROC-AUC in the paper (0.884 for FUSE, 95 percent bootstrap interval [0.847, 0.920]) pairs scores from
different fitted models. The malicious files are scored by fold models and the checkpoints by models
trained on all 886 unique files.

## 2. Data

- **Development side.** The cached features of the second development run, in the file order that run
  read them: `features_cache.npz` (SHA-256
  c29a0d6b0b9fe19e30a1ff580300051d3c5d3942e1c3c0a14937c750774db97c) and `file_meta.json`
  (a01ac09a8d619d102f3c0063fc27b1ed2e4d9ce8b65f2e7f288ff64fab87d2f2), from the second copy of the Colab
  checkpoint folder that the author sent (zip SHA-256 prefix 129861ce965b27a5). The set holds 747
  development files, 254 of them malicious, and the locked manifest is 1aaa27a4.
- **Folds.** The folds of Figure 7, refitted. The five repetitions of the development runs use a grouped
  stratified five-fold split, shuffled, with the seed equal to the repetition. The run rebuilds them and
  checks them against the stored fold sizes and, for every stored model with verdicts, against the stored
  fold F1 to four decimals.
- **Negatives, primary.** The 136 readable official torchvision checkpoints of list 62811c60, those
  without a cap reason, in the order of the released `external_official_scores.json` (c6fd4acd3814d75a).
  Their static features were saved by the re-scoring of 23 October 2026 in the first copy of the folder
  (zip SHA-256 prefix d444380321dd66c6). That checkpoint feature folder holds 456 files, and the SHA-256
  of its sorted lines "file name, tab, SHA-256 of the file" is
  4dd93a315f7347ab8d610baf98626694813ff8490e8b1d69c9c94b72ad0e79fc.
- **Negatives, secondary.** The 62 timm checkpoints of the benign scale-up of 24 October 2026 (catalogue
  6a7a4571), with features from the same folder and rows from the released
  `external_benign_scaleup_scores.json` (0ed916081dbe793d).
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
    October 2026 had been seen. Refits on the first cache reproduce its verdicts for FUSE, FUSE-C, FUSE-INV
    and SP-RF, and FUSE-INV flags 133 of the 166 there against 125 in the stored run. No within-fold value
    of either run had been computed.
- **Other copies.** The first copy of the folder holds a repeat of the second run, saved on 9 October 2026
  by `fuse_eval.py` f7b7aa961190, with the same features in another file order. It is not used, except
  that the checkpoint-side check of `CHECK_RULES.md` was made on it.

## 3. Detectors

- **Primary:** FUSE. **Secondary:** FUSE-INV and SP-RF.
- Each fold model is refitted on the four training folds with the seed of its repetition, as the stored
  runs fitted it.
- **Reproduction checks.** Each rule file was written before its check ran.
  - `CHECK_RULES.md` (SHA-256 prefix 07f32190231f00fc, report 528c8389b62b34b4), on the repeat of 9
    October. FUSE, FUSE-C, FUSE-INV and SP-RF equal the fold scores of that copy, and the stored checkpoint
    scores of the models trained on all 886 unique files, within 2.3e-16.
  - `CHECK_RULES_addendum_2026-12-06.md` (780fefd64a92b8df, report 6a38e6ddbcf814e4), on the second run
    in its own order. The same four detectors equal the stored fold scores of the second run within
    2.3e-16, and the two copies hold equal features and metadata on all 1,008 rows, in another row order.
- **Yardstick.** The stored fold scores of the second development run (`fuse_cv_rep0.json` to
  `fuse_cv_rep4.json`), byte-identical to the files behind its reported development results. The run
  checks them again before any fold model scores a checkpoint.
- **Left out.**
  - META. Its refitted logistic regression differs from the stored fold scores of the second run by up to
    0.0088 with the libraries used here, so it failed the check, and no tolerance was widened.
  - SP-CB. It was not refitted, because CatBoost is not installed in this runtime.
  - The v1 CNN and the v1 ensemble. They were not refitted, because they train with PyTorch and XGBoost
    versions that differ from the original runs and on the synthetic set as well, so their refits could
    not be expected to pass the same check.
  - FUSE-C. It passed the checks but has no pooled value in the paper, so it is not analysed.
- **Departure from rule 4.** Rule 4 of `CHECK_RULES.md` says that after a failed check the analysis needs
  the pinned libraries of the original runs (scikit-learn 1.6.1, numpy 2.1.3), on Colab or in a local
  install that the author approves. META failed and is left out instead, and so is SP-CB. FUSE, FUSE-INV
  and SP-RF passed and run with the local libraries. [AUTHOR CHOICE PENDING: "The author chose this on
  <date>, before any within-fold AUC existed." This bracket is replaced before the SHA-256 of the plan is
  fixed.] The departure is stated in the supplement and in the release protocol row. No later within-fold
  run of META or SP-CB is planned. If a reviewer asks for one, it runs on the pinned libraries, is reported
  whatever it shows and leaves the wording of Section 5 unchanged.

## 4. Statistic

- **Within-fold AUC.** For repetition r and fold k, AUC(r, k) is the share of pairs (held-out malicious
  file, checkpoint) in which the malicious file scores higher, with ties counted as one half. Both scores
  come from the fold model of (r, k). The rank formula is the one of the pooled analysis, without its
  rounding. Every fold with at least one held-out malicious file counts. A fold with none is skipped and
  reported.
- **Governing value.** W is the within-fold AUC of repetition 0 with each fold weighted by its held-out
  malicious files, which equals the share of all within-fold pairs of repetition 0 that the malicious file
  wins. W governs because the pooled value and Figure 7 use repetition 0, and because W and the pooled
  value then rest on the same 254 malicious scores and differ only in the model that scored the
  checkpoints.
- **Pooled value recomputed.** P_r pairs the 254 stored out-of-fold malicious scores of repetition r with
  the stored checkpoint scores of the models trained on all 886 unique files. P_0 is the pooled value of
  the paper, and D is W minus P_0.
- **Interval.** The 2,000 bootstrap resamples of the pooled analysis (`t2_distributions.py`, SHA-256
  prefix f211c531d031a4b8) give the 2.5th and 97.5th percentiles of W, P_0 and D from the same draws. The
  draws come from `numpy.random.default_rng(0)`, first 2,000 rows of 136 checkpoint indices and then 2,000
  rows of 254 malicious indices, with replacement, in the order of the pooled analysis. The timm
  checkpoints get their own draws in the same way, 62 indices and then 254.
- **Also reported,** for each detector and set of checkpoints:
  - W_r for each repetition and the mean of the five
  - m, the mean of the 25 fold values, with their median, minimum, maximum and standard deviation (n - 1
    in the denominator)
  - the unweighted mean of the five folds of repetition 0
  - the held-out malicious files of each fold
  - P_r for each repetition
  - V_r, the within-source AUC within each fold model, the share of pairs (held-out malicious file,
    held-out benign development file) of the same fold that the malicious file wins, pooled over the five
    folds of repetition r.
- The standard deviation and the range describe the spread of the fold values. They are not intervals,
  because the fold values share the checkpoints and overlapping training sets.
- No test is run. No comparison between detectors is tested, and no detector is called better.

## 5. Wording fixed before the run (FUSE, primary negatives)

Every value is written to three decimals, rounded half up from the unrounded value, which the result file
stores beside it. The script decides the case word from W as written, against the printed bounds of the
pooled interval and with both bounds included: **inside** when 0.847 <= W <= 0.920, **below** when
W < 0.847 and **above** when W > 0.920. Only the case word changes between cases. |D| is written without a
sign, and the numbers show the direction.

- **Section 6, a new paragraph after "Ranking against calibration":** "\textit{Within each fold model.}
  When each fold model of the second development run scores both its held-out malicious files and the 136
  readable checkpoints, FUSE reaches a cross-source AUC of W in repetition 0 (95 percent bootstrap
  interval [l, u]), with each fold weighted by its held-out malicious files. The same malicious scores
  reach 0.884 against the checkpoint scores of the models trained on all 886 unique files, so the two
  pairings differ by |D|. Over the 25 fold models of the five repetitions the within-fold AUC runs from a
  to b, with a mean of m. The value of repetition 0 lies [inside / below / above] the interval of the
  pooled comparison. META, SP-CB and the two v1 detectors were left out of this comparison, so only their
  pooled values are given (Supplementary Table S20). This comparison within each fold model was computed
  post hoc and is exploratory. The false-alarm rates and the thresholds do not change."
- **Section 6, "Ranking against calibration":**
  - "Ranking is examined here only through an exploratory comparison of score distributions." becomes
    "Ranking is examined here through an exploratory comparison of score distributions and, computed post
    hoc, within each fold model."
  - "Within the corpus, where the fold models score both classes," becomes "Within the corpus, where the
    fold models score both classes and their scores are pooled,".
  - "A cross-source AUC in which each fold model also scores the checkpoints was not computed." is
    deleted.
- **Figure 7 caption.** Before "The analysis is exploratory and in-sample, except for the grouped splits of
  the text." it adds "The text also gives the cross-source AUC computed within each fold model." The
  figure does not change.
- **Section 6, second library.** After the sentence that gives 0.862 for FUSE on the timm files it adds
  "Within each fold model FUSE reaches W_t on the timm files in repetition 0, and its 25 fold models run
  from a_t to b_t."
- **Claims table, RQ4 row.** "254 development malicious files scored by different fitted models," becomes
  "254 development malicious files scored by different fitted models and by the same fold model,", and
  "AUC 0.763 to 0.884 against 0.97 to 0.985 within the corpus, an indicative pairing." becomes "AUC 0.763
  to 0.884 against 0.97 to 0.985 within the corpus, an indicative pairing, and W for FUSE within each fold
  model." The evidence label stays "Exploratory, post hoc".
- **Section 1, contribution list.** After "... gives a cross-source ROC-AUC of 0.763 to 0.884, which can
  reflect differences in score scale as well as ranking." it adds "Computed post hoc within each fold
  model, the value for FUSE is W."
- **Section 7.** After "... an exploratory comparison of score distributions from different fitted
  models." it adds "Computed post hoc within each fold model, FUSE reaches W against 0.884." The
  future-work item "a cross-source AUC in which each fold model scores the external checkpoints," is
  deleted. The closing recommendations of Section 7 do not change.
- **Supplement, Section S-S-external,** a new paragraph after the first one: "Computed post hoc, the
  comparison within each fold model refits the 25 fold models of the second development run from its
  cached features, and each fold model scores both its held-out malicious files and the checkpoints. The
  refits reproduce the stored out-of-fold scores of FUSE, FUSE-INV and SP-RF to within
  $2.3 \times 10^{-16}$, and the pooled values and their intervals are recomputed from the stored scores
  before any fold model scores a checkpoint. Only the second development run is used, because the pooled
  comparison uses it and because the checkpoint features match its cache. None of the 198 checkpoints
  within the read caps has a non-allowlisted import, whereas every benign zip file of the first cache has
  at least one. Table~\ref{tab:S-extscores} gives, for both sets of checkpoints, the within-fold AUC of
  repetition 0 with each fold weighted by its held-out malicious files, its bootstrap interval from the
  draws of the pooled interval, the pooled value recomputed, the mean and range over the 25 fold models
  and the within-source AUC within each fold model. Table~\ref{tab:S-wfauc} lists the 25 fold values of
  FUSE. META, SP-CB and the two v1 detectors have no within-fold value. The refitted logistic regression
  of META differed from its stored fold scores by up to 0.0088, so it failed the reproduction check, and
  SP-CB was not refitted because CatBoost was not installed in that runtime. The check rules called for
  the library versions of the original runs after a failed check, and this departure is recorded with the
  analysis plan in the release. The v1 detectors were not refitted, because they train with other PyTorch
  and XGBoost versions and on the synthetic set as well. Their pooled values stand as pooled values.
  FUSE-C passed the checks but has no pooled value, so it is not analysed."
- **Supplement, Table S-extscores.** A third block, "Within each fold model (post hoc)", gives for FUSE,
  FUSE-INV and SP-RF and for the 136 torchvision and the 62 timm checkpoints: W with its interval, P_0,
  W minus P_0 with its interval (signed, as in a table), m with the range a to b, and V_0. The caption adds one sentence that names these columns. No table is
  renumbered.
- **Supplement, new Table S-wfauc,** placed after the last table of the supplement so that no table is
  renumbered: "Cross-source AUC of FUSE within each fold model on the 136 readable checkpoints, per
  repetition and fold, with the held-out malicious files of the fold in brackets (post hoc,
  exploratory)."
- FUSE-INV, SP-RF and the timm checkpoints appear only with the same summary and without ranking language.
- **Unchanged.** The abstract and the highlights do not change. The pooled comparison stays, labelled as
  an exploratory comparison of score distributions.
- **Response.** The answer to C1 gives the paragraph of Section 6 with its numbers, points to these places,
  states the departure for META and SP-CB and withdraws the earlier statement that the fold models could
  not be scored.
- **Release.** This plan and its version of 6 December 2026, both rule files with their reports, the
  scripts and the result file (numbers and SHA-256 only, no features and no models) go into
  `revision_2026-12/`, with a protocol row dated on the
  day of the apply that points to this plan.

## 6. One run

- `wfauc_run.py` refuses to start when `WFAUC_STARTED.json`, `WFAUC_DONE.json` or `WFAUC_CRASHED.json`
  exists in its own folder or in the output folder.
- Before it fits anything it checks the SHA-256 of this plan and of `wfauc_common.py`, the versions
  (Python 3.10, scikit-learn 1.7.2, numpy 2.2.6), the hashes of the cache, of the two released score
  lists and of `t2_distributions.json`, the list hashes inside the two score lists and the digest of the
  checkpoint feature folder.
- It rebuilds the split and the folds and checks the fold sizes and the stored fold F1. It then
  recomputes the pooled values from stored scores and stops unless P_0 and the 2.5th and 97.5th
  percentiles for FUSE, FUSE-INV and SP-RF on the 136 checkpoints equal those of `t2_distributions.json`
  within 1e-9, and P_0 on the timm checkpoints rounds to 0.862, 0.784 and 0.818.
- It refits all 25 fold models and checks their development scores against the stored ones (finite, 747
  compared per repetition and detector, within 1e-9) before any fold model scores a checkpoint.
- It then writes `WFAUC_STARTED.json` in both folders, lets each kept fold model score the checkpoints and
  writes `within_fold_auc.json` and `WFAUC_DONE.json`. If anything fails after the start marker, it writes
  `WFAUC_CRASHED.json` with the error. A crash is reported as a crash, and no second run is made without a
  dated amendment that the author approves.
- Times are written in UTC.
- The result file holds every fold value, the summaries of Section 4, the case word and the per-fold
  scores of the held-out malicious files and of the checkpoints, keyed by SHA-256, so that every AUC can
  be recomputed.
- **Inputs:** the cache folder of the second run, the checkpoint feature folder, the folder that holds the
  two released score lists and `t2_distributions.json` (SHA-256 prefix a75259a27ab431c1).
- **Runtime:** Python 3.10.0, scikit-learn 1.7.2 and numpy 2.2.6 on a laptop of the author.
