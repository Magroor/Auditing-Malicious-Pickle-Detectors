# Pass rules of the checks on the pinned libraries (written 7 December 2026, 19:35 UTC)

Written before the environment below was built and before any check ran in it. Like rules 1 to 8, these
checks compute no AUC, and no fold model scores an external checkpoint. They follow rule 4 of
`CHECK_RULES.md`: META failed rules 2 and 3 with scikit-learn 1.7.2 and numpy 2.2.6 (up to 0.0088 on the
development side), SP-CB was never refitted, and rule 4 sends the analysis to the pinned libraries of the
original runs. The author approved a local install on 7 December 2026.

## Environment

- A separate virtual environment of Python 3.10.0, the only local Python on which these versions install,
  with no user site-packages on its path.
- numpy 2.1.3, scikit-learn 1.6.1 and catboost 1.2.10, the versions that `run_info.json` of the second
  development run records.
- scipy 1.15.3 and the other dependencies that pip resolves for these versions. The original runs did not
  record scipy or Python. scipy 1.15.3 is the newest release for Python 3.10 and the one of the earlier
  checks, so this environment differs from theirs only in the pinned packages.
- Binary wheels from PyPI only. The report saves the full package list.

## Rules

9. **Development side, second run in its own order** (the cache of `CHECK_RULES_addendum_2026-12-06.md`,
   SHA-256 c29a0d6b...). The split and the 25 folds are those of rules 1 and 5, with equal fold sizes and
   stored fold F1. For FUSE, FUSE-C, FUSE-INV, SP-RF, META and SP-CB, the refitted out-of-fold scores
   equal the stored ones (`fuse_cv_rep0.json` to `fuse_cv_rep4.json`) within 1e-9 on all 747 files in all
   five repetitions. Every compared score is finite, and 747 are compared per repetition and detector.
10. **Checkpoint side** (the cache of rule 3, SHA-256 prefix 16dc5cd0b812f6cc). The models trained on all
    886 unique files with seed 0 reproduce the stored raw scores of the same six detectors within 1e-9 on
    every scored row of `external_official_scores.json` (166) and `external_benign_scaleup_scores.json`
    (228).
11. **No loosening.** No tolerance is widened. A detector that fails rule 9 or rule 10 here has no
    within-fold value and is reported as failed. Whether to try Colab for it is the author's choice, made
    before the within-fold run, and that run waits for the choice.
12. **What the checks decide.** The analysis plan fixes the environment and the detectors of the
    within-fold run after these checks and before any within-fold value exists. Rules 1 to 8 and their
    reports stand as they are.

SP-CB is refitted with the call of `colab_v2_eval.fit_sp_cb` unchanged, `CatBoostClassifier(verbose=0,
random_seed=seed, thread_count=-1)` on the opcode frequencies with the all-zero training columns dropped,
in a temporary working folder so that CatBoost writes its training files there.
