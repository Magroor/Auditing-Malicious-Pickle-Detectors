# Pass rules of the reproduction checks (written 2026-12-06, before any check ran)

These checks refit models from the cached features of the second development run and compare them with
scores that are already stored. They compute no AUC and no fold model scores any external checkpoint.

Inputs: `colab_ckpts/v2/features_cache.npz` (SHA-256 prefix 16dc5cd0b812f6cc), `v2/file_meta.json`,
`v2/fuse_cv_rep0..4.json` (the copy saved by `fuse_eval.py` f7b7aa961190, same row order as the cache),
`v2/external_official_scores.json`, `v2/external_benign_scaleup_scores.json` and the 228 feature files in
`official_scores_ckpt/`, all from the author's zip of 6 Dec 2026 (SHA-256 prefix d444380321dd66c6).
Runtime: Python 3.10, scikit-learn 1.7.2, numpy 2.2.6.

1. **Split.** 886 unique files, 747 development files (254 malicious), 139 locked files with manifest
   hash 1aaa27a48abab0a0ca30b26a1ba829b43c0376d67580e865c19227b3c394c142. The 25 fold sizes equal the
   stored ones. For every repetition, fold and stored model, the F1 recomputed from the stored verdicts on
   the rebuilt test fold equals the stored fold F1 to four decimals.
2. **Development side.** For FUSE, FUSE-C, FUSE-INV, SP-RF and META, the refitted out-of-fold scores
   equal the stored ones within 1e-9 on all 747 files in all five repetitions.
3. **Checkpoint side.** The models trained on all 886 unique files (seed 0) reproduce the stored raw
   scores of FUSE, FUSE-C, FUSE-INV, SP-RF and META within 1e-9 on every checkpoint of both stored files
   (166 and 228 rows). The negatives are the 166 torchvision rows, of which 136 carry no cap reason, and
   the 62 timm rows are kept apart.
4. **No loosening.** If a check fails, no tolerance is widened. The analysis then needs the pinned
   libraries of the original runs (scikit-learn 1.6.1, numpy 2.1.3), on Colab or with the author's
   approval for a local install.
