# Addendum to the pass rules (written 2026-12-06, before any of these checks ran)

The author sent two more zips of the same Colab folder on 6 Dec 2026: `archive_name (1).zip` (SHA-256 prefix
15e103966fd5ec9a) and `archive_name (2).zip` (129861ce965b27a5). Zip (2) holds the feature cache of the
second development run in its original order (`features_cache.npz`, c29a0d6b0b9fe19e) with the fold scores
that the paper reports, which are byte-identical to `results/fuse_rerun/v2/fuse_cv_rep0..4.json`. Zip (1)
holds the cache of the first development run (e0002f564207d58e) and a further scoring of the 166 official
checkpoints on 10 Oct 2026 (`external_official_benign.json`, 0f600216f0abeba2). The rules of
`CHECK_RULES.md` stay in force, and these are added.

5. **Second run in its original order.** On the zip (2) cache, rules 1 and 2 hold against its own stored
   fold scores. That means the split, the 25 fold sizes, the fold F1 values recomputed from the stored
   verdicts and the refitted out-of-fold scores of FUSE, FUSE-C, FUSE-INV and SP-RF within 1e-9 on all 747
   files in all five repetitions. META stays out under rule 4 and is reported only.
6. **Same features as the checked copy.** After the rows are aligned by file path, the zip (2) cache and the
   cache of `CHECK_RULES.md` (16dc5cd0b812f6cc) hold equal arrays X, S, C, R, Y and sem_stats, an equal
   sem_seq slice for every file and equal `file_meta.json` values on all 1,008 rows. With rule 3, which that
   copy met, this carries the checkpoint-side proof over to the zip (2) cache, since the two would then
   differ only in row order.
7. **If rule 5 or 6 fails.** No tolerance is widened. If FUSE fails rule 5, the within-fold AUC is not
   computed on the zip (2) cache, and the author chooses between the copy of `CHECK_RULES.md`, which passed,
   and no analysis. A secondary detector that fails rule 5 is dropped from the analysis, as META was.
8. **The scoring of 10 Oct.** Models trained on all 886 unique files of the zip (1) cache (seed 0, as in
   rule 3) give verdicts at 0.5, with a score of 0.5 counted as flagged as in the original code, on the 166
   official checkpoints. If the FUSE, FUSE-C, FUSE-INV and SP-RF verdicts equal the stored 10 Oct verdicts on
   all 166 files, the record says that this scoring trained on the first feature cache. Otherwise it says
   only that the scoring ran from a session folder that held the first cache. The same procedure on the
   cache of `CHECK_RULES.md` must give the released verdicts on all 166 files, or the comparison is void.
   META is reported only.

None of these checks computes an AUC, scores a locked file or lets a fold model score a checkpoint.
