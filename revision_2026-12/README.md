# Files added for the revision of December 2026

This folder holds the numbers behind the counts and rates that the revised paper and the response to the journal
review of 4 December 2026 add. Each file is a numbers-only extract of a stored result, a short script that recomputes
a number from released files or the output of a script that reads released files only. The exception is the
subfolder `within_fold_auc/`, whose scripts refit detectors from cached features that are not released (its README
says what can be checked here). Nothing else here retrains or rescores a detector, and nothing is unpickled, loaded
or executed. No file holds a pickle, a model file, a per-file global-name list or a
message that a scanner gave about a file. All results here are exploratory or descriptive.

The SHA-256 values in the last section are those of the files as committed, with LF line endings. A Windows checkout
with `core.autocrlf=true` writes CRLF line endings, so the hash of a checked-out file can differ while its content is
the same, and `diff --strip-trailing-cr` compares a script output with the committed file on such a checkout.
`dev_bare_count.py`, `scanner_common_subset.py`, `locked_scorings_compare.py` and `cap_control_compare.py` hash their
inputs over LF-normalised bytes, so they print the same input hashes on either checkout. The input hashes given below for the other two scripts
and the hashes given for sources that are not released are also taken over LF-normalised bytes.

The commands below run from the top folder of the release.

## Scanner outcomes on the development files

`scanner_outcomes_dev747.json` is a numbers-only extract of the stored scanner run on the 747 development files
(source SHA-256 `460f111ac4548dcabb702c204add7f4be8439c6178174b61ce61fe330fbc6655`). The source is not released
because it holds global-name lists and scanner messages. Benign files keep one row each, in development order, with
the byte size and the outcome and flag of picklescan 1.0.5 and fickling 0.1.12 as the study harness ran them.
Malicious files are given as counts only. Two more blocks give counts only, one for picklescan run on the whole file
through its own file-level entry point without the 4 MiB cap of the harness, and one for the severity levels that
fickling returned on the benign files. The outcome rules are stated in the file.

`scanner_common_subset.py` rebuilds the development order from released file rows and stops unless the byte sizes of
all 493 benign rows agree one by one. It counts the outcomes of each tool by label, the files that both tools
complete and the false alarms of the learned detectors of both development runs on all 493 benign files and on the
415 benign files that both tools complete. `scanner_common_subset.json` is its output.

    python -I revision_2026-12/scanner_common_subset.py . scanner_common_subset.json

## Bare pickles and file sizes

`dev_bare_count.py` counts bare pickles (container `pickle`) of at most 4,096 bytes by label among the 747
development files and the 886 unique files, from `file_meta.json` and the two manifests. `dev_bare_count.txt` is its
output. It gives 183 malicious and 1 benign development file, and 236 malicious and 1 benign file among all 886.

    python -I revision_2026-12/dev_bare_count.py .

`size_counts.py` counts the 886 unique files by label, container and size class, from the top-level `file_meta.json`
(SHA-256 `5dc1c3aa91cbe39c672c47b8084222c7473985fbb9e86a2a774285f2d28e8e08`). `size_counts.txt` is its output.

    python -I revision_2026-12/size_counts.py file_meta.json

## Repeat scoring of the official checkpoints on 10 October 2026

`external_official_benign_repeat_2026-10-10.json` holds the per-file verdicts of a scoring of the 166 official
torchvision checkpoints on 10 October 2026 (once-only marker of 15:16:40 UTC, list SHA-256 prefix `62811c60`). It was
a repeat of the scoring run from a second copy of the working folder, which held the feature cache of the first
development run and none of the once-only markers of 9 October 2026. It is copied unchanged from that folder
(SHA-256 `0f600216f0abeba299c7ae707a131f55c528aa367312f3452b106dc6ada7bf46`) and has the layout of
`verdicts/external/external_official_benign.json`, with verdicts at the threshold of each detector and no scores.
Refits on the first feature cache under rule 8 of `within_fold_auc/CHECK_RULES_addendum_2026-12-06.md` reproduce its
verdicts for FUSE, FUSE-C, FUSE-INV and SP-RF on all 166 files and those of META on 165
(`within_fold_auc/check2_report.json`). Table 4 (row 6), Table S11 and Table S16 of the paper report it, and the
scoring of 9 October 2026 stays the pre-specified result.

## Head-to-head records

`headtohead_886.json` is a numbers-only extract of the stored head-to-head on the 886 unique files (source SHA-256
`91b9c354681862112f30238b12002cc6432e2beadcfb0ccc4c3503c9c807851d`). It holds CNNv2 and the two SafePickle
reconstructions in grouped 5-fold cross-validation, with per-file out-of-fold scores, and the confusion counts of
picklescan, ModelScan and fickling on the same files. Its ModelScan row is treated as a tool failure, as the section
on ModelScan below explains.
The verdict block, the F1 ranking and two token-name lists of the source are left out. `headtohead_886_ci.json` is a
numbers-only extract of the paired bootstrap and the exact McNemar tests that were computed afterwards from those
per-file scores (source SHA-256 `259b8e4b5dedb624c746759b25f60679e5d97a44c6118b96a57ba88f1c290bb9`).

`headtohead_888_run1.json` is a numbers-only extract of the first head-to-head on 888 files, which the amendment log
of the protocol records on 3 October 2026 (source SHA-256
`0449c676b70a95aef84cd04b3d91b12b67937caa4a5fabe02147644d5f84c293`). It keeps the file counts, the result table and
the two run flags. Thresholds, diagnostics, the F1 ranking and the verdict block are left out. The 888-file set kept
the three conflicting-label hashes as benign and skipped the empty malicious file, so it holds 560 benign and 328
malicious files and includes all 139 locked files. The second 888-file run is released as
`app/experiments_v2/results/headtohead_2.json`.

## Two scorings of the locked test

`locked_scorings_compare.py` compares the two released scorings of the locked test file by file and metric by metric.
`app/experiments_v2/results/final/final_locked_results.json` is the first scoring, at 09:47 UTC, and the confirmatory
one. `final_locked_results_second_run_1218.json` in the same folder is an accidental second scoring of the same code at
12:18 UTC. `locked_scorings_compare.txt` is its output. FUSE, FUSE-INV, FUSE-C, META and the three SafePickle
reconstructions keep every verdict, and their AUC values move by at most 0.0031. The v1 ensemble changes 3 verdicts
and the v1 CNN 1. Their F1 at the threshold moves by at most 0.008, the fail-closed F1 of the v1 ensemble by 0.0144
and their F1 lower bounds by up to 0.015, so neither becomes non-inferior in F1. The specificity test of the v1
ensemble, which the paper does not report, passes in the second scoring. The files also hold three variants that the
paper does not report, and one of them, the SafePickle-RF reconstruction trained with synthetic files added, changes
1 verdict.

    python -I revision_2026-12/locked_scorings_compare.py .

## ModelScan on the real corpus

Every stored real-corpus head-to-head record sets `modelscan_ran` to true, and ModelScan flags no file in any of
them, malicious files included. These are the two runs on 888 files (`headtohead_888_run1.json` and
`app/experiments_v2/results/headtohead_2.json`) and the run on the 886 unique files (`headtohead_886.json`). The
ModelScan wrapper `real_modelscan` in `app/picklescan_ml/rules.py` returns "not flagged" on any exception, a missing
package included, so the flag stays true when the package cannot be imported and cannot show a failed install.

- The scanner run of the 886-file session records the import error `ModuleNotFoundError: No module named 'modelscan'`
  on all 747 development files (`scanner_outcomes_dev747.json`, key `modelscan`), so ModelScan could not be
  imported in that session.
- No released record shows whether ModelScan could be imported in the two 888-file sessions.
- The tracked log `app/experiments_v2/results/final_colab/run.log`
  (SHA-256 `c6a047b461c9541add0eefdf3b1d03f4bf8a3dc2fe79086ae4a51e3066f56722`) of the session that ran the
  architecture analyses shows a Colab library path with Python 3.13 at line 34. No ModelScan release up to 0.8.8
  supports Python 3.13, so `requirements.txt` pins ModelScan for Python below 3.13 only.

The wrapper cannot tell a failed install from a clean scan, so the zero ModelScan rows of all these head-to-head
runs are treated as a tool failure, not a result, and the paper reports none of them. An earlier run on all 1,008
files, which the paper does not report, did run ModelScan, so this applies to the head-to-head runs only.

## Metadata baseline of the internal audit of 4 October 2026

`metadata_baseline_audit_2026-10-04.json` is a numbers-only extract of the result of an internal audit that a
project member completed on 4 October 2026 (source SHA-256
`3ec0c2930d30f8126e78dcc566142756533e2dd6352129b89313ff2468a83494`). The protocol row of 2026-10-04 calls this
audit external, and the protocol row of 2026-12-06 corrects it. The extract keeps the universe and split
checks and the metadata baseline. That baseline is a logistic regression on 13 metadata inputs, fitted on the 747
development files and scored once on the 139 locked labels (F1 0.9726, AUC 0.9865), with four single-feature rules
and the AUC of file size alone on the same labels. These results were seen before FUSE was specified on 5 October
2026, and FUSE takes the same 13 inputs as one of its blocks (protocol row of 2026-12-06).

The block `report_document` is transcribed from a review of the audit files written within the project on 4 October
2026 (SHA-256 `626538960b872bf5d2d82c2637679940df3a6875c803afb0e64cf80cf8a1ce4f`), which is not released because it
names internal paths. Its writer reran the baseline code of the audit on copies of the audit inputs with two reduced
input sets and gives locked F1 0.958 and 0.966. No stored result file holds these two rows, so they rest on that
review alone.

## Threshold calibration on held-out families

`threshold_calibration.py` repeats the threshold calibration of Section S-S.3 of the supplement from stored scores.
It keeps the 136 official checkpoints within the read caps, in 12 architecture families of 3 to 34 files each, draws
1,000 grouped splits with seed 0, sets thresholds for 5 percent and 0 percent false alarms on one half, measures the
false-alarm rate on the other half and measures the development recall at the same thresholds. It reads
`verdicts/external/external_official_scores.json` (SHA-256
`c6fd4acd3814d75a1b7e0e6b2ad051ea051eedf2caa99a4024ee2076679043e4`) and, from
`app/experiments_v2/results/fuse_rerun/v2/`, the file rows `file_meta.json`
(`a01ac09a8d619d102f3c0063fc27b1ed2e4d9ce8b65f2e7f288ff64fab87d2f2`) and the out-of-fold scores `fuse_cv_rep0.json`
of the second development run (`69298f6d727fd69dd1570dc3b47fa64e41a14209ab5cc29b39b0f193a9cdec6c`). It imports
`harness/official_threshold_sweep.py` (`001e52cff294eb2715639875396059e88579426083d1af7a273c828986d8cb12`).
`threshold_calibration.json` is its output. The script reproduced the stored result byte for byte with Python 3.14
and NumPy 2.5.1 and with Python 3.10 and NumPy 2.2.6. It was not run with the pinned NumPy 2.1.3. The splits come
from the NumPy random generator, so another NumPy version may give other values.

    python revision_2026-12/threshold_calibration.py . threshold_calibration.json

## Subset H in the second development run

`meta_tristate_second_run.json` is the output of the released script `app/experiments_v2/metadata_tristate_eval.py`
(SHA-256 `f3f39c9823530c287d2a1a598ee1d42cc7b1420afbcb28beecec152d748a68a1`) on the saved out-of-fold predictions of
the second development run. The code release stores the same output for the first run only, as
`app/experiments_v2/results/meta_tristate/meta_tristate.json`
(`72ad4cce841ff6307b58573de077d2f8d5a9c17e76711696c0f169bcfdc89e05`). The script reads `file_meta.json` and
`fuse_cv_rep0.json` to `fuse_cv_rep4.json` from the folder it is given. For the second run that folder is
`app/experiments_v2/results/fuse_rerun/v2/`, with `file_meta.json`
(`a01ac09a8d619d102f3c0063fc27b1ed2e4d9ce8b65f2e7f288ff64fab87d2f2`) and the five score files in order
(`69298f6d727fd69dd1570dc3b47fa64e41a14209ab5cc29b39b0f193a9cdec6c`,
`2bbbd6b6c45c0489d45769d4e1c1cf6b9d4e9a11adc84ae9fb845577cd1a3578`,
`dc572e7f5e42e77ea1d4688d9c83afa4454d95446cc26714e680e54bb2120ead`,
`3b76fb12dc93363341944ba04366d2ca19a252edcc111d4f2d48624908b9623f`,
`bda21d242fe42497c9cd23f9c68241df661b7be19f163d3fb5a2613bbf579c72`). Nothing is retrained. Each mean over the
five repetitions is taken over F1 values rounded to four decimals, as the script computes them. The same command with
`--res app/experiments_v2/results/fuse/v2` reproduced the stored first-run file, apart from line endings, with Python
3.14 and NumPy 2.5.1. On Windows the Markdown output of the script needs `-X utf8`.

    python -X utf8 app/experiments_v2/metadata_tristate_eval.py --res app/experiments_v2/results/fuse_rerun/v2 --out <new folder>

The script writes `meta_tristate.json`, which equals this file apart from line endings, and `META_TRISTATE.md`.

The key `wording_rule` holds the phrase that the script picks by the wording rule of section 14 of the analysis plan
in `protocol/PREREGISTRATION.md`. That section fixed the analysis on the predictions of the first development run,
for which the phrase is "comparable to META on H". For the second run the phrase is the mechanical output of the
script, not a pre-specified outcome, and the paper reports that run as exploratory.

Table S22 of the paper gives the block `hard_subset.strata_rep0` of this file and of the first-run file, the
secondary outcome of subset H by container and size band. The block of the second run was computed post hoc.

## Control run of the read-cap experiment

`cap_control_compare.py` compares the verdicts of the 16 MiB control run of the read-cap experiment
(`app/experiments_v2/results/cap_eval_64/v2_cap16__cap_eval_16.json`) with the saved repetition-0 predictions of
`app/experiments_v2/data/dev_reference.json` and with the two development runs, detector by detector.
`cap_control_compare.txt` is its output. The saved predictions are those of the first run
(`app/experiments_v2/results/fuse/v2`). The control run gives the FUSE and FUSE-C verdicts of the second run
(`app/experiments_v2/results/fuse_rerun/v2`) on every development file, so FUSE differs from the saved
predictions on the 9 files whose verdict changes between the two runs and FUSE-C on 10. These 9 are the
development rows with `FUSE_pred_changed` = 1 in `verdicts/dev/cache_difference.csv`. SP-RF, SP-CB and META
reproduce the saved predictions exactly.

    python -I revision_2026-12/cap_control_compare.py .

## Within-fold cross-source AUC

`within_fold_auc/` holds the plan of the within-fold analysis computed post hoc for the journal review, its four
earlier versions, the check rules, the environment note, the scripts, the three check reports and the result
of the single run (`within_fold_auc/run_2026-12-11/within_fold_auc.json`, SHA-256
`100b1ba4f9d6ac8052d534abeec9089de7d3a50805d876a8edd05a9968981415`). Its README gives the order of
the work, what can be checked without the cached features and the SHA-256 of each file. Section 6.5, Table S20
(continued) and Table S23 of the paper report the result.

## SHA-256 of the files

| File | SHA-256 |
|---|---|
| `cap_control_compare.py` | `ee48fe4211ac94a683517d5b2362b74b8f7cd9b67c23ba3c14cedcdb53c3fac2` |
| `cap_control_compare.txt` | `ad765b646e82cca00e4b77495d815bcb54cccbfd7a4ece50d84a6c290a7e89cc` |
| `dev_bare_count.py` | `2e2911019b8e094e782c5c821dcda0744a8de6aab84752c5fc3381f7d337df23` |
| `dev_bare_count.txt` | `a0f98005e8a47fdd473c070bcd6a914ce873e3fc338d6fb95d4e3ef14a76d425` |
| `external_official_benign_repeat_2026-10-10.json` | `0f600216f0abeba299c7ae707a131f55c528aa367312f3452b106dc6ada7bf46` |
| `headtohead_886.json` | `54f13b74eb10502fb7908b1a2f064690ce96d1ae6735ca47c44a1bc538e1ca1a` |
| `headtohead_886_ci.json` | `084f446f3d39195af4dfadb22990a6e22d1a67dc119af86e756637e9924fe24e` |
| `headtohead_888_run1.json` | `703541a1fbf88153623a36a605c7b44f662faa6c9f167a5a25fb163f8500b372` |
| `locked_scorings_compare.py` | `cd703e1b4177cf2636f7ad0297b288666df155b9a4c903bfc587a2eb38073cf3` |
| `locked_scorings_compare.txt` | `a01ff8981590492495f9210973507a747422c1f2e5e69f8781dfbc41d395a957` |
| `meta_tristate_second_run.json` | `373d661dcc59e5e0dcb9036a435ebf75e1c15e0321f23ec6192cf821c24666d1` |
| `metadata_baseline_audit_2026-10-04.json` | `ab33cd87e32f0cd4e8117f67fe95b75dae27e124bfdc80ef23f9e51510c7be75` |
| `scanner_common_subset.json` | `615664a7df0680d5cfbce587ccb502a72cce32995c534f65919449c098f12394` |
| `scanner_common_subset.py` | `973ec282799ec02226947765eaef9ab5397286f5380c118678959e42721f719f` |
| `scanner_outcomes_dev747.json` | `973dd9f6daa9b2603fcfd538ce83f52b548378323b12aed8b9d86be98ce90f9e` |
| `size_counts.py` | `9fe3332e9c8633565b4566eb7c42a36c51016d9cc5c2e8af371f440ddafc7150` |
| `size_counts.txt` | `1df3212bce536bd6b5c192d14653d44a944c0e171f4a1e950dc9404c713d11cf` |
| `threshold_calibration.json` | `a5fb8d009c8ee1887b7366cc6d2a84c0862356983da3e385d5034055afb2e5ff` |
| `threshold_calibration.py` | `cf0566157ae0c0a8633f4bd20acb4af7170b92e7e60c1cedbe76221b586e75bf` |
| `within_fold_auc/CHECK_RULES.md` | `07f32190231f00fcde002fb1929c6d3cef394310cfe60ab401143d5d6f7b4312` |
| `within_fold_auc/CHECK_RULES_addendum_2026-12-06.md` | `780fefd64a92b8df9507d02ba31656c19d34acc3d66a9bf5f3c179662cb7ec2d` |
| `within_fold_auc/CHECK_RULES_addendum_META_2026-12-09.md` | `dee6a21c85ea73206f8dc727214ebbd5ee010d4a99b6b8ef3d2d54a26e299f46` |
| `within_fold_auc/CHECK_RULES_pinned_2026-12-07.md` | `db3c7e066bdcdfa61e7e097609d9412522c40746d09d3d5a0912368af740895d` |
| `within_fold_auc/ENVIRONMENT_NOTE_pinned_2026-12-08.md` | `e77323b3113707bb9b260de00ecc2cb2c1c9f51879a665f2a74b50db56789776` |
| `within_fold_auc/PLAN_within_fold_auc_2026-12-06.md` | `de8fd9806eeda5c33ef5cbb4dc5506709f8a549199d79c5c084970c8b3a51159` |
| `within_fold_auc/PLAN_within_fold_auc_2026-12-06_version1.md` | `1988d9b1c4ff25d82f7238fc7268642df4009458dd0a8d25d20e99265edec413` |
| `within_fold_auc/PLAN_within_fold_auc_2026-12-06_version2.md` | `25d12f95c8aba533dabcae319ecba5f4e49170f408bda66ed20e4c3f67b00dd8` |
| `within_fold_auc/PLAN_within_fold_auc_2026-12-06_version3.md` | `ece8e0af6f86ad6b67a2acd721229c755bd6277547f389574c3b16eedef96836` |
| `within_fold_auc/PLAN_within_fold_auc_2026-12-06_version4.md` | `5e8733bb9295b4d29a4087fdad40ec33ced54302b7d85b99fa9b70719b1d51ce` |
| `within_fold_auc/README.md` | `b770c0fafbbeefd431d1bf14573de9a44c89e75b1886947bfae17bc1c0f8c3a2` |
| `within_fold_auc/check2_report.json` | `6a38e6ddbcf814e4fad10a527c8f90b6d620302477bcd00b4288401e17858c50` |
| `within_fold_auc/check3_run_2026-12-10/check3_report.json` | `976e9271f96ef635eb98efad3ca466e9653209225fe0048ae28882ed72ea1f0e` |
| `within_fold_auc/check_report.json` | `528c8389b62b34b4aa5e59179326d59cf6c76b723baad358143a48182ab4bd82` |
| `within_fold_auc/run_2026-12-11/RESULT.md` | `7d9ed3578cf743342051eb592db5ee1b6ee38cea2f83e9169e7d2e5f8aad7779` |
| `within_fold_auc/run_2026-12-11/WFAUC_DONE.json` | `d5af950ed1f6a09375ce34aad33d5eee82b5bf240cb161ebb72d6ccbf8f6c2d0` |
| `within_fold_auc/run_2026-12-11/WFAUC_STARTED.json` | `d84ded7eaf7c6011409f85ae63da54e879c0a156b68e26735944544da8776b19` |
| `within_fold_auc/run_2026-12-11/within_fold_auc.json` | `100b1ba4f9d6ac8052d534abeec9089de7d3a50805d876a8edd05a9968981415` |
| `within_fold_auc/venv_pinned_freeze_2026-12-08.txt` | `3a6bfda5394af473d316fe678d8b6b47b0bd182ae401c33dada3d8f565735f31` |
| `within_fold_auc/wfauc_check.py` | `bd82fa6a2b4f5f5e5d2dce3f5ff154ee2e504e794bfc65e958c4a1c48ada1e05` |
| `within_fold_auc/wfauc_check2.py` | `12d64c3d0b42514701df7b0cf7082d9a7531cac5ad611f2cac7b9798d83ec30b` |
| `within_fold_auc/wfauc_check3.py` | `52e09d5e1fe065a3a0e503bfcc2796d1ad5f274b5c61db002dca83e262c4a0c1` |
| `within_fold_auc/wfauc_common.py` | `ffe9126cfaab521b4d5f82c4e52586ff836bc399bc1121583ac7791e0a4fdf8e` |
| `within_fold_auc/wfauc_run.py` | `177e5458c8da2077efab9b4cd4a24c07d147aacad70eddd28babee9a22cc7994` |
| `within_fold_auc/wfauc_spcb.py` | `c8fe61d6c076d3e37821c67e7439264c2c7530cd5909543ee9ee8878cf7f4fb1` |
