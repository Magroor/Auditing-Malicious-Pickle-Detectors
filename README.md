# Auditing Malicious-Pickle Detectors: code, manifests and per-file verdicts

Code, manifests and per-file verdicts for

> Muhammad Aun, Sajid Majeed, Muhammad Majid Adeel, Nibras Ahmad and M Arslan Saleem Sandila.
> *Auditing Malicious-Pickle Detectors: Benchmark Contamination, External False Positives and a Provably
> Invariant Canonical Form.* Manuscript under review.
> Archive DOI (all versions, resolves to the latest): [10.5281/zenodo.23509581](https://doi.org/10.5281/zenodo.23509581).
> Version 1.0.0: [10.5281/zenodo.23509582](https://doi.org/10.5281/zenodo.23509582). See `CITATION.cff`.

The paper audits static detectors for malicious Python pickles in model files. It measures benchmark
contamination, defines a semantic canonical form of the opcode stream that is provably invariant to inert
insertion (within a declared machine and read caps), and validates the detectors on 166 official
torchvision checkpoints. All analysis is static: no pickle is ever unpickled, imported or executed.

## Quick start

```
pip install -r requirements.txt
python -I reproduce.py --experiment all
python -I reproduce.py --help
```

`reproduce.py` recomputes tables from saved verdicts. Its full output on the released files is in
`expected_output.txt` (SHA-256 of the LF-normalised file: `24e621088568a6ce705302fc2444dc2762a03cd90f1f1a8b33f1168a16821aa5`). Compare with
`python reproduce.py --experiment all > out.txt` and `diff --strip-trailing-cr out.txt expected_output.txt`. Nothing is retrained and nothing is scored. The
`dev`, `locked_test` and `section14` experiments need numpy, scipy, scikit-learn and xgboost to import
(pinned versions are in `requirements.txt`); `external` needs only the standard library. If your packages
live in the user site directory, run without `-I`.

## What is reproduced

| Experiment | Recomputed from | Paper content |
|---|---|---|
| `dev` | `app/experiments_v2/results/fuse/v2/` | First development run: 747 files, repetition 0 of 5x5 grouped CV. F1 per detector, FUSE minus SP-RF (+0.0062, p = 0.61), non-inferiority with Holm correction. Exploratory. |
| `locked_test` | `app/experiments_v2/results/final/` | The first locked-test scoring on 139 files (manifest `1aaa27a4...`): F1, Wilson intervals, non-inferiority, McNemar. |
| `section14` | `app/experiments_v2/results/fuse/v2/` | Metadata-hard subset and three-way verdict (verified / unverified). |
| `external` | `verdicts/external/` | False alarms of each detector on the 166 official checkpoints with Wilson intervals and the exact McNemar test (FUSE 159/166, SP-RF 136, SP-CB 110). |

## What is not reproduced

- **No model is retrained.** This repository ships the detection and statistics code that `reproduce.py`
  needs, the saved verdicts and the manifests. Training and corpus-building scripts are not included,
  and the saved verdicts are the evidence.
- **Development runs.** `reproduce.py dev` recomputes the first run (FUSE F1 0.9551), the one the adoption
  decision used. The result files of both runs the paper cites are in `verdicts/dev/first_run/` and
  `verdicts/dev/second_run/` (FUSE 0.9739, SP-RF 0.9467). `verdicts/dev/fuse_dev_results.json` and
  `verdicts/dev/fuse_cv_rep*.json` come from a repeat of the second run on 9 October 2026, with the same
  features in another file order. In repetition 0 its counts for FUSE, FUSE-C, FUSE-INV, SP-CB and META equal
  those of the second run, and SP-RF gives 0.9469 against 0.9467. The paper cites the second run.
- **The five-axis adaptive study is reproduced from its released per-variant records, not regenerated.**
  `python -I harness/adaptive_stats.py --records verdicts/adaptive/records.jsonl --out results.json`
  recomputes the adaptive detection-rate and benign-FPR tables exactly (it matches
  `verdicts/adaptive/results.json`). The records hold hashes, axes, budgets and scores only, no file bytes.
  `python -I harness/matched_operating_point.py` recomputes the exploratory matched-operating-point table
  (supplement Table S12) from the same records.
- **The score-guided evasion search (supplement Section S-O.3, Table S14) is released as its per-trajectory
  log.** `verdicts/adaptive/evasion_trajectory_logs.json` (SHA-256 `ab52a7454040d24b...`) holds 900 records,
  each with the base and evaded file hash, the detector, axis, search seed, fold, clean and final score,
  queries used and the payload flag, and no file bytes. Every count in Table S14 and in
  `verdicts/adaptive/evasion_summary.json`, `evasion_by_seed.json` and `EVASION_BY_DETECTOR_AND_SEED.md` is a
  function of that log. The run that produced it used a search script of SHA-256 `7e9bf814d2dab32c...`; an
  earlier script with an out-of-fold fold split is discarded and not reported.
  Generating new variants needs the attack tooling, which is withheld (see Ethics) and available in
  confidence to the editor, reviewers and verified researchers on request.
- **The insertion-invariance pairs on real files** are reported in the paper. Their generator is withheld
  for the same reason.
- **Leave-one-source-out, the architecture comparison and the MalHug cross-source check** are shipped as
  result files but are not recomputed by `reproduce.py`. The leave-one-source-out numbers in the paper
  (recall 0.467 to 0.582 with the curated source held out) are the fold-0 range of the final run,
  `app/experiments_v2/results/final_colab/loso_shift.json` (lowest SP-RF, 0.467). The other stored run,
  `verdicts/shift/loso_shift.json`, gives 0.475 to 0.582 (lowest FUSE-C). FUSE, FUSE-INV, SP-CB and META
  have the same fold-0 recall in both runs.
  The architecture comparison is in `verdicts/arch/` and the MalHug check in
  `verdicts/external/external_malicious.*`.
- **Raw corpora are not shipped**, so re-scoring from bytes needs the downloads below.
- **External raw scores (exploratory re-scoring, 2026-10-23).** `verdicts/external/external_official_scores.json`
  holds every detector's raw score on the 166 official checkpoints. The re-scoring reproduces the stored
  pre-specified verdicts on 166 of 166 files for all twelve rows. `python harness/official_threshold_sweep.py
  --scores verdicts/external/external_official_scores.json --dev-dir app/experiments_v2/results/fuse_rerun/v2`
  recomputes the threshold sweep and the cross-source AUC (FUSE 0.8844).
- **Benign scale-up (pre-specified plan section 18.2, scored once on 2026-10-24).**
  `verdicts/external/external_benign_scaleup_scores.json` holds every detector's raw score and verdict on the
  228 checkpoints scored from the hash-pinned 2,823-file catalogue `app/experiments_v2/data/official_benign.json`
  under an 80 GB budget: the 166 torchvision weights and the first 62 timm checkpoints by URL, all from
  `dl.fbaipublicfiles.com` (the catalogue lists sizes only for torchvision). Every model was trained once on all
  886 unique files. `python harness/benign_scaleup_analysis.py --scores verdicts/external/external_benign_scaleup_scores.json`
  recomputes the per-library false alarms and the torchvision-calibrated thresholds tested on timm
  (`verdicts/external/benign_scaleup_analysis.*`). Marker `manifests/external_benign_scaleup_done.json`, run log
  `verdicts/external/benign_scaleup_run.log`.
- **Feature-cache comparison.** `verdicts/dev/cache_difference.csv` lists, per unique file, the five semantic
  counts in both development runs and the FUSE out-of-fold prediction in each run.
- **Read-cap experiment (16 MiB against 64 MiB)** and the **739-file feature-block ablation** are shipped
  as result files in `app/experiments_v2/results/cap_eval_64/` and `app/experiments_v2/results/ablation_739/`.

`NUMBERS.md` maps each main paper table to its result file.

## Files added for the revision of December 2026

`revision_2026-12/` holds numbers-only extracts of stored results, short scripts and their outputs behind the
numbers that the revised paper adds: scanner outcomes on the development files, bare-pickle and file-size counts,
the 886-file head-to-head record, the first 888-file head-to-head record, a comparison of the two scorings of the
locked test, the metadata baseline of the internal audit of 4 October 2026, the threshold calibration on
held-out architecture families, the subset H result of the second development run, the per-file verdicts of a
repeat scoring of the official checkpoints on 10 October 2026 and a comparison of the control run of the read-cap
experiment with both development runs. Its subfolder `within_fold_auc/` holds the plan, check rules, scripts,
check reports and result of the within-fold cross-source AUC, computed post hoc. The README of the folder gives the
source hash and extract rule of each extract and the command of each script. Only the scripts of
`within_fold_auc/` refit detectors, from cached features that are not released. Nothing else in the folder is
retrained or scored.

## Layout

```
reproduce.py                  entry point (adds the code folders to sys.path, then dispatches)
app/picklescan_ml/            feature extraction, rules and the semantic canonicaliser
app/experiments_v2/           FUSE, SafePickle and META evaluation, three-way verdict, statistics
app/experiments_v2/data/      SHA-256 manifests and URL lists (dev reference, PickleBall sealed half, official checkpoints)
app/experiments_v2/results/   saved per-file predictions and run summaries
harness/                      statistics for the adaptive study, recomputed from released records
revision_2026-12/             numbers-only extracts, scripts and outputs behind the numbers added in the revision
verdicts/  manifests/  file_meta.json  logs/  protocol/    released result files, seals and the analysis plan
```

## Data sources

- Training and evaluation corpus: the public Hugging Face datasets `HFscanner1231/pickle-curated`,
  `HFscanner1231/pickle-malwares` and `HFscanner1231/pickle-picklecloak`, fetched from Hugging Face with
  your own account. Check files against `manifests/locked_test_manifest.json`,
  `app/experiments_v2/data/dev_reference.json` and `app/experiments_v2/data/pickleball_sealed_shas.json`.
- External benign checkpoints: the 166 official torchvision weights (14 quantized) listed in
  `app/experiments_v2/data/official_benign_torchvision.json`, all from `download.pytorch.org`. The list
  hash is in `manifests/external_official_166_done.json`. The scale-up adds 62 timm checkpoints from the
  2,823-file catalogue `app/experiments_v2/data/official_benign.json` (SHA-256 `6a7a45712ceaa3af...` of the
  file with LF line endings, as committed; a Windows checkout with `core.autocrlf` hashes differently).
- External malicious files: the MalHug collection (Zenodo record 13850049); the seal is
  `manifests/external_malicious_seal.json`.

## Library versions

`requirements.txt` pins scikit-learn 1.6.1, XGBoost 3.4.1, CatBoost 1.2.10 and NumPy 2.1.3 at the versions in
`manifests/run_info.json`. Only the sessions that ran the cross-validation script wrote a run record. The other
sessions, among them both FUSE development runs, both locked scorings, the 886-file head-to-head and the scoring
of the external checkpoints, wrote no record of their own (Section S-K.3 of the supplement). `requirements.txt`
pins PyTorch 2.11.0, the version in every other stored run record (two CPU builds and one CUDA build), while
`run_info.json` gives 2.9.0+cpu. On Linux and Windows the extra package index named in the file installs the CPU
build, and macOS wheels carry no build tag. picklescan 1.0.5 and fickling 0.1.12 are the versions that the stored
scanner run recorded. No run recorded a ModelScan version. ModelScan flags no file in the stored real-corpus
head-to-head runs on 888 and 886 files. Its wrapper returns "not flagged" on any exception, a missing package
included, and in the 886-file session ModelScan could not be imported on any of the 747 development files
(`revision_2026-12/scanner_outcomes_dev747.json`). The zero ModelScan rows of these head-to-head runs are therefore
treated as a tool failure, not a result (`revision_2026-12/README.md`). An earlier run on all 1,008 files, which
the paper does not report, did run ModelScan. The
file pins ModelScan 0.8.8, its latest release on PyPI on 5 December 2026, for Python below 3.13 only, and no record
ties that version to the synthetic runs. XGBoost 3.4.1 needs Python 3.12 or later, so every pin installs on Python
3.12 only, and on Python 3.13 the file skips ModelScan. The pins were not tested together in a fresh environment.

## Ethics

This is a defensive measurement study. The repository contains no malware bytes, no pickle files, no model
checkpoints and no constructed evasion samples. Corpora are referenced by public identifiers and SHA-256
manifests only. The attack and adaptive-evasion tooling used in the paper (variant generators, search
attacks, evasion driver notebooks) is cited but deliberately **not released**, because publishing it would
hand ready-made evasion mechanics to attackers. The training and corpus-building scripts, which share
modules with that tooling, are withheld as well. All of it is available in confidence to the editor,
reviewers and verified researchers on request. Code paths that would need withheld modules, such as
`fuse_eval.py --attack`, raise `ImportError`, and every table that `reproduce.py` recomputes is unaffected.

## Licence

MIT, see `LICENSE`. Third-party datasets and checkpoints keep their own licences.
