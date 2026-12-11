"""Reproduction checks before the within-fold cross-source AUC. Computes no AUC, and no fold model scores
any external checkpoint. Pass rules: CHECK_RULES.md (written before this script ran).

usage: py -3.10 -I wfauc_check.py <cache dir: colab_ckpts/v2> <ckpt dir: official_scores_ckpt> <second run dir> <out.json>
"""
import json
import os
import site
import sys
import time

sys.path.append(site.getusersitepackages())
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np  # noqa: E402
import sklearn  # noqa: E402
from sklearn.metrics import f1_score  # noqa: E402

import wfauc_common as W  # noqa: E402

CACHE, CKPT, SECOND, OUT = sys.argv[1:5]
TOL = 1e-9
NAMES = ("FUSE", "FUSE-C", "FUSE-INV", "SP-RF", "META")
t0 = time.time()
rep = {"what": "reproduction checks of the within-fold cross-source AUC (no AUC computed)",
       "versions": {"python": sys.version.split()[0], "sklearn": sklearn.__version__, "numpy": np.__version__},
       "inputs": {n: W.sha256_file(os.path.join(CACHE, n)) for n in
                  ["features_cache.npz", "file_meta.json"] + [f"fuse_cv_rep{r}.json" for r in range(5)] +
                  ["external_official_scores.json", "external_benign_scaleup_scores.json"]}}
fails = []

A, metas = W.load_cache(CACHE)
y = np.asarray(A["Y"])
keep, dev, lock, mhash = W.split(A, metas)
rep["split"] = {"unique": int(len(keep)), "dev": int(len(dev)), "dev_malicious": int(y[dev].sum()),
                "locked": int(len(lock)), "manifest": mhash}
if not (len(keep) == 886 and len(dev) == 747 and int(y[dev].sum()) == 254 and len(lock) == 139
        and mhash == W.EXPECTED_MANIFEST):
    fails.append("split")

cache = W.Cache(A, metas)
Fr = W.freq(np.asarray(A["R"], np.float32))
stored = [json.load(open(os.path.join(CACHE, f"fuse_cv_rep{r}.json"), encoding="utf-8")) for r in range(5)]
sha_of = [m["sha256"] for m in metas]
second_meta = json.load(open(os.path.join(SECOND, "file_meta.json"), encoding="utf-8"))
second = [json.load(open(os.path.join(SECOND, f"fuse_cv_rep{r}.json"), encoding="utf-8")) for r in range(5)]
second_by_sha = [{m: {s["sha256"]: v for s, v in zip(second_meta, second[r]["prob"][m]) if v is not None}
                  for m in NAMES if m in second[r]["prob"]} for r in range(5)]

dev_maxdiff = {m: 0.0 for m in NAMES}
second_maxdiff = {m: 0.0 for m in NAMES}
f1_mismatch, size_mismatch = 0, 0
refit_rep0 = {m: np.full(len(y), np.nan) for m in NAMES}
for r in range(5):
    folds = W.dev_folds(A, metas, dev, r)
    for k, (tr, te) in enumerate(folds):
        sf = stored[r]["folds"][k]
        if sf["n_test"] != len(te):
            size_mismatch += 1
        for m, f1s in sf["f1"].items():
            pm = stored[r]["pred"].get(m)
            if pm is None or any(pm[i] is None for i in te):
                continue
            if round(float(f1_score(y[te], [pm[i] for i in te], zero_division=0)), 4) != f1s:
                f1_mismatch += 1
        models = W.fit_fold_models(A, metas, cache, Fr, tr, r, NAMES)
        for m, (dev_fn, _ck) in models.items():
            p = np.asarray(dev_fn(te), dtype=float)
            s = np.array([stored[r]["prob"][m][i] for i in te], dtype=float)
            dev_maxdiff[m] = max(dev_maxdiff[m], float(np.max(np.abs(p - s))))
            s2 = np.array([second_by_sha[r][m][sha_of[i]] for i in te], dtype=float)
            second_maxdiff[m] = max(second_maxdiff[m], float(np.max(np.abs(p - s2))))
            if r == 0:
                refit_rep0[m][te] = p
    print(f"rep {r} done {time.time() - t0:.0f}s", flush=True)
rep["folds"] = {"size_mismatches": size_mismatch, "f1_mismatches_from_stored_verdicts": f1_mismatch}
if size_mismatch or f1_mismatch:
    fails.append("folds")
rep["dev_side_max_abs_diff_vs_stored_copy"] = dev_maxdiff
rep["dev_side_max_abs_diff_vs_second_run_files_by_sha"] = second_maxdiff
for m, v in dev_maxdiff.items():
    if not v <= TOL:
        fails.append(f"dev:{m}")
f1_rep0 = {m: round(float(f1_score(y[dev], (refit_rep0[m][dev] >= 0.5).astype(int))), 4) for m in NAMES}
rep["refit_rep0_f1"] = f1_rep0

recs, B = W.load_checkpoints(CKPT)
train_idx = np.concatenate([dev, lock])
full = W.fit_fold_models(A, metas, cache, Fr, train_idx, 0, NAMES)
ck_scores = {m: np.asarray(fn(B), dtype=float) for m, (_d, fn) in full.items()}
pos = {s: j for j, s in enumerate(B["sha256"])}
ckres = {}
for fname in ("external_official_scores.json", "external_benign_scaleup_scores.json"):
    st = json.load(open(os.path.join(CACHE, fname), encoding="utf-8"))
    rows = [f for f in st["files"] if f.get("scores")]
    missing = [f["sha256"] for f in rows if f["sha256"] not in pos]
    md = {}
    for m in NAMES:
        md[m] = max(abs(ck_scores[m][pos[f["sha256"]]] - f["scores"][m]) for f in rows if f["sha256"] in pos)
        if not md[m] <= TOL:
            fails.append(f"ckpt:{fname}:{m}")
    ckres[fname] = {"rows_with_scores": len(rows), "missing_features": len(missing),
                    "with_cap_reason": sum(1 for f in rows if f.get("cap_reason")), "max_abs_diff": md}
    if missing:
        fails.append(f"ckpt:{fname}:missing")
tv = {f["sha256"] for f in json.load(open(os.path.join(CACHE, "external_official_scores.json"),
                                          encoding="utf-8"))["files"]}
tv_readable = [r for r in recs if r["sha256"] in tv and not r.get("cap_reason")]
other = [r for r in recs if r["sha256"] not in tv]
rep["checkpoint_side"] = ckres
rep["negatives"] = {"cached_feature_files": len(recs), "torchvision": sum(1 for r in recs if r["sha256"] in tv),
                    "torchvision_readable": len(tv_readable), "other_rows": len(other),
                    "other_with_cap_reason": sum(1 for r in other if r.get("cap_reason"))}
if len(tv_readable) != 136 or len(other) != 62:
    fails.append("negatives")
rep["fails"] = fails
rep["pass"] = not fails
rep["minutes"] = round((time.time() - t0) / 60, 1)
json.dump(rep, open(OUT, "w", encoding="utf-8"), indent=1)
print(json.dumps(rep, indent=1))
