"""Checks of the addendum (CHECK_RULES_addendum_2026-12-06.md, written before this script ran). Computes no
AUC, scores no locked file and lets no fold model score a checkpoint.

usage: py -3.10 -I wfauc_check2.py <zip2 cache dir> <checked cache dir> <zip1 cache dir> <ckpt dir>
                                   <released external_official_benign.json> <out.json>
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

C2, C0, C1, CKPT, REL, OUT = sys.argv[1:7]
TOL = 1e-9
NAMES = ("FUSE", "FUSE-C", "FUSE-INV", "SP-RF", "META")
RULED = ("FUSE", "FUSE-C", "FUSE-INV", "SP-RF")
t0 = time.time()


def hashes(d, names):
    return {n: W.sha256_file(os.path.join(d, n)) for n in names}


rep = {"what": "checks of CHECK_RULES_addendum_2026-12-06.md (rules 5 to 8), no AUC computed",
       "rules_sha256": W.sha256_file(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                  "CHECK_RULES_addendum_2026-12-06.md")),
       "versions": {"python": sys.version.split()[0], "sklearn": sklearn.__version__, "numpy": np.__version__},
       "inputs": {"zip2": hashes(C2, ["features_cache.npz", "file_meta.json"] +
                                 [f"fuse_cv_rep{r}.json" for r in range(5)]),
                  "checked": hashes(C0, ["features_cache.npz", "file_meta.json"]),
                  "zip1": hashes(C1, ["features_cache.npz", "file_meta.json", "external_official_benign.json"]),
                  "released_external_official_benign": W.sha256_file(REL)}}
fails = []

# ---- rule 5: the second run in its original order
A, metas = W.load_cache(C2)
y = np.asarray(A["Y"])
keep, dev, lock, mhash = W.split(A, metas)
rep["rule5_split"] = {"unique": int(len(keep)), "dev": int(len(dev)), "dev_malicious": int(y[dev].sum()),
                      "locked": int(len(lock)), "manifest": mhash}
if not (len(keep) == 886 and len(dev) == 747 and int(y[dev].sum()) == 254 and len(lock) == 139
        and mhash == W.EXPECTED_MANIFEST):
    fails.append("rule5:split")
cache = W.Cache(A, metas)
Fr = W.freq(np.asarray(A["R"], np.float32))
stored = [json.load(open(os.path.join(C2, f"fuse_cv_rep{r}.json"), encoding="utf-8")) for r in range(5)]
maxdiff = {m: 0.0 for m in NAMES}
f1_mismatch = size_mismatch = 0
for r in range(5):
    for k, (tr, te) in enumerate(W.dev_folds(A, metas, dev, r)):
        sf = stored[r]["folds"][k]
        if sf["n_test"] != len(te):
            size_mismatch += 1
        for m, f1s in sf["f1"].items():
            pm = stored[r]["pred"].get(m)
            if pm is None or any(pm[i] is None for i in te):
                continue
            if round(float(f1_score(y[te], [pm[i] for i in te], zero_division=0)), 4) != f1s:
                f1_mismatch += 1
        for m, (dev_fn, _ck) in W.fit_fold_models(A, metas, cache, Fr, tr, r, NAMES).items():
            p = np.asarray(dev_fn(te), dtype=float)
            s = np.array([stored[r]["prob"][m][i] for i in te], dtype=float)
            maxdiff[m] = max(maxdiff[m], float(np.max(np.abs(p - s))))
    print(f"rule 5: repetition {r} done ({time.time() - t0:.0f}s)", flush=True)
rep["rule5_folds"] = {"size_mismatches": size_mismatch, "f1_mismatches_from_stored_verdicts": f1_mismatch}
rep["rule5_dev_max_abs_diff"] = maxdiff
if size_mismatch or f1_mismatch:
    fails.append("rule5:folds")
fails += [f"rule5:{m}" for m in RULED if not maxdiff[m] <= TOL]

# ---- rule 6: same features as the checked copy, rows aligned by path
A0, metas0 = W.load_cache(C0)
pos0 = {m["path"]: i for i, m in enumerate(metas0)}
if len(pos0) != len(metas0) or set(pos0) != {m["path"] for m in metas}:
    fails.append("rule6:paths")
    idx0 = None
else:
    idx0 = np.array([pos0[m["path"]] for m in metas])
r6 = {}
if idx0 is not None:
    for k in ("X", "S", "C", "R", "Y", "sem_stats"):
        r6[k] = bool(np.array_equal(np.asarray(A[k]), np.asarray(A0[k])[idx0]))
    so, so0 = A["sem_off"], A0["sem_off"]
    r6["sem_seq_rows_differing"] = int(sum(
        not np.array_equal(A["sem_seq"][so[i]:so[i + 1]], A0["sem_seq"][so0[j]:so0[j + 1]])
        for i, j in enumerate(idx0)))
    r6["file_meta_values_differing"] = int(sum(
        1 for i, j in enumerate(idx0) for f in set(metas[i]) | set(metas0[j]) if metas[i].get(f) != metas0[j].get(f)))
    if not all(r6[k] for k in ("X", "S", "C", "R", "Y", "sem_stats")) or r6["sem_seq_rows_differing"] \
            or r6["file_meta_values_differing"]:
        fails.append("rule6:arrays")
    r6["same_row_order"] = bool(np.array_equal(idx0, np.arange(len(idx0))))
rep["rule6"] = r6

# ---- rule 8: which cache the 10 Oct scoring trained on (positive control first)
recs, B = W.load_checkpoints(CKPT)
posb = {s: j for j, s in enumerate(B["sha256"])}
r8 = {}
for label, cdir, stored_path in (("control: checked cache vs released verdicts", C0, REL),
                                 ("zip1 cache vs 10 Oct verdicts", C1, os.path.join(C1, "external_official_benign.json"))):
    AA, mm = W.load_cache(cdir)
    k_, d_, l_, mh = W.split(AA, mm)
    if mh != W.EXPECTED_MANIFEST:
        fails.append(f"rule8:split:{label}")
    cc = W.Cache(AA, mm)
    ff = W.freq(np.asarray(AA["R"], np.float32))
    full = W.fit_fold_models(AA, mm, cc, ff, np.concatenate([d_, l_]), 0, NAMES)
    sc = {m: np.asarray(fn(B), dtype=float) for m, (_d, fn) in full.items()}
    files = json.load(open(stored_path, encoding="utf-8"))["files"]
    out = {"files": len(files), "missing_features": sum(1 for f in files if f["sha256"] not in posb)}
    for m in NAMES:
        out[m] = sum(1 for f in files if f["sha256"] in posb and
                     int(sc[m][posb[f["sha256"]]] >= 0.5) != int(f["pred"][f"{m}@0.5"]))
    r8[label] = out
    print(f"rule 8: {label}: {out} ({time.time() - t0:.0f}s)", flush=True)
ctrl, z1 = r8["control: checked cache vs released verdicts"], r8["zip1 cache vs 10 Oct verdicts"]
control_ok = ctrl["files"] == 166 and not ctrl["missing_features"] and all(ctrl[m] == 0 for m in RULED)
rep["rule8"] = r8
rep["rule8_control_ok"] = control_ok
rep["rule8_verdict"] = ("void: the control failed" if not control_ok else
                        "the 10 Oct scoring trained on the first feature cache"
                        if z1["files"] == 166 and not z1["missing_features"] and all(z1[m] == 0 for m in RULED)
                        else "not established: the scoring ran from a session folder that held the first cache")
if not control_ok:
    fails.append("rule8:control")
rep["fails"] = fails
rep["pass_rules_5_and_6"] = not [f for f in fails if f.startswith(("rule5", "rule6"))]
rep["minutes"] = round((time.time() - t0) / 60, 1)
json.dump(rep, open(OUT, "w", encoding="utf-8", newline="\n"), indent=1)
print(json.dumps({k: v for k, v in rep.items() if k != "inputs"}, indent=1))
