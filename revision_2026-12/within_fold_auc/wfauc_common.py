"""Shared code of the within-fold cross-source AUC (reviewer comment C1, revision of December 2026).

Feature blocks, models and the split are copied from the code of the original runs, so that refitted
models can be checked against stored scores:
  app/experiments_v2/fuse_eval.py (SHA-256 f7b7aa961190...): sem_freq_one, feature_matrix, Cache, fit_fuse,
      dev_cv folds (StratifiedGroupKFold, 5 splits, shuffled, seed = repetition)
  app/experiments_v2/colab_v2_eval.py: SEM_KEYS, freq, fit_sp_rf, stage2 (locked split, seed 20261002)
  app/experiments_v2/meta_baseline.py: meta_vec, fit_meta
  app/experiments_v2/pickleball_eval.py: train_detectors and add_fuse (models on all 886 unique files, seed 0)
Static features only. Nothing is unpickled or loaded as a model, and every .npz is read with
allow_pickle=False.
"""
import hashlib
import json
import os

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold

N_OPS = 68
LOCK_SEED = 20261002
EXPECTED_MANIFEST = "1aaa27a48abab0a0ca30b26a1ba829b43c0376d67580e865c19227b3c394c142"
SEM_KEYS = ["n_members", "broken", "n_streams", "n_ops_raw", "n_effects", "n_calls", "n_dynamic_imports",
            "n_static_imports", "n_nonallow_imports", "n_persid", "n_dead_nodes", "dead_fraction", "n_emitted"]
INV_KEYS = ("n_members", "n_effects", "n_calls", "n_static_imports", "n_nonallow_imports", "n_emitted")
INV_IDX = [SEM_KEYS.index(k) for k in INV_KEYS]
DETS = ("FUSE", "FUSE-C", "FUSE-INV")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def freq(counts):
    tot = counts.sum(1, keepdims=True)
    return np.divide(counts, tot, out=np.zeros_like(counts), where=tot > 0)


def sem_freq_one(tokens):
    h = np.zeros(N_OPS, np.float32)
    t = np.asarray(tokens, dtype=np.int64)
    t = t[(t >= 1) & (t <= N_OPS)]
    if t.size:
        np.add.at(h, t - 1, 1.0)
        h /= h.sum()
    return h


def sem_freq_matrix(sem_seq, sem_off):
    return np.stack([sem_freq_one(sem_seq[sem_off[i]:sem_off[i + 1]]) for i in range(len(sem_off) - 1)])


def feature_matrix(kind, R, SF, ST, M, C):
    st = np.log1p(np.maximum(np.asarray(ST, dtype=np.float64), 0.0))
    if kind == "FUSE":
        parts = [freq(np.asarray(R, np.float32)), SF, st, np.asarray(M, np.float64), np.asarray(C)]
    elif kind == "FUSE-C":
        parts = [freq(np.asarray(R, np.float32)), SF, st]
    elif kind == "FUSE-INV":
        parts = [SF, st[:, INV_IDX]]
    else:
        raise ValueError(kind)
    return np.hstack([np.asarray(p, np.float64) for p in parts])


def meta_vec(m):
    v = [float(m["container"] == c) for c in ("zip", "pickle", "other")]
    v += [float(m.get("proto") == p) for p in (0, 2, 3, 4, 5)]
    v += [np.log1p(m["file_bytes"]), np.log1p(m.get("inner_bytes", m["file_bytes"])),
          float(m.get("n_pkl_members") or 0), float(m.get("n_streams") or 0),
          float(m.get("trailing_after_stop") or 0)]
    return v


def fit_fuse(Xtr, ytr, seed):
    rf = RandomForestClassifier(n_estimators=500, random_state=int(seed), n_jobs=-1).fit(Xtr, ytr)
    gb = HistGradientBoostingClassifier(random_state=int(seed)).fit(Xtr, ytr)
    return lambda X: 0.5 * (rf.predict_proba(X)[:, 1] + gb.predict_proba(X)[:, 1])


def fit_sp_rf(Ftr, ytr, seed):
    keep = Ftr.sum(0) > 0
    rf = RandomForestClassifier(random_state=seed, n_jobs=-1).fit(Ftr[:, keep], ytr)
    return lambda Fte: rf.predict_proba(Fte[:, keep])[:, 1]


def fit_meta(metas, y, seed=0):
    lr = LogisticRegression(max_iter=5000, random_state=int(seed))
    lr.fit(np.array([meta_vec(m) for m in metas], dtype=float), np.asarray(y))
    return lambda ms: lr.predict_proba(np.array([meta_vec(m) for m in ms], dtype=float))[:, 1]


class Cache:
    def __init__(self, A, metas):
        self.R, self.C, self.ST = A["R"], A["C"], A["sem_stats"]
        self.SF = sem_freq_matrix(A["sem_seq"], A["sem_off"])
        self.M = np.array([meta_vec(m) for m in metas], dtype=float)

    def X(self, kind, idx):
        idx = np.asarray(idx)
        return feature_matrix(kind, self.R[idx], self.SF[idx], self.ST[idx], self.M[idx], self.C[idx])


def load_cache(d):
    with np.load(os.path.join(d, "features_cache.npz"), allow_pickle=False) as z:
        A = {k: z[k] for k in z.files}
    metas = json.load(open(os.path.join(d, "file_meta.json"), encoding="utf-8"))
    return A, metas


def split(A, metas):
    """colab_v2_eval.stage2: de-duplicate by hash, drop conflicting labels, locked fold of a 4-way split."""
    y = A["Y"]
    by_hash = {}
    for i, m in enumerate(metas):
        by_hash.setdefault(m["sha256"], []).append(i)
    keep = []
    for _h, idxs in by_hash.items():
        if len({int(y[i]) for i in idxs}) > 1:
            continue
        keep.append(idxs[0])
    keep = np.array(sorted(keep))
    groups = np.array([metas[i]["group"] for i in keep])
    sgkf = StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=LOCK_SEED)
    _dev_pos, lock_pos = next(sgkf.split(np.zeros(len(keep)), y[keep], groups))
    lock = keep[lock_pos]
    dev = np.setdiff1d(keep, lock)
    manifest = sorted(metas[i]["sha256"] for i in lock)
    mhash = hashlib.sha256(json.dumps(manifest).encode()).hexdigest()
    return keep, dev, lock, mhash


def dev_folds(A, metas, dev, rep):
    """fuse_eval.dev_cv: (train, test) index arrays of the five folds of one repetition."""
    y, groups = np.asarray(A["Y"]), np.array([m["group"] for m in metas])
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=rep)
    return [(dev[trp], dev[tep]) for trp, tep in sgkf.split(np.zeros(len(dev)), y[dev], groups[dev])]


def fit_fold_models(A, metas, cache, Fr, tr, seed, names):
    """The models of one training set, as dev_cv fits them (seed = repetition) or as the all-886 run
    fits them (seed 0). Returns name -> (development scorer, checkpoint scorer)."""
    y = np.asarray(A["Y"])
    out = {}
    for d in DETS:
        if d in names:
            f = fit_fuse(cache.X(d, tr), y[tr], seed)
            out[d] = (lambda idx, _f=f, _d=d: _f(cache.X(_d, idx)),
                      lambda B, _f=f, _d=d: _f(feature_matrix(_d, *B["FUSEF"])))
    if "SP-RF" in names:
        f = fit_sp_rf(Fr[tr], y[tr], seed)
        out["SP-RF"] = (lambda idx, _f=f: _f(Fr[idx]), lambda B, _f=f: _f(freq(B["R"])))
    if "META" in names:
        f = fit_meta([metas[i] for i in tr], y[tr], seed)
        out["META"] = (lambda idx, _f=f: _f([metas[i] for i in idx]), lambda B, _f=f: _f(B["metas"]))
    return out


def load_checkpoints(ckpt_dir):
    """The cached static features of every scored checkpoint: sha256 -> record and a batch dict."""
    recs = []
    for name in sorted(os.listdir(ckpt_dir)):
        if not name.endswith(".json"):
            continue
        rec = json.load(open(os.path.join(ckpt_dir, name), encoding="utf-8"))
        if rec.get("drop") is not None:
            continue
        with np.load(os.path.join(ckpt_dir, name[:-5] + ".npz"), allow_pickle=False) as z:
            rec["_R"] = z["R"]
            rec["_FUSEF"] = tuple(z[f"FUSEF_{i}"] for i in range(rec["_extra"]["FUSEF"]))
        recs.append(rec)
    B = {"n": len(recs), "metas": [r["_meta"] for r in recs], "R": np.stack([r["_R"] for r in recs]),
         "FUSEF": tuple(np.stack(col) for col in zip(*[r["_FUSEF"] for r in recs])),
         "sha256": [r["sha256"] for r in recs]}
    return recs, B
