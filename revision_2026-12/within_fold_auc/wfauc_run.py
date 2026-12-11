"""Within-fold cross-source AUC (reviewer comment C1, revision of December 2026). Exploratory, computed post
hoc. ONE run.

usage: <pinned venv>/Scripts/python.exe -I -B wfauc_run.py <cache dir> <checkpoint feature dir> <score lists dir>
                                                           <t2_distributions.json> <plan.md> <out dir>
       <pinned venv>/Scripts/python.exe -I -B wfauc_run.py --self-test
       <pinned venv>/Scripts/python.exe -I -B wfauc_run.py --pooled-check <cache dir> <score lists dir>
                                                           <t2_distributions.json>

The plan (PLAN_within_fold_auc_2026-12-06.md, revised 7 and 10 December 2026) fixes the question, the
detectors (FUSE, FUSE-INV, SP-RF and SP-CB, those that passed wfauc_check3.py on 10 December 2026 and have a
pooled value in the paper), the statistic, the library versions and the wording before the run. In order, the run
  1. refuses to start when a start, done or crash marker exists in its own folder or in the output folder,
  2. checks the plan, the two shared modules, the library versions, the virtual environment, the input hashes
     and the checkpoint folder,
  3. rebuilds the split and the folds and checks the fold sizes and the stored fold F1,
  4. recomputes the pooled values and their bootstrap percentiles from stored scores and compares them with
     the pooled analysis (t2_distributions.json),
  5. refits all 25 fold models and checks their development scores against the stored ones,
  6. only then creates the start marker (exclusively, in its own folder) and lets each fold model score the
     checkpoints,
  7. writes within_fold_auc.json (numbers and SHA-256 only) and the done marker, or a crash marker.
--pooled-check runs steps 3 and 4 alone (stored scores only, no fold model is fitted), so that the check
values can be confirmed before the plan is fixed. Static features only: nothing is unpickled or loaded as
a model. wfauc_common.py and wfauc_spcb.py are run from the very bytes whose hashes are checked, as in
wfauc_check3.py, never from __pycache__ and never through sys.path.
"""
import decimal
import hashlib
import importlib.metadata
import json
import os
import platform
import re
import site
import sys
import tempfile
import time
import traceback
import types

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
import numpy as np  # noqa: E402

EXPECTED_PLAN_SHA256 = "de8fd9806eeda5c33ef5cbb4dc5506709f8a549199d79c5c084970c8b3a51159"
EXPECTED_COMMON_SHA256 = "ffe9126cfaab521b4d5f82c4e52586ff836bc399bc1121583ac7791e0a4fdf8e"
EXPECTED_SPCB_SHA256 = "c8fe61d6c076d3e37821c67e7439264c2c7530cd5909543ee9ee8878cf7f4fb1"
PLAN_NAME = "PLAN_within_fold_auc_2026-12-06.md"
EXPECTED_VERSIONS = {"python": "3.10.0", "numpy": "2.1.3", "scipy": "1.15.3", "scikit-learn": "1.6.1",
                     "catboost": "1.2.10"}
# Data from the zips are hashed as they are, text files of the repository with LF line endings.
EXPECTED_DATA = {
    "features_cache.npz": "c29a0d6b0b9fe19e30a1ff580300051d3c5d3942e1c3c0a14937c750774db97c",
    "file_meta.json": "a01ac09a8d619d102f3c0063fc27b1ed2e4d9ce8b65f2e7f288ff64fab87d2f2",
    "external_official_scores.json": "c6fd4acd3814d75a1b7e0e6b2ad051ea051eedf2caa99a4024ee2076679043e4",
    "external_benign_scaleup_scores.json": "0ed916081dbe793d76a174372919c8ed0a4811f58569bc353c3f1f63cd4836df",
    # the stored fold scores, as check3_report.json (976e9271) records them
    "fuse_cv_rep0.json": "69298f6d727fd69dd1570dc3b47fa64e41a14209ab5cc29b39b0f193a9cdec6c",
    "fuse_cv_rep1.json": "2bbbd6b6c45c0489d45769d4e1c1cf6b9d4e9a11adc84ae9fb845577cd1a3578",
    "fuse_cv_rep2.json": "dc572e7f5e42e77ea1d4688d9c83afa4454d95446cc26714e680e54bb2120ead",
    "fuse_cv_rep3.json": "3b76fb12dc93363341944ba04366d2ca19a252edcc111d4f2d48624908b9623f",
    "fuse_cv_rep4.json": "bda21d242fe42497c9cd23f9c68241df661b7be19f163d3fb5a2613bbf579c72",
}
EXPECTED_F1 = 225
EXPECTED_T2_SHA256_LF = "a75259a27ab431c12ccf8c36b43ecf88c7f9d0fef25c9cdeea0a3056c5ebb886"
EXPECTED_LIST_PREFIX = {"external_official_scores.json": "62811c60",
                        "external_benign_scaleup_scores.json": "6a7a4571"}
EXPECTED_CKPT_FILES = 456
EXPECTED_CKPT_DIGEST = "4dd93a315f7347ab8d610baf98626694813ff8490e8b1d69c9c94b72ad0e79fc"
TIMM_PUBLISHED = {"FUSE": 0.862, "FUSE-INV": 0.784, "SP-RF": 0.818, "SP-CB": 0.792, "META": 0.751}
BOUNDS = (decimal.Decimal("0.847"), decimal.Decimal("0.920"))
DETECTORS = ("FUSE", "FUSE-INV", "SP-RF", "SP-CB")
FROM_COMMON = ("FUSE", "FUSE-C", "FUSE-INV", "SP-RF", "META")
TV, TIMM = "torchvision_readable_136", "timm_62"
N_BOOT, SEED, TOL = 2000, 0, 1e-9
CHECK_BOUND = 2.3e-16
START, DONE, CRASH = "WFAUC_STARTED.json", "WFAUC_DONE.json", "WFAUC_CRASHED.json"
RESULT = "within_fold_auc.json"


# ------------------------------------------------------------------ small helpers (all covered by --self-test)
def utc():
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())


def versions():
    import catboost
    import scipy
    import sklearn
    return {"python": sys.version.split()[0], "numpy": np.__version__, "scipy": scipy.__version__,
            "scikit-learn": sklearn.__version__, "catboost": catboost.__version__}


def real(p):
    """normcase of the real path: links, junctions and 8.3 names resolved and a \\\\?\\ prefix removed
    (wfauc_check3.real)."""
    q = os.path.realpath(os.path.abspath(p))
    if q.startswith("\\\\?\\UNC\\"):
        q = "\\\\" + q[8:]
    elif q.startswith("\\\\?\\"):
        q = q[4:]
    return os.path.normcase(q)


def inside(p, root):
    """True when p is root or lies below it, compared on real paths (wfauc_check3.inside)."""
    p, root = real(p), real(root)
    return p == root or p.startswith(root.rstrip(os.sep) + os.sep)


def venv_problems():
    """The virtual environment of CHECK_RULES_pinned_2026-12-07.md, as wfauc_check3.environment_fails checks
    it: a separate venv made without system site-packages, every site-packages folder and every installed
    package inside it, and a temporary folder for the SP-CB fits outside the folder of the scripts."""
    bad = []
    cfg_path = os.path.join(sys.prefix, "pyvenv.cfg")
    if not (sys.prefix != sys.base_prefix and os.path.isfile(cfg_path)):
        bad.append("not in a virtual environment")
    else:
        cfg = {}
        with open(cfg_path, encoding="utf-8") as fh:
            for line in fh:
                k, sep, v = line.partition("=")
                if sep:
                    cfg[k.strip().lower()] = v.strip()
        if cfg.get("include-system-site-packages", "").lower() != "false":
            bad.append("virtual environment made with system site-packages")
        if not all(inside(p, sys.prefix) for p in site.getsitepackages()):
            bad.append("system site-packages on sys.path")
        if not all(inside(str(d.locate_file("")), sys.prefix) for d in importlib.metadata.distributions()):
            bad.append("a package installed outside the virtual environment")
    try:
        tmp = tempfile.gettempdir()
    except OSError:
        bad.append("no usable temporary folder")
    else:
        if inside(tmp, HERE):
            bad.append("temporary folder inside the scripts folder")
    return bad


def environment_problems(found):
    """Library versions that differ from the plan, a run outside isolated mode, with the user site-packages
    on the path or with bytecode writing on, and a virtual environment that differs from the pinned one."""
    bad = [f"{k} {found.get(k)} (plan {v})" for k, v in EXPECTED_VERSIONS.items() if found.get(k) != v]
    if not sys.flags.isolated:
        bad.append("not run with -I")
    if not sys.flags.dont_write_bytecode:
        bad.append("not run with -B")
    usp = os.path.normcase(os.path.abspath(site.getusersitepackages()))
    if any(os.path.normcase(os.path.abspath(p)) == usp for p in sys.path if p):
        bad.append("user site-packages on sys.path")
    return bad + venv_problems()


def pinned_source(name):
    """The bytes of a pinned module of this folder and their SHA-256 with LF line endings
    (wfauc_check3.pinned_source)."""
    with open(os.path.join(HERE, name), "rb") as fh:
        src = fh.read()
    return src, hashlib.sha256(src.replace(b"\r\n", b"\n")).hexdigest()


def load_pinned(name, src):
    """Runs the given bytes of a pinned module as that module, so the code that runs is the code whose hash
    was checked, whatever __pycache__ holds (wfauc_check3.load_pinned)."""
    mod = types.ModuleType(name[:-3])
    mod.__file__ = os.path.join(HERE, name)
    sys.modules[mod.__name__] = mod
    exec(compile(src, mod.__file__, "exec"), mod.__dict__)  # noqa: S102  the pinned, hash-checked bytes
    return mod


def load_checked(name, expected):
    """Reads a pinned module once, stops unless its LF hash is the pinned one, then runs those bytes.
    Returns the module and the hash of the bytes that ran."""
    src, sha = pinned_source(name)
    if sha != expected:
        raise SystemExit(f"{name} differs from the checked module ({sha[:16]}, pinned {expected[:16]})")
    return load_pinned(name, src), sha


def path_free(text):
    """Removes every absolute Windows path from a message, so a crash marker holds no local path."""
    return re.sub(r"[A-Za-z]:[\\/][^\s'\"]*", "<path>", text)


def sha256_raw(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def sha256_lf(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read().replace(b"\r\n", b"\n")).hexdigest()


def folder_digest(d):
    names = sorted(os.listdir(d))
    lines = "".join(f"{n}\t{sha256_raw(os.path.join(d, n))}\n" for n in names)
    return len(names), hashlib.sha256(lines.encode()).hexdigest()


def auc(neg, pos):
    """Mann-Whitney AUC with ties counted as one half (official_threshold_sweep.auc, unrounded)."""
    neg, pos = np.asarray(neg, float), np.asarray(pos, float)
    if not len(neg) or not len(pos):
        return None
    allv = np.concatenate([neg, pos])
    order = allv.argsort(kind="mergesort")
    ranks = np.empty(len(allv))
    sv = allv[order]
    i = 0
    while i < len(sv):
        j = i
        while j + 1 < len(sv) and sv[j + 1] == sv[i]:
            j += 1
        ranks[order[i:j + 1]] = (i + j) / 2 + 1
        i = j + 1
    rp = ranks[len(neg):].sum()
    return float((rp - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg)))


def auc_pairs(neg, pos):
    """Brute-force check of auc(): share of (pos, neg) pairs with pos > neg, ties one half."""
    neg, pos = np.asarray(neg, float), np.asarray(pos, float)
    gt = (pos[:, None] > neg[None, :]).sum()
    eq = (pos[:, None] == neg[None, :]).sum()
    return float((gt + 0.5 * eq) / (len(pos) * len(neg)))


def pair_matrix(neg, pos):
    """M[i, j] = 1 if pos[j] > neg[i], 0.5 if equal, else 0, as in t2_distributions.py."""
    neg, pos = np.asarray(neg, float), np.asarray(pos, float)
    return (pos[None, :] > neg[:, None]).astype(float) + 0.5 * (pos[None, :] == neg[:, None])


def rounded(x):
    """Three decimals, rounded half up from the shortest decimal form of the float."""
    return decimal.Decimal(repr(float(x))).quantize(decimal.Decimal("0.001"), rounding=decimal.ROUND_HALF_UP)


def case_word(w):
    r = rounded(w)
    return "below" if r < BOUNDS[0] else "above" if r > BOUNDS[1] else "inside"


def draws(n_neg, n_pos):
    """The resampling indices of the pooled analysis: negatives first, then positives, seed 0."""
    rng = np.random.default_rng(SEED)
    return rng.integers(0, n_neg, size=(N_BOOT, n_neg)), rng.integers(0, n_pos, size=(N_BOOT, n_pos))


def boot_means(M, idx_neg, idx_pos):
    return np.array([M[np.ix_(idx_neg[b], idx_pos[b])].mean() for b in range(len(idx_neg))])


def pct(a):
    return [float(np.percentile(a, 2.5)), float(np.percentile(a, 97.5))]


def spread(values):
    v = np.array([x for x in values if x is not None], float)
    if not len(v):
        return {"n_folds": 0}
    return {"n_folds": int(len(v)), "mean": float(v.mean()), "median": float(np.median(v)),
            "min": float(v.min()), "max": float(v.max()), "sd": float(v.std(ddof=1)) if len(v) > 1 else None}


def compare_scores(p, s):
    """Largest |p - s|, after checking that both are complete, finite and of equal length."""
    p = np.asarray(p, dtype=float)
    s = np.asarray([np.nan if v is None else v for v in s], dtype=float)
    if p.shape != s.shape or not np.isfinite(p).all() or not np.isfinite(s).all():
        raise ValueError("a development score is missing or not finite")
    return float(np.max(np.abs(p - s))) if len(p) else 0.0


def markers_present(dirs):
    return [os.path.join(d, m) for d in dirs for m in (START, DONE, CRASH) if os.path.exists(os.path.join(d, m))]


def refuse_if_marked(dirs):
    found = markers_present(dirs)
    if found:
        raise SystemExit(f"the within-fold AUC was started once already, markers: {found}")


def write_json(path, obj):
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, indent=1)


def write_markers(dirs, name, obj):
    for d in dirs:
        write_json(os.path.join(d, name), obj)


def claim_start(mark_dirs, obj):
    """Creates the start marker in the script folder (mark_dirs[0]) only if no marker exists in any marker
    folder and none exists there, so that of two overlapping launches only one goes on to score the
    checkpoints. copy_start copies it to the other folders, inside guarded(), so a failed copy leaves a crash
    marker."""
    refuse_if_marked(mark_dirs)
    with open(os.path.join(mark_dirs[0], START), "x", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, indent=1)


def copy_start(mark_dirs, obj):
    for d in mark_dirs[1:]:
        write_json(os.path.join(d, START), obj)


def out_dir_problem(out_dir, input_dirs):
    """An output folder that is an input folder or lies inside one is refused (wfauc_check3.main)."""
    return any(inside(out_dir, d) for d in input_dirs)


# ------------------------------------------------------------------ the computation after every check
def assemble(entries, y, idx, pos_idx, d):
    """Pair matrix of one repetition: column j is malicious file pos_idx[j] against the checkpoints idx,
    both scored by the fold model that held that file out."""
    col_of = {int(g): j for j, g in enumerate(pos_idx)}
    M = np.full((len(idx), len(pos_idx)), np.nan)
    for e in entries:
        mal = y[e["te"]] == 1
        cols = [col_of[int(g)] for g in e["te"][mal]]
        M[:, cols] = pair_matrix(e["ckpt"][d][idx], e["dev"][d][mal])
    if np.isnan(M).any():
        raise ValueError("a malicious development file is held out by no fold of the repetition")
    return M


def compute(fitted, y, neg_sets, pos_idx, stored_neg, stored_pos, detectors):
    """fitted: entries with rep, fold, te, dev[d] (scores of te), ckpt[d] (scores of every checkpoint row).
    stored_neg[set][d]: all-886 checkpoint scores in the order of neg_sets[set]. stored_pos[r][d]: stored
    out-of-fold scores of the malicious files pos_idx in repetition r."""
    reps = sorted({e["rep"] for e in fitted})
    folds = []
    for e in fitted:
        te = e["te"]
        mal = y[te] == 1
        row = {"rep": e["rep"], "fold": e["fold"], "n_test": int(len(te)),
               "n_malicious_held_out": int(mal.sum()), "n_benign_held_out": int((~mal).sum()),
               "auc": {}, "within_source_auc": {}}
        for d in detectors:
            row["auc"][d] = {n: (auc(e["ckpt"][d][idx], e["dev"][d][mal]) if mal.any() else None)
                             for n, idx in neg_sets.items()}
            row["within_source_auc"][d] = (auc(e["dev"][d][~mal], e["dev"][d][mal])
                                           if mal.any() and (~mal).any() else None)
        folds.append(row)
    summary = {}
    for d in detectors:
        summary[d] = {}
        for n, idx in neg_sets.items():
            s = {}
            vals = [f["auc"][d][n] for f in folds]
            s["fold_values"] = spread(vals)
            s["rep0_unweighted_mean"] = spread([f["auc"][d][n] for f in folds if f["rep"] == 0]).get("mean")
            w_r, v_r = {}, {}
            for r in reps:
                fr = [f for f in folds if f["rep"] == r and f["auc"][d][n] is not None]
                k = sum(f["n_malicious_held_out"] for f in fr)
                w_r[r] = sum(f["auc"][d][n] * f["n_malicious_held_out"] for f in fr) / k
                pairs = [(f["within_source_auc"][d], f["n_malicious_held_out"] * f["n_benign_held_out"])
                         for f in fr if f["within_source_auc"][d] is not None]
                v_r[r] = sum(a * p for a, p in pairs) / sum(p for _a, p in pairs)
            s["W_r"] = {str(r): w_r[r] for r in reps}
            s["W_r_mean"] = float(np.mean(list(w_r.values())))
            s["V_r"] = {str(r): v_r[r] for r in reps}
            s["P_r"] = {str(r): auc(stored_neg[n][d], stored_pos[r][d]) for r in reps}
            MW = assemble([e for e in fitted if e["rep"] == 0], y, idx, pos_idx, d)
            MP = pair_matrix(stored_neg[n][d], stored_pos[0][d])
            W, P = float(MW.mean()), float(MP.mean())
            if abs(W - w_r[0]) > 1e-12 or abs(P - s["P_r"]["0"]) > 1e-12:
                raise ValueError("the pair matrices disagree with the fold values")
            inn, ipp = draws(len(idx), len(pos_idx))
            bw, bp = boot_means(MW, inn, ipp), boot_means(MP, inn, ipp)
            s["W"], s["W_ci95"] = W, pct(bw)
            s["P0"], s["P0_ci95"] = P, pct(bp)
            s["D"], s["D_ci95"] = W - P, pct(bw - bp)
            summary[d][n] = s
    return folds, summary


def wording_values(summary):
    """The numbers of the fixed Section 6 sentences. Each is written half up from its unrounded value,
    except |D|, which is the difference of the written W and the written P0, so that the sentence adds up."""
    s, t = summary["FUSE"][TV], summary["FUSE"][TIMM]
    out = {"W": s["W"], "l": s["W_ci95"][0], "u": s["W_ci95"][1], "abs_D": abs(s["D"]), "P0": s["P0"],
           "m": s["fold_values"]["mean"], "a": s["fold_values"]["min"], "b": s["fold_values"]["max"],
           "W_t": t["W"], "a_t": t["fold_values"]["min"], "b_t": t["fold_values"]["max"]}
    written = {k: str(rounded(v)) for k, v in out.items()}
    written["abs_D"] = str(abs(rounded(s["W"]) - rounded(s["P0"])))
    return {"unrounded": out, "written": written, "case": case_word(s["W"])}


def written_tables(summary, folds, detectors):
    """Every table value, written half up from its unrounded value. W minus P0 is the difference of the
    written values, its interval is rounded from the unrounded percentiles."""
    tab = {}
    for d in detectors:
        tab[d] = {}
        for n, s in summary[d].items():
            w = {"W": rounded(s["W"]), "W_l": rounded(s["W_ci95"][0]), "W_u": rounded(s["W_ci95"][1]),
                 "P0": rounded(s["P0"]), "P0_l": rounded(s["P0_ci95"][0]), "P0_u": rounded(s["P0_ci95"][1]),
                 "D_l": rounded(s["D_ci95"][0]), "D_u": rounded(s["D_ci95"][1]),
                 "m": rounded(s["fold_values"]["mean"]), "a": rounded(s["fold_values"]["min"]),
                 "b": rounded(s["fold_values"]["max"]), "V0": rounded(s["V_r"]["0"])}
            w["D"] = w["W"] - w["P0"]
            w.update({f"W_r{r}": rounded(v) for r, v in s["W_r"].items()})
            w.update({f"P_r{r}": rounded(v) for r, v in s["P_r"].items()})
            tab[d][n] = {k: str(v) for k, v in w.items()}
    per_fold = [{"rep": f["rep"], "fold": f["fold"], "n_malicious_held_out": f["n_malicious_held_out"],
                 "FUSE": str(rounded(f["auc"]["FUSE"][TV]))} for f in folds]
    return {"by_detector_and_set": tab, "fuse_fold_values_torchvision": per_fold}


def finish(out, fitted, y, file_sha, neg_sets, ckpt_sha, pos_idx, stored_neg, stored_pos, detectors=None):
    """Everything after the checkpoints are scored, up to a result that is known to serialise."""
    detectors = DETECTORS if detectors is None else detectors
    folds, summary = compute(fitted, y, neg_sets, pos_idx, stored_neg, stored_pos, detectors)
    out["folds"] = folds
    out["folds_without_held_out_malicious"] = sum(1 for f in folds if f["n_malicious_held_out"] == 0)
    out["summary"] = summary
    out["wording"] = wording_values(summary)
    out["table"] = written_tables(summary, folds, detectors)
    out["scores"] = {
        "checkpoint_sha256": {n: [ckpt_sha[int(j)] for j in idx] for n, idx in neg_sets.items()},
        "folds": [{"rep": e["rep"], "fold": e["fold"],
                   "held_out_malicious_sha256": [file_sha[int(i)] for i in e["te"][y[e["te"]] == 1]],
                   "held_out_malicious": {d: e["dev"][d][y[e["te"]] == 1].tolist() for d in detectors},
                   "held_out_benign_sha256": [file_sha[int(i)] for i in e["te"][y[e["te"]] != 1]],
                   "held_out_benign": {d: e["dev"][d][y[e["te"]] != 1].tolist() for d in detectors},
                   "checkpoints": {n: {d: e["ckpt"][d][idx].tolist() for d in detectors}
                                   for n, idx in neg_sets.items()}} for e in fitted]}
    json.dumps(out)
    return out


def guarded(mark_dirs, plan_sha, fn):
    """Runs fn after the start marker. Any failure leaves a crash marker in every marker folder. The marker
    holds the error message and the file names, line numbers and functions of the traceback, with no
    local path."""
    try:
        return fn()
    except BaseException:
        exc_type, exc, tb = sys.exc_info()
        error = path_free("".join(traceback.format_exception_only(exc_type, exc)))
        frames = [f"{os.path.basename(f.filename)}:{f.lineno} {f.name}" for f in traceback.extract_tb(tb)]
        write_markers(mark_dirs, CRASH, {"crashed": utc(), "plan_sha256": plan_sha, "error": error,
                                         "frames": frames})
        raise


# ------------------------------------------------------------------ stored inputs and the checks before fitting
def load_stored(W, cache_dir, lists_dir):
    A, metas = W.load_cache(cache_dir)
    y = np.asarray(A["Y"])
    keep, dev, lock, mhash = W.split(A, metas)
    if not (len(keep) == 886 and len(dev) == 747 and int(y[dev].sum()) == 254 and len(lock) == 139
            and mhash == W.EXPECTED_MANIFEST):
        raise SystemExit("split check failed")
    stored = [json.load(open(os.path.join(cache_dir, f"fuse_cv_rep{r}.json"), encoding="utf-8")) for r in range(5)]
    pos_idx = np.array([i for i in dev if int(y[i]) == 1])
    for r in range(5):
        for d in DETECTORS:
            nn = [i for i, p in enumerate(stored[r]["prob"][d]) if p is not None and int(y[i]) == 1]
            if nn != [int(i) for i in pos_idx]:
                raise SystemExit(f"stored malicious scores of repetition {r} ({d}) are not the 254 of the split")
    stored_pos = {r: {d: np.array([stored[r]["prob"][d][i] for i in pos_idx], float) for d in DETECTORS}
                  for r in range(5)}
    tv_rows = json.load(open(os.path.join(lists_dir, "external_official_scores.json"), encoding="utf-8"))["files"]
    su_rows = json.load(open(os.path.join(lists_dir, "external_benign_scaleup_scores.json"),
                             encoding="utf-8"))["files"]
    tv_shas = {f["sha256"] for f in tv_rows}
    readable = [f for f in tv_rows if f.get("scores") and not f.get("cap_reason")]
    timm = [f for f in su_rows if f.get("scores") and f["sha256"] not in tv_shas]
    if len(readable) != 136 or len(timm) != 62 or any(f.get("source") != "timm" for f in timm) \
            or any(f.get("cap_reason") for f in timm):
        raise SystemExit("negative sets differ from the plan (136 readable torchvision, 62 timm)")
    neg_rows = {TV: readable, TIMM: timm}
    stored_neg = {n: {d: np.array([f["scores"][d] for f in rows], float) for d in DETECTORS}
                  for n, rows in neg_rows.items()}
    return A, metas, y, dev, stored, pos_idx, stored_pos, neg_rows, stored_neg


def pooled_check(t2, stored_pos, stored_neg):
    """P0 and its percentiles on the 136 checkpoints against the pooled analysis, and P0 on timm against
    the published values. Uses stored scores only."""
    res, ok = {}, True
    for d in DETECTORS:
        neg, pos = stored_neg[TV][d], stored_pos[0][d]
        M = pair_matrix(neg, pos)
        p0 = float(M.mean())
        inn, ipp = draws(len(neg), len(pos))
        ci = pct(boot_means(M, inn, ipp))
        ref = t2["auc"][d]
        pt = auc(stored_neg[TIMM][d], pos)
        r = {"P0": p0, "P0_rank_formula": auc(neg, pos), "ci95": ci, "t2_auc": ref["auc"], "t2_ci95": ref["ci95"],
             "P0_timm": pt, "timm_published": TIMM_PUBLISHED[d]}
        r["ok"] = bool(abs(p0 - ref["auc"]) <= TOL and abs(r["P0_rank_formula"] - p0) <= 1e-12
                       and all(abs(a - b) <= TOL for a, b in zip(ci, ref["ci95"]))
                       and float(rounded(pt)) == TIMM_PUBLISHED[d])
        ok = ok and r["ok"]
        res[d] = r
    return ok, res


def fold_f1_check(W, A, metas, y, dev, stored):
    from sklearn.metrics import f1_score
    folds_by_rep, n_f1 = {}, 0
    for r in range(5):
        folds_by_rep[r] = W.dev_folds(A, metas, dev, r)
        for k, (_tr, te) in enumerate(folds_by_rep[r]):
            sf = stored[r]["folds"][k]
            if sf["n_test"] != len(te):
                raise SystemExit(f"fold size differs at repetition {r} fold {k}")
            for m, f1s in sf["f1"].items():
                pm = stored[r]["pred"].get(m)
                if pm is None or any(pm[i] is None for i in te):
                    continue
                if round(float(f1_score(y[te], [pm[i] for i in te], zero_division=0)), 4) != f1s:
                    raise SystemExit(f"stored fold F1 differs at repetition {r} fold {k} ({m})")
                n_f1 += 1
    if n_f1 != EXPECTED_F1:
        raise SystemExit(f"{n_f1} stored fold F1 values compared, not {EXPECTED_F1}")
    return folds_by_rep, n_f1


def fit_one(W, S, A, metas, cache, Fr, y, tr, seed, m):
    """One detector on one training set: (development scorer, checkpoint scorer), as wfauc_check3.fit_one
    fits it. SP-CB goes through wfauc_spcb.fold_model, which calls colab_v2_eval.fit_sp_cb unchanged."""
    if m == "SP-CB":
        return S.fold_model(Fr, y, tr, seed, W.freq)
    if m not in FROM_COMMON:
        raise ValueError(f"no fit for {m}")
    return W.fit_fold_models(A, metas, cache, Fr, tr, seed, (m,))[m]


# ------------------------------------------------------------------ the one run
def main(cache_dir, ckpt_dir, lists_dir, t2_path, plan, out_dir):
    cache_dir, ckpt_dir, lists_dir, t2_path, plan, out_dir = (
        os.path.abspath(p) for p in (cache_dir, ckpt_dir, lists_dir, t2_path, plan, out_dir))
    src_common, sha_common = pinned_source("wfauc_common.py")
    src_spcb, sha_spcb = pinned_source("wfauc_spcb.py")

    t0 = time.time()
    if out_dir_problem(out_dir, (cache_dir, ckpt_dir, lists_dir, os.path.dirname(t2_path))):
        raise SystemExit("the output folder lies inside an input folder: give a folder outside the input folders")
    os.makedirs(out_dir, exist_ok=True)
    mark_dirs = [HERE] if os.path.normcase(out_dir) == os.path.normcase(HERE) else [HERE, out_dir]
    refuse_if_marked(mark_dirs)
    out = {"what": "within-fold cross-source AUC, exploratory, computed post hoc (reviewer comment C1)",
           "started_checks": utc(), "plan_sha256": sha256_lf(plan),
           "script_sha256": sha256_lf(os.path.abspath(__file__)),
           "common_sha256": sha_common, "spcb_sha256": sha_spcb,
           "detectors": list(DETECTORS), "versions": versions(),
           "packages": sorted(f"{d.metadata['Name']}=={d.version}" for d in importlib.metadata.distributions()),
           "platform": {"system": platform.system(), "release": platform.release(), "machine": platform.machine(),
                        "cpu_count": os.cpu_count()}}
    if out["plan_sha256"] != EXPECTED_PLAN_SHA256:
        raise SystemExit(f"plan SHA-256 {out['plan_sha256'][:16]} is not the fixed plan {EXPECTED_PLAN_SHA256[:16]}")
    if out["common_sha256"] != EXPECTED_COMMON_SHA256:
        raise SystemExit("wfauc_common.py differs from the checked module")
    if out["spcb_sha256"] != EXPECTED_SPCB_SHA256:
        raise SystemExit("wfauc_spcb.py differs from the checked module")
    bad_env = environment_problems(out["versions"])
    if bad_env:
        raise SystemExit(f"the environment differs from the plan: {bad_env}")
    out["inputs"] = {n: sha256_raw(os.path.join(cache_dir, n)) for n in
                     ["features_cache.npz", "file_meta.json"] + [f"fuse_cv_rep{r}.json" for r in range(5)]}
    for n in ("external_official_scores.json", "external_benign_scaleup_scores.json"):
        out["inputs"][n] = sha256_raw(os.path.join(lists_dir, n))
    out["inputs"]["t2_distributions.json (LF)"] = sha256_lf(t2_path)
    bad = [n for n, h in EXPECTED_DATA.items() if out["inputs"][n] != h]
    if bad or out["inputs"]["t2_distributions.json (LF)"] != EXPECTED_T2_SHA256_LF:
        raise SystemExit(f"inputs differ from the plan: {bad or ['t2_distributions.json']}")
    for n, pre in EXPECTED_LIST_PREFIX.items():
        ls = json.load(open(os.path.join(lists_dir, n), encoding="utf-8")).get("list_sha256", "")
        if not str(ls).startswith(pre):
            raise SystemExit(f"{n} holds list {str(ls)[:8]}, not {pre}")
    n_files, digest = folder_digest(ckpt_dir)
    out["checkpoint_folder"] = {"files": n_files, "digest": digest}
    if n_files != EXPECTED_CKPT_FILES or digest != EXPECTED_CKPT_DIGEST:
        raise SystemExit("the checkpoint feature folder differs from the plan")

    # every check above passed: only now run the hash-checked bytes of the two modules
    W = load_pinned("wfauc_common.py", src_common)
    S = load_pinned("wfauc_spcb.py", src_spcb)
    A, metas, y, dev, stored, pos_idx, stored_pos, neg_rows, stored_neg = load_stored(W, cache_dir, lists_dir)
    folds_by_rep, n_f1 = fold_f1_check(W, A, metas, y, dev, stored)
    out["fold_checks"] = {"fold_sizes": "equal", "stored_f1_compared": n_f1}
    t2 = json.load(open(t2_path, encoding="utf-8"))
    ok, pooled = pooled_check(t2, stored_pos, stored_neg)
    out["pooled_check"] = pooled
    if not ok:
        raise SystemExit(f"the pooled values do not reproduce the pooled analysis: {pooled}")

    recs, B = W.load_checkpoints(ckpt_dir)
    pos_of = {s: j for j, s in enumerate(B["sha256"])}
    rec_of = {r["sha256"]: r for r in recs}
    neg_sets = {}
    for n, rows in neg_rows.items():
        if any(f["sha256"] not in pos_of or rec_of[f["sha256"]].get("cap_reason") for f in rows):
            raise SystemExit(f"a checkpoint of {n} has no feature record or carries a cap reason there")
        neg_sets[n] = np.array([pos_of[f["sha256"]] for f in rows])
    out["negatives"] = {n: int(len(v)) for n, v in neg_sets.items()}

    cache = W.Cache(A, metas)
    Fr = W.freq(np.asarray(A["R"], np.float32))
    fitted, maxdiff = [], {d: 0.0 for d in DETECTORS}
    counts = {(r, d): 0 for r in range(5) for d in DETECTORS}
    for r in range(5):
        for k, (tr, te) in enumerate(folds_by_rep[r]):
            models = {d: fit_one(W, S, A, metas, cache, Fr, y, tr, r, d) for d in DETECTORS}
            entry = {"rep": r, "fold": k, "te": te, "dev": {}, "models": models}
            for d in DETECTORS:
                p = np.asarray(models[d][0](te), dtype=float)
                diff = compare_scores(p, [stored[r]["prob"][d][i] for i in te])
                if not diff <= TOL:
                    raise SystemExit(f"refitted development scores differ at repetition {r} fold {k} ({d}): {diff}")
                maxdiff[d] = max(maxdiff[d], diff)
                counts[(r, d)] += len(te)
                entry["dev"][d] = p
            fitted.append(entry)
        print(f"repetition {r} refitted and checked ({time.time() - t0:.0f}s)", flush=True)
    if any(c != 747 for c in counts.values()):
        raise SystemExit(f"not every development file was compared once per repetition: {counts}")
    out["dev_check"] = {"max_abs_diff": maxdiff, "compared_per_repetition_and_detector": 747,
                        "largest": max(maxdiff.values()),
                        "within_check_bound": bool(max(maxdiff.values()) <= CHECK_BOUND)}

    out["started"] = utc()
    start_obj = {"started": out["started"], "plan_sha256": out["plan_sha256"]}
    claim_start(mark_dirs, start_obj)

    def after_start():
        copy_start(mark_dirs, start_obj)
        for e in fitted:
            e["ckpt"] = {d: np.asarray(e["models"][d][1](B), dtype=float) for d in DETECTORS}
            if not all(np.isfinite(e["ckpt"][d]).all() for d in DETECTORS):
                raise ValueError("a checkpoint score is not finite")
        finish(out, fitted, y, [m["sha256"] for m in metas], neg_sets, B["sha256"], pos_idx, stored_neg,
               stored_pos)
        out["finished"] = utc()
        out["minutes"] = round((time.time() - t0) / 60, 2)
        write_json(os.path.join(out_dir, RESULT), out)
        write_markers(mark_dirs, DONE, {"finished": out["finished"], "plan_sha256": out["plan_sha256"],
                                        "result_sha256": sha256_raw(os.path.join(out_dir, RESULT))})

    guarded(mark_dirs, out["plan_sha256"], after_start)
    print(json.dumps({"wording": out["wording"]}, indent=1))


def pooled_check_only(cache_dir, lists_dir, t2_path):
    if sha256_lf(t2_path) != EXPECTED_T2_SHA256_LF:
        raise SystemExit("t2_distributions.json differs from the plan")
    bad = [n for n, h in EXPECTED_DATA.items()
           if sha256_raw(os.path.join(lists_dir if n.startswith("external_") else cache_dir, n)) != h]
    if bad:
        raise SystemExit(f"inputs differ from the plan: {bad}")
    W, sha_common = load_checked("wfauc_common.py", EXPECTED_COMMON_SHA256)
    A, metas, y, dev, stored, pos_idx, stored_pos, neg_rows, stored_neg = load_stored(W, cache_dir, lists_dir)
    _f, n_f1 = fold_f1_check(W, A, metas, y, dev, stored)
    ok, res = pooled_check(json.load(open(t2_path, encoding="utf-8")), stored_pos, stored_neg)
    env = environment_problems(versions())
    print(json.dumps({"versions": versions(), "environment_problems": env,
                      "common_sha256": sha_common, "detectors": list(DETECTORS), "stored_f1_compared": n_f1,
                      "ok": ok, "pooled": res}, indent=1))
    if not ok or env:
        sys.exit(1)


# ------------------------------------------------------------------ self-test on synthetic numbers
def self_test():
    # every pin matches its file, and the pinned modules run from the hashed bytes, never from __pycache__
    for name, want in ((PLAN_NAME, EXPECTED_PLAN_SHA256), ("wfauc_common.py", EXPECTED_COMMON_SHA256),
                       ("wfauc_spcb.py", EXPECTED_SPCB_SHA256)):
        assert sha256_lf(os.path.join(HERE, name)) == want, f"stale pin of {name}"
    W, sha_common = load_checked("wfauc_common.py", EXPECTED_COMMON_SHA256)
    S, sha_spcb = load_checked("wfauc_spcb.py", EXPECTED_SPCB_SHA256)
    assert (sha_common, sha_spcb) == (EXPECTED_COMMON_SHA256, EXPECTED_SPCB_SHA256)
    assert "__cached__" not in vars(W) and "__cached__" not in vars(S) and S.HERE == HERE
    assert W.EXPECTED_MANIFEST and sys.dont_write_bytecode
    try:
        load_checked("wfauc_spcb.py", "0" * 64)
    except SystemExit:
        pass
    else:
        raise AssertionError("a module with a wrong pin was run")
    assert DETECTORS == ("FUSE", "FUSE-INV", "SP-RF", "SP-CB") and "META" not in DETECTORS
    assert all(d in TIMM_PUBLISHED for d in DETECTORS)
    # SP-CB through fit_one, as wfauc_check3 fits it: repeatable, in a temporary folder, the two scorers agree
    rng0 = np.random.default_rng(0)
    R = rng0.integers(0, 5, size=(80, 68)).astype(np.float32)
    R[:, 3] = 0
    y0 = (R[:, 0] > R[:, 1]).astype(int)
    Fr0 = W.freq(R)
    tr0, te0 = np.arange(60), np.arange(60, 80)
    before = os.getcwd()
    dev_fn, ck_fn = fit_one(W, S, None, None, None, Fr0, y0, tr0, 1, "SP-CB")
    assert os.getcwd() == before
    p0 = dev_fn(te0)
    assert p0.shape == (20,) and np.isfinite(p0).all() and np.allclose(p0, ck_fn({"R": R[te0]}), rtol=0, atol=1e-12)
    assert np.array_equal(p0, fit_one(W, S, None, None, None, Fr0, y0, tr0, 1, "SP-CB")[0](te0))
    try:
        fit_one(W, S, None, None, None, Fr0, y0, tr0, 1, "SP-XX")
    except ValueError:
        pass
    else:
        raise AssertionError("an unknown detector was fitted")
    assert auc([0.1, 0.2], [0.8, 0.9]) == 1.0 and auc([0.8, 0.9], [0.1, 0.2]) == 0.0
    assert auc([0.5, 0.5], [0.5, 0.5]) == 0.5 and auc([0.1, 0.5], [0.5, 0.9]) == 0.875
    assert auc([], [0.3]) is None and auc([0.3], []) is None
    rng = np.random.default_rng(0)
    for _ in range(200):
        neg = np.round(rng.random(int(rng.integers(1, 40))), 2)
        pos = np.round(rng.random(int(rng.integers(1, 40))), 2)
        assert abs(auc(neg, pos) - auc_pairs(neg, pos)) < 1e-12
        assert abs(pair_matrix(neg, pos).mean() - auc_pairs(neg, pos)) < 1e-12
    # rounding half up and the case word, bounds included
    assert str(rounded(0.8465)) == "0.847" and str(rounded(0.84649)) == "0.846" and str(rounded(0.9205)) == "0.921"
    assert case_word(0.8465) == "inside" and case_word(0.84649) == "below" and case_word(0.847) == "inside"
    assert case_word(0.92049) == "inside" and case_word(0.9205) == "above" and case_word(0.92) == "inside"
    # the score check refuses missing and non-finite values and unequal lengths
    for bad in ([0.1, None], [0.1, float("nan")], [0.1]):
        try:
            compare_scores([0.1, 0.2], bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"compare_scores accepted {bad}")
    assert compare_scores([0.1, 0.2], [0.1, 0.25]) == 0.25 - 0.2
    assert spread([None, None]) == {"n_folds": 0} and spread([0.5])["sd"] is None
    assert "UTC" in utc()
    # the draws are those of t2_distributions.py
    a, b = draws(5, 7)
    rr = np.random.default_rng(0)
    assert np.array_equal(a, rr.integers(0, 5, size=(N_BOOT, 5))) and np.array_equal(b, rr.integers(0, 7, size=(N_BOOT, 7)))
    # markers in either folder stop a run, the start marker is created once and copied to both folders
    with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
        refuse_if_marked([d1, d2])
        for name in (START, DONE, CRASH):
            write_json(os.path.join(d2, name), {})
            try:
                refuse_if_marked([d1, d2])
            except SystemExit:
                pass
            else:
                raise AssertionError(f"{name} did not stop a second run")
            os.remove(os.path.join(d2, name))
        claim_start([d1, d2], {"x": 1})
        assert os.path.exists(os.path.join(d1, START)) and not os.path.exists(os.path.join(d2, START))
        copy_start([d1, d2], {"x": 1})
        assert all(os.path.exists(os.path.join(d, START)) for d in (d1, d2))
        for again in ([d1, d2], [d1]):
            try:
                claim_start(again, {"x": 2})
            except (SystemExit, FileExistsError):
                pass
            else:
                raise AssertionError("a second start was not refused")
        with open(os.path.join(d1, START), encoding="utf-8") as fh:
            assert json.load(fh) == {"x": 1}
    with tempfile.TemporaryDirectory() as d1:
        with open(os.path.join(d1, START), "x", encoding="utf-8") as fh:
            fh.write("{}")
        try:
            claim_start([d1], {"x": 3})
        except (SystemExit, FileExistsError):
            pass
        else:
            raise AssertionError("an existing start marker was overwritten")
    # a failed copy of the start marker inside guarded() leaves a crash marker in the script folder
    with tempfile.TemporaryDirectory() as d1:
        gone = os.path.join(d1, "no_such_folder")
        claim_start([d1, gone], {"x": 4})
        try:
            guarded([d1], "x", lambda: copy_start([d1, gone], {"x": 4}))
        except OSError:
            pass
        else:
            raise AssertionError("a failed copy of the start marker passed")
        assert os.path.exists(os.path.join(d1, CRASH))
    # an output folder inside an input folder is refused
    with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
        assert out_dir_problem(d1, (d1,)) and out_dir_problem(os.path.join(d1, "out"), (d2, d1))
        assert not out_dir_problem(d2, (d1,))
    # the stored fold scores are pinned to the values of check3_report.json
    assert all(f"fuse_cv_rep{r}.json" in EXPECTED_DATA for r in range(5)) and EXPECTED_F1 == 225
    # the environment check and the path-free crash text
    assert environment_problems({**EXPECTED_VERSIONS, "scikit-learn": "1.7.2"})[0].startswith("scikit-learn 1.7.2")
    assert environment_problems(versions()) == [], environment_problems(versions())
    assert inside(os.path.join(sys.prefix, "Lib"), sys.prefix) and not inside(sys.prefix.rstrip("\\/") + "_2",
                                                                               sys.prefix)
    assert path_free(r"No such file: 'C:\Users\x\a b.json' and D:/Research/y.npz") == \
        "No such file: '<path> b.json' and <path>"
    # compute() on synthetic folds: 2 repetitions of 3 folds, 60 files, 10 checkpoint rows, 2 detectors
    y = (rng.random(60) < 0.4).astype(int)
    y[:3] = 1
    y[3:6] = 0
    pos_idx = np.flatnonzero(y == 1)
    neg_sets = {"a": np.arange(7), "b": np.arange(7, 10)}
    dets = ("X", "Y")
    fitted, stored_pos = [], {}
    for r in range(2):
        perm = rng.permutation(60)
        stored_pos[r] = {}
        devs = {d: np.zeros(60) for d in dets}
        for k in range(3):
            te = np.sort(perm[k::3])
            e = {"rep": r, "fold": k, "te": te, "dev": {}, "ckpt": {}}
            for d in dets:
                e["dev"][d] = np.round(rng.random(len(te)), 1)
                e["ckpt"][d] = np.round(rng.random(10), 1)
                devs[d][te] = e["dev"][d]
            fitted.append(e)
        stored_pos[r] = {d: devs[d][pos_idx] for d in dets}
    stored_neg = {n: {d: np.round(rng.random(len(idx)), 1) for d in dets} for n, idx in neg_sets.items()}
    folds, summary = compute(fitted, y, neg_sets, pos_idx, stored_neg, stored_pos, dets)
    for f, e in zip(folds, fitted):
        mal = y[e["te"]] == 1
        for d in dets:
            for n, idx in neg_sets.items():
                assert abs(f["auc"][d][n] - auc_pairs(e["ckpt"][d][idx], e["dev"][d][mal])) < 1e-12
            assert abs(f["within_source_auc"][d] - auc_pairs(e["dev"][d][~mal], e["dev"][d][mal])) < 1e-12
    for d in dets:
        for n, idx in neg_sets.items():
            s = summary[d][n]
            for r in range(2):
                es = [e for e in fitted if e["rep"] == r]
                wins = sum(auc_pairs(e["ckpt"][d][idx], e["dev"][d][y[e["te"]] == 1]) * (y[e["te"]] == 1).sum()
                           for e in es)
                assert abs(s["W_r"][str(r)] - wins / len(pos_idx)) < 1e-12
                vw = sum(auc_pairs(e["dev"][d][y[e["te"]] == 0], e["dev"][d][y[e["te"]] == 1])
                         * (y[e["te"]] == 1).sum() * (y[e["te"]] == 0).sum() for e in es)
                vp = sum((y[e["te"]] == 1).sum() * (y[e["te"]] == 0).sum() for e in es)
                assert abs(s["V_r"][str(r)] - vw / vp) < 1e-12
                assert abs(s["P_r"][str(r)] - auc_pairs(stored_neg[n][d], stored_pos[r][d])) < 1e-12
            assert abs(s["W"] - s["W_r"]["0"]) < 1e-12 and abs(s["D"] - (s["W"] - s["P0"])) < 1e-15
            assert s["fold_values"]["n_folds"] == 6 and len(s["W_ci95"]) == 2
            assert s["W_ci95"][0] <= s["W"] + 0.2 and s["W_ci95"][0] <= s["W_ci95"][1]
    # finish() with the real detector and set names and the real shapes: 747 development files (254
    # malicious), five repetitions of five folds, 228 checkpoint rows of which 136 and 62 are negatives
    y = np.zeros(747, dtype=int)
    y[rng.permutation(747)[:254]] = 1
    pos_idx = np.flatnonzero(y == 1)
    order = rng.permutation(228)
    neg_sets = {TV: order[:136], TIMM: order[136:198]}
    fitted, stored_pos = [], {}
    for r in range(5):
        perm = rng.permutation(747)
        devs = {d: np.zeros(747) for d in DETECTORS}
        for k in range(5):
            te = np.sort(perm[k::5])
            e = {"rep": r, "fold": k, "te": te, "dev": {}, "ckpt": {}}
            for d in DETECTORS:
                e["dev"][d] = np.round(rng.random(len(te)), 2)
                e["ckpt"][d] = np.round(rng.random(228) * 0.9, 2)
                devs[d][te] = e["dev"][d]
            fitted.append(e)
        stored_pos[r] = {d: devs[d][pos_idx] for d in DETECTORS}
    stored_neg = {n: {d: np.round(rng.random(len(idx)), 2) for d in DETECTORS} for n, idx in neg_sets.items()}
    file_sha = [f"{i:064x}" for i in range(747)]
    ckpt_sha = [f"{10 ** 6 + j:064x}" for j in range(228)]
    out = finish({"what": "self-test"}, fitted, y, file_sha, neg_sets, ckpt_sha, pos_idx, stored_neg, stored_pos)
    text = json.dumps(out)
    back = json.loads(text)
    assert back["wording"]["case"] in ("inside", "below", "above")
    assert set(back["wording"]["written"]) == {"W", "l", "u", "abs_D", "P0", "m", "a", "b", "W_t", "a_t", "b_t"}
    wr = back["wording"]["written"]
    assert decimal.Decimal(wr["abs_D"]) == abs(decimal.Decimal(wr["W"]) - decimal.Decimal(wr["P0"]))
    tb = back["table"]["by_detector_and_set"]
    for d in DETECTORS:
        for n in (TV, TIMM):
            t = tb[d][n]
            assert decimal.Decimal(t["D"]) == decimal.Decimal(t["W"]) - decimal.Decimal(t["P0"])
            assert set(t) >= {"W", "W_l", "W_u", "P0", "D", "D_l", "D_u", "m", "a", "b", "V0", "W_r0", "P_r4"}
    assert tb["FUSE"][TV]["W"] == wr["W"] and tb["FUSE"][TV]["P0"] == wr["P0"] and tb["FUSE"][TV]["m"] == wr["m"]
    assert len(back["table"]["fuse_fold_values_torchvision"]) == 25
    assert len(back["folds"]) == 25 and back["folds_without_held_out_malicious"] == 0
    assert len(back["scores"]["folds"]) == 25
    assert len(back["scores"]["checkpoint_sha256"][TV]) == 136 and len(back["scores"]["checkpoint_sha256"][TIMM]) == 62
    for f, sf in zip(back["folds"], back["scores"]["folds"]):
        assert len(sf["held_out_malicious_sha256"]) == f["n_malicious_held_out"]
        assert all(len(sf["held_out_malicious"][d]) == f["n_malicious_held_out"] for d in DETECTORS)
        assert all(len(sf["checkpoints"][TV][d]) == 136 and len(sf["checkpoints"][TIMM][d]) == 62 for d in DETECTORS)
    # every fold value, cross-source and within-source, can be recomputed from the released scores
    for f, sf in zip(back["folds"], back["scores"]["folds"]):
        assert len(sf["held_out_benign_sha256"]) == f["n_benign_held_out"]
        for d in DETECTORS:
            for n in (TV, TIMM):
                assert abs(f["auc"][d][n] - auc_pairs(sf["checkpoints"][n][d], sf["held_out_malicious"][d])) < 1e-12
            assert abs(f["within_source_auc"][d] - auc_pairs(sf["held_out_benign"][d],
                                                             sf["held_out_malicious"][d])) < 1e-12
    s = back["summary"]["FUSE"][TV]
    assert abs(s["W"] - sum(f["auc"]["FUSE"][TV] * f["n_malicious_held_out"] for f in back["folds"] if f["rep"] == 0)
               / 254) < 1e-12
    # a failure after the start marker leaves a crash marker in both folders, a success leaves none
    with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
        assert guarded([d1, d2], "x", lambda: 7) == 7 and not markers_present([d1, d2])
        try:
            guarded([d1, d2], "x", lambda: 1 / 0)
        except ZeroDivisionError:
            pass
        else:
            raise AssertionError("guarded() swallowed the error")
        assert all(os.path.exists(os.path.join(d, CRASH)) for d in (d1, d2))
        os.remove(os.path.join(d1, CRASH))

        def missing_file():
            open(os.path.join(HERE, "no_such_file.json"), encoding="utf-8")
        try:
            guarded([d1], "x", missing_file)
        except FileNotFoundError:
            pass
        with open(os.path.join(d1, CRASH), encoding="utf-8") as fh:
            text = fh.read()
        assert HERE not in text and HERE.replace("\\", "\\\\") not in text and not re.search(r"[A-Za-z]:[\\/]", text)
        assert "wfauc_run.py" in text and "FileNotFoundError" in text
    print("self-test passed", "environment problems:", environment_problems(versions()))


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    elif sys.argv[1:2] == ["--pooled-check"]:
        if len(sys.argv) != 5:
            sys.exit(__doc__)
        pooled_check_only(*sys.argv[2:5])
    elif len(sys.argv) == 7 and not sys.argv[1].startswith("--"):
        main(*sys.argv[1:7])
    else:
        sys.exit(__doc__)
