"""Checks of CHECK_RULES_pinned_2026-12-07.md (rules 9 and 10, written before this script ran), with rule 10a of
CHECK_RULES_addendum_META_2026-12-09.md for META, on the pinned library versions of
CHECK_RULES_pinned_2026-12-07.md, with the departures that ENVIRONMENT_NOTE_pinned_2026-12-08.md records.
Computes no AUC, and no fold model scores an external checkpoint. Only the models trained on all 886 unique
files score the checkpoints, as in the original external scoring. Static features only: nothing is unpickled
or loaded as a model, and every .npz is read with allow_pickle=False. wfauc_common.py and wfauc_spcb.py are
run from the very bytes whose hashes are checked, never from __pycache__, and only after every check passed.

The report path must be new and must lie outside the three input folders. The script refuses an existing
report, claims the path before any fit and writes the report through a temporary file, so an earlier report
is never overwritten. A run that a version, hash or
environment check stops, or that crashes during the fits, still writes a report in which no detector passes
and the field "stopped" says why. Each detector is fitted on its own, so an error in one fails only that one.
Error texts pass through path_free, so the report holds no drive-letter path. Exit code 0 when all six
detectors pass, and 1 when any fails. Exit code 1 also comes when the report path is refused, before anything
ran, and when the fits crash, after the report is written with the field "crashed" (a SystemExit raised
inside the fits also gives 1). Exit code 2 when a version, hash or environment check stopped the run before
any fit. Any other exit, such as Ctrl-C, a missing pinned or input file or a final rename that failed five
times, means that the report or path.partial, if either exists, is the record. The report is written before
the summary is printed, so a pipe reader that stops early, such as head, loses only the summary. Closing the
console, or a PowerShell Select-Object -First n, ends the process and leaves the start stub, so the run needs
a console that stays open or stdout sent to a file.

usage: <pinned venv>/Scripts/python.exe -I -B wfauc_check3.py <second-run cache dir> <rule-3 cache dir>
                                                            <checkpoint feature dir> <new out.json>
       <pinned venv>/Scripts/python.exe -I -B wfauc_check3.py --self-test
"""
import hashlib
import importlib.metadata
import io
import json
import math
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

TOL = 1e-9
NAMES = ("FUSE", "FUSE-C", "FUSE-INV", "SP-RF", "META", "SP-CB")
EXPECTED_VERSIONS = {"python": "3.10.0", "numpy": "2.1.3", "scipy": "1.15.3", "scikit-learn": "1.6.1",
                     "catboost": "1.2.10"}
EXPECTED_COMMON_SHA256 = "ffe9126cfaab521b4d5f82c4e52586ff836bc399bc1121583ac7791e0a4fdf8e"
EXPECTED_SPCB_SHA256 = "c8fe61d6c076d3e37821c67e7439264c2c7530cd5909543ee9ee8878cf7f4fb1"
RULES = "CHECK_RULES_pinned_2026-12-07.md"
EXPECTED_RULES_SHA256 = "db3c7e066bdcdfa61e7e097609d9412522c40746d09d3d5a0912368af740895d"
ENV_NOTE = "ENVIRONMENT_NOTE_pinned_2026-12-08.md"
EXPECTED_ENV_NOTE_SHA256 = "e77323b3113707bb9b260de00ecc2cb2c1c9f51879a665f2a74b50db56789776"
ADDENDUM = "CHECK_RULES_addendum_META_2026-12-09.md"
EXPECTED_ADDENDUM_SHA256 = "dee6a21c85ea73206f8dc727214ebbd5ee010d4a99b6b8ef3d2d54a26e299f46"
# The requirements that the environment note lists as not installed. The check fails if the unmet requirements
# it finds differ from this set in either direction.
ACCEPTED_UNMET = frozenset({"catboost==1.2.10 requires graphviz: missing",
                            "catboost==1.2.10 requires matplotlib: missing",
                            "catboost==1.2.10 requires plotly: missing"})
# Rule 9: the second development run in its own order (CHECK_RULES_addendum_2026-12-06.md, check2_report.json).
EXPECTED_X2 = {
    "features_cache.npz": "c29a0d6b0b9fe19e30a1ff580300051d3c5d3942e1c3c0a14937c750774db97c",
    "file_meta.json": "a01ac09a8d619d102f3c0063fc27b1ed2e4d9ce8b65f2e7f288ff64fab87d2f2",
    "fuse_cv_rep0.json": "69298f6d727fd69dd1570dc3b47fa64e41a14209ab5cc29b39b0f193a9cdec6c",
    "fuse_cv_rep1.json": "2bbbd6b6c45c0489d45769d4e1c1cf6b9d4e9a11adc84ae9fb845577cd1a3578",
    "fuse_cv_rep2.json": "dc572e7f5e42e77ea1d4688d9c83afa4454d95446cc26714e680e54bb2120ead",
    "fuse_cv_rep3.json": "3b76fb12dc93363341944ba04366d2ca19a252edcc111d4f2d48624908b9623f",
    "fuse_cv_rep4.json": "bda21d242fe42497c9cd23f9c68241df661b7be19f163d3fb5a2613bbf579c72",
}
# Rule 10: the cache of rule 3 and its stored external scores (check_report.json).
EXPECTED_X = {
    "features_cache.npz": "16dc5cd0b812f6cc89088f38f9f29b8714df8366ebf158a65fa6231f383107c5",
    "file_meta.json": "5dc1c3aa91cbe39c672c47b8084222c7473985fbb9e86a2a774285f2d28e8e08",
    "external_official_scores.json": "c6fd4acd3814d75a1b7e0e6b2ad051ea051eedf2caa99a4024ee2076679043e4",
    "external_benign_scaleup_scores.json": "0ed916081dbe793d76a174372919c8ed0a4811f58569bc353c3f1f63cd4836df",
}
EXPECTED_ROWS = {"external_official_scores.json": 166, "external_benign_scaleup_scores.json": 228}
EXPECTED_CKPT_FILES = 456
EXPECTED_CKPT_DIGEST = "4dd93a315f7347ab8d610baf98626694813ff8490e8b1d69c9c94b72ad0e79fc"


def utc():
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())


def say(text):
    """Prints to the console. If a write fails because stdout has gone, later output goes to the null device,
    so the failed write never ends the run and never changes the report. ValueError covers a closed
    sys.stdout, and the texts are ASCII, so no encoding error is swallowed."""
    try:
        print(text, flush=True)
    except (OSError, ValueError):
        null = None
        try:
            null = os.open(os.devnull, os.O_WRONLY)
            os.dup2(null, sys.stdout.fileno())
        except (OSError, ValueError):
            pass
        finally:
            if null is not None:
                os.close(null)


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


def versions():
    import catboost
    import scipy
    import sklearn
    return {"python": sys.version.split()[0], "numpy": np.__version__, "scipy": scipy.__version__,
            "scikit-learn": sklearn.__version__, "catboost": catboost.__version__}


def version_mismatches(found):
    return sorted(k for k, v in EXPECTED_VERSIONS.items() if found.get(k) != v)


def packages():
    """Every installed distribution: name==version -> its wheel tags and whether pip recorded a direct URL (a
    local file or a link) instead of an index. The URL itself is not kept, so the report holds no local path."""
    out = {}
    for d in importlib.metadata.distributions():
        tags = [ln.split(":", 1)[1].strip() for ln in (d.read_text("WHEEL") or "").splitlines()
                if ln.startswith("Tag:")]
        out[f"{d.metadata['Name']}=={d.version}"] = {"wheel_tags": tags,
                                                     "direct_url": d.read_text("direct_url.json") is not None}
    return dict(sorted(out.items()))


def package_fails(pk):
    fails = []
    for name, info in pk.items():
        if not info["wheel_tags"]:
            fails.append(f"environment:not a wheel:{name}")
        if info["direct_url"]:
            fails.append(f"environment:direct url:{name}")
    return fails


def unmet_requirements():
    """Declared requirements of the installed distributions that are missing or in conflict. Markers are
    evaluated for this interpreter and extras are left out (pkg_resources of the setuptools in the venv)."""
    import pkg_resources
    ws = pkg_resources.WorkingSet()
    out = []
    for dist in ws:
        for req in dist.requires():
            try:
                found = ws.find(req)
            except pkg_resources.VersionConflict as e:
                out.append(f"{dist.project_name}=={dist.version} requires {req}: found {e.dist}")
                continue
            if found is None:
                out.append(f"{dist.project_name}=={dist.version} requires {req}: missing")
    return sorted(out)


def real(p):
    """normcase of the real path: links, junctions and 8.3 names resolved and a \\\\?\\ prefix removed."""
    q = os.path.realpath(os.path.abspath(p))
    if q.startswith("\\\\?\\UNC\\"):
        q = "\\\\" + q[8:]
    elif q.startswith("\\\\?\\"):
        q = q[4:]
    return os.path.normcase(q)


def inside(p, root):
    """True when p is root or lies below it, compared on real paths (so drives C: and D: compare without
    error, and a junction, link, 8.3 or \\\\?\\ spelling of a folder below root is caught)."""
    p, root = real(p), real(root)
    return p == root or p.startswith(root.rstrip(os.sep) + os.sep)


def pinned_source(name):
    """The bytes of a pinned module of this folder and their SHA-256 with LF line endings."""
    with open(os.path.join(HERE, name), "rb") as fh:
        src = fh.read()
    return src, hashlib.sha256(src.replace(b"\r\n", b"\n")).hexdigest()


def load_pinned(name, src):
    """Runs the given bytes of a pinned module as that module, so the code that runs is the code whose hash
    was checked, whatever __pycache__ holds."""
    mod = types.ModuleType(name[:-3])
    mod.__file__ = os.path.join(HERE, name)
    sys.modules[mod.__name__] = mod
    exec(compile(src, mod.__file__, "exec"), mod.__dict__)  # noqa: S102  the pinned, hash-checked bytes
    return mod


def interpreter():
    """Path-free facts on the interpreter: its build, a virtual environment or not, two settings of its
    pyvenv.cfg and whether every site-packages folder and every installed package lies inside it."""
    cfg_path = os.path.join(sys.prefix, "pyvenv.cfg")
    venv = sys.prefix != sys.base_prefix and os.path.isfile(cfg_path)
    cfg = {}
    if venv:
        with open(cfg_path, encoding="utf-8") as fh:
            for line in fh:
                k, sep, v = line.partition("=")
                if sep and k.strip().lower() in ("include-system-site-packages", "version"):
                    cfg[k.strip().lower()] = v.strip()
    return {"version": sys.version, "isolated": bool(sys.flags.isolated), "virtual_environment": venv,
            "venv_folder": os.path.basename(sys.prefix) if venv else None, "pyvenv_cfg": cfg,
            "site_packages_in_venv": (all(inside(p, sys.prefix) for p in site.getsitepackages())
                                      if venv else None),
            "packages_in_venv": (all(inside(str(d.locate_file("")), sys.prefix)
                                     for d in importlib.metadata.distributions()) if venv else None)}


def environment_fails():
    """The environment of the rules: run with -I, no user site-packages, a separate virtual environment, and a
    temporary folder for the SP-CB fits outside the folder of the scripts."""
    fails = []
    if not sys.flags.isolated:
        fails.append("not run with -I")
    usp = os.path.normcase(os.path.abspath(site.getusersitepackages()))
    if any(os.path.normcase(os.path.abspath(p)) == usp for p in sys.path if p):
        fails.append("user site-packages on sys.path")
    info = interpreter()
    if not info["virtual_environment"]:
        fails.append("not in a virtual environment")
    else:
        if info["pyvenv_cfg"].get("include-system-site-packages", "").lower() != "false":
            fails.append("virtual environment made with system site-packages")
        if not info["site_packages_in_venv"]:
            fails.append("system site-packages on sys.path")
        if not info["packages_in_venv"]:
            fails.append("a package installed outside the virtual environment")
    try:
        tmp = tempfile.gettempdir()
    except OSError:
        fails.append("no usable temporary folder")
    else:
        if inside(tmp, HERE):
            fails.append("temporary folder inside the scripts folder")
    return fails


def path_free(text):
    """Replaces each drive-letter path with <path>, up to its first space or quote, as wfauc_run.path_free does.
    A UNC path stays, and so does the rest of a path after a space."""
    return re.sub(r"[A-Za-z]:[\\/][^\s'\"]*", "<path>", text)


def clean(v):
    """JSON without bare NaN or Infinity: a non-finite float becomes its name as a string."""
    if isinstance(v, float) and not math.isfinite(v):
        return str(v)
    if isinstance(v, dict):
        return {k: clean(w) for k, w in v.items()}
    if isinstance(v, (list, tuple)):
        return [clean(w) for w in v]
    return v


def write_report(rep, path):
    """Writes the report through path.partial and a rename, which replaces only the stub of this run. A rename
    that another program blocks is tried five times over 15 s, and the report then stays in path.partial."""
    tmp = path + ".partial"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(clean(rep), fh, indent=1, allow_nan=False)
        fh.write("\n")
    for wait in (1, 2, 4, 8, 0):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if not wait:
                raise PermissionError(f"the complete report is in {os.path.basename(tmp)}, while "
                                      f"{os.path.basename(path)} still holds the start stub, because the "
                                      "rename failed 5 times in 15 s (is one of the two files held open?)")
            time.sleep(wait)


def compare(p, s):
    """Refitted against stored scores: (max abs difference, all finite, number compared). None becomes NaN,
    so a missing stored score is never finite. Raises on a length mismatch."""
    p, s = np.asarray(p, dtype=float), np.asarray(s, dtype=float)
    if p.shape != s.shape or p.ndim != 1:
        raise ValueError(f"length mismatch {p.shape} {s.shape}")
    finite = bool(np.isfinite(p).all() and np.isfinite(s).all())
    return (float(np.max(np.abs(p - s))) if len(p) else 0.0), finite, int(len(p))


def split_ok(W, A, metas):
    y = np.asarray(A["Y"])
    keep, dev, lock, mhash = W.split(A, metas)
    info = {"unique": int(len(keep)), "dev": int(len(dev)), "dev_malicious": int(y[dev].sum()),
            "locked": int(len(lock)), "manifest": mhash}
    ok = (len(keep) == 886 and len(dev) == 747 and int(y[dev].sum()) == 254 and len(lock) == 139
          and mhash == W.EXPECTED_MANIFEST)
    return ok, info, dev, lock


def fit_one(W, S, A, metas, cache, Fr, y, tr, seed, m):
    """One detector on one training set: (development scorer, checkpoint scorer). Fitting the detectors one
    at a time gives the same models as one call for all of them, since each has its own random_state."""
    if m == "SP-CB":
        return S.fold_model(Fr, y, tr, seed, W.freq)
    return W.fit_fold_models(A, metas, cache, Fr, tr, seed, (m,))[m]


def error_text(prefix, exc):
    return path_free(f"{prefix}{type(exc).__name__}: {exc}")[:300]


def rule9(W, S, x2, fails):
    """Development side on the cache of the second run: split, folds, refitted against stored scores."""
    A, metas = W.load_cache(x2)
    y = np.asarray(A["Y"])
    ok, info, dev, _lock = split_ok(W, A, metas)
    out = {"split": info}
    if not ok:
        fails.append("rule9:split")
    from sklearn.metrics import f1_score
    cache = W.Cache(A, metas)
    Fr = W.freq(np.asarray(A["R"], np.float32))
    stored = [json.load(open(os.path.join(x2, f"fuse_cv_rep{r}.json"), encoding="utf-8")) for r in range(5)]
    maxdiff = {m: 0.0 for m in NAMES}
    nonfinite = {m: 0 for m in NAMES}
    compared = {m: [0] * 5 for m in NAMES}
    errors = {m: [] for m in NAMES}
    size_mismatch = f1_mismatch = f1_checked = f1_expected = partition_bad = 0
    folds_missing_f1 = sum(not set(NAMES) <= set(f["f1"]) for s_ in stored for f in s_["folds"])
    t0 = time.time()
    for r in range(5):
        folds = W.dev_folds(A, metas, dev, r)
        tests = [te for _tr, te in folds]
        allte = np.concatenate(tests)
        if (len(folds) != 5 or len(stored[r]["folds"]) != 5 or len(allte) != len(dev)
                or not np.array_equal(np.sort(allte), np.sort(dev))):
            partition_bad += 1
        for k, (tr, te) in enumerate(folds):
            sf = stored[r]["folds"][k]
            if sf["n_test"] != len(te) or len(np.intersect1d(tr, te)):
                size_mismatch += 1
            for m, f1s in sf["f1"].items():
                f1_expected += 1
                pm = stored[r]["pred"].get(m)
                if pm is None or any(pm[i] is None for i in te):
                    f1_mismatch += 1
                    continue
                f1_checked += 1
                if round(float(f1_score(y[te], [pm[i] for i in te], zero_division=0)), 4) != f1s:
                    f1_mismatch += 1
            for m in NAMES:
                try:
                    p = fit_one(W, S, A, metas, cache, Fr, y, tr, r, m)[0](te)
                    sp = stored[r]["prob"].get(m)
                    d, fin, n = compare(p, [None if sp is None else sp[i] for i in te])
                except Exception as exc:  # noqa: BLE001  recorded, the detector then fails rule 9 (rule 11)
                    errors[m].append(error_text(f"repetition {r} fold {k}: ", exc))
                    maxdiff[m] = float("nan")
                    continue
                compared[m][r] += n
                if not fin:
                    nonfinite[m] += 1
                maxdiff[m] = max(maxdiff[m], d) if np.isfinite(d) else float("nan")
        say(f"rule 9: repetition {r} done ({time.time() - t0:.0f}s)")
    out["folds"] = {"size_or_overlap_mismatches": size_mismatch, "partition_errors": partition_bad,
                    "stored_fold_f1_expected": f1_expected, "stored_fold_f1_checked": f1_checked,
                    "f1_mismatches_from_stored_verdicts": f1_mismatch,
                    "folds_without_f1_of_a_detector": folds_missing_f1}
    if (size_mismatch or partition_bad or f1_mismatch or folds_missing_f1 or not f1_expected
            or f1_checked != f1_expected):
        fails.append("rule9:folds")
    out["compared_per_repetition"] = compared
    out["nonfinite_folds"] = nonfinite
    out["max_abs_diff"] = maxdiff
    out["errors"] = errors
    det_ok = {}
    for m in NAMES:
        det_ok[m] = (maxdiff[m] <= TOL and not nonfinite[m] and not errors[m]
                     and all(c == 747 for c in compared[m]))
        if errors[m]:
            fails.append(f"rule9:{m}:error")
        if not det_ok[m]:
            fails.append(f"rule9:{m}")
    return out, det_ok


def stored_cross_check(sc):
    """The two stored external files against each other on their shared rows, with no fit. A detector whose
    files differ by more than 2 x TOL on a shared row cannot match both files with any single refit, which
    rule 10 asks of every detector but META (rule 10a asks one file of META). Report only."""
    so, ss = sc["external_official_scores.json"], sc["external_benign_scaleup_scores.json"]
    shared = sorted(set(so) & set(ss))
    res = {"shared_rows": len(shared), "max_abs_diff": {}, "rows_over_2tol": {}, "rows_not_comparable": {}}
    for m in NAMES:
        diffs, bad = [], 0
        for h in shared:
            a, b = so[h].get(m), ss[h].get(m)
            if (isinstance(a, (int, float)) and isinstance(b, (int, float))
                    and math.isfinite(a) and math.isfinite(b)):
                diffs.append(abs(float(a) - float(b)))
            else:
                bad += 1
        res["max_abs_diff"][m] = max(diffs, default=0.0)
        res["rows_over_2tol"][m] = sum(d > 2 * TOL for d in diffs)
        res["rows_not_comparable"][m] = bad
    return res


def rule10(W, S, x, ckpt, fails):
    """Checkpoint side on the cache of rule 3: models on all 886 unique files, seed 0, against stored scores.
    Five detectors must match both stored files and META one of them (rule 10a)."""
    A, metas = W.load_cache(x)
    y = np.asarray(A["Y"])
    ok, info, dev, lock = split_ok(W, A, metas)
    out = {"split": info}
    if not ok:
        fails.append("rule10:split")
    cache = W.Cache(A, metas)
    Fr = W.freq(np.asarray(A["R"], np.float32))
    train_idx = np.concatenate([dev, lock])
    _recs, B = W.load_checkpoints(ckpt)
    n_ck = len(B["sha256"])
    errors, ck = {m: [] for m in NAMES}, {}
    for m in NAMES:
        try:
            ck[m] = np.asarray(fit_one(W, S, A, metas, cache, Fr, y, train_idx, 0, m)[1](B), dtype=float)
            if ck[m].shape != (n_ck,):
                raise ValueError(f"{ck[m].shape} scores for {n_ck} checkpoints")
        except Exception as exc:  # noqa: BLE001  recorded, the detector then fails rule 10 (rule 11)
            errors[m].append(error_text("", exc))
            ck[m] = np.full(n_ck, np.nan)
    out["errors"] = errors
    pos = {s: j for j, s in enumerate(B["sha256"])}
    det_ok = {m: not errors[m] for m in NAMES}
    fails.extend(f"rule10:{m}:error" for m in NAMES if errors[m])
    sc = {}
    meta_matches = []
    for fname, n_expected in EXPECTED_ROWS.items():
        st = json.load(open(os.path.join(x, fname), encoding="utf-8"))
        rows = [f for f in st["files"] if f.get("scores")]
        sc[fname] = {f["sha256"]: f["scores"] for f in rows}
        missing = [f["sha256"] for f in rows if f["sha256"] not in pos]
        res = {"rows_with_scores": len(rows), "missing_features": len(missing), "max_abs_diff": {},
               "finite": {}, "compared": {}}
        if len(rows) != n_expected or missing:
            fails.append(f"rule10:{fname}:rows")
            for m in NAMES:
                det_ok[m] = False
        have = [f for f in rows if f["sha256"] in pos]
        for m in NAMES:
            d, fin, n = compare([ck[m][pos[f["sha256"]]] for f in have], [f["scores"].get(m) for f in have])
            res["max_abs_diff"][m], res["finite"][m], res["compared"][m] = d, fin, n
            if d <= TOL and fin and n == n_expected:
                if m == "META":
                    meta_matches.append(fname)
                continue
            if m == "META" and fin and n == n_expected:  # rule 10a: one matching file is enough, judged below
                continue
            det_ok[m] = False
            fails.append(f"rule10:{fname}:{m}")
        out[fname] = res
    out["META_files_matched_rule10a"] = meta_matches
    if not meta_matches:
        det_ok["META"] = False
        fails.append("rule10:META:no_file_matches")
    out["stored_files_cross_check"] = stored_cross_check(sc)
    return out, det_ok


def claim(out_path, started):
    """Creates the report path exclusively, before any fit, so a second launch with the same path stops."""
    try:
        with open(out_path, "x", encoding="utf-8", newline="\n") as fh:
            json.dump({"started_utc": started, "status": "started, the report replaces this when the run ends"},
                      fh, indent=1)
            fh.write("\n")
    except FileExistsError:
        sys.exit(f"{os.path.basename(out_path)} exists already: give a new report path (earlier reports are kept)")
    except OSError as e:
        sys.exit(f"cannot create the report: {type(e).__name__}")


def main(x2, x, ckpt, out_path):
    x2, x, ckpt, out_path = (os.path.abspath(p) for p in (x2, x, ckpt, out_path))
    found = [p for p in (out_path, out_path + ".partial") if os.path.exists(p)]
    if found:
        sys.exit(f"{os.path.basename(found[0])} exists already: give a new report path (earlier reports are kept)")
    if not os.path.isdir(os.path.dirname(out_path)):
        sys.exit("no folder for the report")
    if any(inside(out_path, d) for d in (x2, x, ckpt)):
        sys.exit("the report path lies inside an input folder: give a path outside the three input folders")
    src_common, sha_common = pinned_source("wfauc_common.py")
    src_spcb, sha_spcb = pinned_source("wfauc_spcb.py")
    rep = {"what": "checks of CHECK_RULES_pinned_2026-12-07.md (rules 9 and 10, with rule 10a of "
                   "CHECK_RULES_addendum_META_2026-12-09.md for META) on the pinned libraries, no AUC computed "
                   "and no fold model scores a checkpoint",
           "started_utc": utc(), "tolerance": TOL,
           "rules_sha256_lf": sha256_lf(os.path.join(HERE, RULES)),
           "env_note_sha256_lf": sha256_lf(os.path.join(HERE, ENV_NOTE)),
           "addendum_sha256_lf": sha256_lf(os.path.join(HERE, ADDENDUM)),
           "script_sha256_lf": sha256_lf(os.path.abspath(__file__)),
           "common_sha256_lf": sha_common, "spcb_sha256_lf": sha_spcb,
           "versions": versions(), "packages": packages(), "interpreter": interpreter(),
           "unmet_requirements": unmet_requirements(), "unmet_requirements_accepted": sorted(ACCEPTED_UNMET),
           "platform": {"platform": platform.platform(), "machine": platform.machine(),
                        "processor": platform.processor(), "cpu_count": os.cpu_count()},
           "inputs": {"second_run_cache": {n: sha256_raw(os.path.join(x2, n)) for n in EXPECTED_X2},
                      "rule3_cache": {n: sha256_raw(os.path.join(x, n)) for n in EXPECTED_X}}}
    fails = environment_fails()
    fails += [f"version:{k}" for k in version_mismatches(rep["versions"])]
    fails += package_fails(rep["packages"])
    unmet = set(rep["unmet_requirements"])
    fails += [f"environment:unmet:{u}" for u in sorted(unmet - ACCEPTED_UNMET)]
    fails += [f"environment:accepted_but_met:{u}" for u in sorted(ACCEPTED_UNMET - unmet)]
    for key, want, label in (("rules_sha256_lf", EXPECTED_RULES_SHA256, RULES),
                             ("env_note_sha256_lf", EXPECTED_ENV_NOTE_SHA256, ENV_NOTE),
                             ("addendum_sha256_lf", EXPECTED_ADDENDUM_SHA256, ADDENDUM),
                             ("common_sha256_lf", EXPECTED_COMMON_SHA256, "wfauc_common.py"),
                             ("spcb_sha256_lf", EXPECTED_SPCB_SHA256, "wfauc_spcb.py")):
        if rep[key] != want:
            fails.append(f"hash:{label}")
    fails += [f"hash:second_run_cache:{n}" for n, h in EXPECTED_X2.items()
              if rep["inputs"]["second_run_cache"][n] != h]
    fails += [f"hash:rule3_cache:{n}" for n, h in EXPECTED_X.items() if rep["inputs"]["rule3_cache"][n] != h]
    nf, dg = folder_digest(ckpt)
    rep["inputs"]["checkpoint_features"] = {"files": nf, "digest": dg}
    if nf != EXPECTED_CKPT_FILES or dg != EXPECTED_CKPT_DIGEST:
        fails.append("hash:checkpoint_features")
    rep["pass"] = {m: False for m in NAMES}
    claim(out_path, rep["started_utc"])
    if fails:
        rep["fails"] = fails
        rep["stopped"] = ("before any fit, because a version, hash or environment check failed, so no detector "
                          "was checked and none passes")
    else:
        try:
            W = load_pinned("wfauc_common.py", src_common)
            S = load_pinned("wfauc_spcb.py", src_spcb)
            rep["rule9"], ok9 = rule9(W, S, x2, fails)
            rep["rule10"], ok10 = rule10(W, S, x, ckpt, fails)
        except BaseException:
            exc_type, exc, tb = sys.exc_info()
            rep["fails"] = fails + ["crashed"]
            rep["stopped"] = ("during the fits, by the error in crashed, so no detector has a complete verdict and "
                              "none passes. Failures already listed in fails stand")
            rep["crashed"] = {"error": path_free("".join(traceback.format_exception_only(exc_type, exc))).strip(),
                              "frames": [f"{os.path.basename(f.filename)}:{f.lineno} {f.name}"
                                         for f in traceback.extract_tb(tb)]}
            rep["finished_utc"] = utc()
            write_report(rep, out_path)
            if isinstance(exc, SystemExit):  # a sys.exit(0) or sys.exit(2) in the fits must not read as pass or stop
                raise SystemExit(1) from exc
            raise
        common = not [f for f in fails if f.endswith((":split", ":folds"))]
        rep["fails"] = fails
        rep["pass"] = {m: bool(common and ok9[m] and ok10[m]) for m in NAMES}
    rep["finished_utc"] = utc()
    try:
        write_report(rep, out_path)
    finally:
        say(json.dumps(clean({k: v for k, v in rep.items() if k not in ("inputs", "packages")}), indent=1))
    return rep


def self_test():
    # every pin matches its file, and the pinned modules run from the hashed bytes
    for name, want in ((RULES, EXPECTED_RULES_SHA256), (ENV_NOTE, EXPECTED_ENV_NOTE_SHA256),
                       (ADDENDUM, EXPECTED_ADDENDUM_SHA256), ("wfauc_common.py", EXPECTED_COMMON_SHA256),
                       ("wfauc_spcb.py", EXPECTED_SPCB_SHA256)):
        assert sha256_lf(os.path.join(HERE, name)) == want, f"stale pin of {name}"
    src_common, sha_common = pinned_source("wfauc_common.py")
    src_spcb, sha_spcb = pinned_source("wfauc_spcb.py")
    assert (sha_common, sha_spcb) == (EXPECTED_COMMON_SHA256, EXPECTED_SPCB_SHA256)
    W = load_pinned("wfauc_common.py", src_common)
    S = load_pinned("wfauc_spcb.py", src_spcb)
    assert W.EXPECTED_MANIFEST and S.HERE == HERE and "__cached__" not in vars(W)
    d, fin, n = compare([0.1, 0.2], [0.1, 0.2 + 1e-12])
    assert fin and n == 2 and d < 1e-11
    assert not compare([0.1, 0.2], [0.1, None])[1]
    assert not compare([0.1, float("nan")], [0.1, 0.2])[1]
    try:
        compare([0.1], [0.1, 0.2])
        raise AssertionError("length mismatch not caught")
    except ValueError:
        pass
    assert version_mismatches(dict(EXPECTED_VERSIONS)) == []
    assert version_mismatches({**EXPECTED_VERSIONS, "scikit-learn": "1.7.2"}) == ["scikit-learn"]
    before = os.getcwd()
    with S.in_temp_dir() as tdir:
        assert os.path.samefile(os.getcwd(), tdir) and not S.inside(tdir, HERE)
    assert os.getcwd() == before and not os.path.exists(tdir)
    rng = np.random.default_rng(0)
    R = rng.integers(0, 5, size=(80, 68)).astype(np.float32)
    R[:, 3] = 0
    y = (R[:, 0] > R[:, 1]).astype(int)
    Fr = W.freq(R)
    tr, te = np.arange(60), np.arange(60, 80)
    dev_fn, ck_fn = S.fold_model(Fr, y, tr, 1, W.freq)
    assert os.getcwd() == before
    p = dev_fn(te)
    q = ck_fn({"R": R[te]})
    assert p.shape == (20,) and np.isfinite(p).all() and np.allclose(p, q, rtol=0, atol=1e-12)
    dev_fn2, _ = S.fold_model(Fr, y, tr, 1, W.freq)
    assert np.array_equal(p, dev_fn2(te)), "SP-CB not repeatable with the same seed"
    try:
        S.fold_model(Fr, np.zeros_like(y), tr, 1, W.freq)
        raise AssertionError("a one-class SP-CB fit did not raise")
    except AssertionError:
        raise
    except Exception:  # noqa: BLE001  CatBoostError, which rules 9 and 10 catch per detector
        pass
    assert os.getcwd() == before
    with tempfile.TemporaryDirectory() as tdir:
        for name, data in (("a.json", b"{}"), ("b.npz", b"x")):
            with open(os.path.join(tdir, name), "wb") as fh:
                fh.write(data)
        n, dg = folder_digest(tdir)
        lines = f"a.json\t{hashlib.sha256(b'{}').hexdigest()}\nb.npz\t{hashlib.sha256(b'x').hexdigest()}\n"
        assert n == 2 and dg == hashlib.sha256(lines.encode()).hexdigest()
    # environment record and checks, with no local path in the record
    assert inside(os.path.join(sys.prefix, "Lib"), sys.prefix)
    assert not inside(sys.prefix.rstrip("\\/") + "_2", sys.prefix)
    assert inside("\\\\?\\" + os.path.join(HERE, "x"), HERE) and inside(HERE.upper() + os.sep, HERE)
    assert environment_fails() == [], environment_fails()
    info = interpreter()
    assert not re.search(r"[A-Za-z]:[\\/]", json.dumps(info)), "local path in the interpreter record"
    assert path_free("open C:\\Users\\x\\a.json failed") == "open <path> failed"
    assert path_free("'D:/data/b.npz'") == "'<path>'"
    pk = packages()
    assert pk and package_fails(pk) == [], package_fails(pk)
    assert package_fails({"a==1": {"wheel_tags": [], "direct_url": True}}) == [
        "environment:not a wheel:a==1", "environment:direct url:a==1"]
    # unmet requirements: markers evaluated, versions checked, extras left out
    with tempfile.TemporaryDirectory() as tdir:
        di = os.path.join(tdir, "fakepkg-1.0.dist-info")
        os.makedirs(di)
        with open(os.path.join(di, "METADATA"), "w", encoding="utf-8") as fh:
            fh.write("Metadata-Version: 2.1\nName: fakepkg\nVersion: 1.0\n"
                     'Requires-Dist: absent-a; python_version < "4"\n'
                     'Requires-Dist: absent-b; python_version < "3"\n'
                     "Requires-Dist: numpy>=99\n"
                     'Requires-Dist: absent-c; extra == "x"\n')
        sys.path.insert(0, tdir)
        try:
            got = [u for u in unmet_requirements() if u.startswith("fakepkg==")]
        finally:
            sys.path.remove(tdir)
    assert got == ['fakepkg==1.0 requires absent-a; python_version < "4": missing',
                   f"fakepkg==1.0 requires numpy>=99: found numpy {np.__version__}"], got
    unmet = set(unmet_requirements())
    assert unmet == ACCEPTED_UNMET, sorted(unmet)
    # JSON without NaN, and the report written through a temporary file
    assert clean({"a": [float("nan"), 1.0], "b": float("inf"), "c": (2, "x")}) == {
        "a": ["nan", 1.0], "b": "inf", "c": [2, "x"]}
    with tempfile.TemporaryDirectory() as tdir:
        path = os.path.join(tdir, "r.json")
        claim(path, "t0")
        try:
            claim(path, "t1")
            raise AssertionError("a second claim of the same path was not refused")
        except SystemExit:
            pass
        write_report({"x": float("nan"), "pass": {"FUSE": False}}, path)
        assert json.load(open(path, encoding="utf-8")) == {"x": "nan", "pass": {"FUSE": False}}
        assert not os.path.exists(path + ".partial")
        # a rename that another program blocks once is tried again
        calls, real_replace, real_sleep = [], os.replace, time.sleep

        def flaky(a, b):
            calls.append(1)
            if len(calls) == 1:
                raise PermissionError(5, "held")
            return real_replace(a, b)
        os.replace, time.sleep = flaky, (lambda s: None)
        try:
            write_report({"y": 1}, path)
        finally:
            os.replace, time.sleep = real_replace, real_sleep
        assert len(calls) == 2 and json.load(open(path, encoding="utf-8")) == {"y": 1}
    # a broken console is swallowed and never touches a real file handle here
    class Broken(io.StringIO):
        def write(self, s):
            raise OSError(22, "Invalid argument")

        def fileno(self):
            raise io.UnsupportedOperation("fileno")
    real_out = sys.stdout
    sys.stdout = Broken()
    try:
        say("lost")
    finally:
        sys.stdout = real_out
    print("self-test passed", "environment fails:", environment_fails(), "versions:", versions())
    print("interpreter:", info)
    print("unmet requirements equal the accepted set:", unmet == ACCEPTED_UNMET, sorted(unmet))


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    elif len(sys.argv) == 5:
        report = main(*sys.argv[1:5])
        sys.exit(2 if "stopped" in report else (0 if all(report["pass"].values()) else 1))
    else:
        sys.exit(__doc__)
