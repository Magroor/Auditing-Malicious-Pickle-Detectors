"""Threshold calibration on the official torchvision checkpoints (exploratory, post hoc).

This analysis is exploratory and post hoc. It is computed from stored detector scores only, so no checkpoint or
other model file is unpickled, loaded or executed and no detector is trained or scored again.

Each of the 166 official checkpoints gets an architecture family from its file name, and the 136 checkpoints within
the read caps (empty cap_reason) are kept. For each of 1,000 random splits (seed 0) the families are shuffled and the
calibration half is the prefix of the shuffled list whose file count is closest to half of 136. On the calibration
half the threshold is the smallest t (flag when score >= t) that flags at most 5 percent of the calibration files, or
none of them for the stricter target, as computed by threshold_for in harness/official_threshold_sweep.py. On the
held-out half the false-alarm rate is measured, and the recall on the malicious development files (out-of-fold scores
of the second development run, repetition 0) is measured at the same threshold. In-sample values, with the threshold
chosen on all 136 files, are given for comparison.

Two sensitivity variants use the same steps. In the first the calibration half is the first floor(F/2) shuffled
families, where F is the number of families ("grouped (family count)"). In the second the split ignores families and
puts a random half of the files in the calibration half ("ungrouped (file level)"). The random generator starts again
from the seed for each of the three split modes.

Inputs, as paths relative to the release root
    verdicts/external/external_official_scores.json             stored scores of the official checkpoints
    app/experiments_v2/results/fuse_rerun/v2/file_meta.json     labels of the development files
    app/experiments_v2/results/fuse_rerun/v2/fuse_cv_rep0.json  out-of-fold scores of the development files
    harness/official_threshold_sweep.py                         imported for wilson, threshold_for and load_dev

Usage
    python threshold_calibration.py RELEASE_ROOT OUT_JSON

RELEASE_ROOT is the top folder of a checkout of the code release. The script reads the four files above, writes
OUT_JSON with LF line endings and prints the family mapping and a summary table. It needs numpy.
"""
import sys

# Set before any other import, so that no __pycache__ folder is written into the release checkout.
sys.dont_write_bytecode = True

import collections
import json
from pathlib import Path

import numpy as np

SCORES_FILE = ("verdicts", "external", "external_official_scores.json")
DEV_RUN_DIR = ("app", "experiments_v2", "results", "fuse_rerun", "v2")
HARNESS_DIR = ("harness",)

DETS7 = ("FUSE", "FUSE-INV", "SP-RF", "SP-CB", "META", "ML", "CNN")
N_SPLITS = 1000
SEED = 0
TARGETS = (0.05, 0.0)

# Ordered rules, first match wins, on the lower-case file name. Quantised variants (fbgemm, qnnpack) and their float
# twins share a family, because they are the same architecture and near-duplicate files.
FAMILY_RULES = (
    ("video", ("mvit", "s3d", "r3d", "mc3", "r2plus1d", "swin3d")),
    ("optical-flow", ("raft",)),
    ("detection/segmentation", ("fasterrcnn", "fcos", "retinanet", "ssd", "maskrcnn", "keypointrcnn",
                                "deeplabv3", "fcn", "lraspp")),
    ("resnet", ("resnet", "resnext", "wide_resnet")),
    ("regnet", ("regnet",)),
    ("vit", ("vit_",)),
    ("swin", ("swin_",)),
    ("efficientnet", ("efficientnet",)),
    ("mobilenet", ("mobilenet", "mnasnet")),
    ("convnext", ("convnext",)),
    ("vgg", ("vgg",)),
    ("densenet", ("densenet",)),
    ("other", ("alexnet", "googlenet", "inception", "shufflenet", "squeezenet", "maxvit")),
)


def family(fname):
    n = fname.lower()
    for fam, prefixes in FAMILY_RULES:
        if n.startswith(prefixes):
            return fam
    raise ValueError("no family for " + fname)


def jload(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def load_sweep(root):
    """Import official_threshold_sweep from the harness folder of the release checkout."""
    harness = root.joinpath(*HARNESS_DIR)
    src = harness / "official_threshold_sweep.py"
    if not src.is_file():
        sys.exit("harness/official_threshold_sweep.py was not found under the release root given")
    sys.path.insert(0, str(harness))
    import official_threshold_sweep
    assert Path(official_threshold_sweep.__file__).resolve() == src.resolve()
    return official_threshold_sweep


def load_external(path):
    """Read the stored scores of the 166 official checkpoints and mark family and readability."""
    d = jload(path)
    files = d["files"]
    assert len(files) == 166 and all(f.get("drop") is None and "scores" in f for f in files)
    for f in files:
        f["family"] = family(f["file"])
        f["readable"] = not f.get("cap_reason")
    assert sum(f["readable"] for f in files) == 136
    return d, files


def dev_scores(run_dir, load_dev, dets=DETS7):
    """Out-of-fold probabilities of repetition 0, per detector, as a pair of arrays (malicious, benign).

    The rows of fuse_cv_rep0.json follow the row order of file_meta.json in the same folder. The malicious arrays
    are checked against load_dev from the harness module.
    """
    meta = jload(run_dir / "file_meta.json")
    prob = jload(run_dir / "fuse_cv_rep0.json")["prob"]
    out = {}
    for det in dets:
        p = prob[det]
        mal = np.array([x for x, m in zip(p, meta) if x is not None and int(m["label"]) == 1], float)
        ben = np.array([x for x, m in zip(p, meta) if x is not None and int(m["label"]) == 0], float)
        out[det] = (mal, ben)
    ref = load_dev(str(run_dir))
    for det in dets:
        assert np.array_equal(ref[det], out[det][0]), det
    return out


def split_files(rng, fams, fam_sizes, fam_of, n):
    """Grouped split, calibration half closest to n/2 files."""
    order = rng.permutation(len(fams))
    sizes = np.array([fam_sizes[fams[i]] for i in order])
    cum = np.cumsum(sizes)
    c = int(np.argmin(np.abs(cum[:-1] - n / 2))) + 1
    cal_f = {fams[i] for i in order[:c]}
    cal = np.array([x in cal_f for x in fam_of])
    return cal, sorted(cal_f)


def split_famcount(rng, fams, fam_sizes, fam_of, n):
    """Grouped split, calibration half is the first floor(F/2) shuffled families."""
    order = rng.permutation(len(fams))
    cal_f = {fams[i] for i in order[:len(fams) // 2]}
    cal = np.array([x in cal_f for x in fam_of])
    return cal, sorted(cal_f)


def split_ungrouped(rng, fams, fam_sizes, fam_of, n):
    """File-level split that ignores families."""
    idx = rng.permutation(n)[: n // 2]
    cal = np.zeros(n, bool)
    cal[idx] = True
    return cal, []


MODES = (("grouped (file-balanced)", split_files), ("grouped (family count)", split_famcount),
         ("ungrouped (file level)", split_ungrouped))


def main(argv):
    if len(argv) != 3:
        sys.exit("usage: python threshold_calibration.py RELEASE_ROOT OUT_JSON")
    root = Path(argv[1]).resolve()
    out_json = Path(argv[2])
    sweep = load_sweep(root)
    threshold_for, wilson = sweep.threshold_for, sweep.wilson

    d, files = load_external(root.joinpath(*SCORES_FILE))
    read = [f for f in files if f["readable"]]
    fams = sorted({f["family"] for f in read})
    fam_of = np.array([f["family"] for f in read])
    fam_sizes = collections.Counter(f["family"] for f in read)

    # Family mapping, printed only.
    all_fams = collections.OrderedDict()
    for f in files:
        all_fams.setdefault(f["family"], []).append(f)
    print("FAMILY MAPPING (166 checkpoints, readable = cap_reason empty)")
    print(f"{'family':26s} {'all':>4s} {'readable':>8s}  files")
    for fam in sorted(all_fams, key=lambda k: -len(all_fams[k])):
        fl = all_fams[fam]
        nread = sum(f["readable"] for f in fl)
        print(f"{fam:26s} {len(fl):4d} {nread:8d}  " + ", ".join(
            (f["file"].split("-")[0].split(".pth")[0] + ("" if f["readable"] else "*")) for f in fl))
    print("(* = over the byte cap, excluded)\n")

    # Scores of the readable checkpoints and out-of-fold development scores.
    S = {det: np.array([f["scores"][det] for f in read], float) for det in DETS7}
    dev = dev_scores(root.joinpath(*DEV_RUN_DIR), sweep.load_dev)
    dev_mal = {det: dev[det][0] for det in DETS7}
    n = len(read)
    assert n == 136 and all(len(dev_mal[det]) == 254 for det in DETS7)

    # In-sample thresholds and the fixed threshold 0.5.
    insample = {}
    for det in DETS7:
        r = {}
        f05 = int((S[det] >= 0.5).sum())
        r["tau0.5"] = {"flagged": f05, "n": n, "fa": f05 / n, "wilson95": wilson(f05, n),
                       "dev_recall": float((dev_mal[det] >= 0.5).mean())}
        for tg in TARGETS:
            t = threshold_for(S[det], tg)
            k = int((S[det] >= t).sum())
            r[f"target{tg}"] = {"tau": t, "flagged": k, "fa": k / n, "dev_recall": float((dev_mal[det] >= t).mean()),
                                "tau_above_1": bool(t > 1.0)}
        insample[det] = r

    # Random splits, with the generator started again from the seed for each split mode.
    results = {}
    for mode, fn in MODES:
        rng = np.random.default_rng(SEED)
        per = {det: {tg: {"tau": [], "fa": [], "rec": [], "cal_flag": []} for tg in TARGETS} for det in DETS7}
        n_cal = []
        for s in range(N_SPLITS):
            cal, _ = fn(rng, fams, fam_sizes, fam_of, n)
            held = ~cal
            assert 0 < cal.sum() < n
            n_cal.append(int(cal.sum()))
            for det in DETS7:
                for tg in TARGETS:
                    t = threshold_for(S[det][cal], tg)
                    fa = float((S[det][held] >= t).mean())
                    rec = float((dev_mal[det] >= t).mean())
                    cf = float((S[det][cal] >= t).mean())
                    assert cf <= tg + 1e-12
                    p = per[det][tg]
                    p["tau"].append(t)
                    p["fa"].append(fa)
                    p["rec"].append(rec)
                    p["cal_flag"].append(cf)
        out = {"n_cal_files_median": float(np.median(n_cal)), "n_cal_files_range": [int(min(n_cal)), int(max(n_cal))]}
        for det in DETS7:
            out[det] = {}
            for tg in TARGETS:
                p = {k: np.array(v) for k, v in per[det][tg].items()}
                q = lambda a: [float(np.percentile(a, 2.5)), float(np.median(a)), float(np.percentile(a, 97.5))]
                out[det][str(tg)] = {
                    "fa_2.5_50_97.5": q(p["fa"]), "recall_2.5_50_97.5": q(p["rec"]), "tau_2.5_50_97.5": q(p["tau"]),
                    "share_tau_above_1": float((p["tau"] > 1.0).mean()),
                    "share_heldout_fa_above_target": float((p["fa"] > tg + 1e-12).mean()),
                    "share_heldout_fa_zero": float((p["fa"] == 0).mean())}
        results[mode] = out

    obj = {"n_splits": N_SPLITS, "seed": SEED, "n_readable": n, "families_readable": dict(fam_sizes),
           "in_sample": insample, "splits": results}
    with open(out_json, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, indent=1, default=str)

    # Summary table.
    print("readable files per family:", dict(sorted(fam_sizes.items(), key=lambda kv: -kv[1])))
    print("number of families among the 136:", len(fams))
    for mode, _ in MODES:
        o = results[mode]
        print(f"\n=== {mode}: calibration files per split median {o['n_cal_files_median']}, range {o['n_cal_files_range']}")
        for tg in TARGETS:
            print(f"--- target {int(tg * 100)} percent flagged on the calibration half")
            print(f"{'det':9s} | in-sample FA  recall  tau       | held-out FA med [2.5, 97.5] | dev recall med [2.5, 97.5] | "
                  f"share FA>tgt | share tau>1 | tau med")
            for det in DETS7:
                r = results[mode][det][str(tg)]
                ins = insample[det][f"target{tg}"]
                print(f"{det:9s} | {ins['fa']:.4f}  {ins['dev_recall']:.4f}  {ins['tau']:.6f} | "
                      f"{r['fa_2.5_50_97.5'][1]:.4f} [{r['fa_2.5_50_97.5'][0]:.4f}, {r['fa_2.5_50_97.5'][2]:.4f}] | "
                      f"{r['recall_2.5_50_97.5'][1]:.4f} [{r['recall_2.5_50_97.5'][0]:.4f}, {r['recall_2.5_50_97.5'][2]:.4f}] | "
                      f"{r['share_heldout_fa_above_target']:.3f} | {r['share_tau_above_1']:.3f} | {r['tau_2.5_50_97.5'][1]:.4f}")
    print("\nAt tau = 0.5 on the 136 readable files, and development recall:")
    for det in DETS7:
        r = insample[det]["tau0.5"]
        print(f"{det:9s} {r['flagged']}/{r['n']} = {r['fa']:.4f} Wilson {r['wilson95']}  dev recall {r['dev_recall']:.4f}")
    print("\nwritten:", out_json)


if __name__ == "__main__":
    main(sys.argv)
