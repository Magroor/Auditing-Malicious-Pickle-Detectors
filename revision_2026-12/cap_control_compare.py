"""Compare the verdicts of the 16 MiB control run of the read-cap experiment with the saved predictions and with
the two development runs, detector by detector.

Exploratory, computed post hoc from released result files. Reads JSON and CSV only: nothing is unpickled, loaded or
executed, and no model is fitted. The control run (`v2_cap16__cap_eval_16.json`) stores its verdicts in the order of
the reference development files of `data/dev_reference.json`, whose saved repetition-0 predictions the control check
of plan section 16.2 compares with. The script checks that order through the stored labels and the stored control
flags. The first development run is `results/fuse/v2` and the second `results/fuse_rerun/v2`. For each detector the
script counts the development files whose verdict differs between the control run and the saved predictions, the
first run and the second run. For FUSE and FUSE-C it checks whether the files on which the control run differs from
the saved predictions are those whose verdict changes between the two runs. Input hashes are taken over
LF-normalised bytes, so a Windows checkout gives the same values.

usage: python -I cap_control_compare.py <release root>
"""
import csv
import hashlib
import io
import json
import os
import sys

ROOT = sys.argv[1]
E = "app/experiments_v2"
FILES = {"reference": E + "/data/dev_reference.json",
         "control": E + "/results/cap_eval_64/v2_cap16__cap_eval_16.json",
         "run1_meta": E + "/results/fuse/v2/file_meta.json",
         "run1_cv": E + "/results/fuse/v2/fuse_cv_rep0.json",
         "run2_meta": E + "/results/fuse_rerun/v2/file_meta.json",
         "run2_cv": E + "/results/fuse_rerun/v2/fuse_cv_rep0.json",
         "cache_difference": "verdicts/dev/cache_difference.csv"}
RAW = {}
for k, rel in FILES.items():
    b = open(os.path.join(ROOT, *rel.split("/")), "rb").read().replace(b"\r\n", b"\n")
    print(f"input {rel} sha256 {hashlib.sha256(b).hexdigest()}")
    RAW[k] = b.decode("utf-8")
D = {k: json.loads(v) for k, v in RAW.items() if k != "cache_difference"}


def run(meta, cv):
    """Verdicts and labels of the development files of one run, keyed by SHA-256."""
    rows = [i for i, v in enumerate(cv["pred"]["FUSE"]) if v is not None]
    sha = [meta[i]["sha256"] for i in rows]
    assert len(sha) == len(set(sha)) == 747
    pred = {d: {meta[i]["sha256"]: int(a[i]) for i in rows} for d, a in cv["pred"].items()}
    lab = {meta[i]["sha256"]: int(meta[i]["label"]) for i in rows}
    return pred, lab


ref, ctl_json = D["reference"], D["control"]
pred1, lab = run(D["run1_meta"], D["run1_cv"])
pred2, lab2 = run(D["run2_meta"], D["run2_cv"])
dev = [ref["shas"][i] for i in ref["dev_idx"]]
assert len(dev) == len(set(dev)) == 747 and set(dev) == set(lab) == set(lab2)
assert all(lab[s] == lab2[s] for s in dev)
assert ctl_json["n_dev"] == 747 and ctl_json["labels"] == [lab[s] for s in dev]
saved = {d: dict(zip(dev, (int(x) for x in a))) for d, a in ref["rep0_pred"].items()}
ctl = {d: dict(zip(dev, (int(x) for x in a))) for d, a in ctl_json["preds"].items()}
stored = ctl_json["control_reproduces_saved"]
recomputed = {d: all(ctl[d][s] == saved[d][s] for s in dev) for d in stored}
assert recomputed == stored, (recomputed, stored)
print(f"747 development files in the reference order, labels of the control run equal to the reference labels "
      f"({sum(lab.values())} malicious)")
print("saved predictions (reference source " + str(ref.get("source")) + ") against the first run, verdicts that "
      "differ: " + ", ".join(f"{d} {sum(saved[d][s] != pred1[d][s] for s in dev)}" for d in saved))
print(f"stored control check {stored}, recomputed from the verdicts: the same")


def f1(p):
    tp = sum(1 for s in dev if lab[s] == 1 and p[s] == 1)
    fp = sum(1 for s in dev if lab[s] == 0 and p[s] == 1)
    fn = sum(1 for s in dev if lab[s] == 1 and p[s] == 0)
    return f"{2 * tp / (2 * tp + fp + fn):.4f}"


print()
print("verdicts of the control run that differ from the saved predictions and from each development run")
print(f"{'detector':<10} {'vs saved':>8} {'vs run 1':>9} {'vs run 2':>9} {'F1 control':>11} {'F1 run 1':>9} "
      f"{'F1 run 2':>9}")
for d in ctl:
    vs = str(sum(ctl[d][s] != saved[d][s] for s in dev)) if d in saved else "--"
    print(f"{d:<10} {vs:>8} {sum(ctl[d][s] != pred1[d][s] for s in dev):>9} "
          f"{sum(ctl[d][s] != pred2[d][s] for s in dev):>9} {f1(ctl[d]):>11} {f1(pred1[d]):>9} {f1(pred2[d]):>9}")

rows = list(csv.DictReader(io.StringIO(RAW["cache_difference"])))
changed_csv = {r["sha256"] for r in rows if r["split"] == "dev" and r["FUSE_pred_changed"] == "1"}
print()
for d in ("FUSE", "FUSE-C"):
    diff = {s for s in dev if ctl[d][s] != pred1[d][s]}
    cross = {s for s in dev if pred1[d][s] != pred2[d][s]}
    caught = sum(1 for s in diff if lab[s] == 1 and pred1[d][s] == 0 and pred2[d][s] == 1 and ctl[d][s] == 1)
    cleared = sum(1 for s in diff if lab[s] == 0 and pred1[d][s] == 1 and pred2[d][s] == 0 and ctl[d][s] == 0)
    print(f"{d}: files on which the control run differs from the first run {len(diff)}, files whose verdict changes "
          f"between the two runs {len(cross)}, same files {diff == cross}")
    print(f"  malicious files missed by the first run and caught by the second and by the control run {caught}, "
          f"benign files flagged by the first run only {cleared}, other files {len(diff) - caught - cleared}")
    if d == "FUSE":
        print(f"  same files as the development rows with FUSE_pred_changed = 1 in cache_difference.csv "
              f"({len(changed_csv)}) {diff == changed_csv}")
