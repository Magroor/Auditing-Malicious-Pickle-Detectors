"""Compare the two stored scorings of the locked test, file by file and metric by metric.

Exploratory, computed post hoc from the two released result files. Reads JSON only: nothing is unpickled, loaded or
executed. The first scoring (09:47 UTC) is the confirmatory one. The second (12:18 UTC) was an accidental rerun of
the same code. For each detector the script counts the locked files whose verdict differs between the two scorings
and gives the change of F1 and AUC. Input hashes are taken over LF-normalised bytes, so a Windows checkout gives the
same values.

usage: python -I locked_scorings_compare.py <release root>
"""
import hashlib
import json
import os
import sys

ROOT = sys.argv[1]
FILES = {"first": "app/experiments_v2/results/final/final_locked_results.json",
         "second": "app/experiments_v2/results/final/final_locked_results_second_run_1218.json"}
D = {}
for k, rel in FILES.items():
    b = open(os.path.join(ROOT, *rel.split("/")), "rb").read().replace(b"\r\n", b"\n")
    print(f"input {rel} sha256 {hashlib.sha256(b).hexdigest()}")
    D[k] = json.loads(b.decode("utf-8"))
a, b = D["first"], D["second"]
assert a["locked_manifest_sha256"] == b["locked_manifest_sha256"] and a["n_locked"] == b["n_locked"] == 139
assert set(a["per_file"]) == set(b["per_file"]) and len(a["per_file"]) == 139
assert list(a["metrics"]) == list(b["metrics"])
assert all(a["per_file"][h]["label"] == b["per_file"][h]["label"] for h in a["per_file"])
print(f"locked manifest {a['locked_manifest_sha256'][:16]}, {a['n_locked']} files in both scorings")
print(f"{'detector':<12} {'verdicts changed':>16} {'F1 first':>9} {'F1 second':>10} {'change':>8} "
      f"{'AUC first':>10} {'AUC second':>11} {'change':>8}")
for m in a["metrics"]:
    changed = sum(1 for h in a["per_file"] if a["per_file"][h][m] != b["per_file"][h][m])
    f1a, f1b = a["metrics"][m]["f1"], b["metrics"][m]["f1"]
    auca, aucb = a["metrics"][m].get("auc"), b["metrics"][m].get("auc")
    dauc = f"{aucb - auca:+.4f}" if auca is not None and aucb is not None else "n/a"
    print(f"{m:<12} {changed:>16} {f1a:>9.4f} {f1b:>10.4f} {f1b - f1a:>+8.4f} {str(auca):>10} {str(aucb):>11} {dauc:>8}")
print()
print("fail-closed F1 (files that a detector cannot read count as malicious)")
for m in a["metrics_fail_closed"]:
    fa, fb = a["metrics_fail_closed"][m]["f1"], b["metrics_fail_closed"][m]["f1"]
    print(f"  {m:<12} {fa:.4f} -> {fb:.4f} ({fb - fa:+.4f})")
print()
print("non-inferiority tests (margin as stored): one-sided 95 percent lower bound and verdict, first -> second")
for det, comps in a["noninferiority"].items():
    for comp, mets in comps.items():
        for met in ("f1", "specificity"):
            va, vb = mets[met], b["noninferiority"][det][comp][met]
            print(f"  {det:<9} vs {comp:<6} {met:<12} {va['lower_bound_95_one_sided']:+.4f} "
                  f"({'non-inferior' if va['non_inferior'] else 'not non-inferior'}) -> "
                  f"{vb['lower_bound_95_one_sided']:+.4f} ({'non-inferior' if vb['non_inferior'] else 'not non-inferior'})")
