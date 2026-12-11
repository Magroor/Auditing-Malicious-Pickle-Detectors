"""Scanner outcomes on the 747 development files and false alarms on the subset that both scanners complete.

Exploratory, computed post hoc from stored results. Reads JSON only: nothing is unpickled, loaded or executed.

Inputs, relative to the release root:
  revision_2026-12/scanner_outcomes_dev747.json  numbers-only extract of the stored scanner run (benign files one
                                                 row each, in development order, malicious files as counts)
  app/experiments_v2/results/fuse_rerun/v2/file_meta.json   file rows of the second development run, byte-identical
                                                           to those of the session that ran the scanners
  manifests/locked_test_manifest.json            the 139 locked SHA-256 values
  app/experiments_v2/results/fuse/v2/{file_meta,fuse_cv_rep0}.json        first development run, repetition 0
  app/experiments_v2/results/fuse_rerun/v2/{file_meta,fuse_cv_rep0}.json  second development run, repetition 0

The scanner rows carry no hash. They follow the development order: the first row of each hash whose rows agree on
the label, in ascending row order, without the locked hashes. The script rebuilds that order from the file rows
and stops unless the byte sizes of the 493 benign rows agree one by one. The 74 benign streams that both scanners
skip must be the 74 benign development streams above 4 MiB (skipped_with_inner_over_cap). The malicious side is
carried as counts from the extract, so the learned detectors are compared with the scanners on the benign files
only. Input hashes are taken over LF-normalised bytes, so a Windows checkout gives the same values.

usage: python -I scanner_common_subset.py <release root> <out.json>
"""
import collections
import hashlib
import json
import os
import sys

CAP = 4 * 1024 * 1024
ROOT, OUT = sys.argv[1], sys.argv[2]
INPUTS = {
    "extract": "revision_2026-12/scanner_outcomes_dev747.json",
    "scanner_meta": "app/experiments_v2/results/fuse_rerun/v2/file_meta.json",
    "locked": "manifests/locked_test_manifest.json",
    "run1_meta": "app/experiments_v2/results/fuse/v2/file_meta.json",
    "run1_pred": "app/experiments_v2/results/fuse/v2/fuse_cv_rep0.json",
    "run2_meta": "app/experiments_v2/results/fuse_rerun/v2/file_meta.json",
    "run2_pred": "app/experiments_v2/results/fuse_rerun/v2/fuse_cv_rep0.json",
}
H, D = {}, {}
for k, rel in INPUTS.items():
    b = open(os.path.join(ROOT, *rel.split("/")), "rb").read().replace(b"\r\n", b"\n")
    H[rel] = hashlib.sha256(b).hexdigest()
    D[k] = json.loads(b.decode("utf-8"))

locked = set(D["locked"]["sha256"])
assert len(locked) == 139


def keep_rows(meta):
    first, labs = {}, collections.defaultdict(set)
    for i, m in enumerate(meta):
        first.setdefault(m["sha256"], i)
        labs[m["sha256"]].add(int(m["label"]))
    return sorted(i for s, i in first.items() if len(labs[s]) == 1)


def dev_rows(meta):
    return [i for i in keep_rows(meta) if meta[i]["sha256"] not in locked]


# ---------------------------------------------------------------- map the benign scanner rows to hashes
ex = D["extract"]
meta_s = D["scanner_meta"]
dev = dev_rows(meta_s)
assert len(dev) == ex["n_dev"] == 747, len(dev)
cols = ex["benign_columns"]
rows = [dict(zip(cols, r)) for r in ex["benign"]]
dev_b = [i for i in dev if int(meta_s[i]["label"]) == 0]
dev_m = [i for i in dev if int(meta_s[i]["label"]) == 1]
assert len(dev_b) == len(rows) == 493 and len(dev_m) == 254
bad = [k for k, i in enumerate(dev_b) if int(meta_s[i]["file_bytes"]) != rows[k]["bytes"]]
assert not bad, f"order check failed on {len(bad)} benign rows"
sha_b = [meta_s[i]["sha256"] for i in dev_b]
sha_m = [meta_s[i]["sha256"] for i in dev_m]
inner_b = [int(meta_s[i]["inner_bytes"]) for i in dev_b]

out = {"purpose": "Scanner outcomes on the 747 development files and false alarms on the subset that both scanners complete",
       "status": "exploratory, post hoc, from stored results",
       "inputs_sha256_lf": H,
       "order_check": "byte size agrees on all 493 benign rows",
       "scanner_versions": ex["scanner_versions"], "modelscan": ex["modelscan"], "cap_bytes": CAP}
outc = {}
for t in ("picklescan", "fickling"):
    oc = [r[t] for r in rows]
    fl = [r[t + "_flag"] for r in rows]
    c = collections.Counter(oc)
    outc[t] = {"benign": {"n": len(rows), **{o: c.get(o, 0) for o in ("completed", "skipped", "exception", "scan_error")},
                          "flagged": sum(fl),
                          "flagged_among_completed": sum(1 for o, f in zip(oc, fl) if o == "completed" and f),
                          "skipped_with_inner_over_cap": sum(1 for o, n in zip(oc, inner_b) if o == "skipped" and n > CAP)},
               "malicious": ex["malicious_counts"][t]}
out["outcomes"] = outc
out["inner_over_cap"] = {"benign": sum(1 for n in inner_b if n > CAP), "malicious": ex["malicious_counts"]["inner_over_cap"]}
common_b = [k for k, r in enumerate(rows) if r["picklescan"] == "completed" and r["fickling"] == "completed"]
out["common_subset"] = {
    "benign": {"n": len(common_b),
               "picklescan_flagged": sum(1 for k in common_b if rows[k]["picklescan_flag"]),
               "fickling_flagged": sum(1 for k in common_b if rows[k]["fickling_flag"])},
    "malicious": ex["malicious_counts"]["common_subset"]}

# ---------------------------------------------------------------- learned detectors at 0.5
for run in ("run1", "run2"):
    meta, pred = D[run + "_meta"], D[run + "_pred"]["pred"]
    pos = {meta[i]["sha256"]: i for i in dev_rows(meta)}
    assert set(pos) == set(sha_b) | set(sha_m), f"{run}: development hashes differ from the scanner session"
    res = {}
    for m, p in pred.items():
        def cnt(hashes, want):
            vals = [p[pos[h]] for h in hashes]
            assert all(v is not None for v in vals), f"{run} {m}: missing prediction"
            return sum(1 for v in vals if int(v) == want)
        res[m] = {"false_alarms_all_benign": cnt(sha_b, 1), "n_all_benign": len(sha_b),
                  "false_alarms_common_benign": cnt([sha_b[k] for k in common_b], 1), "n_common_benign": len(common_b),
                  "detected_all_malicious": cnt(sha_m, 1), "n_all_malicious": len(sha_m)}
    out["learned_" + run] = res

with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(out, fh, indent=1)
    fh.write("\n")
print(json.dumps({k: out[k] for k in ("outcomes", "inner_over_cap", "common_subset")}, indent=1))
for run in ("run1", "run2"):
    print(run, {m: (v["false_alarms_all_benign"], v["false_alarms_common_benign"]) for m, v in out["learned_" + run].items()})
