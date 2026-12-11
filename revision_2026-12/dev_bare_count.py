"""Count bare pickles of at most 4 KiB by label among the development files and the unique files.

Rebuilds the 886 unique files from file_meta.json (drops the SHA-256 values that carry both labels and keeps one
file per hash), removes the 139 locked files named by the locked manifest and counts bare pickles (container
"pickle") of at most 4,096 bytes among the 747 development files and among all 886 unique files. Reads JSON only.
Input hashes are taken over LF-normalised bytes, so a Windows checkout prints the same values.

usage: python -I dev_bare_count.py <release root>
"""
import collections
import hashlib
import json
import pathlib
import sys

REL = pathlib.Path(sys.argv[1])
KB4 = 4096
paths = {"file_meta": REL / "file_meta.json", "split": REL / "manifests" / "stage2_split.json",
         "locked": REL / "manifests" / "locked_test_manifest.json"}
for k, p in paths.items():
    lf = p.read_bytes().replace(b"\r\n", b"\n")
    print(f"{k:9} {p.name:28} sha256 {hashlib.sha256(lf).hexdigest()[:16]}")
meta = json.load(open(paths["file_meta"], encoding="utf-8"))
split = json.load(open(paths["split"], encoding="utf-8"))
locked = json.load(open(paths["locked"], encoding="utf-8"))
rows = meta if isinstance(meta, list) else meta.get("files", meta.get("rows"))
by_hash = collections.defaultdict(list)
for r in rows:
    by_hash[r["sha256"]].append(r)
conflict = {h for h, rs in by_hash.items() if len({r["label"] for r in rs}) > 1}
uniq = [rs[0] for h, rs in by_hash.items() if h not in conflict]
assert len(uniq) == split["n_unique"] == 886
lock = set(locked["sha256"])
assert len(lock) == locked["n"] == 139 and lock <= {r["sha256"] for r in uniq}
dev = [r for r in uniq if r["sha256"] not in lock]
print("development files", len(dev), "benign", sum(r["label"] == 0 for r in dev),
      "malicious", sum(r["label"] == 1 for r in dev))
for lab, name in ((1, "malicious"), (0, "benign")):
    n = sum(1 for r in dev if r["label"] == lab and r["container"] == "pickle" and r["file_bytes"] <= KB4)
    m = sum(1 for r in uniq if r["label"] == lab and r["container"] == "pickle" and r["file_bytes"] <= KB4)
    print(f"bare pickles <= 4 KiB, {name}: development {n}, all unique {m}")
