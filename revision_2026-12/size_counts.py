"""Count the 886 unique files by label, container and size class.

Drops the SHA-256 values that carry both labels, keeps one file per hash and counts the files by label (0 benign,
1 malicious), container and size class: le4k for at most 4,096 bytes, gt4k for more. Reads JSON only.

usage: python -I size_counts.py <file_meta.json>
"""
import collections, json, sys
meta = json.load(open(sys.argv[1], encoding="utf-8"))
by_hash = collections.defaultdict(list)
for r in meta:
    by_hash[r["sha256"]].append(r)
conflict = {h for h, rs in by_hash.items() if len({r["label"] for r in rs}) > 1}
uniq = [rs[0] for h, rs in by_hash.items() if h not in conflict]
c = collections.Counter()
for r in uniq:
    side = "le4k" if r["file_bytes"] <= 4096 else "gt4k"
    c[(r["label"], r["container"], side)] += 1
print("n_uniq", len(uniq))
for k in sorted(c, key=str):
    print(k, c[k])
