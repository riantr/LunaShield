#!/usr/bin/env python3
"""Compare two corpus sweeps row by row.

A **count** is not a comparison: 159 findings before and 159 after can be 159
different findings. The sweep table is one row per finding --

    tree <TAB> rule_id <TAB> path <TAB> line <TAB> column <TAB> confidence

-- so the comparison is on the site key (everything but the confidence), and
it comes out three ways:

  * ADDED   -- a site that is in the new sweep and not in the old one;
  * REMOVED -- a site that was in the old sweep and not in the new one;
  * MOVED   -- the same site with a different confidence.

The exit code is **1** when anything was added or removed, so a script that
runs this can tell a moved scanner from a moved corpus.

Usage:
  python scripts/qa/flywheel/ab_diff.py before.tsv after.tsv [--label NAME]
"""
import argparse
import sys


def load(path):
    rows = {}
    for line in open(path, encoding="utf-8").read().splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 6:
            raise SystemExit("malformed row in %s: %r" % (path, line))
        tree, rule, fpath, ln, col, conf = parts[:6]
        rows[(tree, rule, fpath, ln, col)] = conf
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("before")
    ap.add_argument("after")
    ap.add_argument("--label", default="A/B")
    args = ap.parse_args()

    old = load(args.before)
    new = load(args.after)

    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    moved = sorted(k for k in set(old) & set(new) if old[k] != new[k])

    print("=== %s ===" % args.label)
    print("before rows: %d   after rows: %d" % (len(old), len(new)))
    print("ADDED   : %d" % len(added))
    for k in added:
        print("   + %s\t%s\t%s:%s:%s\t%s" % (k[0], k[1], k[2], k[3], k[4], new[k]))
    print("REMOVED : %d" % len(removed))
    for k in removed:
        print("   - %s\t%s\t%s:%s:%s\t%s" % (k[0], k[1], k[2], k[3], k[4], old[k]))
    print("MOVED   : %d" % len(moved))
    for k in moved:
        print("   ~ %s\t%s\t%s:%s:%s\t%s -> %s" % (k[0], k[1], k[2], k[3], k[4], old[k], new[k]))

    return 0 if not added and not removed else 1


if __name__ == "__main__":
    sys.exit(main())
