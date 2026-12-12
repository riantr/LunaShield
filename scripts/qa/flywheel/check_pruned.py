#!/usr/bin/env python3
"""Cross-check the findings a change PRUNED against the judge's verdicts.

A pruned finding is only an improvement if it was a **false positive** (or an
intentional sample). If a pruned site was a **true positive**, the change
bought noise with recall, and that has to be said out loud rather than
counted away.

The verdict table is the round's reading of every site:

    tree <TAB> rule <TAB> path <TAB> line <TAB> verdict <TAB> reason

and the verdict is **1** (a true positive), **2** (a false positive) or **3**
(intentional -- a deliberately vulnerable sample). A site with no row was
never judged -- the fixture directories the corpus carries -- and it is
reported as unjudged rather than counted as a false positive.

The exit code is **1** when a pruned site was a true positive.

Usage:
  python scripts/qa/flywheel/check_pruned.py before-strict.tsv after-strict.tsv \\
      --verdicts docs/qa/flywheel-2026-12-12/verdicts.tsv
"""
import argparse
import sys

NAMES = {
    "1": "true positive",
    "2": "false positive",
    "3": "intentional",
    "unjudged": "unjudged",
}


def load_sites(path):
    sites = set()
    for line in open(path, encoding="utf-8").read().splitlines():
        if not line.strip():
            continue
        p = line.split("\t")
        sites.add((p[0], p[1], p[2], p[3]))
    return sites


def load_verdicts(paths):
    table = {}
    for path in paths:
        for line in open(path, encoding="utf-8").read().splitlines():
            if not line.strip() or line.startswith("tree\t"):
                continue
            p = line.split("\t")
            if len(p) < 5:
                continue
            table[(p[0], p[1], p[2], p[3])] = p[4]
    return table


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("before")
    ap.add_argument("after")
    ap.add_argument("--verdicts", nargs="+", required=True)
    args = ap.parse_args()

    old = load_sites(args.before)
    new = load_sites(args.after)
    verdicts = load_verdicts(args.verdicts)

    pruned = sorted(old - new)
    added = sorted(new - old)

    print("kept %d, pruned %d, added %d" % (len(old & new), len(pruned), len(added)))

    tally = {}
    for site in pruned:
        key = verdicts.get(site, "unjudged")
        tally[key] = tally.get(key, 0) + 1
    print("the PRUNED sites, by the judge's verdict:")
    for key in sorted(tally):
        print("  %-16s %d" % (NAMES.get(key, key), tally[key]))

    print("\nevery pruned site:")
    for site in pruned:
        code = verdicts.get(site, "unjudged")
        print("  %-24s %-34s %-16s %s:%s" % (site[0], site[1], NAMES.get(code, code), site[2], site[3]))

    if added:
        print("\nthe ADDED sites:")
        for site in added:
            code = verdicts.get(site, "unjudged")
            print("  %-24s %-34s %s" % (site[0], site[2], NAMES.get(code, code)))

    lost = tally.get("1", 0)
    if lost:
        print("\n%d TRUE POSITIVE(S) were pruned" % lost)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
