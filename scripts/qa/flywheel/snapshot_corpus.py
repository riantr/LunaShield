#!/usr/bin/env python3
"""Snapshot a corpus of trees, so an A/B over it is a measurement.

A corpus of project trees is **live**: the trees change between two runs, so
"the scanner found fewer findings" can mean "the scanner changed" or "the
corpus moved". This writes one line per tree -- its file count and its newest
modification time -- and the two snapshots are compared **byte for byte**. If
they differ, the A/B is not a measurement of the scanner.

The walk skips the generated directories a MoonBit project carries
(`.mooncakes`, `_build`, `.repos`, `.git`): they hold fetched dependencies and
build output, and they move on every build.

Usage:
  python scripts/qa/flywheel/snapshot_corpus.py --corpus D:/src/WorkBuddy \\
      --out .tmp-fp/corpus-before.txt
  python scripts/qa/flywheel/snapshot_corpus.py --corpus D:/src/WorkBuddy \\
      --out .tmp-fp/corpus-after.txt --compare .tmp-fp/corpus-before.txt
"""
import argparse
import hashlib
import os
import sys

SKIP_DIRS = (".mooncakes", "_build", ".repos", ".git")


def snapshot(root):
    rows = []
    for name in sorted(os.listdir(root)):
        path = os.path.join(root, name)
        if not os.path.isdir(path):
            continue
        newest = 0.0
        count = 0
        for dirpath, dirnames, filenames in os.walk(path):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                try:
                    st = os.stat(os.path.join(dirpath, fn))
                except OSError:
                    continue
                count += 1
                if st.st_mtime > newest:
                    newest = st.st_mtime
        rows.append("%s\t%d\t%.3f" % (name, count, newest))
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", required=True, help="the directory of trees")
    ap.add_argument("--out", required=True, help="where to write the snapshot")
    ap.add_argument(
        "--compare",
        default=None,
        help="a snapshot to compare against; the corpus must not have moved",
    )
    args = ap.parse_args()

    rows = snapshot(args.corpus)
    text = "\n".join(rows) + "\n"
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    print("trees=%d -> %s" % (len(rows), args.out))
    print("sha256=%s" % digest)

    if args.compare:
        old = open(args.compare, "rb").read()
        if old == text.encode("utf-8"):
            print("CORPUS UNCHANGED: the two snapshots are byte for byte the same")
            return 0
        old_rows = old.decode("utf-8").splitlines()
        new_rows = text.splitlines()
        print("CORPUS MOVED: the two snapshots differ")
        for line in sorted(set(old_rows) ^ set(new_rows)):
            print("  %s" % line)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
