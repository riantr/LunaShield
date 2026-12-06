#!/usr/bin/env python3
"""Scan a corpus of trees and print one line per finding, for before/after diffs.

A taint change is only measurable against a FIXED corpus and a FIXED build: the
number that matters is not "how many findings are there" but "which findings
changed". This runner turns a corpus scan into a sorted, line-oriented table
so that two runs of two builds can be diffed with `diff`.

The table is one line per finding:

    tree <TAB> rule_id <TAB> path <TAB> line <TAB> column <TAB> confidence

The path is the one the report carries (relative to the tree). The confidence
is the one the taint verdict produced, so `--taint report` and `--taint strict`
differ in WHICH findings are listed, not only in the last column.

Usage:
  python scripts/qa/sweep_corpus.py --corpus D:/src/qoder/Projects \
      --taint report --out .tmp-fp/before.tsv
  python scripts/qa/sweep_corpus.py --corpus D:/src/qoder/Projects \
      --taint strict --out .tmp-fp/before-strict.tsv
"""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def default_exe():
    name = "scan.exe" if os.name == "nt" else "scan"
    return os.path.join(ROOT, "_build", "native", "debug", "build", "apps", "scan", name)


def scan(exe, target, mode):
    proc = subprocess.run(
        [exe, target, "--format", "json", "--fail-on", "never", "--taint", mode],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    out = proc.stdout or ""
    start = out.find("{")
    if start < 0:
        return []
    try:
        report = json.loads(out[start:])
    except ValueError:
        return []
    return report.get("findings") or []


def console(exe, target):
    """The tree's console output, byte for byte."""
    proc = subprocess.run(
        [exe, target, "--format", "console", "--fail-on", "never"],
        capture_output=True,
    )
    return proc.stdout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True, help="the directory that holds the trees")
    ap.add_argument("--taint", default="report", choices=["off", "report", "strict"])
    ap.add_argument("--exe", default=default_exe())
    ap.add_argument("--out", default=None)
    ap.add_argument(
        "--console-dir",
        default=None,
        help="write each tree's console output to <dir>/<tree>.txt",
    )
    args = ap.parse_args()

    if not os.path.isfile(args.exe):
        sys.stderr.write("scanner not found: %s\n" % args.exe)
        return 2

    trees = sorted(
        name
        for name in os.listdir(args.corpus)
        if os.path.isdir(os.path.join(args.corpus, name))
    )
    rows = []
    for tree in trees:
        target = os.path.join(args.corpus, tree)
        if args.console_dir:
            os.makedirs(args.console_dir, exist_ok=True)
            with open(
                os.path.join(args.console_dir, tree + ".txt"),
                "wb",
            ) as fh:
                fh.write(console(args.exe, target))
        for finding in scan(args.exe, target, args.taint):
            primary = finding.get("primary") or {}
            rows.append(
                "%s\t%s\t%s\t%s\t%s\t%s"
                % (
                    tree,
                    finding.get("rule_id", "?"),
                    primary.get("path", "?"),
                    primary.get("line", "?"),
                    primary.get("column", "?"),
                    finding.get("confidence", "?"),
                )
            )
    rows.sort()
    table = "\n".join(rows) + ("\n" if rows else "")
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(table)
    sys.stdout.write(table)
    sys.stderr.write("trees=%d findings=%d taint=%s\n" % (len(trees), len(rows), args.taint))
    return 0


if __name__ == "__main__":
    sys.exit(main())
