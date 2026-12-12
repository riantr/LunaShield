#!/usr/bin/env python3
"""Classify every corpus finding by what the site IS.

The judgement is then made on a rule that can be checked, rather than on a
reading of 159 lines. The classes are the ones a corpus of project trees
actually holds:

  fixture   -- a test fixture that is SUPPOSED to be vulnerable. The rule
               firing on it is the rule working. `tests/fixtures/<RULE>/positive.*`
               is the shape, and the same holds for a sibling scanner's own
               fixtures.
  example   -- a documentation example whose whole purpose is to show the
               vulnerability (`examples/vulnerable/`, `examples/injection/`).
  bench     -- a benchmark corpus of deliberately vulnerable files.
  product   -- the project's own code.

The output is the table the experience-document generator reads, so the class
of a site and the class of its document cannot drift apart.

Usage:
  python scripts/qa/flywheel/classify_sites.py --corpus D:/src/WorkBuddy \\
      --findings .tmp-fp/sweep-report.tsv --out .tmp-fp/classes.txt
"""
import argparse
import re
import sys

FIXTURE = re.compile(r"(^|/)(tests?/fixtures?|fixtures?)/")
EXAMPLE = re.compile(r"(^|/)(examples?|samples?|demos?)/")
BENCH = re.compile(r"(^|/)(benchmarks?|benches|owasp-subset|corpus)/")
PRODUCT_HINT = re.compile(r"(^|/)(apps|libs|src|cmd|backend|frontend|core|modules)/")


def classify(path):
    low = path.replace("\\", "/").lower()
    if FIXTURE.search(low):
        return "fixture"
    if BENCH.search(low):
        return "bench"
    if EXAMPLE.search(low):
        return "example"
    if PRODUCT_HINT.search(low):
        return "product"
    return "other"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", default=None, help="the corpus root (not read)")
    ap.add_argument("--findings", required=True, help="the sweep table")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    rows = []
    for line in open(args.findings, encoding="utf-8").read().splitlines():
        if not line.strip():
            continue
        p = line.split("\t")
        if len(p) < 6:
            continue
        rows.append((p[0], p[1], p[2], p[3], p[4], p[5]))

    counts = {}
    lines_out = []
    for tree, rule, path, lineno, col, conf in rows:
        c = classify(path)
        counts[c] = counts.get(c, 0) + 1
        lines_out.append(
            "%-8s %-30s %-9s %-58s :%-4s %s" % (c, tree, rule, path, lineno, conf)
        )

    text = "\n".join(lines_out)
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text + "\n")
        print("findings: %d -> %s" % (len(rows), args.out))
    else:
        sys.stdout.write(text + "\n")
    print("--- by class ---")
    for k in sorted(counts, key=lambda k: -counts[k]):
        print("  %-8s %d" % (k, counts[k]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
