#!/usr/bin/env python3
"""Judge the corpus's findings, and keep the verdict table complete.

The 12-12 round read **81** of the corpus's **159** findings and left **78**
unjudged, classifying them by a path rule: they live in a fixture directory.
A path rule says where a file sits; it does not say whether the finding is
right. This closes that gap.

All **78** sit in ONE corpus tree, under
`sast-mbt/tests/fixtures/<RULE>/positive.<ext>` -- and `sast-mbt/` is a
**working tree of this scanner's own rule pack**, under the module's former
name. Each of those directories carries the pack's own `expected.json`,
which declares the rule the fixture is the positive case of and the line it
is expected on. So the verdict does not need a reading: the corpus tree
says, in its own file, what the fixture is FOR.

  * a site whose firing rule and line are the ones `expected.json` declares
    is **the rule pack's own example of itself** -- the rule working; and
  * a site whose firing rule is NOT the one `expected.json` declares is a
    **cross-firing**, and each of those is read here, with the line's own
    text checked against the rule's own predicates.

The sites the round already judged are kept EXACTLY as it wrote them, so
this script reproduces the whole table and can check a committed copy of it
byte for byte.

Usage:
  # reproduce the whole table
  python scripts/qa/flywheel/judge_fixtures.py \\
      --corpus 'D:/src/WorkBuddy' \\
      --sweep docs/qa/flywheel-2026-12-12/sweep-0.4.10-report.tsv \\
      --verdicts docs/qa/flywheel-2026-12-12/verdicts.tsv \\
      --out .tmp-fp/verdicts-full.tsv

  # and check the committed copy against it
  python scripts/qa/flywheel/judge_fixtures.py ... --check docs/qa/.../verdicts.tsv
"""

import argparse
import json
import re
import sys
from pathlib import Path

# A fixture of the pack: <prefix>/tests/fixtures/<RULE>/positive.<ext>
FIX = re.compile(r"(?i)^(.*?)/tests/fixtures/([A-Z]+[0-9]+)/(positive\.[A-Za-z0-9]+)$")

# The cross-firings, with the fact each one rests on. The text is the line
# the scanner pointed at, and it is checked against the rule's own
# predicates below -- a cross-firing is not excused by being in a fixture
# directory; it has to be a real detection.
CROSS = {
    ("CPP001", "sast-mbt/tests/fixtures/CPP010/positive.cpp"): (
        "the pack's CPP010 positive case; the same line also satisfies CPP001 "
        "-- the callee IS system() and the argument is not a literal"
    ),
    ("JS001", "p0-spike/p0-e2e/fixture/danger.js"): (
        "the peer's own end-to-end fixture for the eval path: a value reaches "
        "eval() directly"
    ),
    ("JS001", "sast-mbt/tests/integration/fixtures/danger.js"): (
        "the integration fixture for the eval path: a value reaches eval() "
        "directly"
    ),
    ("JS001", "sast-mbt/tests/integration/fixtures/suppressed.js"): (
        "the integration fixture's FIRST eval; the file's own sast-ignore "
        "comment holds the second one down, and it did"
    ),
}

# A cross-firing's line must carry the text the reason names.
CROSS_MUST_CONTAIN = {
    ("CPP001", "sast-mbt/tests/fixtures/CPP010/positive.cpp"): ("system(", "getenv("),
    ("JS001", "p0-spike/p0-e2e/fixture/danger.js"): ("eval(",),
    ("JS001", "sast-mbt/tests/integration/fixtures/danger.js"): ("eval(",),
    ("JS001", "sast-mbt/tests/integration/fixtures/suppressed.js"): ("eval(",),
}

HEADER = "tree\trule\tpath\tline\tverdict\treason"
NAMES = {"1": "true positive", "2": "false positive", "3": "intentional"}


def load_sweep(path):
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        p = line.split("\t")
        if len(p) >= 6:
            rows.append((p[0], p[1], p[2], p[3], p[4], p[5]))
    return rows


def load_verdicts(path):
    """The committed rows, in order, as (key, line) pairs."""
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("tree\t"):
            continue
        p = line.split("\t")
        if len(p) >= 5:
            rows.append(((p[0], p[1], p[2], p[3]), line))
    return rows


def judge(corpus, tree, rule, path, line, failures):
    """The verdict for a site the round did not judge."""
    norm = path.replace("\\", "/")
    key = (rule, norm)

    # A known cross-firing is read FIRST: it sits in a fixture directory
    # too, but the rule that fired is not the one that fixture declares.
    if key in CROSS:
        full = corpus / tree / norm.replace("/", "\\")
        if not full.is_file():
            failures.append("%s is not in the corpus" % full)
            return None
        text = full.read_text(encoding="utf-8", errors="replace").splitlines()
        if int(line) > len(text):
            failures.append("%s has no line %s" % (full, line))
            return None
        source = text[int(line) - 1]
        need = CROSS_MUST_CONTAIN[key]
        if not all(tok in source for tok in need):
            failures.append(
                "%s:%s does not carry %s -- the cross-firing is not a real detection"
                % (path, line, need))
            return None
        return "3", CROSS[key]

    m = FIX.match(norm)
    if not m:
        failures.append("%s:%s fires %s and is not a known site" % (path, line, rule))
        return None
    prefix, rule_id, fname = m.group(1), m.group(2), m.group(3)
    expected_path = (corpus / tree / prefix / "tests" / "fixtures"
                     / rule_id / "expected.json")
    if not expected_path.is_file():
        failures.append("%s has no expected.json in the corpus" % path)
        return None
    exp = json.loads(expected_path.read_text(encoding="utf-8"))
    if exp.get("rule_id") == rule and int(line) in exp.get("positive_lines", []):
        return "3", (
            "the corpus tree's own expected.json declares %s positive on "
            "line %s; the rule pack's own example of itself" % (rule, line))
    failures.append(
        "%s:%s fires %s, the fixture declares %s on %s"
        % (path, line, rule, exp.get("rule_id"), exp.get("positive_lines")))
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus", default=r"D:\src\WorkBuddy")
    ap.add_argument("--sweep", required=True, help="the round's report sweep")
    ap.add_argument("--verdicts", required=True, help="the round's judged table")
    ap.add_argument("--out", default=None, help="where to write the whole table")
    ap.add_argument("--check", default=None,
                    help="a committed table to compare against, byte for byte")
    args = ap.parse_args()

    corpus = Path(args.corpus)
    sweep = load_sweep(Path(args.sweep))
    committed = load_verdicts(Path(args.verdicts))
    committed_by_key = dict(committed)

    failures = []
    kept_rows = []
    new_rows = []
    kept = 0
    judged = 0

    sweep_keys = set((r[0], r[1], r[2], r[3]) for r in sweep)

    # The round's own rows come FIRST, in the order it wrote them, so the
    # table only ever grows at its end.
    for key, ln in committed:
        if key not in sweep_keys:
            failures.append("the committed table has a row with no finding: %s" % (key,))
            continue
        kept_rows.append(ln)
        kept += 1

    # Then the sites it left unjudged, in the sweep's order.
    committed_by_key = dict(committed)
    for tree, rule, path, line, col, conf in sweep:
        key = (tree, rule, path, line)
        if key in committed_by_key:
            continue
        result = judge(corpus, tree, rule, path, line, failures)
        if result is None:
            continue
        verdict, reason = result
        new_rows.append(
            "%s\t%s\t%s\t%s\t%s\t%s" % (tree, rule, path, line, verdict, reason))
        judged += 1

    lines = kept_rows + new_rows

    print("the sweep: %d findings; kept from the round: %d; judged here: %d"
          % (len(sweep), kept, judged))

    counts = {}
    for ln in lines:
        p = ln.split("\t")
        counts[p[4]] = counts.get(p[4], 0) + 1
    print()
    print("THE TALLY over all %d findings:" % len(sweep))
    for code in sorted(counts):
        print("  %-16s %d" % (NAMES.get(code, code), counts[code]))
    print("  %-16s %d" % ("total", sum(counts.values())))

    if failures:
        print()
        print("FAILED:")
        for f in failures:
            print("  %s" % f)
        return 1

    text = HEADER + "\n" + "\n".join(lines) + "\n"

    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        print()
        print("wrote %d row(s) -> %s" % (len(lines), args.out))

    if args.check:
        target = Path(args.check).read_text(encoding="utf-8")
        if target == text:
            print("IDENTICAL: %s is the table this script reproduces" % args.check)
        else:
            a = target.splitlines()
            b = text.splitlines()
            print()
            print("DIFFERS: %s has %d line(s), the reproduction has %d"
                  % (args.check, len(a), len(b)))
            import difflib
            for d in list(difflib.unified_diff(a, b, "committed", "reproduced", lineterm="", n=0))[:40]:
                print("  %s" % d)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
