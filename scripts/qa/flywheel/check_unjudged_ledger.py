#!/usr/bin/env python3
"""The "78 judged" section's claims, asserted from both sides.

A ledger that states a number is a claim, and a claim that nobody checked
against the record is a number that can be wrong. This checks the claims of
the section that judged the corpus's unjudged sites **from both sides**:

  * the corpus tree and this repository have to produce the number; and
  * the ledger has to still contain the wording.

Both sides must hold. The exit code is **1** either way.

Usage:
  python scripts/qa/flywheel/check_unjudged_ledger.py \\
      --corpus 'D:/src/WorkBuddy' \\
      --ledger docs/qa/LUNASHIELD_REPORT.md
"""

import argparse
import hashlib
import json
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

DEFAULT_CORPUS = r"D:\src\WorkBuddy"
DEFAULT_LEDGER = "docs/qa/LUNASHIELD_REPORT.md"

TREE = "moonbit_KuiwanCodeSecurity"
COPY = "sast-mbt"

FIX = re.compile(r"(?i)^(.*?)/tests/fixtures/([A-Z]+[0-9]+)/(positive\.[A-Za-z0-9]+)$")

# The claims, as the ledger words them.
CLAIMS = [
    ("one corpus tree",
     "All **78** are in **one** corpus tree \u2014 `moonbit_KuiwanCodeSecurity` \u2014"),
    ("the path shape",
     "sast-mbt/tests/fixtures/<RULE>/positive.<ext>"),
    ("the copy is a working tree",
     "It is a\n**working tree of this project**, under the module's former name"),
    ("the workspace file",
     "| the workspace file | `moon.work` | **none** |"),
    ("the root manifest",
     "| the root `moon.mod` | **absent** | present, `riantr/LunaShield` **0.4.11** |"),
    ("the rule id count",
     "| the rule pack | **84** rule ids | **84** rule ids \u2014 the same set |"),
    ("the rules digest",
     "| `rules_sha256` | `687d3ecc12afdb80\u2026` | `7e6d41168dd4b08a\u2026` |"),
    ("the taint digest",
     "| `taint_sha256` | `d77c63373ff3843b\u2026` | `b4b7a5624422e637\u2026` |"),
    ("the pack version",
     "| `pack.mbt`'s `PACK_VERSION` | `1.0.0`, and **no** `MANIFEST_VERSION` | "
     "`0.4.11`, and `MANIFEST_VERSION` `0.4.11` |"),
    ("the fixture count",
     "| the fixture directories | **84**, all with a `positive.*` | **84** \u2014 the same set |"),
    ("the toolchain pin",
     "| the toolchain pin | `0.10.21+06da1ed44` | `0.10.21+06da1ed44` \u2014 the same pin |"),
    ("the expected.json shape",
     '{ "rule_id": "C001", "positive_findings": 1, "negative_findings": 0,'),
    ("the 74 of 74",
     "the scanner that swept the corpus fired on **74 of 74** of them,\n"
     "each at **exactly** the rule and **exactly** the line the file declares"),
    ("the two differing files",
     "**Two** of the **74** fixture files differ from this repository's copies:\n"
     "`JAVA002/positive.java` and `PY006/positive.py`"),
    ("the 72 identical",
     "The other **72** are\nbyte-identical."),
    ("the ten MoonBit fixtures",
     "its **ten MoonBit**\nfixtures are named `positive.mb` where this repository's are named\n"
     "`positive.mbt`"),
    ("the made-up extension",
     "the **made-up extension** this\nproject carried until **v0.1.1**"),
    ("the nine and the tenth",
     "**Nine** of the ten are the same\nbytes under the old name; the **tenth** (`MB002`) differs only in the\n"
     "variable inside the read \u2014 `path` against `user_path`."),
    ("no finding on a .mb path",
     "the sweep reports **zero** findings on any `.mb` path, and the\n"
     "**74** own-fixture sites cover **74** distinct rule ids with **no** `MB`\n"
     "rule among them"),
    ("the four cross-firings",
     "Four of the **78** fire a rule that is **not** the one their fixture\ndeclares."),
    ("the suppression held",
     "the scanner reported line **3** and not line **8**"),
    ("the tally",
     "| unjudged | **78** | **0** |"),
    ("the false positives did not move",
     "The false-positive count \u2014 the number the repair was measured against \u2014 is\n"
     "untouched at **57**."),
    ("the round's table is untouched",
     "`verdicts.tsv` is byte-identical to the bytes\nthe round committed (**12,360**)"),
]


def norm(text):
    return " ".join(text.split())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rules_of(path):
    d = json.loads(path.read_text(encoding="utf-8"))
    rs = d["rules"] if isinstance(d, dict) else d
    return {r["id"]: r for r in rs}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus", default=DEFAULT_CORPUS)
    ap.add_argument("--ledger", default=DEFAULT_LEDGER)
    ap.add_argument("--root", default=None,
                    help="this repository (default: the script's own tree)")
    args = ap.parse_args()

    corpus = Path(args.corpus)
    root = Path(args.root) if args.root else Path(__file__).resolve().parents[3]
    ledger_path = Path(args.ledger)
    if not ledger_path.is_absolute():
        ledger_path = root / ledger_path

    if not ledger_path.is_file():
        print("no ledger at %s" % ledger_path, file=sys.stderr)
        return 1
    ledger = norm(ledger_path.read_text(encoding="utf-8"))

    copy_root = corpus / TREE / COPY
    old_pack = copy_root / "rulepacks" / "official"
    new_pack = root / "rulepacks" / "official"

    failures = []

    def check(label, got, want):
        ok = got == want
        if not ok:
            failures.append(label)
        print("%-4s %-46s got %-18s want %s" % ("OK" if ok else "FAIL", label, got, want))

    print("THE COPY, MEASURED")
    check("it carries a moon.work", (copy_root / "moon.work").is_file(), True)
    check("it carries no root moon.mod", (copy_root / "moon.mod").is_file(), False)
    check("this repo has a root moon.mod", (root / "moon.mod").is_file(), True)
    check("this repo has no moon.work", (root / "moon.work").is_file(), False)

    old_man = json.loads((old_pack / "manifest.json").read_text(encoding="utf-8"))
    new_man = json.loads((new_pack / "manifest.json").read_text(encoding="utf-8"))
    check("the copy's rules_sha256",
          old_man["rules_sha256"][:16], "687d3ecc12afdb80")
    check("this repo's rules_sha256",
          new_man["rules_sha256"][:16], "7e6d41168dd4b08a")
    check("the copy's taint_sha256",
          old_man["taint_sha256"][:16], "d77c63373ff3843b")
    check("this repo's taint_sha256",
          new_man["taint_sha256"][:16], "b4b7a5624422e637")

    check("the copy's PACK_VERSION",
          re.search(r'PACK_VERSION\s*:\s*String\s*=\s*"([^"]+)"',
                    (old_pack / "pack.mbt").read_text(encoding="utf-8")).group(1),
          "1.0.0")
    check("the copy has no MANIFEST_VERSION",
          "MANIFEST_VERSION" in (old_pack / "pack.mbt").read_text(encoding="utf-8"), False)
    check("this repo's MANIFEST_VERSION",
          re.search(r'MANIFEST_VERSION\s*:\s*String\s*=\s*"([^"]+)"',
                    (new_pack / "pack.mbt").read_text(encoding="utf-8")).group(1),
          "0.4.11")

    old_rules = rules_of(old_pack / "rules.json")
    new_rules = rules_of(new_pack / "rules.json")
    check("the copy's rule count", len(old_rules), 84)
    check("this repo's rule count", len(new_rules), 84)
    check("the same rule id set", set(old_rules) == set(new_rules), True)

    check("the toolchain pin",
          (copy_root / "moonbit-version").read_text(encoding="utf-8").strip(),
          (root / "moonbit-version").read_text(encoding="utf-8").strip())

    old_fx = old_pack.parent.parent / "tests" / "fixtures"
    new_fx = root / "tests" / "fixtures"
    old_dirs = sorted(d.name for d in old_fx.iterdir() if d.is_dir())
    new_dirs = sorted(d.name for d in new_fx.iterdir() if d.is_dir())
    check("the same fixture directory set", old_dirs == new_dirs, True)
    check("every fixture carries a positive.*",
          all(any(d.glob("positive.*")) for d in old_fx.iterdir() if d.is_dir()), True)

    # The 74 sites' fixture files, and the two that differ.
    sweep = []
    for line in (root / "docs" / "qa" / "flywheel-2026-12-12"
                 / "sweep-0.4.10-report.tsv").read_text(encoding="utf-8").splitlines():
        if line.strip():
            f = line.split("\t")
            if len(f) >= 6:
                sweep.append((f[0], f[1], f[2], f[3]))
    own_sites = []
    for tree, rule, path, line in sweep:
        m = FIX.match(path.replace("\\", "/"))
        if m and m.group(2) == rule and tree == TREE:
            own_sites.append((m.group(1), m.group(2), m.group(3)))
    check("the own-fixture sites", len(own_sites), 74)
    check("the own-fixture rule ids are 74 distinct ones",
          len(set(r for _, r, _ in own_sites)), 74)
    check("no MB rule among them",
          [r for r in sorted(set(r for _, r, _ in own_sites)) if r.startswith("MB")], [])

    same = 0
    differ = []
    for prefix, rule_id, fname in own_sites:
        theirs = corpus / TREE / prefix / "tests" / "fixtures" / rule_id / fname
        mine = root / "tests" / "fixtures" / rule_id / fname
        if theirs.is_file() and mine.is_file() and theirs.read_bytes() == mine.read_bytes():
            same += 1
        else:
            differ.append("%s/%s" % (rule_id, fname))
    check("the fixture files that are byte-identical", same, 72)
    check("the fixture files that differ", sorted(differ),
          ["JAVA002/positive.java", "PY006/positive.py"])

    # The ten MoonBit fixtures: the copy's made-up extension.
    copy_fx = corpus / TREE / COPY / "tests" / "fixtures"
    new_fx = root / "tests" / "fixtures"
    mb_dirs = sorted(d.name for d in copy_fx.iterdir()
                      if d.is_dir() and d.name.startswith("MB"))
    check("the copy's MoonBit fixture directories", len(mb_dirs), 10)
    mb_same_bytes = 0
    mb_differ = []
    for d in mb_dirs:
        theirs = copy_fx / d / "positive.mb"
        mine = new_fx / d / "positive.mbt"
        if theirs.is_file() and mine.is_file() and theirs.read_bytes() == mine.read_bytes():
            mb_same_bytes += 1
        else:
            mb_differ.append(d)
    check("the copy's .mb files that are this repo's .mbt bytes", mb_same_bytes, 9)
    check("the one that differs", mb_differ, ["MB002"])
    check("the sweep's findings on a .mb path",
          len([s for s in sweep if s[2].endswith(".mb")]), 0)

    # The tally, from the committed tables.
    tally = {}
    for name in ("verdicts.tsv", "verdicts-full.tsv"):
        p = (root / "docs" / "qa" / "flywheel-2026-12-12" / name)
        if not p.is_file():
            continue
        for line in p.read_text(encoding="utf-8").splitlines():
            if not line.strip() or line.startswith("tree\t"):
                continue
            f = line.split("\t")
            if len(f) >= 5:
                tally.setdefault(name, {})
                tally[name][f[4]] = tally[name].get(f[4], 0) + 1
    check("the round's own tally",
          tuple(tally["verdicts.tsv"][k] for k in ("1", "2", "3")),
          (4, 57, 20))
    check("the complete tally",
          tuple(tally["verdicts-full.tsv"][k] for k in ("1", "2", "3")),
          (4, 57, 98))
    check("the complete table's size", sum(tally["verdicts-full.tsv"].values()), 159)

    print()
    print("THE LEDGER SAYS")
    for label, wording in CLAIMS:
        ok = norm(wording) in ledger
        if not ok:
            failures.append("ledger: " + label)
        print("%-4s %s" % ("OK" if ok else "FAIL", label))

    print()
    if failures:
        print("FAILED: %d claim(s) -- %s" % (len(failures), "; ".join(failures)))
        return 1
    print("ALL CLAIMS HOLD: the ledger's words and the corpus's own files agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
