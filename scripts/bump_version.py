#!/usr/bin/env python3
"""Bump the module version in every place that carries it.

BYTE-LEVEL on purpose. The rule pack checksums are computed over exact bytes,
and a read/modify/write through a text mode would rewrite the line endings of
a whole file. Every replacement here is inside one line, so the bytes outside
the replaced span are untouched.

The sites that carry the version:
  * the MODULE version in the root moon.mod
  * the rule pack snapshot version (pack.mbt) and the generated manifest
  * the ANALYZER version in libs/report/render.mbt (it is printed in every
    console report and written into the JSON/SARIF output)
  * the analyzer version the orchestrator falls back to
  * the cram snapshots and the unit tests that assert on it
  * the documentation

NOT the version:
  * the DEPENDENCY versions in moon.mod (treesitter@0.1.1 is a dependency)
  * the historical note in AGENTS.md that says when the `.mb` extension was
    fixed -- that sentence is about the past and stays true
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

OLD = "0.4.15"
NEW = "0.4.16"

# (path, old, new, expected occurrences)
EDITS = [
    ("moon.mod", 'version = "0.4.15"', 'version = "0.4.16"', 1),
    # The README quotes the version in the banner and in the past-conscious
    # examples, and names the pinned scanner coordinate in the CLI reference,
    # the Quick Start and the self-scan section. A sentence about the past
    # stays true, so the README edits are anchored to their context instead
    # of replacing the bare version string, the same reason the historical
    # note in AGENTS.md is handled the way it is.
    #
    # The bare banner is in SEVEN places, because the scanner PRINTS it and
    # every example output block carries one. The count belongs to the tree,
    # not to the checklist: the release commit that did the bump also wrote
    # documentation quoting the banner, and the checklist had already run on
    # the tree as it was BEFORE that documentation -- so the next release
    # would report STALE on a site that is perfectly correct. The 12-10 round
    # measured the drift commit by commit and corrected the count here.
    ("README.md", "LunaShield 0.4.15", "LunaShield 0.4.16", 7),
    ("README.md", "package version `0.4.15`", "package version `0.4.16`", 1),
    (
        "README.md",
        "moon add riantr/LunaShield@0.4.15",
        "moon add riantr/LunaShield@0.4.16",
        1,
    ),
    ("README.md", '"riantr/LunaShield@0.4.15"', '"riantr/LunaShield@0.4.16"', 1),
    ("README.md", '"version":"0.4.15"', '"version":"0.4.16"', 1),
    (
        "README.md",
        "moonx riantr/LunaShield@0.4.15 <target>",
        "moonx riantr/LunaShield@0.4.16 <target>",
        1,
    ),
    (
        "README.md",
        "moonx riantr/LunaShield@0.4.15 riantr/moonbit_markdown@0.1.4",
        "moonx riantr/LunaShield@0.4.16 riantr/moonbit_markdown@0.1.4",
        2,
    ),
    (
        "README.md",
        "moonx riantr/LunaShield@0.4.15 riantr/LunaShield@0.4.10",
        "moonx riantr/LunaShield@0.4.16 riantr/LunaShield@0.4.10",
        1,
    ),
    ("AGENTS.md", "and its version is `0.4.15`", "and its version is `0.4.16`", 1),
    (
        "AGENTS.md",
        "hence `riantr/LunaShield@0.4.15`",
        "hence `riantr/LunaShield@0.4.16`",
        1,
    ),
    ("libs/orchestrator/tree.mbt", 'None => "0.4.15"', 'None => "0.4.16"', 1),
    (
        "libs/report/markdown_test.mbt",
        "| Analyzer | LunaShield 0.4.15 |",
        "| Analyzer | LunaShield 0.4.16 |",
        1,
    ),
    (
        "libs/report/markdown_test.mbt",
        "moonx riantr/LunaShield@0.4.15 riantr/moonbit_markdown@0.1.4",
        "moonx riantr/LunaShield@0.4.16 riantr/moonbit_markdown@0.1.4",
        2,
    ),
    (
        "libs/report/render.mbt",
        'pub const ANALYZER_VERSION : String = "0.4.15"',
        'pub const ANALYZER_VERSION : String = "0.4.16"',
        1,
    ),
    (
        "libs/report/render_test.mbt",
        'text.has_prefix("LunaShield 0.4.15\\n")',
        'text.has_prefix("LunaShield 0.4.16\\n")',
        1,
    ),
    (
        "libs/report/render_test.mbt",
        '"{\\"version\\":\\"0.4.15\\",',
        '"{\\"version\\":\\"0.4.16\\",',
        1,
    ),
    ("tests/cram/gate.md", "LunaShield 0.4.15", "LunaShield 0.4.16", 1),
    ("tests/cram/scan.md", "LunaShield 0.4.15", "LunaShield 0.4.16", 19),
    ("tests/cram/scan.md", '"version":"0.4.15"', '"version":"0.4.16"', 1),
    ("scripts/gen_rulepack.py", '"version": "0.4.15"', '"version": "0.4.16"', 1),
    (
        "scripts/gen_rulepack.py",
        '"analyzer_min_version": "0.4.15"',
        '"analyzer_min_version": "0.4.16"',
        1,
    ),
    (
        "rulepacks/official/README.md",
        "moon add riantr/LunaShield@0.4.15",
        "moon add riantr/LunaShield@0.4.16",
        1,
    ),
    (
        "rulepacks/official/pack.mbt",
        'pub const PACK_VERSION : String = "0.4.15"',
        'pub const PACK_VERSION : String = "0.4.16"',
        1,
    ),
    (
        "rulepacks/official/pack.mbt",
        'pub const MANIFEST_VERSION : String = "0.4.15"',
        'pub const MANIFEST_VERSION : String = "0.4.16"',
        1,
    ),
]


def main() -> int:
    problems = []
    done = 0
    already = 0
    for rel, old, new, expected in EDITS:
        path = ROOT / rel
        data = path.read_bytes()
        old_bytes = old.encode("utf-8")
        new_bytes = new.encode("utf-8")
        count = data.count(old_bytes)
        if count == 0 and data.count(new_bytes) >= expected:
            # Already bumped: the script is idempotent, so a second run is not
            # a failure. It says so instead of pretending to have done work.
            already += 1
            continue
        if count != expected:
            problems.append(
                "%s: expected %d occurrence(s) of %r, found %d"
                % (rel, expected, old, count)
            )
            continue
        path.write_bytes(data.replace(old_bytes, new_bytes))
        done += 1
    for p in problems:
        print("STALE:", p)
    if problems:
        return 1
    print(
        "bumped %s -> %s in %d site(s); %d already at %s"
        % (OLD, NEW, done, already, NEW)
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
