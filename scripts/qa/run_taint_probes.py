#!/usr/bin/env python3
"""Run the taint probe corpus and print one verdict per probe.

The probes under `scripts/qa/taint/probes/` are the END-TO-END half of the
taint measurement: the unit tests in `libs/taint` drive the analysis with a
hand-made spec and hand-made sources, while these drive it with the REAL
`taint.json` and the REAL rule pack -- the half a unit test cannot reach.

Each probe is a directory with one file in it, because the scan CLI skips a
target that is a single file ("0 scanned, 1 skipped").

For every probe the runner asks for two scans:

  --taint report   every finding, with the confidence the verdict produced
  --taint strict   only the findings the verdict CONFIRMED

So the pair answers one question per probe: does the finding survive the
taint analysis, and which rules are involved.

Usage:
  python scripts/qa/run_taint_probes.py [--probes DIR] [--exe PATH] [--out FILE]
  python scripts/qa/run_taint_probes.py --expect FILE   # compare, exit 1 on drift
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
    """One scan; returns the list of (rule_id, confidence) the report carries."""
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
        return None, out.strip()
    try:
        report = json.loads(out[start:])
    except ValueError as exc:
        return None, "unparsable report: %s" % exc
    if report is None:
        return None, "no report"
    return report.get("findings") or [], ""


def probe_dirs(probes_root):
    """Every directory under the probes root that holds at least one file."""
    found = []
    for group in sorted(os.listdir(probes_root)):
        group_dir = os.path.join(probes_root, group)
        if not os.path.isdir(group_dir):
            continue
        for name in sorted(os.listdir(group_dir)):
            probe_dir = os.path.join(group_dir, name)
            if not os.path.isdir(probe_dir):
                continue
            files = [
                f
                for f in sorted(os.listdir(probe_dir))
                if os.path.isfile(os.path.join(probe_dir, f))
            ]
            if files:
                found.append(("%s/%s" % (group, name), probe_dir))
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--probes", default=os.path.join(HERE, "taint", "probes"))
    ap.add_argument("--exe", default=default_exe())
    ap.add_argument("--out", default=None)
    ap.add_argument("--expect", default=None, help="a table to compare against")
    args = ap.parse_args()

    if not os.path.isfile(args.exe):
        sys.stderr.write("scanner not found: %s\n" % args.exe)
        sys.stderr.write("build it first: moon build --target native apps/scan\n")
        return 2

    rows = []
    for label, probe_dir in probe_dirs(args.probes):
        report_findings, err = scan(args.exe, probe_dir, "report")
        strict_findings, err2 = scan(args.exe, probe_dir, "strict")
        if report_findings is None or strict_findings is None:
            rows.append("%s\tERROR\t%s" % (label, err or err2))
            continue
        report_rules = sorted(set(f["rule_id"] for f in report_findings))
        strict_rules = sorted(set(f["rule_id"] for f in strict_findings))
        rows.append(
            "%s\t%s\t%s"
            % (
                label,
                ",".join(report_rules) if report_rules else "-",
                ",".join(strict_rules) if strict_rules else "-",
            )
        )

    table = "\n".join(rows) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(table)
    sys.stdout.write(table)

    if args.expect:
        with open(args.expect, "r", encoding="utf-8") as fh:
            want = fh.read()
        if want != table:
            sys.stderr.write("probe table drifted from %s\n" % args.expect)
            return 1
        sys.stderr.write("probe table matches %s\n" % args.expect)
    return 0


if __name__ == "__main__":
    sys.exit(main())
