#!/usr/bin/env python3
"""Line-coverage gate for the library packages.

Runs `moon coverage analyze` (which re-runs the unit tests with instrumentation)
and `moon coverage report -f summary`, then checks the aggregate line coverage of
`libs/**`. Application entry points (`apps/*/main.mbt`) are excluded on purpose:
they are covered by the cram end-to-end suite, which runs in a separate process
and is invisible to `moon coverage analyze`.

Usage:
  python3 scripts/check_coverage.py [--min-libs 0.90] [--min-file 0.75]

Exit codes: 0 = gate passed, 1 = coverage below threshold, 2 = tooling failure.
"""
import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "_build"

# The coverage measurement runs in its OWN target directory, and that
# directory is REMOVED before every run.
#
# MEASURED: with a warm `_build`, `moon test --enable-coverage` rebuilds and
# re-instruments only the packages whose sources changed since the last
# build, and the reporter then sees a SUBSET of the tree -- 7 packages and
# 887 lines where a cold build measures 21 packages and 3012 lines.  The
# aggregate over the subset was 92.3% and over the whole 89.6%, so a warm
# local build PASSES a gate that the cold CI build FAILS.  A denominator that
# depends on what happened to be in the build directory is not a measurement.
#
# The same run with `--target-dir` pointing at a directory that did not exist
# produced all 76 trace files, and the same run with a warm one produced 14.
COVERAGE_BUILD = BUILD / "coverage"

LINE_RE = re.compile(r"^\s*(.+?):\s*(\d+)/(\d+)\s*$")


def fresh_coverage_build() -> None:
    """Remove the coverage build directory, so the instrumented run that
    follows is a COLD build and measures the whole tree."""
    if COVERAGE_BUILD.exists():
        shutil.rmtree(COVERAGE_BUILD, ignore_errors=True)


def drop_stale_traces() -> int:
    """Delete every `.trace.source` under `_build`.

    The reporter reads the compiler-generated `.trace.source` metadata, and it
    reads ALL of them. A trace file that was generated for a source tree that
    no longer exists describes ranges that the current tree does not have,
    and the reporter then looks for a file at a path built from an absolute
    path -- MEASURED: with a trace left over from the pre-merge layout it
    failed with

        OSError("@fs.exists(): \".\\\\libs\\\\D:\\...\\libs\\command\\args.mbt\"")

    and with a trace left over from a renamed package it failed with

        error: invalid source range in 'libs\\orchestrator\\scan.mbt'

    Both are the same thing: a trace that describes a tree that is not there.
    Deleting them is safe -- `moon coverage analyze` regenerates them from
    the instrumented run it performs next.
    """
    dropped = 0
    if not BUILD.exists():
        return 0
    for path in BUILD.rglob("*.trace.source"):
        try:
            path.unlink()
            dropped += 1
        except OSError:
            pass
    return dropped


def run(cmd: list[str]) -> subprocess.CompletedProcess:
    # The MoonBit toolchain writes UTF-8 (its build log is Chinese). Decoding
    # with the Windows locale codec (cp936) raises UnicodeDecodeError and
    # takes the whole gate down, so pin UTF-8 and never fail on a stray byte.
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--min-libs", type=float, default=0.90,
                    help="minimum aggregate coverage for libs/** (0..1)")
    ap.add_argument("--min-file", type=float, default=0.75,
                    help="minimum coverage for any single lib file (0..1)")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    # The OLD coverage logs go first. The instrumented run writes a fresh
    # batch, and the reporter reads every batch it finds -- so a stale batch
    # from an earlier source tree would be read against sources that have
    # since changed.
    run(["moon", "coverage", "clean"])
    # The stale TRACES go too, for the reason in `drop_stale_traces`.
    dropped = drop_stale_traces()
    if not args.quiet and dropped:
        print(f"dropped {dropped} stale .trace.source file(s)")
    # The instrumented run is EXPLICIT here rather than left to
    # `moon coverage analyze`. The reporter needs the compiler-generated
    # `.trace.source` files, and it needs them to describe the CURRENT
    # source tree: with the traces dropped above and no instrumented compile
    # to replace them, the reporter says "no coverage source data; run
    # `moon test --enable-coverage` first" and stops.
    #
    # The native backend is the one that matters. The reporter reads every
    # trace it finds, and the other backends' traces describe a DIFFERENT
    # set of source files -- on `js` and `wasm-gc` the filesystem half of
    # `libs/orchestrator` does not compile. MEASURED: with those traces
    # present, the reporter failed with "invalid source range in
    # 'libs\\orchestrator\\scan.mbt'".
    #
    # The build directory is FRESH, so the instrumented binaries are rebuilt
    # and every package's trace is written.  See `COVERAGE_BUILD`.
    fresh_coverage_build()
    instrumented = run(["moon", "test", "--target", "native", "--enable-coverage",
                        "--target-dir", str(COVERAGE_BUILD)])
    if instrumented.returncode != 0:
        print("instrumented test run failed:", instrumented.stderr[-800:],
              file=sys.stderr)
        return 2
    report = run(["moon", "coverage", "report", "-f", "summary",
                  "--source-paths", "libs"])
    if report.returncode != 0:
        print("coverage report failed:", report.stderr[-800:], file=sys.stderr)
        return 2

    rows: list[tuple[str, int, int]] = []
    for line in report.stdout.splitlines():
        m = LINE_RE.match(line)
        if not m:
            continue
        path, covered, total = m.group(1).strip(), int(m.group(2)), int(m.group(3))
        if total == 0:
            continue
        rows.append((path, covered, total))
    if not rows:
        print("coverage report produced no parseable rows", file=sys.stderr)
        return 2

    libs = [(p, c, t) for p, c, t in rows
            if p.replace("\\", "/").startswith("libs/")]
    if not libs:
        print("no libs/** rows in coverage report", file=sys.stderr)
        return 2

    total_covered = sum(c for _, c, _ in libs)
    total_lines = sum(t for _, _, t in libs)
    aggregate = total_covered / total_lines

    failures: list[str] = []
    if not args.quiet:
        for path, covered, total in sorted(libs, key=lambda r: r[1] / r[2]):
            pct = covered / total
            flag = "  <-- below file floor" if pct < args.min_file else ""
            print(f"  {pct*100:6.1f}%  {covered:4d}/{total:<4d}  {path}{flag}")
    for path, covered, total in libs:
        pct = covered / total
        if pct < args.min_file:
            failures.append(f"{path}: {pct*100:.1f}% < {args.min_file*100:.0f}%")

    print(f"libs aggregate: {total_covered}/{total_lines} "
          f"= {aggregate*100:.1f}% (floor {args.min_libs*100:.0f}%)")
    if aggregate < args.min_libs:
        failures.append(
            f"libs aggregate {aggregate*100:.1f}% < {args.min_libs*100:.0f}%")
    if failures:
        for f in failures:
            print("COVERAGE FAILURE:", f)
        return 1
    print("COVERAGE GATE PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
