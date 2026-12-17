#!/usr/bin/env python3
"""Measure a scanner against a LABELLED corpus, with the label's own gate.

The corpus of QA projects carries one tree with a **labelled truth set**: the
sibling scanner's own false-positive subset -- ten files declared SAFE and
four declared VULNERABLE -- together with a script that gates ITS taint
analysis with it. This runs the same arithmetic against any LunaShield
scanner, so two builds can be compared on a labelled set rather than on
opinion.

The arithmetic is the label's:

    P1 = the AST-only policy (`--taint off`)
    P2 = the policy that prunes what the analysis refuses (`--taint strict`)

and the gate is the label's: P2's false-positive rate must be at most **0.10**
and strictly below P1's, and the VULNERABLE files must still be detected.

Two rules this follows from the corpus discipline:

  * nothing is written INTO the corpus -- the report goes to the `--out`
    directory the caller names, and the corpus snapshot has to stay byte
    identical across an A/B;
  * each scanner uses the rule pack **embedded** in it, which is the thing
    that differs between two versions.

Usage:
  python scripts/qa/flywheel/peer_benchmark.py --label flywheel \\
      --scanner .tmp-fp/pub-0410.cmd _build/native/debug/build/apps/scan/scan.exe
"""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_BENCH = Path(
    r"D:\src\WorkBuddy\moonbit_KuiwanCodeSecurity\benchmarks\owasp-subset"
)
FP_MAX = 0.10


def scan(exe, bench, tmp, mode):
    out = tmp / mode
    cmd = [
        str(exe), str(bench), "--taint", mode, "--format", "json",
        "--out", str(out), "--fail-on", "never", "--max-concurrency", "1",
    ]
    # A `.cmd` wrapper is a batch file, and Windows runs those through the
    # command processor rather than CreateProcess.
    shell = str(exe).lower().endswith(".cmd")
    proc = subprocess.run(cmd, capture_output=True, text=True, shell=shell)
    if proc.returncode != 0:
        print(proc.stdout)
        print(proc.stderr, file=sys.stderr)
        raise SystemExit("scan --taint %s failed with exit %d" % (mode, proc.returncode))
    # Accept both the versioned name (`LunaShield-<version>-findings.json`) and
    # the legacy `findings.json`: the scanners compared here can be published
    # builds from either side of the rename.
    reports = sorted(out.glob("*findings.json"))
    if len(reports) != 1:
        raise SystemExit(
            f"expected one *findings.json under {out}, found {len(reports)}"
        )
    return json.loads(reports[0].read_text(encoding="utf-8"))


def on(files, bench, report):
    names = set(str(p.relative_to(bench)).replace("\\", "/") for p in files)
    return [f for f in report["findings"] if f["primary"]["path"] in names]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--label", default="flywheel")
    ap.add_argument("--scanner", nargs="+", required=True)
    ap.add_argument("--bench", default=str(DEFAULT_BENCH))
    ap.add_argument("--out", default=None, help="where to write the JSON report")
    args = ap.parse_args()

    bench = Path(args.bench)
    safe = sorted((bench / "safe").glob("*.js"))
    vulnerable = sorted((bench / "vulnerable").glob("*.js"))
    if not safe or not vulnerable:
        raise SystemExit("the benchmark corpus is empty: %s" % bench)

    results = {}
    for scanner in args.scanner:
        with tempfile.TemporaryDirectory(prefix="lunashield-peer-") as name:
            tmp = Path(name)
            p1 = scan(scanner, bench, tmp, "off")
            p2 = scan(scanner, bench, tmp, "strict")
        p1_fp = on(safe, bench, p1)
        p2_fp = on(safe, bench, p2)
        p1_tp = on(vulnerable, bench, p1)
        p2_tp = on(vulnerable, bench, p2)
        results[scanner] = {
            "safe_files": len(safe),
            "vulnerable_files": len(vulnerable),
            "p1_false_positives": len(p1_fp),
            "p2_false_positives": len(p2_fp),
            "p1_false_positive_rate": round(len(p1_fp) / len(safe), 4),
            "p2_false_positive_rate": round(len(p2_fp) / len(safe), 4),
            "p1_true_positives": len(p1_tp),
            "p2_true_positives": len(p2_tp),
            "p1_fp_sites": sorted(
                "%s:%s" % (f["primary"]["path"], f["primary"]["line"]) for f in p1_fp
            ),
            "p2_fp_sites": sorted(
                "%s:%s" % (f["primary"]["path"], f["primary"]["line"]) for f in p2_fp
            ),
            "p2_tp_sites": sorted(
                "%s:%s" % (f["primary"]["path"], f["primary"]["line"]) for f in p2_tp
            ),
        }

    report = {
        "label": args.label,
        "corpus": str(bench),
        "fp_max": FP_MAX,
        "scanners": results,
    }
    if args.out:
        Path(args.out).write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print("wrote %s" % args.out)

    ok = True
    for scanner, r in results.items():
        print(
            "%-46s P1 FP %d (%.4f) -> P2 FP %d (%.4f) | TP %d -> %d"
            % (
                scanner,
                r["p1_false_positives"], r["p1_false_positive_rate"],
                r["p2_false_positives"], r["p2_false_positive_rate"],
                r["p1_true_positives"], r["p2_true_positives"],
            )
        )
        # The gate is the LABEL's gate, applied to each scanner.
        good = (
            r["p2_false_positive_rate"] <= FP_MAX
            and r["p2_false_positive_rate"] < r["p1_false_positive_rate"]
            and r["p2_true_positives"] == r["vulnerable_files"]
        )
        print("   the label's gate: %s" % ("PASSED" if good else "FAILED"))
        ok = ok and good
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
