#!/usr/bin/env python3
"""Per-language rule/sink coverage and self-test probes.

Coverage (always): reads `rulepacks/official/{rules.json,taint.json}` and
prints one row per language with its rule count, taint source / sanitizer /
sink counts and the rule ids that are taint sinks. A language that has rules
but no taint configuration, or no sink, is listed under GAPS so that
"0 findings in that language" is never mistaken for "clean".

Self-test (`--scan <exe>`): for every rule in the pack, scans its
`positive.*` and `negative.*` fixture in one temp directory and asserts that
the rule fires on the positive file and does NOT fire on the negative one.
The per-language summary is the positive control: a language that reports 0
findings and fails its own probe is a broken coverage claim, not a clean tree.

Usage:
  python3 scripts/qa/lang_selftest.py
  python3 scripts/qa/lang_selftest.py \
      --scan _build/native/debug/build/apps/scan/scan.exe
"""
import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
PACK = ROOT / "rulepacks" / "official"
FIXTURES = ROOT / "tests" / "fixtures"


def fixture_of(rule_id: str, prefix: str) -> Path | None:
    directory = FIXTURES / rule_id
    if not directory.is_dir():
        return None
    for path in sorted(directory.iterdir()):
        if path.is_file() and path.name.startswith(prefix + "."):
            return path
    return None


def probe_rule(scan: Path, rule_id: str, positive: Path, negative: Path) -> str:
    """Return "" on success or a one-line failure reason."""
    with tempfile.TemporaryDirectory(prefix="ls-selftest-") as tmp:
        work = Path(tmp)
        src = work / "src"
        src.mkdir()
        shutil.copyfile(positive, src / positive.name)
        shutil.copyfile(negative, src / negative.name)
        try:
            proc = subprocess.run(
                [str(scan), "src", "--rules", str(PACK / "rules.json"),
                 "--format", "json", "--fail-on", "never"],
                cwd=work, capture_output=True, text=True, encoding="utf-8",
                timeout=60,
            )
        except Exception as exc:  # noqa: BLE001 -- report, do not hide
            return f"scan failed to start: {exc}"
        if proc.returncode != 0:
            return f"scan exited {proc.returncode}: {proc.stderr.strip()[:160]}"
        try:
            data = json.loads(proc.stdout)
        except Exception as exc:  # noqa: BLE001
            return f"invalid JSON output: {exc}"
        findings = data.get("findings", [])
        on_pos = [
            f for f in findings
            if f["rule_id"] == rule_id
            and f["primary"]["path"].split("/")[-1] == positive.name
        ]
        on_neg = [
            f for f in findings
            if f["rule_id"] == rule_id
            and f["primary"]["path"].split("/")[-1] == negative.name
        ]
        if not on_pos:
            return "positive fixture did not fire"
        if on_neg:
            return f"negative fixture fired ({len(on_neg)} hit(s))"
        return ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan", help="built scan executable for the self-test probes")
    args = ap.parse_args()

    rules = json.loads((PACK / "rules.json").read_text(encoding="utf-8"))
    taint = json.loads((PACK / "taint.json").read_text(encoding="utf-8"))
    taint_by_lang = {entry["language"]: entry for entry in taint.get("languages", [])}

    lang_rules: dict[str, list[dict]] = defaultdict(list)
    for rule in rules:
        lang_rules[rule["language"]].append(rule)

    gaps: list[str] = []
    probes_ok: Counter = Counter()
    probes_total: Counter = Counter()
    failures: list[str] = []
    scan = Path(args.scan) if args.scan else None
    if scan is not None and not scan.exists():
        print(f"missing scan executable: {scan}", file=sys.stderr)
        return 2

    rows = []
    for language in sorted(lang_rules):
        rules_here = lang_rules[language]
        entry = taint_by_lang.get(language)
        if entry is None:
            gaps.append(f"{language}: {len(rules_here)} rules, no taint configuration")
            sources, sanitizers, sink_ids = [], [], []
        else:
            sources = entry.get("sources", [])
            sanitizers = entry.get("sanitizers", [])
            sink_ids = [s["rule_id"] for s in entry.get("sinks", [])]
            if not sink_ids:
                gaps.append(f"{language}: {len(rules_here)} rules, no taint sinks configured")
        known = {r["id"] for r in rules_here}
        for sid in sink_ids:
            if sid not in known:
                gaps.append(f"{language}: taint sink names unknown rule id {sid}")

        total = len(rules_here)
        probes_total[language] = total
        if scan is not None:
            for rule in rules_here:
                rid = rule["id"]
                pos = fixture_of(rid, "positive")
                neg = fixture_of(rid, "negative")
                if pos is None or neg is None:
                    failures.append(f"{language} {rid}: missing positive/negative fixture")
                    continue
                reason = probe_rule(scan, rid, pos, neg)
                if reason:
                    failures.append(f"{language} {rid}: {reason}")
                else:
                    probes_ok[language] += 1
        rows.append((language, len(rules_here), len(sources), len(sanitizers),
                     len(sink_ids), sorted(sink_ids)))

    header = f"{'language':<12} {'rules':>5} {'sources':>7} {'sanitizers':>10} {'sinks':>5}"
    if scan is not None:
        header += f" {'selftest':>10}"
    print(header)
    print("-" * len(header))
    for language, n_rules, n_src, n_san, n_sink, sink_ids in rows:
        line = f"{language:<12} {n_rules:>5} {n_src:>7} {n_san:>10} {n_sink:>5}"
        if scan is not None:
            line += f" {probes_ok[language]:>4}/{probes_total[language]:<4}"
        print(line)
        if sink_ids:
            print(f"  sinks: {', '.join(sink_ids)}")

    print()
    if gaps:
        print("GAPS:")
        for gap in gaps:
            print(f"  - {gap}")
    else:
        print("GAPS: none")

    if failures:
        print()
        print("SELF-TEST FAILURES:")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    if scan is not None:
        print(f"SELF-TEST: all {len(rules)} rules passed their positive and negative probes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
