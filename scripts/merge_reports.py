#!/usr/bin/env python3
"""Merge per-language shard reports into one byte-stable JSON report.

The sharded scan (`scan_by_lang.py`) runs `scan --lang <id> --list-skipped` once
per language. Each shard discovers the whole tree, so ignored/unregistered-
language files are reported by every shard. This merger reproduces the
single-process report:

  findings        canonical (path, line, column, rule_id, fingerprint) order,
                  deduped by (path, fingerprint) exactly like `finalize_findings`
  refuted_findings canonical order, deduped, non-pruned entries follow the
                  surviving weak findings
  suppressed_findings
                  canonical order, deduped (a hit removed by an inline
                  sast-ignore directive)
  warnings        (path, line, column) stable order
  skipped_files   only with --include-skipped; deduped, cross-language
                  unregistered skips dropped so it matches a single process
  skipped_by_reason / unregistered_by_extension
                  counts recomputed from the deduped skipped list
  scanned_by_language
                  per-language file counts summed over the shards
  gate            thresholds from the shards, findings/fired/exit_code
                  recomputed over the merged findings
  stats           counts, severity and confidence layers recomputed from the
                  merged findings

Usage:
  python3 scripts/merge_reports.py out/js/LunaShield-<ver>-findings.json \
      out/py/LunaShield-<ver>-findings.json \
      -o merged/LunaShield-<ver>-findings.json [--include-skipped]
"""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

PRODUCT_NAME = "LunaShield"
WEAK_VERDICTS = {"sanitized", "no-source"}
SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}


def json_artifact_name(version: str) -> str:
    """The JSON report file name `scan --out <dir>` writes for `version`."""
    return f"{PRODUCT_NAME}-{version}-findings.json"


def find_json_artifact(out_dir) -> Path:
    """The single versioned JSON report `scan --out <dir>` wrote in `out_dir`."""
    dir_path = Path(out_dir)
    found = sorted(dir_path.glob(f"{PRODUCT_NAME}-*-findings.json"))
    if len(found) != 1:
        raise SystemExit(
            f"expected one {PRODUCT_NAME}-*-findings.json under {dir_path}, "
            f"found {len(found)}"
        )
    return found[0]


def gate_met(finding: dict, fail_on: str, min_confidence: str) -> bool:
    if fail_on == "never":
        return False
    sev = SEVERITY_RANK.get(finding.get("severity", ""), 0)
    conf = CONFIDENCE_RANK.get(finding.get("confidence", ""), 0)
    return (sev >= SEVERITY_RANK.get(fail_on, 99)
            and conf >= CONFIDENCE_RANK.get(min_confidence, 99))


def finding_key(f: dict) -> tuple:
    p = f["primary"]
    return (p["path"], p["line"], p["column"], f["rule_id"], f["fingerprint"])


def refuted_key(r: dict) -> tuple:
    p = r["primary"]
    return (p["path"], p["line"], p["column"], r["rule_id"], r["fingerprint"], r["reason"])


def suppressed_key(s: dict) -> tuple:
    p = s["primary"]
    return (p["path"], p["line"], p["column"], s["rule_id"],
            s["directive"], s["reason"])


def warning_key(w: dict) -> tuple:
    return (w["path"], w["line"], w["column"])


def skip_reason(entry: str) -> str:
    if not entry.endswith(")"):
        return "(unknown)"
    i = entry.rfind(" (")
    if i < 0:
        return "(unknown)"
    return entry[i + 2:-1]


def skip_path(entry: str) -> str:
    if not entry.endswith(")"):
        return entry
    i = entry.rfind(" (")
    if i < 0:
        return entry
    return entry[:i]


def skip_extension(path: str) -> str:
    base = path.rsplit("/", 1)[-1]
    i = base.rfind(".")
    if i <= 0:
        return "(none)"
    return base[i + 1:].lower()


def counted_pairs(counts: Counter) -> list[tuple]:
    # Largest group first, then name: the SAME total order the MoonBit
    # `skipped_by_reason` / `unregistered_extensions` helpers emit.
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))


def skipped_counts(skipped: list[str]) -> tuple[list[dict], list[dict]]:
    by_reason: Counter = Counter()
    by_ext: Counter = Counter()
    for entry in skipped:
        reason = skip_reason(entry)
        by_reason[reason] += 1
        if reason == "unregistered-language":
            by_ext[skip_extension(skip_path(entry))] += 1
    reasons = [{"reason": k, "count": n} for k, n in counted_pairs(by_reason)]
    exts = [{"extension": k, "count": n} for k, n in counted_pairs(by_ext)]
    return reasons, exts


def verdict_bucket(f: dict) -> str:
    v = f.get("taint_verdict", "not-applicable")
    if v == "confirmed":
        return "confirmed"
    if v in WEAK_VERDICTS:
        return "refuted"
    return "unverified"


def is_parse_warning_message(msg: str) -> bool:
    """Mirror `is_parse_warning_message` in libs/report/render.mbt.

    Parse-level problems only: grammar load/tree failure, tree-sitter
    ERROR/MISSING nodes, or the C IR front end failing parse/conversion.
    Other warnings (unknown rule id in a directive, a failed query) leave the
    parse intact and are not counted as parse errors.
    """
    return (
        msg == "syntax error"
        or msg.startswith("missing '")
        or msg.startswith("failed to load grammar")
        or msg.startswith("parser produced no tree")
        or msg.startswith("MCIL parse failed")
        or msg.startswith("MCIL conversion failed")
    )


def merge(reports: list[dict], include_skipped: bool = False) -> dict:
    """Produce the single-process-equivalent report from per-shard reports."""
    if not reports:
        raise ValueError("no shard reports to merge")

    findings: list[dict] = []
    warnings: list[dict] = []
    refuted: list[dict] = []
    suppressed: list[dict] = []
    skipped: list[str] = []
    files_scanned = 0
    bytes_scanned = 0
    raw_hits = 0
    baseline_suppressed = 0
    has_skipped = False
    language_totals: Counter = Counter()

    for r in reports:
        findings.extend(r["findings"])
        warnings.extend(r["warnings"])
        refuted.extend(r.get("refuted_findings", []))
        suppressed.extend(r.get("suppressed_findings", []))
        stats = r["stats"]
        files_scanned += stats["files_scanned"]
        bytes_scanned += stats["bytes_scanned"]
        raw_hits += stats["raw_hits"]
        baseline_suppressed += stats.get("baseline_suppressed", 0)
        for item in r.get("scanned_by_language", []):
            language_totals[item["language"]] += item["files"]
        if "skipped_files" in r:
            has_skipped = True
            skipped.extend(r["skipped_files"])

    # Canonical order: MoonBit uses StringView::lexical_compare (code units),
    # which matches Python's code-point order for the ASCII paths we emit.
    # Stable sort keeps same-key warnings in shard order, as the native sorter.
    findings.sort(key=finding_key)
    seen: set[tuple] = set()
    unique_findings: list[dict] = []
    for f in findings:
        key = (f["primary"]["path"], f["fingerprint"])
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)

    weak_keys = {
        (f["primary"]["path"], f["fingerprint"])
        for f in unique_findings
        if f.get("taint_verdict", "not-applicable") in WEAK_VERDICTS
    }
    refuted = [
        r for r in refuted
        if r.get("pruned") or (r["primary"]["path"], r["fingerprint"]) in weak_keys
    ]
    refuted.sort(key=refuted_key)
    seen_refuted: set[tuple] = set()
    unique_refuted: list[dict] = []
    for r in refuted:
        key = (r["primary"]["path"], r["fingerprint"])
        if key not in seen_refuted:
            seen_refuted.add(key)
            unique_refuted.append(r)

    suppressed.sort(key=suppressed_key)
    seen_suppressed: set[tuple] = set()
    unique_suppressed: list[dict] = []
    for s in suppressed:
        key = suppressed_key(s)
        if key not in seen_suppressed:
            seen_suppressed.add(key)
            unique_suppressed.append(s)

    # A file of language A is `unregistered-language` in every shard except A.
    # Such a cross-language skip appears in N-1 reports; a genuinely unknown
    # extension appears in all N. Keep only the latter so the merged skipped
    # list matches a single-process scan. Scan-time reasons (binary, too-large,
    # ...) are reported by exactly one shard and must always survive.
    n_shards = len(reports)
    if has_skipped:
        skip_count = Counter(skipped)
        filtered = []
        for s in skipped:
            if s.endswith(" (unregistered-language)") and skip_count[s] < n_shards:
                continue
            filtered.append(s)
        # The CLI sorts skipped files with `sort_by_key(fn(s) { s })`, i.e. the
        # MoonBit stdlib Compare for String: shortlex (length first, then code
        # units), NOT the lexical_compare used for findings/warnings. See the
        # note in discover.mbt. Use UTF-16 code-unit length to match exactly.
        skipped = sorted(
            set(filtered), key=lambda s: (len(s.encode("utf-16-le")) // 2, s)
        )
    else:
        skipped = []

    by_reason, by_ext = skipped_counts(skipped)

    severity_counts = {
        sev: sum(1 for f in unique_findings if f["severity"] == sev)
        for sev in ("critical", "high", "medium", "low", "info")
    }
    buckets = Counter(verdict_bucket(f) for f in unique_findings)

    stats_obj = {
        "files_scanned": files_scanned,
        "files_skipped": len(skipped),
        "bytes_scanned": bytes_scanned,
        "raw_hits": raw_hits,
        "baseline_suppressed": baseline_suppressed,
        "suppressed": len(unique_suppressed),
        "findings": len(unique_findings),
        "critical": severity_counts["critical"],
        "high": severity_counts["high"],
        "medium": severity_counts["medium"],
        "low": severity_counts["low"],
        "info": severity_counts["info"],
        "confirmed": buckets.get("confirmed", 0),
        "refuted": buckets.get("refuted", 0),
        "unverified": buckets.get("unverified", 0),
        "refuted_pruned": sum(1 for r in unique_refuted if r.get("pruned")),
        "parse_warnings": len(warnings),
        "files_fully_parsed": max(
            0,
            files_scanned
            - len({
                w["path"] for w in warnings
                if is_parse_warning_message(w.get("message", ""))
            }),
        ),
        "files_with_parse_errors": len({
            w["path"] for w in warnings
            if is_parse_warning_message(w.get("message", ""))
        }),
    }

    first = reports[0]
    first_gate = first.get("gate", {})
    fail_on = first_gate.get("fail_on", "high")
    fail_on_confidence = first_gate.get("fail_on_confidence", "low")
    gate_count = sum(
        1 for f in unique_findings if gate_met(f, fail_on, fail_on_confidence)
    )
    gate_obj = {
        "fail_on": fail_on,
        "fail_on_confidence": fail_on_confidence,
        "findings": gate_count,
        "fired": gate_count > 0,
        "exit_code": 1 if gate_count > 0 else 0,
    }
    language_pairs = counted_pairs(language_totals)
    language_list = [
        {"language": lang, "files": count} for lang, count in language_pairs
    ]

    merged: dict = {
        "version": first["version"],
        "taint_mode": first.get("taint_mode", "strict"),
        "rules_sha256": first.get("rules_sha256", ""),
        "rules_count": first.get("rules_count", 0),
        "target_version": first.get("target_version", ""),
        "gate": gate_obj,
        "stats": stats_obj,
        "warnings": warnings,
    }
    if include_skipped:
        merged["skipped_files"] = skipped
    merged["skipped_by_reason"] = by_reason
    merged["unregistered_by_extension"] = by_ext
    merged["scanned_by_language"] = language_list
    merged["refuted_findings"] = unique_refuted
    merged["suppressed_findings"] = unique_suppressed
    merged["findings"] = unique_findings
    return merged


def serialize(merged: dict) -> str:
    # The CLI appends one newline both to --out files and stdout (println).
    return json.dumps(merged, separators=(",", ":"), ensure_ascii=False) + "\n"


def write_report(merged: dict, out: str | None) -> None:
    text = serialize(merged)
    if out:
        # write_bytes avoids Windows text-mode CRLF translation; the native CLI
        # writes a bare LF and byte-for-byte equality is part of the contract.
        Path(out).write_bytes(text.encode("utf-8"))
    else:
        sys.stdout.write(text)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("inputs", nargs="+", help="per-shard JSON report files")
    ap.add_argument("-o", "--out", help="write here instead of stdout")
    ap.add_argument(
        "--include-skipped", action="store_true",
        help="carry the complete skipped_files list in the merged report",
    )
    args = ap.parse_args()
    reports = []
    for name in args.inputs:
        path = Path(name)
        if not path.exists():
            print(f"missing shard report: {path}", file=sys.stderr)
            return 2
        reports.append(json.loads(path.read_text(encoding="utf-8")))
    write_report(merge(reports, include_skipped=args.include_skipped), args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
